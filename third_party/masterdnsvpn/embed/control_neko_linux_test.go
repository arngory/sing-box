package embed

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// nekoMark is the TOS the test's Control sets on a socket, which the resolver reads off every datagram.
const nekoMark = 0x28

// neko: every socket the client sends from goes to Control, those of its session's data too, not only the probes':
// a whole session, its data echoed both ways, through a resolver that reads each query's TOS, which only Control
// sets. Both kinds come to Control: the resolver's connected sockets (its address) and the session's unconnected
// ones (bound to port 0).
func TestNekoControlEverySocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	server := nekoServer(t, ctx)
	var marked, unmarked atomic.Int32
	resolver := nekoTOSResolver(t, ctx, server, &marked, &unmarked)

	var (
		access  sync.Mutex
		dialed  int // connected to the resolver
		bound   int // unconnected, to port 0
		strange []string
	)
	control := func(network, address string, rc syscall.RawConn) error {
		access.Lock()
		switch _, port, _ := net.SplitHostPort(address); {
		case address == resolver:
			dialed++
		case port == "0":
			bound++
		default:
			strange = append(strange, network+" "+address)
		}
		access.Unlock()
		var err error
		if controlErr := rc.Control(func(fd uintptr) {
			// a dual-stack socket sends to an IPv4 resolver by IP_TOS too
			err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, nekoMark)
		}); controlErr != nil {
			return controlErr
		}
		return err
	}
	conns := make(chan net.Conn)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, nekoClientOptions(t, resolver, control, conns))
	}()
	local, remote := net.Pipe()
	defer local.Close()
	select {
	case conns <- remote:
	case err := <-done:
		t.Fatal("the client stopped: ", err)
	case <-ctx.Done():
		t.Fatal("no session")
	}
	data := make([]byte, 16<<10)
	rand.Read(data)
	go local.Write(data)
	got := make([]byte, len(data))
	local.SetReadDeadline(time.Now().Add(40 * time.Second))
	if _, err := io.ReadFull(local, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("echo differs")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the client did not stop")
	}

	access.Lock()
	defer access.Unlock()
	if dialed == 0 || bound == 0 || len(strange) > 0 {
		t.Fatalf("Control had %d sockets to the resolver, %d unconnected, others %q", dialed, bound, strange)
	}
	if n := unmarked.Load(); n != 0 {
		t.Fatalf("%d queries (of %d) from sockets Control did not have", n, n+marked.Load())
	}
	if marked.Load() == 0 {
		t.Fatal("no query reached the resolver")
	}
}

// nekoTOSResolver passes queries on to server and the answers back, counting the queries that carry nekoMark and
// those that do not: its address.
func nekoTOSResolver(t *testing.T, ctx context.Context, server *net.UDPAddr, marked, unmarked *atomic.Int32) string {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := front.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var optErr error
	if err = raw.Control(func(fd uintptr) {
		optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1)
	}); err != nil || optErr != nil {
		t.Fatal(err, optErr)
	}
	go func() {
		<-ctx.Done()
		front.Close()
	}()
	go func() {
		// one socket to the server for each of the client's sockets, as a resolver's own ports
		backs := make(map[string]*net.UDPConn)
		buf := make([]byte, 65535)
		oob := make([]byte, 64)
		for {
			n, oobn, _, from, err := front.ReadMsgUDP(buf, oob)
			if err != nil {
				return
			}
			if nekoTOS(oob[:oobn]) == nekoMark {
				marked.Add(1)
			} else {
				unmarked.Add(1)
			}
			back := backs[from.String()]
			if back == nil {
				if back, err = net.DialUDP("udp4", nil, server); err != nil {
					return
				}
				backs[from.String()] = back
				go func() {
					<-ctx.Done()
					back.Close()
				}()
				go func() {
					answer := make([]byte, 65535)
					for {
						n, err := back.Read(answer)
						if err != nil {
							return
						}
						front.WriteToUDP(answer[:n], from)
					}
				}()
			}
			back.Write(buf[:n])
		}
	}()
	return front.LocalAddr().String()
}

// nekoTOS is the TOS IP_RECVTOS gave with a datagram, -1 for none.
func nekoTOS(oob []byte) int {
	messages, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return -1
	}
	for _, m := range messages {
		if m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_TOS && len(m.Data) > 0 {
			return int(m.Data[0])
		}
	}
	return -1
}
