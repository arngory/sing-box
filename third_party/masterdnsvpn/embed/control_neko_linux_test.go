package embed

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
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
// sets. Control has each socket with the resolver's address, the session's unconnected sockets too (the core picks
// the interface by it: a resolver on a bridge or a LAN of another interface than the default one). The resolver is on
// an address of this computer's own that is not loopback: a loopback resolver binds the session's sockets for none.
func TestNekoControlEverySocket(t *testing.T) {
	var mark atomic.Int32
	mark.Store(nekoMark)
	s := nekoMarkedSession(t, &mark, nil, nil, nil)
	s.echo()
	s.stop()

	s.access.Lock()
	defer s.access.Unlock()
	if s.sockets == 0 || len(s.addresses) > 0 {
		t.Fatalf("Control had %d sockets, for addresses other than the resolver's %q", s.sockets, s.addresses)
	}
	if n := s.queries[-1] + s.queries[0]; n != 0 {
		t.Fatalf("%d queries (of %d) from sockets Control did not have", n, n+s.queries[nekoMark])
	}
	if s.queries[nekoMark] == 0 {
		t.Fatal("no query reached the resolver")
	}
}

// neko: a word that the network changed (NetworkChanged, the core's InterfaceUpdated) opens the session's sockets
// anew, Control having them again, and the session goes on through them: after it, the data of the same stream comes
// from sockets of the second mark only (the first ones closed, the resolvers' pooled ones too).
func TestNekoNetworkChangedRebinds(t *testing.T) {
	const second = 0x48
	var mark atomic.Int32
	mark.Store(nekoMark)
	changed := make(chan struct{}, 1)
	s := nekoMarkedSession(t, &mark, changed, nil, nil)
	s.echo()

	s.access.Lock()
	before := s.sockets
	s.access.Unlock()
	mark.Store(second)
	changed <- struct{}{}
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.access.Lock()
		rebound := s.sockets - before
		s.access.Unlock()
		if rebound > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no socket opened anew after the network changed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// what was in flight on the old sockets ends
	time.Sleep(time.Second)
	s.access.Lock()
	s.queries = map[int]int{}
	s.access.Unlock()
	s.echo()
	s.stop()

	s.access.Lock()
	defer s.access.Unlock()
	if s.queries[nekoMark] != 0 || s.queries[second] == 0 {
		t.Fatalf("after the change: %d queries from the old sockets, %d from the new ones (%v)", s.queries[nekoMark],
			s.queries[second], s.queries)
	}
}

// neko: a word that the network changed while the session's sockets open is not lost: they are opened anew after.
func TestNekoNetworkChangedWhileOpening(t *testing.T) {
	var mark atomic.Int32
	mark.Store(nekoMark)
	changed := make(chan struct{})
	var unconnected atomic.Int32
	// at the first unconnected socket (a dual-stack one, "udp6"; the resolvers' are "udp4"), the word, taken by the
	// client before the socket opens
	during := func(network string) error {
		if network == "udp4" {
			return nil
		}
		if unconnected.Add(1) == 1 {
			select {
			case changed <- struct{}{}:
			case <-time.After(5 * time.Second):
				return errors.New("the word not taken")
			}
			time.Sleep(50 * time.Millisecond)
		}
		return nil
	}
	const workers = 2
	s := nekoMarkedSession(t, &mark, changed, during, map[string]any{"RX_TX_WORKERS": workers})
	s.echo()
	if unconnected.Load() == 0 {
		t.Skip("no dual-stack socket: no word was given")
	}
	deadline := time.Now().Add(5 * time.Second)
	for unconnected.Load() < 2*workers {
		if time.Now().After(deadline) {
			t.Fatalf("%d unconnected sockets, none opened anew after the word", unconnected.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.echo()
}

// neko: a session whose sockets cannot be opened (no route for a moment, between the session's init and its sockets)
// is set up again after the init's backoff, not the end of the client.
func TestNekoRuntimeStartRetried(t *testing.T) {
	var mark atomic.Int32
	mark.Store(nekoMark)
	var refused atomic.Int32
	// the first unconnected socket refused: a dual-stack one ("udp6"), where the resolvers' are "udp4"
	refuse := func(network string) error {
		if network != "udp4" && refused.CompareAndSwap(0, 1) {
			return errors.New("no route, for the test")
		}
		return nil
	}
	s := nekoMarkedSession(t, &mark, nil, refuse, nil)
	s.echo()
	s.stop()
	if refused.Load() == 0 {
		t.Skip("no dual-stack socket: nothing was refused")
	}
}

// nekoSession is a client in a whole session through nekoTOSResolver, its stream to the server's echo.
type nekoSession struct {
	t       *testing.T
	cancel  context.CancelFunc
	done    chan error
	local   net.Conn
	stopped bool

	access    sync.Mutex
	sockets   int         // Control's
	addresses []string    // Control's that were not the resolver's
	queries   map[int]int // by TOS, -1 for none
}

// nekoMarkedSession sets up the session: Control marks each socket with mark (as it is then), refuse may refuse one
// by its network; changed is NetworkChanged; config adds client config keys.
func nekoMarkedSession(t *testing.T, mark *atomic.Int32, changed <-chan struct{}, refuse func(network string) error,
	config map[string]any) *nekoSession {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	s := &nekoSession{t: t, cancel: cancel, done: make(chan error, 1), queries: map[int]int{}}
	server := nekoServer(t, ctx)
	resolver := nekoTOSResolver(t, ctx, server, func(tos int) {
		s.access.Lock()
		s.queries[tos]++
		s.access.Unlock()
	})
	control := func(network, address string, rc syscall.RawConn) error {
		s.access.Lock()
		s.sockets++
		if address != resolver {
			s.addresses = append(s.addresses, network+" "+address)
		}
		s.access.Unlock()
		if refuse != nil {
			if err := refuse(network); err != nil {
				return err
			}
		}
		var err error
		if controlErr := rc.Control(func(fd uintptr) {
			// a dual-stack socket sends to an IPv4 resolver by IP_TOS too
			err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, int(mark.Load()))
		}); controlErr != nil {
			return controlErr
		}
		return err
	}
	conns := make(chan net.Conn)
	options := nekoClientOptions(t, resolver, control, conns)
	options.NetworkChanged = changed
	for key, value := range config {
		options.Config[key] = value
	}
	go func() {
		s.done <- Run(ctx, options)
	}()
	local, remote := net.Pipe()
	s.local = local
	t.Cleanup(s.stop)
	select {
	case conns <- remote:
	case err := <-s.done:
		t.Fatal("the client stopped: ", err)
	case <-ctx.Done():
		t.Fatal("no session")
	}
	return s
}

// echo sends 16 KiB through the stream and reads them back.
func (s *nekoSession) echo() {
	s.t.Helper()
	data := make([]byte, 16<<10)
	rand.Read(data)
	go s.local.Write(data)
	got := make([]byte, len(data))
	s.local.SetReadDeadline(time.Now().Add(40 * time.Second))
	if _, err := io.ReadFull(s.local, got); err != nil {
		s.t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		s.t.Fatal("echo differs")
	}
}

func (s *nekoSession) stop() {
	if s.stopped {
		return
	}
	s.stopped = true
	s.cancel()
	s.local.Close()
	select {
	case <-s.done:
	case <-time.After(10 * time.Second):
		s.t.Error("the client did not stop")
	}
}

// nekoTOSResolver passes queries on to server and the answers back, telling seen each query's TOS (-1 for none): its
// address.
func nekoTOSResolver(t *testing.T, ctx context.Context, server *net.UDPAddr, seen func(tos int)) string {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: nekoOwnAddress(t)})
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
			seen(nekoTOS(oob[:oobn]))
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

// nekoOwnAddress is an IPv4 address of a running interface of this computer's but loopback; the test is skipped
// without one.
func nekoOwnAddress(t *testing.T) net.IP {
	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagRunning == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLinkLocalUnicast() {
				return ipNet.IP.To4()
			}
		}
	}
	t.Skip("no IPv4 address but loopback")
	return nil
}
