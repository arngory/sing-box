package v2rayxhttp

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// Every ping of a new connection is a packet of its own: a network that counts them has seen all by the time a session
// goes on it. The system would put them together where its queue is slow (tcp_autocorking).
func TestNekoCDNPackets(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr)
	connect := client.cdn.connect
	var tcp *net.TCPConn
	client.cdn.connect = func(ctx context.Context, heard *atomic.Int64) (net.Conn, net.Conn, error) {
		conn, raw, err := connect(ctx, heard)
		if err == nil {
			tcp = raw.(*cdnRawConn).Conn.(*net.TCPConn)
		}
		return conn, raw, err
	}
	link, err := client.cdn.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer link.release()
	raw, err := tcp.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var packets uint32
	_ = raw.Control(func(fd uintptr) {
		if info, infoErr := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); infoErr == nil {
			packets = info.Data_segs_out
		}
	})
	pings := 0
	for _, n := range cdnRounds {
		pings += n
	}
	t.Log("packets with data: ", packets)
	if packets < uint32(pings) {
		t.Fatalf("%d packets for %d pings", packets, pings)
	}
	if link.conn.(*cdnSocket).Conn.(*cdnRawConn).apart.Load() {
		t.Error("a proven connection still writes so")
	}
}

// cdnLayer is another outbound's connection: it changes what goes through it, and tells what is under it.
type cdnLayer struct {
	net.Conn
	replaceable, through atomic.Bool
}

func (c *cdnLayer) Write(b []byte) (int, error) {
	c.through.Store(true)
	return c.Conn.Write(b)
}

func (c *cdnLayer) Upstream() any           { return c.Conn }
func (c *cdnLayer) WriterReplaceable() bool { return c.replaceable.Load() }

// A write goes past the layers under the connection only where they allow it.
func TestNekoCDNLayers(t *testing.T) {
	node := newCDNNode(t)
	for _, replaceable := range []bool{false, true} {
		under, err := net.Dial("tcp", node.server.addr)
		if err != nil {
			t.Fatal(err)
		}
		layer := &cdnLayer{Conn: under}
		layer.replaceable.Store(replaceable)
		conn := &cdnRawConn{Conn: layer, heard: new(atomic.Int64)}
		conn.apart.Store(true)
		if n, writeErr := conn.Write([]byte("PRI")); n != 3 || writeErr != nil {
			t.Error(n, writeErr)
		}
		if layer.through.Load() == replaceable {
			t.Errorf("replaceable %v: through the layer: %v", replaceable, !replaceable)
		}
		conn.Close()
	}
}
