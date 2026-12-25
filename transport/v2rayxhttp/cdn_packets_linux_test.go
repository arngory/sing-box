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
			tcp = raw.(*cdnRawConn).apart.Load()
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
	if link.conn.(*cdnSocket).Conn.(*cdnRawConn).apart.Load() != nil {
		t.Error("a proven connection still writes so")
	}
}
