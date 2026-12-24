//go:build with_naive_outbound

package naive

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/common/tcpsent"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// entryConns dials the sockets of a relay's entry and keeps those that are open, for entrySent.
type entryConns struct {
	N.Dialer
	access sync.Mutex
	open   map[*entryConn]struct{}
}

func (d *entryConns) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil || N.NetworkName(network) != N.NetworkTCP {
		return conn, err
	}
	entry := &entryConn{Conn: conn, conns: d}
	entry.tcp, _ = common.Cast[*net.TCPConn](conn)
	d.access.Lock()
	if d.open == nil {
		d.open = make(map[*entryConn]struct{})
	}
	d.open[entry] = struct{}{}
	d.access.Unlock()
	return entry, nil
}

// entryConn is a socket of the entry's. Not replaceable, so that Cronet does not take the descriptor itself: the copy
// goes through here, as it does behind the knock.
type entryConn struct {
	net.Conn
	conns *entryConns
	tcp   *net.TCPConn
	// a write that has not come back: the socket's queue is full
	writing atomic.Int32
}

func (c *entryConn) Write(p []byte) (int, error) {
	c.writing.Add(1)
	defer c.writing.Add(-1)
	return c.Conn.Write(p)
}

func (c *entryConn) Close() error {
	c.conns.access.Lock()
	delete(c.conns.open, c)
	c.conns.access.Unlock()
	return c.Conn.Close()
}

func (c *entryConn) Upstream() any { return c.Conn }

// entrySent is how many bytes the relay's system has acknowledged on the open connections, and whether more wait for
// that; nothing where the system does not say it.
func (h *Outbound) entrySent() (acked uint64, waiting bool) {
	if h.entryConns == nil {
		return 0, false
	}
	h.entryConns.access.Lock()
	defer h.entryConns.access.Unlock()
	for conn := range h.entryConns.open {
		if conn.tcp == nil {
			continue
		}
		done, queued := tcpsent.Of(conn.tcp)
		acked += done
		waiting = waiting || queued || conn.writing.Load() > 0
	}
	return acked, waiting
}
