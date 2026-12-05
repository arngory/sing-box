package dnstt

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/http2"
)

const (
	// An HTTP/2 connection to the resolver that brought nothing for dohReadIdleTimeout is pinged, and closed when
	// the ping is not answered within dohPingTimeout: a path that started to drop the packets (no FIN, no RST) is
	// left in seconds and the next query dials anew. Without it every query would wait out its minute on the dead
	// connection, the only one, until TCP itself gave up.
	dohReadIdleTimeout = 10 * time.Second
	dohPingTimeout     = 5 * time.Second
	// a connection without queries is closed after this long
	dohIdleConnTimeout = 90 * time.Second
)

var errDoHFallback = E.New("the DoH resolver did not take HTTP/2")

// dohTransport speaks to the DoH resolver the protocol its TLS handshake settled: HTTP/2 where the resolver takes h2
// of the "h2, http/1.1" offered, as a browser's DoH does; HTTP/1.1 where it picks that or names no protocol. Some
// public resolvers answer HTTP/2 only (Yandex's takes http/1.1 in the handshake and closes the connection at the
// request), which a transport that offered http/1.1 alone could not reach.
//
// As common/httpclient's HTTP/2 transport with its HTTP/1.1 fallback: the two protocols have a transport each, and a
// handshake that did not end in h2 is closed and its resolver asked over HTTP/1.1 from then on, on connections that
// offer http/1.1 alone, so that no server picks h2 on one that will carry HTTP/1.1. Over HTTP/2 the senders'
// queries are streams of one connection; over HTTP/1.1 each sender may hold a connection, as before.
type dohTransport struct {
	http2Transport *http2.Transport
	http1Transport *http.Transport
	fallback       atomic.Bool

	// the connections to the resolver, for Close: one with queries under way is not idle, and would outlive its
	// session until they ended and the idle timeout after them
	access      sync.Mutex
	connections map[*dohConn]struct{}
	closed      bool
	// ended by Close, and the dials under way with it
	ctx    context.Context
	cancel context.CancelFunc
}

func (c *Client) newDoHTransport(readIdleTimeout, pingTimeout time.Duration) *dohTransport {
	// what a handshake offers is the transport's to say, not the options'
	http2Config, http1Config := c.tls.Clone(), c.tls.Clone()
	http2Config.SetNextProtos([]string{http2.NextProtoTLS, "http/1.1"})
	http1Config.SetNextProtos([]string{"http/1.1"})
	ctx, cancel := context.WithCancel(c.ctx)
	transport := &dohTransport{connections: make(map[*dohConn]struct{}), ctx: ctx, cancel: cancel}
	transport.http2Transport = &http2.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.STDConfig) (net.Conn, error) {
			ctx, cancel := transport.dialContext(ctx)
			defer cancel()
			conn, err := c.dialTLS(ctx, http2Config)
			if err != nil {
				return nil, err
			}
			if conn.ConnectionState().NegotiatedProtocol != http2.NextProtoTLS {
				conn.Close()
				if !transport.fallback.Swap(true) {
					c.logger.Debug("dnstt: the DoH resolver did not take HTTP/2, HTTP/1.1 from here")
				}
				return nil, errDoHFallback
			}
			return transport.track(conn)
		},
		ReadIdleTimeout: readIdleTimeout,
		PingTimeout:     pingTimeout,
		IdleConnTimeout: dohIdleConnTimeout,
	}
	transport.http1Transport = &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			ctx, cancel := transport.dialContext(ctx)
			defer cancel()
			conn, err := c.dialTLS(ctx, http1Config)
			if err != nil {
				return nil, err
			}
			return transport.track(conn)
		},
		MaxIdleConnsPerHost: dohSenders,
		IdleConnTimeout:     dohIdleConnTimeout,
		Proxy:               nil,
	}
	return transport
}

func (t *dohTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if t.fallback.Load() {
		return t.http1Transport.RoundTrip(request)
	}
	response, err := t.http2Transport.RoundTrip(request)
	if !errors.Is(err, errDoHFallback) {
		return response, err
	}
	// nothing of the request was sent: the handshake ended without h2
	if request.GetBody != nil {
		body, err := request.GetBody()
		if err != nil {
			return nil, err
		}
		request = request.Clone(request.Context())
		request.Body = body
	}
	return t.http1Transport.RoundTrip(request)
}

// dialContext is ctx ended by Close too. net/http dials apart from the request, for the connection to serve the next
// one, and HTTP/2 redials for the queries of the connections Close ended: such a dial outlived the transport, on a dead
// path by its own timeout, and one that went through reached the resolver after Close.
func (t *dohTransport) dialContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(t.ctx, cancel)
	if t.ctx.Err() != nil {
		// closed already: AfterFunc calls cancel in a goroutine of its own, maybe after the dial began
		cancel()
	}
	return ctx, func() {
		stop()
		cancel()
	}
}

func (t *dohTransport) track(conn net.Conn) (net.Conn, error) {
	tracked := &dohConn{Conn: conn, transport: t}
	t.access.Lock()
	defer t.access.Unlock()
	if t.closed {
		conn.Close()
		return nil, net.ErrClosed
	}
	t.connections[tracked] = struct{}{}
	return tracked, nil
}

// Close closes every connection to the resolver, the queries on them ending with it.
func (t *dohTransport) Close() error {
	t.cancel()
	t.access.Lock()
	connections := t.connections
	t.connections, t.closed = nil, true
	t.access.Unlock()
	for conn := range connections {
		conn.Conn.Close()
	}
	t.http2Transport.CloseIdleConnections()
	t.http1Transport.CloseIdleConnections()
	return nil
}

type dohConn struct {
	net.Conn
	transport *dohTransport
}

func (c *dohConn) Close() error {
	c.transport.access.Lock()
	delete(c.transport.connections, c)
	c.transport.access.Unlock()
	return c.Conn.Close()
}
