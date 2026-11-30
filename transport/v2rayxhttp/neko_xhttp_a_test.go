package v2rayxhttp

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// neko: the client side of XHTTP form A (xhttp-a-v1 §9, §16, §17 pp. 3, 11, 17): an idle HTTP/2 connection
// closed by the client and gone from the pool, a 429 to a stream-one stream asked again on the same connection.

// h2cServer is an HTTP/2 server without TLS, as a node's Go server speaks it: the handler gets the n-th stream
// (from 1). It records each stream's connection (RemoteAddr) and the connections opened and closed.
type h2cServer struct {
	addr     string
	streams  atomic.Int32
	opened   atomic.Int32
	closed   atomic.Int32
	access   sync.Mutex
	remotes  []string
	shutdown func()
}

func newH2CServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, n int)) *h2cServer {
	t.Helper()
	return newH2CServerStreams(t, 0, handler)
}

// newH2CServerStreams is newH2CServer with SETTINGS_MAX_CONCURRENT_STREAMS maxStreams (0: Go's default).
func newH2CServerStreams(t *testing.T, maxStreams int, handler func(w http.ResponseWriter, r *http.Request, n int)) *h2cServer {
	t.Helper()
	s := &h2cServer{}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{
		Protocols: &protocols,
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: maxStreams},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := int(s.streams.Add(1))
			s.access.Lock()
			s.remotes = append(s.remotes, r.RemoteAddr)
			s.access.Unlock()
			handler(w, r, n)
		}),
		ConnState: func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				s.opened.Add(1)
			case http.StateClosed:
				s.closed.Add(1)
			}
		},
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go server.Serve(listener)
	s.addr = listener.Addr().String()
	s.shutdown = func() { server.Close() }
	t.Cleanup(s.shutdown)
	return s
}

// connections reports the distinct connections the streams came on.
func (s *h2cServer) connections() []string {
	s.access.Lock()
	defer s.access.Unlock()
	var distinct []string
	for _, remote := range s.remotes {
		found := false
		for _, d := range distinct {
			found = found || d == remote
		}
		if !found {
			distinct = append(distinct, remote)
		}
	}
	return distinct
}

// echoStream answers 200 at once and echoes the body, as a node's stream-one does with the VLESS bytes.
func echoStream(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	buffer := make([]byte, 4096)
	for {
		n, err := r.Body.Read(buffer)
		if n > 0 {
			w.Write(buffer[:n])
			w.(http.Flusher).Flush()
		}
		if err != nil {
			return
		}
	}
}

// pooledH2CClient is a stream-one Client over the pool's own HTTP/2 connections (newHTTP2XmuxConn), h2c, one
// connection at most.
func pooledH2CClient(t *testing.T, addr string) *Client {
	t.Helper()
	meta, err := normalizeMeta(metaOptions{}, modeStreamOne)
	if err != nil {
		t.Fatalf("normalizeMeta: %v", err)
	}
	xmux := newXmuxManager(xmuxConfig{maxConnections: intRange{1, 1}}, func() xmuxConn {
		return newHTTP2XmuxConn(0, true, func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		})
	})
	client := &Client{
		ctx:          context.Background(),
		serverAddr:   M.ParseSocksaddr(addr),
		xmux:         xmux,
		scheme:       "http",
		host:         addr,
		path:         "/xhttp/",
		mode:         modeStreamOne,
		headers:      make(http.Header),
		paddingRange: intRange{0, 0},
		meta:         meta,
	}
	t.Cleanup(client.xmux.Close)
	return client
}

// setForTest sets *p to v for the test.
func setForTest[T any](t *testing.T, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func waitFor(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s", what, within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// echoRoundTrip writes payload and reads it back.
func echoRoundTrip(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		written <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if err := <-written; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("read back %d bytes that differ from the %d written", len(got), len(payload))
	}
}

// TestHTTP2IdleConnectionClosedByClient: a pooled HTTP/2 connection without streams is closed by the client
// after http2IdleConnTimeout (the node's serverIdleTimeout is longer, xhttp-a-v1 §9), and the pool evicts it — the
// next stream opens a new connection under new counters rather than going to the transport of the dead one. A
// stream that lives longer than the timeout keeps its connection.
func TestHTTP2IdleConnectionClosedByClient(t *testing.T) {
	setForTest(t, &http2IdleConnTimeout, 300*time.Millisecond)
	server := newH2CServer(t, func(w http.ResponseWriter, r *http.Request, _ int) { echoStream(w, r) })
	client := pooledH2CClient(t, server.addr)
	var events []string
	var eventsAccess sync.Mutex
	client.xmux.onEvent = func(format string, args ...any) {
		eventsAccess.Lock()
		events = append(events, format)
		eventsAccess.Unlock()
	}

	// a stream quiet for three idle timeouts: its connection stays
	conn, err := client.DialContext(context.Background())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	echoRoundTrip(t, conn, []byte("hello"))
	first := client.xmux.clients[0]
	time.Sleep(3 * http2IdleConnTimeout)
	if server.closed.Load() != 0 || first.conn.IsClosed() {
		t.Fatal("a connection with a live stream was closed as idle")
	}
	echoRoundTrip(t, conn, []byte("still here"))
	conn.Close()

	// no stream: the client closes the connection, the server sees it go
	waitFor(t, 3*time.Second, "the idle connection closed", func() bool { return server.closed.Load() == 1 })
	if !first.conn.IsClosed() {
		t.Fatal("the pool still counts the idle-closed connection as live")
	}

	conn, err = client.DialContext(context.Background())
	if err != nil {
		t.Fatalf("DialContext after idle close: %v", err)
	}
	defer conn.Close()
	echoRoundTrip(t, conn, []byte("again"))
	if len(client.xmux.clients) != 1 || client.xmux.clients[0] == first {
		t.Fatal("the stream after the idle close did not get a new pooled connection")
	}
	if got := server.opened.Load(); got != 2 {
		t.Fatalf("server saw %d connections, want 2", got)
	}
	eventsAccess.Lock()
	defer eventsAccess.Unlock()
	if !strings.Contains(strings.Join(events, "\n"), "evicted connection") {
		t.Fatalf("no eviction in the pool's events: %q", events)
	}
}
