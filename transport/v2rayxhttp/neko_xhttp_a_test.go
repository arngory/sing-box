package v2rayxhttp

import (
	"bytes"
	"context"
	"crypto/rand"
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

// refusing answers 429 to the first `refuse` streams without reading their body, as a node of form A past its
// limits does (Go's server then resets the stream with NO_ERROR), and echoes after.
func refusing(refuse int) func(w http.ResponseWriter, r *http.Request, n int) {
	return func(w http.ResponseWriter, r *http.Request, n int) {
		if n <= refuse {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		echoStream(w, r)
	}
}

func shortRetries(t *testing.T, budget time.Duration) {
	setForTest(t, &streamOneRetryInitial, 20*time.Millisecond)
	setForTest(t, &streamOneRetryCap, 80*time.Millisecond)
	setForTest(t, &streamOneRetryBudget, budget)
}

// TestStreamOne429RetriedOnSameConnection: three 429s, then 200. The application's stream goes through, with the
// bytes it wrote before the 429s came (written at once and while they come), on the one connection the pool has:
// no new connection, no error.
func TestStreamOne429RetriedOnSameConnection(t *testing.T) {
	shortRetries(t, 5*time.Second)
	server := newH2CServer(t, refusing(3))
	client := pooledH2CClient(t, server.addr)

	started := time.Now()
	conn, err := client.DialContext(context.Background())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	first := make([]byte, 3000)
	rand.Read(first)
	echoRoundTrip(t, conn, first)
	elapsed := time.Since(started)
	echoRoundTrip(t, conn, []byte("after the retries"))

	if got := server.streams.Load(); got != 4 {
		t.Fatalf("server saw %d streams, want 4 (3 refused, 1 taken)", got)
	}
	if connections := server.connections(); len(connections) != 1 || server.opened.Load() != 1 {
		t.Fatalf("the retries went over %d connection(s) (%d opened), want the one", len(connections), server.opened.Load())
	}
	// pauses 20 + 40 + 80 ms
	if elapsed < 140*time.Millisecond {
		t.Fatalf("three retries took %s: no pause between them", elapsed)
	}
	if fails := client.xmux.clients[0].consecFails.Load(); fails != 0 {
		t.Fatalf("the 429s counted %d failures against the connection", fails)
	}
}

// TestStreamOne429ForeverFailsWithinBudget: a node that keeps answering 429 makes the stream fail once the budget
// is spent — the application's Read gets the error, it does not hang — and every attempt was on one connection.
func TestStreamOne429ForeverFailsWithinBudget(t *testing.T) {
	shortRetries(t, 500*time.Millisecond)
	server := newH2CServer(t, refusing(1<<30))
	client := pooledH2CClient(t, server.addr)

	started := time.Now()
	conn, err := client.DialContext(context.Background())
	if err == nil {
		defer conn.Close()
		conn.Write([]byte("hello"))
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = conn.Read(make([]byte, 16))
	}
	elapsed := time.Since(started)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("want the 429 to reach the application, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("the 429s held the stream %s, the budget is %s", elapsed, streamOneRetryBudget)
	}
	if got := server.streams.Load(); got < 3 {
		t.Fatalf("server saw %d streams: the 429 was not asked again", got)
	}
	if connections := server.connections(); len(connections) != 1 {
		t.Fatalf("the retries went over %d connections, want the one", len(connections))
	}
	// the 429 that ended the retries counts once against the connection, the retried ones not at all
	if fails := client.xmux.clients[0].consecFails.Load(); fails != 1 {
		t.Fatalf("the 429s counted %d failures against the connection, want 1", fails)
	}
}

// TestStreamOneOtherStatusNotRetried: 400, 404 and 503 fail the stream at once, with one request.
func TestStreamOneOtherStatusNotRetried(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			shortRetries(t, 5*time.Second)
			server := newH2CServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) { w.WriteHeader(status) })
			client := pooledH2CClient(t, server.addr)
			conn, err := client.DialContext(context.Background())
			if err == nil {
				defer conn.Close()
				conn.Write([]byte("hello"))
				conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, err = conn.Read(make([]byte, 16))
			}
			if err == nil || !strings.Contains(err.Error(), "unexpected status") {
				t.Fatalf("want the status to reach the application, got %v", err)
			}
			time.Sleep(100 * time.Millisecond) // a retry would have come by now
			if got := server.streams.Load(); got != 1 {
				t.Fatalf("server saw %d streams, want 1", got)
			}
		})
	}
}

// TestStreamOne429AfterReplayLimitFails: a body that outgrew streamOneReplayLimit before the response cannot be
// sent again, so the 429 fails the stream.
func TestStreamOne429AfterReplayLimitFails(t *testing.T) {
	shortRetries(t, 5*time.Second)
	setForTest(t, &streamOneReplayLimit, 1024)
	server := newH2CServer(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			io.ReadFull(r.Body, make([]byte, 4096)) // the body past the limit reached the server
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		echoStream(w, r)
	})
	client := pooledH2CClient(t, server.addr)
	conn, err := client.DialContext(context.Background())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	go conn.Write(make([]byte, 8192))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Read(make([]byte, 16))
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("want the 429 to reach the application, got %v", err)
	}
	if got := server.streams.Load(); got != 1 {
		t.Fatalf("server saw %d streams, want 1", got)
	}
}

// TestUploadReplayBodies: a body waiting for the application's next write returns at once when a new attempt
// replaces it or the HTTP layer closes it — the application need not write; the new attempt reads the body from its
// first byte; after the commit nothing is kept, and stop ends the bodies.
func TestUploadReplayBodies(t *testing.T) {
	reader, writer := io.Pipe()
	replay := newUploadReplay(reader, 1024)
	first := replay.first()
	go writer.Write([]byte("header"))
	got := make([]byte, 6)
	if _, err := io.ReadFull(first, got); err != nil || string(got) != "header" {
		t.Fatalf("first attempt read %q, %v", got, err)
	}

	waiting := func(body *replayBody) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := body.Read(make([]byte, 64))
			done <- err
		}()
		time.Sleep(50 * time.Millisecond) // in its wait
		return done
	}
	stale := waiting(first)
	second, ok := replay.next()
	if !ok {
		t.Fatal("next attempt refused")
	}
	select {
	case err := <-stale:
		if err != errReplayStale {
			t.Fatalf("replaced attempt read: %v, want errReplayStale", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the replaced attempt's Read waits for the application's next write")
	}

	got = make([]byte, 6)
	if _, err := io.ReadFull(second, got); err != nil || string(got) != "header" {
		t.Fatalf("second attempt read %q, %v", got, err)
	}
	closed := waiting(second)
	second.Close()
	select {
	case err := <-closed:
		if err != errReplayStale {
			t.Fatalf("closed attempt read: %v, want errReplayStale", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not wake the attempt's Read")
	}

	third, _ := replay.next()
	go writer.Write([]byte("-payload"))
	got = make([]byte, len("header-payload"))
	if _, err := io.ReadFull(third, got); err != nil || string(got) != "header-payload" {
		t.Fatalf("third attempt read %q, %v", got, err)
	}
	replay.commit()
	if _, ok := replay.next(); ok {
		t.Fatal("a committed body was handed out again")
	}
	go writer.Write([]byte("tail"))
	got = make([]byte, 4)
	if _, err := io.ReadFull(third, got); err != nil || string(got) != "tail" {
		t.Fatalf("after commit read %q, %v", got, err)
	}
	replay.lock()
	kept := len(replay.buf)
	replay.unlock()
	if kept != 0 {
		t.Fatalf("%d bytes kept after the commit", kept)
	}
	ended := waiting(third)
	replay.stop()
	if err := <-ended; err != io.ErrClosedPipe {
		t.Fatalf("after stop: %v, want ErrClosedPipe", err)
	}
	writer.Close()
}

// TestStreamOne429LeavesNoZombieStream: after a 429 the refused stream must leave the client's connection — its
// body writer must not stay parked in the upload pipe while the application waits for the answer. With the server's
// SETTINGS_MAX_CONCURRENT_STREAMS 1, a refused stream that stayed in the connection's streams takes the only slot:
// the retry then opens a second TCP connection (http2 without StrictMaxConcurrentStreams), and the connection never
// goes idle.
func TestStreamOne429LeavesNoZombieStream(t *testing.T) {
	shortRetries(t, 5*time.Second)
	setForTest(t, &http2IdleConnTimeout, 500*time.Millisecond)
	server := newH2CServerStreams(t, 1, refusing(2))
	client := pooledH2CClient(t, server.addr)

	conn, err := client.DialContext(context.Background())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	// the application writes its first flight once and then only waits, as a VLESS client before ServerHello
	echoRoundTrip(t, conn, []byte("vless header and client hello"))
	if got := server.opened.Load(); got != 1 {
		t.Fatalf("the retries opened %d connections, want 1: a refused stream stayed in the connection", got)
	}
	conn.Close()
	waitFor(t, 3*time.Second, "the connection idle-closed after its last stream", func() bool { return server.closed.Load() == 1 })
}

// TestStreamOneRetriedAfterGoAway: a node's GOAWAY whose last stream id is below the stream just opened (its idle
// timeout racing the client's new stream, xhttp-a-v1 §9) does not fail the stream: http2 asks GetBody for the body
// again and sends the stream on a new connection, from the first byte, though the application wrote it once and
// then only waits.
func TestStreamOneRetriedAfterGoAway(t *testing.T) {
	addr, connections := goAwayServer(t)
	client := pooledH2CClient(t, addr)
	conn, err := client.DialContext(context.Background())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	echoRoundTrip(t, conn, []byte("vless header and client hello"))
	if got := connections.Load(); got != 2 {
		t.Fatalf("server saw %d connections, want 2 (the one that went away, the retry's)", got)
	}
}

// TestBreaker429OnlyNeutralWhileRetried: a 429 is a failure of the pooled connection everywhere (packet-up,
// stream-up, the download GET: issue #14's dial → refusal → dial loop must arm the backoff), but for an attempt of
// stream-one that will be asked again.
func TestBreaker429OnlyNeutralWhileRetried(t *testing.T) {
	manager := singleTransportXmux(statusRoundTripper{code: http.StatusTooManyRequests})
	client, _ := manager.get()
	request, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	client.roundTripRetrying(request)
	if got := client.consecFails.Load(); got != 0 {
		t.Fatalf("a retried 429 counted %d failures", got)
	}
	client.roundTrip(request)
	if got := client.consecFails.Load(); got != 1 {
		t.Fatalf("a 429 outside the retries counted %d failures, want 1", got)
	}
}
