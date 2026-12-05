package dnstt

import (
	"context"
	stdTLS "crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// What a test DoH resolver speaks.
const (
	// HTTP/2, and an HTTP/1.1 request closed without a reply: the handshake takes ALPN http/1.1 all the same, as
	// Yandex's common.dot.dns.yandex.net does (curl --http1.1: "Empty reply from server")
	dohHTTP2Only = iota
	// HTTP/1.1, the only protocol its ALPN names
	dohHTTP1Only
	// HTTP/1.1, no ALPN in its handshake at all
	dohNoALPN
)

type dohRequest struct {
	proto, method, path, host, serverName string
	header                                http.Header
}

// dohTestServer is a DoH resolver on httptest's certificate (example.com): it answers a POST with answer(body), the
// body itself unless set.
type dohTestServer struct {
	*httptest.Server
	answer func(query []byte) []byte
	// how long a request is held, for the streams to overlap
	hold time.Duration

	access   sync.Mutex
	requests []dohRequest
	// the ALPN protocols each handshake offered
	offered  [][]string
	inFlight int
	// the most requests in the handler at once
	maxInFlight int
}

func startDoHServer(t *testing.T, mode int) *dohTestServer {
	s := &dohTestServer{answer: func(query []byte) []byte { return query }}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == dohHTTP2Only && r.ProtoMajor != 2 {
			if hijacker, ok := w.(http.Hijacker); ok {
				if conn, _, err := hijacker.Hijack(); err == nil {
					conn.Close()
				}
			}
			return
		}
		body, _ := io.ReadAll(r.Body)
		s.access.Lock()
		s.requests = append(s.requests, dohRequest{r.Proto, r.Method, r.URL.Path, r.Host, r.TLS.ServerName, r.Header.Clone()})
		s.inFlight++
		s.maxInFlight = max(s.maxInFlight, s.inFlight)
		hold := s.hold
		s.access.Unlock()
		select {
		case <-time.After(hold):
		case <-r.Context().Done():
		}
		s.access.Lock()
		s.inFlight--
		s.access.Unlock()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(s.answer(body))
	}))
	s.TLS = &stdTLS.Config{
		GetConfigForClient: func(hello *stdTLS.ClientHelloInfo) (*stdTLS.Config, error) {
			s.access.Lock()
			s.offered = append(s.offered, slices.Clone(hello.SupportedProtos))
			s.access.Unlock()
			return nil, nil
		},
	}
	switch mode {
	case dohHTTP2Only:
		s.EnableHTTP2 = true
	case dohNoALPN:
		s.TLS.NextProtos = []string{}
	}
	// handshakes cut short when a test ends are not its matter
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *dohTestServer) seen() ([]dohRequest, [][]string, int) {
	s.access.Lock()
	defer s.access.Unlock()
	return slices.Clone(s.requests), slices.Clone(s.offered), s.maxInFlight
}

func (s *dohTestServer) setHold(hold time.Duration) {
	s.access.Lock()
	s.hold = hold
	s.access.Unlock()
}

// underWay counts the requests in the handler now.
func (s *dohTestServer) underWay() int {
	s.access.Lock()
	defer s.access.Unlock()
	return s.inFlight
}

// resolverURL is the server as a DoH URL by name, as a public resolver's: the test's dialer takes it to the listener.
func (s *dohTestServer) resolverURL() string {
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	return "https://example.com:" + port + "/dns-query"
}

// tlsOptions verify the server's certificate, as the outbound's options do a public resolver's.
func (s *dohTestServer) tlsOptions() option.OutboundTLSOptions {
	return option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "example.com",
		Certificate: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))},
	}
}

// dohTestDialer stands for the outbound's dialer: every connection goes to the test server, whatever the
// destination, which it keeps; a connection of it can be cut off as a path that drops everything.
type dohTestDialer struct {
	address string
	dials   atomic.Int32

	access       sync.Mutex
	destinations []M.Socksaddr
	conns        []*stallConn
}

func (d *dohTestDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.dials.Add(1)
	conn, err := (&net.Dialer{}).DialContext(ctx, network, d.address)
	if err != nil {
		return nil, err
	}
	stall := &stallConn{Conn: conn, closed: make(chan struct{})}
	d.access.Lock()
	d.destinations = append(d.destinations, destination)
	d.conns = append(d.conns, stall)
	d.access.Unlock()
	return stall, nil
}

func (d *dohTestDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

var _ N.Dialer = (*dohTestDialer)(nil)

// blackhole cuts the connections made so far off without closing them: nothing more arrives and what is written is
// lost, as on a path that started to drop the packets.
func (d *dohTestDialer) blackhole() {
	d.access.Lock()
	defer d.access.Unlock()
	for _, conn := range d.conns {
		conn.stalled.Store(true)
	}
}

// open counts the connections not closed by the client.
func (d *dohTestDialer) open() int {
	d.access.Lock()
	defer d.access.Unlock()
	open := 0
	for _, conn := range d.conns {
		select {
		case <-conn.closed:
		default:
			open++
		}
	}
	return open
}

type stallConn struct {
	net.Conn
	stalled   atomic.Bool
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *stallConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.stalled.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *stallConn) Write(p []byte) (int, error) {
	if c.stalled.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *stallConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("waited in vain for ", what)
		}
	}
}

// newDoHTestClient is a client whose resolver is the test DoH server, its TLS built as the outbound builds it.
func newDoHTestClient(t *testing.T, server *dohTestServer, tlsOptions option.OutboundTLSOptions, pubkey string) (*Client, *dohTestDialer) {
	resolver, err := ParseResolver(server.resolverURL())
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := tls.NewClient(context.Background(), logger.NOP(), resolver.Address.AddrString(), tlsOptions)
	if err != nil {
		t.Fatal(err)
	}
	if pubkey == "" {
		pubkey = "0000000000000000000000000000000000000000000000000000000000000000"
	}
	dialer := &dohTestDialer{address: server.Listener.Addr().String()}
	client, err := NewClient(ClientOptions{
		Context:   context.Background(),
		Logger:    logger.NOP(),
		Dialer:    dialer,
		Domain:    "t.example.com",
		PubKey:    pubkey,
		Resolver:  resolver,
		TLSConfig: tlsConfig,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client, dialer
}

// dohExchange is the client's DoH packet conn with its answers on a channel (the conn takes no read deadline).
type dohExchange struct {
	conn    net.PacketConn
	answers chan uint32
}

func openDoHExchange(t *testing.T, conn net.PacketConn) *dohExchange {
	e := &dohExchange{conn: conn, answers: make(chan uint32, 1024)}
	t.Cleanup(func() { conn.Close() })
	go func() {
		var buf [4096]byte
		for {
			n, _, err := conn.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if n == 4 {
				e.answers <- binary.BigEndian.Uint32(buf[:n])
			}
		}
	}()
	return e
}

func (e *dohExchange) send(id uint32) {
	e.conn.WriteTo(binary.BigEndian.AppendUint32(nil, id), turbotunnel.DummyAddr{})
}

// roundTrip sends count messages at once and waits for the answer to each.
func (e *dohExchange) roundTrip(t *testing.T, first, count uint32) {
	t.Helper()
	pending := make(map[uint32]bool)
	for id := first; id < first+count; id++ {
		pending[id] = true
		e.send(id)
	}
	deadline := time.After(10 * time.Second)
	for len(pending) > 0 {
		select {
		case id := <-e.answers:
			delete(pending, id)
		case <-deadline:
			t.Fatalf("%d of %d messages unanswered", len(pending), count)
		}
	}
}

// answered sends the message again and again, as KCP does a segment, until an answer to it comes.
func (e *dohExchange) answered(t *testing.T, id uint32, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	resend := time.NewTicker(100 * time.Millisecond)
	defer resend.Stop()
	deadline := time.After(within)
	e.send(id)
	for {
		select {
		case got := <-e.answers:
			if got == id {
				return time.Since(start)
			}
		case <-resend.C:
			e.send(id)
		case <-deadline:
			t.Fatalf("no answer in %v", within)
		}
	}
}

func openDoHTransport(t *testing.T, client *Client) *dohExchange {
	conn, _, err := client.openTransport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return openDoHExchange(t, conn)
}

// checkDoHRequests: every query is the POST of RFC 8484 it was, to the URL's host by name, over the protocol wanted.
func checkDoHRequests(t *testing.T, server *dohTestServer, proto string) {
	t.Helper()
	requests, _, _ := server.seen()
	if len(requests) == 0 {
		t.Fatal("no requests")
	}
	resolver, _ := url.Parse(server.resolverURL())
	for _, request := range requests {
		if request.proto != proto {
			t.Fatalf("a request over %s, expected %s", request.proto, proto)
		}
		if request.method != http.MethodPost || request.path != "/dns-query" {
			t.Fatalf("%s %s", request.method, request.path)
		}
		if request.host != resolver.Host || request.serverName != "example.com" {
			t.Fatalf("Host %q, SNI %q", request.host, request.serverName)
		}
		if contentType, accept := request.header.Get("Content-Type"), request.header.Get("Accept"); contentType != "application/dns-message" || accept != "application/dns-message" {
			t.Fatalf("Content-Type %q, Accept %q", contentType, accept)
		}
		if userAgent, found := request.header["User-Agent"]; found {
			t.Fatalf("User-Agent %q", userAgent)
		}
	}
}

// A resolver that answers HTTP/2 only (Yandex's DoH: an HTTP/1.1 request gets the connection closed, though the
// handshake took http/1.1): the queries go over HTTP/2, the 32 senders as streams of one connection, to the
// resolver's address by the client's dialer.
func TestNekoDNSTTDoHHTTP2Only(t *testing.T) {
	server := startDoHServer(t, dohHTTP2Only)
	server.setHold(20 * time.Millisecond)
	// ALPN set in the options, as the outbound forced http/1.1 before, does not hold the transport to it
	tlsOptions := server.tlsOptions()
	tlsOptions.ALPN = []string{"http/1.1"}
	client, dialer := newDoHTestClient(t, server, tlsOptions, "")
	exchange := openDoHTransport(t, client)
	exchange.roundTrip(t, 0, 100)
	exchange.roundTrip(t, 100, 100)

	checkDoHRequests(t, server, "HTTP/2.0")
	_, offered, maxInFlight := server.seen()
	if len(offered) != 1 || !slices.Equal(offered[0], []string{"h2", "http/1.1"}) {
		t.Fatalf("ALPN offered: %v", offered)
	}
	if dials := dialer.dials.Load(); dials != 1 {
		t.Fatalf("%d connections for the senders, expected one", dials)
	}
	if maxInFlight < 2 || maxInFlight > dohSenders {
		t.Fatalf("%d queries at once, expected up to %d", maxInFlight, dohSenders)
	}
	if destination := dialer.destinations[0]; destination != client.resolver.Address || destination.Fqdn != "example.com" {
		t.Fatalf("dialed %v, the resolver is %v", destination, client.resolver.Address)
	}
}

// A resolver that speaks HTTP/1.1 only, by its ALPN or with none, is spoken to in HTTP/1.1 as before: after the one
// handshake that offered h2 and saw it not taken, the connections offer http/1.1 alone, so nothing can pick h2 on a
// connection that will carry HTTP/1.1.
func TestNekoDNSTTDoHHTTP1Only(t *testing.T) {
	for name, mode := range map[string]int{"ALPN http/1.1": dohHTTP1Only, "no ALPN": dohNoALPN} {
		t.Run(name, func(t *testing.T) {
			server := startDoHServer(t, mode)
			client, _ := newDoHTestClient(t, server, server.tlsOptions(), "")
			exchange := openDoHTransport(t, client)
			exchange.roundTrip(t, 0, 100)
			exchange.roundTrip(t, 100, 100)

			checkDoHRequests(t, server, "HTTP/1.1")
			_, offered, _ := server.seen()
			if len(offered) < 2 || !slices.Equal(offered[0], []string{"h2", "http/1.1"}) {
				t.Fatalf("ALPN offered: %v", offered)
			}
			for _, protocols := range offered[1:] {
				if !slices.Equal(protocols, []string{"http/1.1"}) {
					t.Fatalf("ALPN offered after the fallback: %v", offered)
				}
			}
		})
	}
}

// The resolver drops its connections in the middle of a session: the next queries go over a new one.
func TestNekoDNSTTDoHRedial(t *testing.T) {
	server := startDoHServer(t, dohHTTP2Only)
	client, dialer := newDoHTestClient(t, server, server.tlsOptions(), "")
	exchange := openDoHTransport(t, client)
	exchange.roundTrip(t, 0, 50)
	for round := uint32(1); round <= 2; round++ {
		server.CloseClientConnections()
		exchange.answered(t, 1000*round, 10*time.Second)
		exchange.roundTrip(t, 1000*round+1, 50)
		if dials := dialer.dials.Load(); dials != int32(round)+1 {
			t.Fatalf("round %d: %d connections, expected one more than the drops", round, dials)
		}
	}
	checkDoHRequests(t, server, "HTTP/2.0")
}

// The resolver ends a connection in order, with GOAWAY, as one that takes so many queries or seconds a connection:
// the queries under way are answered, the connection is closed after them and the next queries go over a new one.
func TestNekoDNSTTDoHGoAway(t *testing.T) {
	server := startDoHServer(t, dohHTTP2Only)
	client, dialer := newDoHTestClient(t, server, server.tlsOptions(), "")
	exchange := openDoHTransport(t, client)
	exchange.roundTrip(t, 0, 50)

	// Go's HTTP/2 server sends GOAWAY on a connection as its last stream ends once keep-alives are off (one idle at
	// that moment it would just close: hence the queries held)
	server.setHold(300 * time.Millisecond)
	pending := make(map[uint32]bool)
	for id := uint32(100); id < 110; id++ {
		pending[id] = true
		exchange.send(id)
	}
	waitFor(t, "a query at the resolver", func() bool { return server.underWay() > 0 })
	server.Config.SetKeepAlivesEnabled(false)
	for deadline := time.After(10 * time.Second); len(pending) > 0; {
		select {
		case id := <-exchange.answers:
			delete(pending, id)
		case <-deadline:
			t.Fatalf("%d queries under way at GOAWAY unanswered", len(pending))
		}
	}
	waitFor(t, "the connection closed after GOAWAY", func() bool { return dialer.open() == 0 })

	server.Config.SetKeepAlivesEnabled(true)
	server.setHold(0)
	exchange.roundTrip(t, 1000, 50)
	if dials, open := dialer.dials.Load(), dialer.open(); dials < 2 || open != 1 {
		t.Fatalf("%d connections made, %d open: expected a new one after GOAWAY", dials, open)
	}
	checkDoHRequests(t, server, "HTTP/2.0")
}

// The path to the resolver starts dropping everything, the connection staying open (a blackhole: no FIN, no RST):
// the silence is noticed by a ping left unanswered, the connection closed and the queries taken to a new one, in
// seconds; without the ping they would wait out the request's minute, each, on a connection never given up.
func TestNekoDNSTTDoHBlackhole(t *testing.T) {
	server := startDoHServer(t, dohHTTP2Only)
	client, dialer := newDoHTestClient(t, server, server.tlsOptions(), "")
	const readIdle, pingTimeout = time.Second, time.Second
	exchange := openDoHExchange(t, newHTTPPacketConn(client.newDoHTransport(readIdle, pingTimeout), client.resolver.URL, client.logger))
	exchange.roundTrip(t, 0, 50)

	dialer.blackhole()
	took := exchange.answered(t, 1000, 10*time.Second)
	t.Logf("answered %v after the blackhole (read idle %v, ping timeout %v)", took.Round(10*time.Millisecond), readIdle, pingTimeout)
	exchange.roundTrip(t, 1001, 50)
	if dials, open := dialer.dials.Load(), dialer.open(); dials != 2 || open != 1 {
		t.Fatalf("%d connections made, %d open: expected the dead one closed and one new", dials, open)
	}
	// the defaults notice it within seconds too
	if dohReadIdleTimeout+dohPingTimeout > 20*time.Second {
		t.Fatalf("a dead connection is noticed after %v", dohReadIdleTimeout+dohPingTimeout)
	}
}

// Closing the packet conn closes its connections to the resolver, those with queries under way too: they do not
// outlive the session by the queries and the idle timeout after them.
func TestNekoDNSTTDoHClose(t *testing.T) {
	for name, mode := range map[string]int{"HTTP/2": dohHTTP2Only, "HTTP/1.1": dohHTTP1Only} {
		t.Run(name, func(t *testing.T) {
			server := startDoHServer(t, mode)
			client, dialer := newDoHTestClient(t, server, server.tlsOptions(), "")
			exchange := openDoHTransport(t, client)
			exchange.roundTrip(t, 0, 50)
			server.setHold(30 * time.Second)
			for id := uint32(100); id < 150; id++ {
				exchange.send(id)
			}
			waitFor(t, "a query at the resolver", func() bool { return server.underWay() > 0 })
			exchange.conn.Close()
			waitFor(t, "the connections closed", func() bool { return dialer.open() == 0 })
		})
	}
}

// Streams through a DoH resolver that answers HTTP/2 only: the whole tunnel, the resolver asking the dnstt server
// over UDP as a public one does.
func TestNekoDNSTTEchoDoH(t *testing.T) {
	tunnel, pubkey := startTestServer(t, "t.example.com")
	server := startDoHServer(t, dohHTTP2Only)
	server.answer = func(query []byte) []byte {
		upstream, err := net.Dial("udp", tunnel.conn.LocalAddr().String())
		if err != nil {
			return nil
		}
		defer upstream.Close()
		upstream.SetDeadline(time.Now().Add(5 * time.Second))
		upstream.Write(query)
		buf := make([]byte, 4096)
		n, _ := upstream.Read(buf)
		return buf[:n]
	}
	client, dialer := newDoHTestClient(t, server, server.tlsOptions(), pubkey)
	for round := 0; round < 2; round++ {
		echoOnce(t, client, round)
	}
	checkDoHRequests(t, server, "HTTP/2.0")
	if dials := dialer.dials.Load(); dials != 1 {
		t.Fatalf("%d connections to the resolver, expected one", dials)
	}
}
