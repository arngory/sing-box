package dnstt

import (
	"context"
	stdTLS "crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// holdDialer counts the dials of the dialer under it, those with a context not yet cancelled (one that is reaches
// nothing); while held, a dial waits for its context, as one on a path that drops everything.
type holdDialer struct {
	N.Dialer
	hold    atomic.Bool
	dials   atomic.Int32
	pending atomic.Int32
}

func (d *holdDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	d.dials.Add(1)
	if d.hold.Load() {
		d.pending.Add(1)
		defer d.pending.Add(-1)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

func (d *holdDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.dials.Add(1)
	return d.Dialer.ListenPacket(ctx, destination)
}

// ctxDialer is udpDialer whose dials end with their context.
type ctxDialer struct{ udpDialer }

func (ctxDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

// clientGoroutines are the top frames of the client's goroutines: its session setup, its packet conns' loops, KCP's
// reader of the client side and the HTTP connections of the DoH senders; not the test servers' (KCP, Noise and smux
// of both sides look alike, and end with KCP's reader).
func clientGoroutines() []string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	var found []string
	for _, goroutine := range strings.Split(string(buf), "\n\n") {
		for _, marker := range []string{
			"transport/dnstt.(*Client)", "transport/dnstt.(*dnsPacketConn)", "transport/dnstt.newDNSPacketConn",
			"transport/dnstt.(*httpPacketConn)", "transport/dnstt.(*tlsPacketConn)",
			"(*UDPSession).readLoop", "(*UDPSession).defaultReadLoop",
			"http2.(*ClientConn)", "http2.(*clientConnReadLoop)", "net/http.(*persistConn)",
		} {
			if strings.Contains(goroutine, marker) {
				found = append(found, strings.SplitN(goroutine, "\n", 3)[1])
				break
			}
		}
	}
	return found
}

func waitForGoroutines(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		left := clientGoroutines()
		if len(left) <= baseline {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the client's goroutines outlive Close: ", strings.Join(left, ", "))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// relayToTunnel is a resolver's answer: the query asked of the dnstt server over UDP.
func relayToTunnel(tunnel *testServer) func(query []byte) []byte {
	return func(query []byte) []byte {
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
}

// startStreamResolver is a DNS over TCP resolver, or DoT with a certificate for example.com, that asks the dnstt
// server over UDP; cut closes the connections it took, and drained says whether every connection it took has ended:
// the client closed it and what the client had sent on it before has been asked of the dnstt server.
func startStreamResolver(t *testing.T, tunnel *testServer, overTLS bool) (address string, tlsOptions option.OutboundTLSOptions, cut func(), drained func() bool) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if overTLS {
		certificate := httptest.NewTLSServer(http.NotFoundHandler())
		t.Cleanup(certificate.Close)
		listener = stdTLS.NewListener(listener, &stdTLS.Config{Certificates: certificate.TLS.Certificates})
		tlsOptions = option.OutboundTLSOptions{
			Enabled:     true,
			ServerName:  "example.com",
			Certificate: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate().Raw}))},
		}
	}
	t.Cleanup(func() { listener.Close() })
	var access sync.Mutex
	var conns []net.Conn
	var relays atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			access.Lock()
			conns = append(conns, conn)
			relays.Add(1)
			access.Unlock()
			go func() {
				defer relays.Add(-1)
				tcpToUDP(conn, tunnel.conn.LocalAddr())
			}()
		}
	}()
	return listener.Addr().String(), tlsOptions, func() {
		access.Lock()
		defer access.Unlock()
		for _, conn := range conns {
			conn.Close()
		}
	}, func() bool { return relays.Load() == 0 }
}

func newCloseTestClient(t *testing.T, resolverURL, pubkey string, dialer N.Dialer, tlsOptions option.OutboundTLSOptions) *Client {
	resolver, err := ParseResolver(resolverURL)
	if err != nil {
		t.Fatal(err)
	}
	var tlsConfig tls.Config
	if tlsOptions.Enabled {
		tlsConfig, err = tls.NewClient(context.Background(), logger.NOP(), resolver.Address.AddrString(), tlsOptions)
		if err != nil {
			t.Fatal(err)
		}
	}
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
	return client
}

// Close ends a running session over each kind of resolver: none of the client's goroutines is left, and neither a
// query nor a connection reaches the resolver after it.
func TestNekoDNSTTCloseStops(t *testing.T) {
	for _, kind := range []string{"UDP", "TCP", "DoT", "DoH HTTP/2", "DoH HTTP/1.1"} {
		t.Run(kind, func(t *testing.T) {
			tunnel, pubkey := startTestServer(t, "t.example.com")
			baseline := len(clientGoroutines())
			dialer := &holdDialer{Dialer: ctxDialer{}}
			var client *Client
			// whether what the client sent before Close has all reached the dnstt server: at once over UDP and DoH, at
			// the end of the resolver's reading over TCP and DoT
			drained := func() bool { return true }
			switch kind {
			case "UDP":
				client = newCloseTestClient(t, "udp://"+tunnel.conn.LocalAddr().String(), pubkey, dialer, option.OutboundTLSOptions{})
			case "TCP", "DoT":
				address, tlsOptions, _, streamDrained := startStreamResolver(t, tunnel, kind == "DoT")
				drained = streamDrained
				scheme := map[string]string{"TCP": "tcp://", "DoT": "tls://"}[kind]
				client = newCloseTestClient(t, scheme+address, pubkey, dialer, tlsOptions)
			default:
				mode := dohHTTP2Only
				if kind == "DoH HTTP/1.1" {
					mode = dohHTTP1Only
				}
				server := startDoHServer(t, mode)
				server.answer = relayToTunnel(tunnel)
				var dohDialer *dohTestDialer
				client, dohDialer = newDoHTestClient(t, server, server.tlsOptions(), pubkey)
				dialer.Dialer = dohDialer
				client.dialer = dialer
			}
			echoOnce(t, client, 0)
			// a stream open at Close too
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			stream, err := client.DialConn(ctx)
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			client.Close()
			dials := dialer.dials.Load()
			waitForGoroutines(t, baseline)
			// a stream resolver may still be reading queries the client wrote before Close; they are not "after Close"
			waitFor(t, "the resolver's connections ended", drained)
			queries := tunnel.queries.Load()
			time.Sleep(1500 * time.Millisecond)
			if after := tunnel.queries.Load(); after != queries {
				t.Fatalf("%d queries after Close", after-queries)
			}
			if after := dialer.dials.Load(); after != dials {
				t.Fatalf("%d dials after Close", after-dials)
			}
		})
	}
}

// A DoT (or TCP) connection the resolver closed is redialed; Close while the redial hangs on a dead path ends it at
// once, and no connection is made after Close. Before, the redial ran on its own 30 s and its loop with it.
func TestNekoDNSTTCloseDuringRedial(t *testing.T) {
	for _, kind := range []string{"TCP", "DoT"} {
		t.Run(kind, func(t *testing.T) {
			tunnel, pubkey := startTestServer(t, "t.example.com")
			baseline := len(clientGoroutines())
			address, tlsOptions, cut, _ := startStreamResolver(t, tunnel, kind == "DoT")
			dialer := &holdDialer{Dialer: ctxDialer{}}
			scheme := map[string]string{"TCP": "tcp://", "DoT": "tls://"}[kind]
			client := newCloseTestClient(t, scheme+address, pubkey, dialer, tlsOptions)
			echoOnce(t, client, 0)
			dialer.hold.Store(true)
			cut()
			// a stream's opening is something to send: the loop finds the connection closed and redials
			client.DialConn(context.Background())
			waitFor(t, "a redial", func() bool { return dialer.pending.Load() > 0 })
			client.Close()
			waitFor(t, "the redial ended by Close", func() bool { return dialer.pending.Load() == 0 })
			waitForGoroutines(t, baseline)
		})
	}
}

// A DoH query whose connection is being dialed when the packet conn closes: the dial ends with Close, not after the
// query's minute.
func TestNekoDNSTTDoHCloseDuringDial(t *testing.T) {
	for name, mode := range map[string]int{"HTTP/2": dohHTTP2Only, "HTTP/1.1": dohHTTP1Only} {
		t.Run(name, func(t *testing.T) {
			server := startDoHServer(t, mode)
			baseline := len(clientGoroutines())
			client, dohDialer := newDoHTestClient(t, server, server.tlsOptions(), "")
			dialer := &holdDialer{Dialer: dohDialer}
			client.dialer = dialer
			exchange := openDoHTransport(t, client)
			exchange.roundTrip(t, 0, 10)
			dialer.hold.Store(true)
			server.CloseClientConnections()
			waitFor(t, "the connections closed", func() bool { return dohDialer.open() == 0 })
			for id := uint32(100); id < 110; id++ {
				exchange.send(id)
			}
			waitFor(t, "a dial", func() bool { return dialer.pending.Load() > 0 })
			exchange.conn.Close()
			waitFor(t, "the dial ended by Close", func() bool { return dialer.pending.Load() == 0 })
			waitForGoroutines(t, baseline)
		})
	}
}
