//go:build with_naive_outbound && with_purego && with_gvisor

package naive_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/naive"
	M "github.com/sagernet/sing/common/metadata"
)

// startAttestUDP: the entry over QUIC on port, with the TCP one's keys and its own proofs
func startAttestUDP(t *testing.T, pki nekoPKI, node *attestNode, port uint16) uint16 {
	t.Helper()
	certificate, err := tls.X509KeyPair([]byte(pki.certPEM), []byte(pki.keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)))
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{
		Handler:         http.HandlerFunc(node.serve),
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{certificate}}),
		EnableDatagrams: true,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			node.udpConns.Add(1)
			return context.WithValue(ctx, attestConnKey{}, &attestConnState{})
		},
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Close()
		listener.Close()
	})
	return uint16(listener.LocalAddr().(*net.UDPAddr).Port)
}

// carryUDP answers each datagram from where it was sent to, in capitals: the echo beside it answers as it is
func (n *attestNode) carryUDP(w http.ResponseWriter, r *http.Request) {
	if r.Proto != "connect-udp" || r.URL.Path != "/.well-known/masque/udp/*/*/" || r.Header.Get("Niko-Udp") != "1" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Padding", strings.Repeat("~", 32))
	w.Header().Set("Niko-Udp", "1")
	w.Header().Set("Capsule-Protocol", "?1")
	w.WriteHeader(http.StatusOK)
	stream := w.(http3.HTTPStreamer).HTTPStream()
	defer stream.Close()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		// the client's end of the request
		_, _ = stream.Read(make([]byte, 1))
		cancel()
	}()
	for {
		frame, err := stream.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		// the context ID, an IPv4 address and its port
		if len(frame) > 8 {
			_ = stream.SendDatagram(append(append([]byte(nil), frame[:8]...), bytes.ToUpper(frame[8:])...))
		}
	}
}

func portText(port uint16) string { return strconv.Itoa(int(port)) }

func relayUDPEntry(t *testing.T) (*attestNode, *attestApp, []byte) {
	t.Helper()
	pki := nekoMakePKI(t)
	for {
		node, app, leaf := relayEntryOf(t, pki)
		// the number of its TCP port, unless another program has that one for UDP
		if probe, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", portText(node.port))); err == nil {
			probe.Close()
			startAttestUDP(t, pki, node, node.port)
			return node, app, leaf
		}
	}
}

func udpEchoServer(t *testing.T) M.Socksaddr {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, readErr := conn.ReadFrom(b)
			if readErr != nil {
				return
			}
			_, _ = conn.WriteTo(b[:n], from)
		}
	}()
	return M.SocksaddrFromNet(conn.LocalAddr())
}

func relaySocket(t *testing.T, outbound adapter.Outbound, destination M.Socksaddr) (net.PacketConn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(adapter.WithContext(context.Background(), &adapter.InboundContext{Destination: destination, NikoAppSet: "bank-inside"}), 20*time.Second)
	defer cancel()
	conn, err := outbound.ListenPacket(ctx, destination)
	if err == nil {
		t.Cleanup(func() { conn.Close() })
	}
	return conn, err
}

// relayAsk is what comes back for ping: PING by the entry, ping by the fallback
func relayAsk(conn net.PacketConn, destination M.Socksaddr) (string, error) {
	b := make([]byte, 2048)
	for range 5 {
		if _, err := conn.WriteTo([]byte("ping"), destination.UDPAddr()); err != nil {
			return "", err
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, from, err := conn.ReadFrom(b)
		if err == nil {
			if M.SocksaddrFromNet(from).Unwrap() != destination.Unwrap() {
				return "", errors.New("from " + from.String())
			}
			return string(b[:n]), nil
		}
	}
	return "", errors.New("no answer")
}

func relayUDP(t *testing.T, outbound adapter.Outbound, destination M.Socksaddr) string {
	t.Helper()
	conn, err := relaySocket(t, outbound, destination)
	if err != nil {
		t.Log(err)
		return "refused"
	}
	defer conn.Close()
	answer, err := relayAsk(conn, destination)
	if err != nil {
		t.Fatal(err)
	}
	return answer
}

// The app's UDP goes through the entry with its tag: every socket over one connection, proven once.
func TestNekoRelayUDPTakes(t *testing.T) {
	node, app, leaf := relayUDPEntry(t)
	outbound := relayClient(t, node.port, leaf, app, "node")
	destination := udpEchoServer(t)
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			conn, err := relaySocket(t, outbound, destination)
			if err != nil {
				t.Error(err)
				return
			}
			if answer, askErr := relayAsk(conn, destination); askErr != nil || answer != "PING" {
				t.Errorf("%q, %v", answer, askErr)
			}
		})
	}
	group.Wait()
	count, _ := node.tags.Load("bank-inside")
	if count == nil || count.(*atomic.Int32).Load() != 8 || node.udpConns.Load() != 1 || node.udpProofs.Load() != 1 {
		t.Fatalf("tags %v, %d connections, %d proofs", count, node.udpConns.Load(), node.udpProofs.Load())
	}
	conn, err := outbound.DialContext(adapter.WithContext(context.Background(), &adapter.InboundContext{Destination: destination, NikoAppSet: "bank-inside"}), "udp", destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("one"))
	b := make([]byte, 16)
	if n, readErr := conn.Read(b); readErr != nil || string(b[:n]) != "ONE" {
		t.Fatalf("%q, %v", b[:n], readErr)
	}
}

// The entry forgot the proof (its restart, 9 minutes of sleep): proven again and opened once more.
func TestNekoRelayUDPProvesAgain(t *testing.T) {
	node, app, leaf := relayUDPEntry(t)
	outbound := relayClient(t, node.port, leaf, app, "")
	destination := udpEchoServer(t)
	for want := int32(1); want <= 2; want++ {
		var group sync.WaitGroup
		for range 6 {
			group.Go(func() {
				if answer := relayUDP(t, outbound, destination); answer != "PING" {
					t.Error(answer)
				}
			})
		}
		group.Wait()
		if node.udpProofs.Load() != want {
			t.Fatalf("%d proofs, not %d", node.udpProofs.Load(), want)
		}
		node.epoch.Add(1)
	}
}

// What the entry says of the device leaves its UDP refused while its TCP is taken, whatever the fallback; what it says
// of the set leads to the fallback, as over TCP. down: the next socket does not ask.
func TestNekoRelayUDPAnswers(t *testing.T) {
	for _, test := range []struct {
		name          string
		status        int
		header, value string
		answer        string
		down          bool
	}{
		{"policy", 403, "Niko-Refused", "policy", "ping", false},
		{"attest", 403, "Niko-Refused", "attest", "refused", true},
		{"attest-required", 403, "Niko-Refused", "attest-required", "refused", true},
		{"the site's answer", 404, "", "", "refused", true},
		{"no socket", 503, "", "", "refused", true},
		{"the user's limit", 429, "", "", "refused", false},
		{"a tunnel of another kind", 200, "", "", "refused", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			node, app, leaf := relayUDPEntry(t)
			node.udpAnswer = relayAnswer(test.status, test.header, test.value)
			outbound := relayClient(t, node.port, leaf, app, "node")
			destination := udpEchoServer(t)
			if answer := relayUDP(t, outbound, destination); answer != test.answer {
				t.Fatal(answer)
			}
			asked := node.udpFlows.Load()
			if answer := relayUDP(t, outbound, destination); answer != test.answer {
				t.Fatal("the next: ", answer)
			}
			if down := node.udpFlows.Load() == asked; asked == 0 || down != test.down {
				t.Fatalf("asked %d, down %t", asked, down)
			}
			if err := attestEcho(t, outbound, "bank-inside"); err != nil || node.flows.Load() == 0 {
				t.Fatal("TCP: ", err)
			}
		})
	}
}

// The administrator's adaptive mode with no fallback: UDP the entry's policy refuses goes to the node as the TCP would,
// asked of the entry once; a refusal of the device goes nowhere.
func TestNekoRelayUDPAdaptive(t *testing.T) {
	node, app, leaf := relayUDPEntry(t)
	node.udpAnswer = relayAnswer(403, "Niko-Refused", "policy")
	_, outbound := adaptiveBox(t, node.port, leaf, app, "", "node")
	destination := udpEchoServer(t)
	for range 2 {
		if answer := relayUDP(t, outbound, destination); answer != "ping" {
			t.Fatal(answer)
		}
	}
	if asked := node.udpFlows.Load(); asked != 1 {
		t.Fatal("the entry was asked ", asked, " times")
	}
	node, app, leaf = relayUDPEntry(t)
	node.udpAnswer = relayAnswer(403, "Niko-Refused", "attest")
	_, outbound = adaptiveBox(t, node.port, leaf, app, "", "node")
	if answer := relayUDP(t, outbound, destination); answer != "refused" {
		t.Fatal("over by the adaptive way, though the entry refuses the device: ", answer)
	}
}

// Nothing passes over UDP: refused while the entry takes TCP, once waited for. Where the entry is not there at all, the
// UDP goes where the TCP does.
func TestNekoRelayUDPBlocked(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(1500*time.Millisecond, time.Second)()
	destination := udpEchoServer(t)
	node, app, leaf := relayEntry(t)
	outbound := relayClient(t, node.port, leaf, app, "node")
	for i, limit := range []time.Duration{4 * time.Second, 300 * time.Millisecond} {
		started := time.Now()
		if answer := relayUDP(t, outbound, destination); answer != "refused" || time.Since(started) > limit {
			t.Fatalf("%d: %s after %s", i, answer, time.Since(started))
		}
	}
	for _, fallback := range []string{"node", ""} {
		_, app, leaf = relayEntry(t)
		want := map[string]string{"node": "ping", "": "refused"}[fallback]
		outbound = relayClient(t, nekoFreePort(t, "tcp"), leaf, app, fallback)
		if answer := relayUDP(t, outbound, destination); answer != want {
			t.Fatalf("no entry, fallback %q: %s", fallback, answer)
		}
	}
}

// udpLink passes the entry's UDP on. moved: to another server from then on, and nothing more comes of the first
type udpLink struct {
	port   uint16
	server atomic.Uint32
}

func newUDPLink(t *testing.T, server uint16) *udpLink {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	link := &udpLink{port: uint16(conn.LocalAddr().(*net.UDPAddr).Port)}
	link.server.Store(uint32(server))
	type peer struct {
		client netip.AddrPort
		server uint32
	}
	go func() {
		peers := make(map[peer]*net.UDPConn)
		b := make([]byte, 4096)
		for {
			n, from, readErr := conn.ReadFromUDPAddrPort(b)
			if readErr != nil {
				return
			}
			key := peer{from, link.server.Load()}
			out, loaded := peers[key]
			if !loaded {
				var dialErr error
				if out, dialErr = net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(key.server)}); dialErr != nil {
					return
				}
				t.Cleanup(func() { out.Close() })
				peers[key] = out
				go func() {
					back := make([]byte, 4096)
					for {
						k, backErr := out.Read(back)
						if backErr != nil {
							return
						}
						if link.server.Load() == key.server {
							_, _ = conn.WriteToUDPAddrPort(back[:k], from)
						}
					}
				}()
			}
			_, _ = out.Write(b[:n])
		}
	}()
	return link
}

// The entry restarted without a word and knows nothing of the connection: the next socket makes a new one, whether the proof still held or not.
func TestNekoRelayUDPDeadConnection(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(2*time.Second, 1500*time.Millisecond)()
	for name, hold := range map[string]time.Duration{"a proof that holds": 9 * time.Minute, "one that is over": 100 * time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			restore := naive.NekoSetAttestTimes(hold, 4*time.Minute)
			pki := nekoMakePKI(t)
			node, app, leaf := relayEntryOf(t, pki)
			link := newUDPLink(t, startAttestUDP(t, pki, node, 0))
			outbound := entryClient(t, link.port, leaf, app)
			restore()
			destination := udpEchoServer(t)
			held, err := relaySocket(t, outbound, destination)
			if err != nil {
				t.Fatal(err)
			}
			if answer, askErr := relayAsk(held, destination); askErr != nil || answer != "PING" {
				t.Fatal(answer, askErr)
			}
			link.server.Store(uint32(startAttestUDP(t, pki, node, 0)))
			time.Sleep(200 * time.Millisecond)
			started := time.Now()
			if answer := relayUDP(t, outbound, destination); answer != "PING" || time.Since(started) > 5*time.Second {
				t.Fatalf("%s after %s", answer, time.Since(started))
			}
			if node.udpConns.Load() != 2 {
				t.Fatal("connections: ", node.udpConns.Load())
			}
		})
	}
}

// An open socket keeps its proof going, and nothing does without one: the connection ends then.
func TestNekoRelayUDPIdle(t *testing.T) {
	defer naive.NekoSetEntryLinger(500 * time.Millisecond)()
	restore := naive.NekoSetAttestTimes(9*time.Minute, 300*time.Millisecond)
	node, app, leaf := relayUDPEntry(t)
	outbound := entryClient(t, node.port, leaf, app)
	restore()
	destination := udpEchoServer(t)
	time.Sleep(time.Second)
	if node.udpConns.Load() != 0 {
		t.Fatal("a connection before any socket")
	}
	conn, err := relaySocket(t, outbound, destination)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if proofs := node.udpProofs.Load(); proofs < 3 || node.udpConns.Load() != 1 {
		t.Fatalf("%d proofs, %d connections", proofs, node.udpConns.Load())
	}
	conn.Close()
	time.Sleep(300 * time.Millisecond)
	proofs := node.udpProofs.Load()
	time.Sleep(1200 * time.Millisecond)
	if node.udpProofs.Load() != proofs {
		t.Fatal("proofs with no socket")
	}
	if answer := relayUDP(t, outbound, destination); answer != "PING" || node.udpConns.Load() != 2 {
		t.Fatalf("%s, %d connections", answer, node.udpConns.Load())
	}
}

// A new network: the sockets end, and the next one opens on a connection and a proof of its own.
func TestNekoRelayUDPNetworkChange(t *testing.T) {
	node, app, leaf := relayUDPEntry(t)
	outbound := entryClient(t, node.port, leaf, app)
	destination := udpEchoServer(t)
	conn, err := relaySocket(t, outbound, destination)
	if err != nil {
		t.Fatal(err)
	}
	outbound.(adapter.InterfaceUpdateListener).InterfaceUpdated(context.Background())
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err = conn.ReadFrom(make([]byte, 16)); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("the socket goes on: ", err)
	}
	if answer := relayUDP(t, outbound, destination); answer != "PING" || node.udpConns.Load() != 2 {
		t.Fatalf("%s, %d connections", answer, node.udpConns.Load())
	}
}
