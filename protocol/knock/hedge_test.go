package knock

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	singservice "github.com/sagernet/sing/service"
	"golang.org/x/crypto/chacha20poly1305"
)

// lossyNode is a node whose slot port takes SPA v2 over UDP and TCP (rayd reads a TCP carrier to EOF), on a network
// that may lose either: a carrier lost on the way never reaches it. It opens the service on the first authentic
// packet over a carrier that arrives, for any address (the tests' clients are all 127.0.0.1).
type lossyNode struct {
	options *SPAv2Options
	// carriers that reach the node
	arrives [3]atomic.Bool
	// the knocks that came over each carrier, lost or not
	knocks [3]atomic.Int32
	// closed once the service is open; open again after reset (a new network, a restarted node)
	access sync.Mutex
	opened chan struct{}
	isOpen bool
	// the last ClientHello carrier that came
	lastTLS atomic.Pointer[[]byte]
	// the dials to the service, and how long one waits for its SYN to be answered (5 s: C.TCPConnectTimeout)
	dials   atomic.Int32
	timeout time.Duration
}

func newLossyNode(t *testing.T, arrives ...Carrier) *lossyNode {
	t.Helper()
	var udp net.PacketConn
	var tcp net.Listener
	// one port number for both: the slot port of a range of one. TCP's ephemeral port first: on Windows a UDP
	// ephemeral port may lie in a range excluded for TCP (Hyper-V's reservations on CI runners), and twenty UDP
	// ports in a row did (CI, the Windows job); a TCP ephemeral port is never in TCP's own excluded ranges
	var lastErr error
	for range 100 {
		var err error
		tcp, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err = net.ListenPacket("udp", tcp.Addr().String())
		if err == nil {
			break
		}
		lastErr = err
		tcp.Close()
		udp = nil
	}
	if udp == nil {
		t.Fatal("no port free for both UDP and TCP: ", lastErr)
	}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	node := &lossyNode{opened: make(chan struct{}), timeout: 5 * time.Second}
	for _, c := range arrives {
		node.arrives[c].Store(true)
	}
	node.options = &SPAv2Options{
		NodeID: "33333333333333333333333333333333", EpochLen: 86400, SlotLen: 600,
		PortKey:  "4444444444444444444444444444444444444444444444444444444444444444",
		PortBase: uint16(udp.LocalAddr().(*net.UDPAddr).Port), PortRange: 1, LenMin: 96, LenMax: 160,
		DeviceKey: "1111111111111111111111111111111111111111111111111111111111111111",
		Carriers:  []string{"udp", "tls", "tcp"},
	}
	params, err := parseSPAv2(*node.options)
	if err != nil {
		t.Fatal(err)
	}
	knocked := func(c Carrier, packet []byte) {
		node.knocks[c].Add(1)
		if node.arrives[c].Load() && authenticSPA(params, packet) {
			node.open()
		}
	}
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, _, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			knocked(CarrierUDP, buffer[:n])
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				data, _ := io.ReadAll(io.LimitReader(conn, 4096))
				if packet, ok := fromTLSCarrier(data); ok {
					node.lastTLS.Store(&data)
					knocked(CarrierTLS, packet)
				} else if len(data) > 0 {
					knocked(CarrierTCP, data)
				}
			}()
		}
	}()
	return node
}

func authenticSPA(params *spa2Params, packet []byte) bool {
	if len(packet) < params.lenMin || len(packet) > params.lenMax {
		return false
	}
	aad := append([]byte(spa2AADLabel), params.nodeID[:]...)
	now := time.Now()
	for _, epoch := range []uint64{params.epoch(now) - 1, params.epoch(now), params.epoch(now) + 1} {
		key, _ := params.epochKey(epoch)
		aead, _ := chacha20poly1305.NewX(key)
		if _, err := aead.Open(nil, packet[:spa2NonceSize], packet[spa2NonceSize:], aad); err == nil {
			return true
		}
	}
	return false
}

func (n *lossyNode) open() {
	n.access.Lock()
	defer n.access.Unlock()
	if !n.isOpen {
		n.isOpen = true
		close(n.opened)
	}
}

// reset closes the node's access again (a new client address)
func (n *lossyNode) reset() {
	n.access.Lock()
	defer n.access.Unlock()
	if n.isOpen {
		n.isOpen = false
		n.opened = make(chan struct{})
	}
}

func (n *lossyNode) openNow() bool {
	n.access.Lock()
	defer n.access.Unlock()
	return n.isOpen
}

func (n *lossyNode) count(c Carrier) int32 { return n.knocks[c].Load() }

// dialPeer is a dial to the service behind a firewall that drops the SYN until the access opens: Linux's SYN and
// its retransmits at 1 s and 3 s, then the connect timeout of the default dialer (C.TCPConnectTimeout, 5 s).
func (n *lossyNode) dialPeer(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	n.dials.Add(1)
	start := time.Now()
	for _, at := range []time.Duration{0, time.Second, 3 * time.Second} {
		if at >= n.timeout {
			break
		}
		if err := sleep(ctx, time.Until(start.Add(at))); err != nil {
			return nil, err
		}
		if n.openNow() {
			client, server := net.Pipe()
			server.Close()
			return client, nil
		}
	}
	if err := sleep(ctx, time.Until(start.Add(n.timeout))); err != nil {
		return nil, err
	}
	return nil, errors.New("dial tcp: i/o timeout")
}

// newCachedBox is newBox with a cache file at path (the core's memory across restarts); closing it closes the file.
func newCachedBox(t *testing.T, options Options, path string) (*Outbound, *box.Box) {
	t.Helper()
	registry := outbound.NewRegistry()
	direct.RegisterOutbound(registry)
	Register(registry)
	dnsRegistry := dns.NewTransportRegistry()
	local.RegisterTransport(dnsRegistry)
	ctx := box.Context(context.Background(), inbound.NewRegistry(), registry, endpoint.NewRegistry(),
		dnsRegistry, service.NewRegistry(), certificate.NewRegistry())
	instance, err := box.New(box.Options{
		Context: ctx,
		Options: option.Options{
			Log:          &option.LogOptions{Disabled: true},
			Outbounds:    []option.Outbound{{Type: TypeKnock, Tag: "knock", Options: &options}},
			Experimental: &option.ExperimentalOptions{CacheFile: &option.CacheFileOptions{Enabled: true, Path: path}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	o, loaded := instance.Outbound().Outbound("knock")
	if !loaded {
		t.Fatal("knock outbound not found")
	}
	return o.(*Outbound), instance
}

// lines is a logger that keeps what is logged at Info and above.
type lines struct {
	access sync.Mutex
	lines  []string
}

func (l *lines) add(args ...any) {
	l.access.Lock()
	l.lines = append(l.lines, fmt.Sprint(args...))
	l.access.Unlock()
}

func (l *lines) matching(s string) []string {
	l.access.Lock()
	defer l.access.Unlock()
	var out []string
	for _, line := range l.lines {
		if strings.Contains(line, s) {
			out = append(out, line)
		}
	}
	return out
}

func (l *lines) Trace(args ...any)                           {}
func (l *lines) Debug(args ...any)                           {}
func (l *lines) Info(args ...any)                            { l.add(args...) }
func (l *lines) Warn(args ...any)                            { l.add(args...) }
func (l *lines) Error(args ...any)                           { l.add(args...) }
func (l *lines) Fatal(args ...any)                           { l.add(args...) }
func (l *lines) Panic(args ...any)                           { l.add(args...) }
func (l *lines) TraceContext(_ context.Context, args ...any) {}
func (l *lines) DebugContext(_ context.Context, args ...any) {}
func (l *lines) InfoContext(_ context.Context, args ...any)  { l.add(args...) }
func (l *lines) WarnContext(_ context.Context, args ...any)  { l.add(args...) }
func (l *lines) ErrorContext(_ context.Context, args ...any) { l.add(args...) }
func (l *lines) FatalContext(_ context.Context, args ...any) { l.add(args...) }
func (l *lines) PanicContext(_ context.Context, args ...any) { l.add(args...) }

var _ logger.ContextLogger = (*lines)(nil)

// hooked sets the outbound's dial after the knock to the node's, its network to *network, and its log to a lines.
func hooked(o *Outbound, node *lossyNode, network *atomic.Pointer[string]) *lines {
	o.testDialPeer = node.dialPeer
	o.testNetwork = func() string { return *network.Load() }
	log := &lines{}
	o.logger = log
	return log
}

func networkNamed(name string) *atomic.Pointer[string] {
	var p atomic.Pointer[string]
	p.Store(&name)
	return &p
}

func dialTimed(t *testing.T, o *Outbound) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	started := time.Now()
	conn, err := o.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", 443))
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("dial after %v: %v", elapsed, err)
	}
	conn.Close()
	return elapsed
}

// The first connection where the UDP knock is lost: a knock over the next carrier 1.5 s after it, beside the dial
// (10.8 s before: the dial's 5 s timeout twice, then the ClientHello); where the ClientHello is lost too, bare TCP
// 1.5 s later (16.1 s before). The carrier that opened is kept; the second connection knocks over it at once.
func TestKnockHedgeFirstConnection(t *testing.T) {
	for _, c := range []struct {
		name    string
		arrives []Carrier
		opener  Carrier
		within  time.Duration
		knocks  [3]int32
	}{
		{"udp arrives", []Carrier{CarrierUDP, CarrierTLS, CarrierTCP}, CarrierUDP, time.Second, [3]int32{1, 0, 0}},
		{"udp lost", []Carrier{CarrierTLS, CarrierTCP}, CarrierTLS, 2500 * time.Millisecond, [3]int32{1, 1, 0}},
		{"udp and tls lost", []Carrier{CarrierTCP}, CarrierTCP, 4 * time.Second, [3]int32{1, 1, 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			node := newLossyNode(t, c.arrives...)
			o := newBox(t, Options{SPAv2: node.options})
			log := hooked(o, node, networkNamed("home"))
			first := dialTimed(t, o)
			time.Sleep(50 * time.Millisecond) // the node's reads of the carriers
			t.Logf("first connection after %v, knocks udp %d tls %d tcp %d, dials %d", first.Round(10*time.Millisecond),
				node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP), node.dials.Load())
			if first > within(c.within) {
				t.Errorf("first connection after %v, want %v at most", first, c.within)
			}
			for carrier, want := range c.knocks {
				if got := node.count(Carrier(carrier)); got != want {
					t.Errorf("%d knocks over %v, want %d", got, Carrier(carrier), want)
				}
			}
			if o.carrier() != c.opener {
				t.Errorf("carrier %v, want %v", o.carrier(), c.opener)
			}
			opened := log.matching("opened over")
			if len(opened) != 1 || !strings.Contains(opened[0], "knock opened over "+c.opener.String()+", attempt ") ||
				!strings.Contains(opened[0], "v2 fallback no, carrier from memory no") || strings.Contains(opened[0], "127.0.0.1") {
				t.Errorf("the log of the first opening: %q", opened)
			}
			// the second connection: the carrier kept, the node's access (10 min) open; a new access after its end
			// knocks over the kept carrier alone
			node.reset()
			o.forget(context.Background(), M.ParseSocksaddrHostPort("127.0.0.1", 443))
			before := [3]int32{node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP)}
			second := dialTimed(t, o)
			time.Sleep(50 * time.Millisecond)
			t.Logf("second connection after %v", second.Round(10*time.Millisecond))
			if second > within(time.Second) {
				t.Errorf("second connection after %v", second)
			}
			for carrier := range before {
				want := before[carrier]
				if Carrier(carrier) == c.opener {
					want++
				}
				if got := node.count(Carrier(carrier)); got != want {
					t.Errorf("second connection: %d knocks over %v in all, want %d", got, Carrier(carrier), want)
				}
			}
			if len(log.matching("opened over")) != 1 {
				t.Error("a second log of the first opening on the same network")
			}
		})
	}
}

// 20 dials at once where the UDP knock is lost: one knock over UDP, one over the ClientHello beside them, shared;
// all connect within 2.5 s, well inside the node's quota (256 knocks a minute, spa-v2 §6 p. 6).
func TestKnockHedgeParallel(t *testing.T) {
	node := newLossyNode(t, CarrierTLS, CarrierTCP)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	var wg sync.WaitGroup
	var slowest atomic.Int64
	var failed atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			started := time.Now()
			conn, err := o.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", 443))
			elapsed := int64(time.Since(started))
			if err != nil {
				failed.Add(1)
				return
			}
			conn.Close()
			for {
				old := slowest.Load()
				if elapsed <= old || slowest.CompareAndSwap(old, elapsed) {
					break
				}
			}
		}()
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	udp, tls, tcp := node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP)
	t.Logf("20 dials: the slowest %v, knocks udp %d tls %d tcp %d, dials %d",
		time.Duration(slowest.Load()).Round(10*time.Millisecond), udp, tls, tcp, node.dials.Load())
	if failed.Load() != 0 {
		t.Fatalf("%d of 20 dials failed", failed.Load())
	}
	if time.Duration(slowest.Load()) > within(2500*time.Millisecond) {
		t.Errorf("the slowest dial took %v", time.Duration(slowest.Load()))
	}
	if udp != 1 || tls > 1 || tcp > 1 {
		t.Errorf("knocks udp %d tls %d tcp %d: one knock, and at most one more per carrier, for 20 dials", udp, tls, tcp)
	}
	if udp+tls+tcp > 256 {
		t.Errorf("%d knocks, over the node's quota", udp+tls+tcp)
	}
}

// The carrier that opened the node is kept in the cache file for the network and the node: the next core on that
// network knocks over it first; another network starts from the first carrier; a kept carrier ages out after a day.
func TestKnockCarrierMemory(t *testing.T) {
	node := newLossyNode(t, CarrierTLS, CarrierTCP)
	path := filepath.Join(t.TempDir(), "cache.db")
	network := networkNamed("home")
	destination := M.ParseSocksaddrHostPort("127.0.0.1", 443)

	o, instance := newCachedBox(t, Options{SPAv2: node.options}, path)
	hooked(o, node, network)
	first := dialTimed(t, o)
	if o.carrier() != CarrierTLS {
		t.Fatalf("carrier %v after the first connection, want tls", o.carrier())
	}
	key := o.memoryKey()
	if strings.Contains(key, "home") || strings.Contains(key, "127.0.0.1") || len(key) != 32 {
		t.Fatalf("the memory's key %q", key)
	}
	instance.Close()

	// a new core on the same network: the ClientHello first, no UDP
	node.reset()
	o, instance = newCachedBox(t, Options{SPAv2: node.options}, path)
	log := hooked(o, node, network)
	udp := node.count(CarrierUDP)
	again := dialTimed(t, o)
	time.Sleep(50 * time.Millisecond)
	t.Logf("the first connection of the first core after %v, of the second %v", first.Round(10*time.Millisecond),
		again.Round(10*time.Millisecond))
	if again > within(time.Second) || node.count(CarrierUDP) != udp {
		t.Fatalf("the second core: %v, %d UDP knocks", again, node.count(CarrierUDP)-udp)
	}
	if opened := log.matching("opened over"); len(opened) != 1 ||
		!strings.Contains(opened[0], "opened over tls, attempt 1, ") || !strings.Contains(opened[0], "carrier from memory yes") {
		t.Fatalf("the log of the first opening: %q", opened)
	}

	// another network: UDP first again, then the ClientHello beside it, kept for that network
	otherNetwork := "office"
	network.Store(&otherNetwork)
	o.InterfaceUpdated(context.Background())
	node.reset()
	o.forget(context.Background(), destination)
	udp = node.count(CarrierUDP)
	if took := dialTimed(t, o); took > within(2500*time.Millisecond) || node.count(CarrierUDP) != udp+1 {
		t.Fatalf("a new network: %v, %d UDP knocks", took, node.count(CarrierUDP)-udp)
	}
	if opened := log.matching("opened over"); len(opened) != 2 || !strings.Contains(opened[1], "carrier from memory no") {
		t.Fatalf("the log of the first opening on the new network: %q", opened)
	}
	instance.Close()

	// a day later: the kept carrier is forgotten, and UDP is tried first
	node.reset()
	o, _ = newCachedBox(t, Options{SPAv2: node.options}, path)
	hooked(o, node, network)
	memory := o.memory()
	if memory == nil {
		t.Fatal("no memory in the cache file")
	}
	if err := memory.StoreKnockCarrier(o.memoryKey(), int32(CarrierTLS), time.Now().Add(-carrierMemoryAge-time.Minute)); err != nil {
		t.Fatal(err)
	}
	udp = node.count(CarrierUDP)
	dialTimed(t, o)
	if node.count(CarrierUDP) != udp+1 {
		t.Fatal("a carrier kept for more than a day was used")
	}
	if c, _, loaded := memory.LoadKnockCarrier(o.memoryKey()); !loaded || Carrier(c) != CarrierTLS {
		t.Fatal("the carrier learned again is not kept")
	}
}

// A kept carrier that no longer opens the node: the hedge's carrier opens it and replaces it; where nothing opens it,
// it is forgotten and the first carrier is used again.
func TestKnockCarrierMemoryFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	network := networkNamed("home")

	// UDP came back on this network, and the ClientHello is cut
	node := newLossyNode(t, CarrierUDP)
	o, instance := newCachedBox(t, Options{SPAv2: node.options}, path)
	hooked(o, node, network)
	memory := o.memory()
	if err := memory.StoreKnockCarrier(o.memoryKey(), int32(CarrierTLS), time.Now()); err != nil {
		t.Fatal(err)
	}
	if took := dialTimed(t, o); took > within(4*time.Second) {
		t.Fatalf("the kept carrier lost: %v", took)
	}
	if o.carrier() != CarrierUDP || node.count(CarrierTLS) != 1 {
		t.Fatalf("carrier %v, %d ClientHellos", o.carrier(), node.count(CarrierTLS))
	}
	if _, _, loaded := memory.LoadKnockCarrier(o.memoryKey()); loaded {
		t.Fatal("UDP opened the node, and the kept carrier stays")
	}
	instance.Close()

	// nothing opens the node: the kept carrier goes
	dead := newLossyNode(t)
	dead.timeout = 2 * time.Second
	options := *dead.options
	options.Carriers = []string{"udp", "tls"}
	o, _ = newCachedBox(t, Options{SPAv2: &options}, path)
	hooked(o, dead, network)
	memory = o.memory()
	if err := memory.StoreKnockCarrier(o.memoryKey(), int32(CarrierTLS), time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if conn, err := o.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", 443)); err == nil {
		conn.Close()
		t.Fatal("a dead node opened")
	}
	if _, _, loaded := memory.LoadKnockCarrier(o.memoryKey()); loaded || o.carrier() != CarrierUDP {
		t.Fatalf("after a failed dial on the kept carrier: kept %v, carrier %v", loaded, o.carrier())
	}
}

// A UDP flow (Hysteria 2, naive over HTTP/3) has no dial to fail: its re-knock on silence goes over the next carrier,
// which is kept once the node answers.
func TestKnockSilenceNextCarrier(t *testing.T) {
	node := newLossyNode(t, CarrierTLS, CarrierTCP)
	// the service answers only once the access is open
	service, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, addr, err := service.ReadFrom(buffer)
			if err != nil {
				return
			}
			if node.openNow() {
				service.WriteTo(buffer[:n], addr)
			}
		}
	}()
	path := filepath.Join(t.TempDir(), "cache.db")
	o, _ := newCachedBox(t, Options{SPAv2: node.options, Silence: badoption.Duration(300 * time.Millisecond)}, path)
	log := hooked(o, node, networkNamed("home"))
	destination := M.ParseSocksaddrHostPort("127.0.0.1", uint16(service.LocalAddr().(*net.UDPAddr).Port))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := o.ListenPacket(ctx, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	answered := make(chan struct{})
	go func() {
		buffer := make([]byte, 2048)
		for {
			if _, _, err := conn.ReadFrom(buffer); err != nil {
				return
			}
			select {
			case <-answered:
			default:
				close(answered)
			}
		}
	}()
	started := time.Now()
	for done := false; !done; {
		if _, err := conn.WriteTo([]byte("hello"), destination.UDPAddr()); err != nil {
			t.Fatal(err)
		}
		select {
		case <-answered:
			done = true
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			t.Fatalf("no answer; knocks udp %d tls %d", node.count(CarrierUDP), node.count(CarrierTLS))
		}
	}
	time.Sleep(50 * time.Millisecond)
	t.Logf("answered after %v; knocks udp %d tls %d tcp %d", time.Since(started).Round(10*time.Millisecond),
		node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
	if node.count(CarrierUDP) != 1 || node.count(CarrierTLS) != 1 {
		t.Fatalf("knocks udp %d tls %d: the re-knock on silence over the same carrier", node.count(CarrierUDP), node.count(CarrierTLS))
	}
	if o.carrier() != CarrierTLS {
		t.Fatalf("carrier %v after the ClientHello opened the node", o.carrier())
	}
	if c, _, loaded := o.memory().LoadKnockCarrier(o.memoryKey()); !loaded || Carrier(c) != CarrierTLS {
		t.Fatal("the carrier is not kept")
	}
	if opened := log.matching("opened over"); len(opened) != 1 || !strings.Contains(opened[0], "opened over tls, attempt 2, ") {
		t.Fatalf("the log of the first opening: %q", opened)
	}

	// on a network where the node answered, a silence (the node restarted) knocks over the carrier in use again
	node.reset()
	time.Sleep(2 * time.Second) // past the floor between forced knocks
	tls := node.count(CarrierTLS)
	for deadline := time.Now().Add(5 * time.Second); node.count(CarrierTLS) == tls; {
		if time.Now().After(deadline) {
			t.Fatalf("no re-knock; knocks udp %d tls %d tcp %d", node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
		}
		conn.WriteTo([]byte("hello"), destination.UDPAddr())
		time.Sleep(100 * time.Millisecond)
	}
	if node.count(CarrierTCP) != 0 || node.count(CarrierUDP) != 1 || o.carrier() != CarrierTLS {
		t.Fatalf("a silence on a proven network moved the carrier: knocks udp %d tcp %d, carrier %v",
			node.count(CarrierUDP), node.count(CarrierTCP), o.carrier())
	}
}

// A node that opens to nothing: each carrier once beside the dial, then the fallback after the failed dial knocks the
// carrier in use once more (the slot may have turned) and none of those knocked beside it.
func TestKnockHedgeDeadNode(t *testing.T) {
	node := newLossyNode(t)
	node.timeout = 2 * time.Second
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	started := time.Now()
	if conn, err := o.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", 443)); err == nil {
		conn.Close()
		t.Fatal("a dead node opened")
	}
	time.Sleep(50 * time.Millisecond)
	udp, tls, tcp := node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP)
	t.Logf("failed after %v; knocks udp %d tls %d tcp %d", time.Since(started).Round(10*time.Millisecond), udp, tls, tcp)
	if udp != 2 || tls != 1 || tcp != 1 {
		t.Fatalf("knocks udp %d tls %d tcp %d, want 2, 1, 1", udp, tls, tcp)
	}
}

// The network the core names: its environment and the default interface, and nothing while it is not known.
func TestKnockNetworkID(t *testing.T) {
	o := newBox(t, Options{SPAv2: newLossyNode(t).options})
	networkManager := singservice.FromContext[adapter.NetworkManager](o.ctx)
	var id string
	var environment uint64
	for range 50 {
		// the environment is set a moment after the start
		time.Sleep(20 * time.Millisecond)
		environment = networkManager.NetworkEnvironment()
		id = o.networkID()
		if environment == networkManager.NetworkEnvironment() {
			break
		}
	}
	if environment == 0 && id != "" || environment != 0 && !strings.HasPrefix(id, strconv.FormatUint(environment, 16)+" ") {
		t.Fatalf("network %q for environment %x", id, environment)
	}
	if id == "" && o.memoryKey() != "" {
		t.Fatal("a key for an unknown network")
	}
}

// udpService answers a datagram only while the node's access is open (a Hysteria 2 or WireGuard server behind it)
// and it is not muted.
func udpService(t *testing.T, node *lossyNode, mute *atomic.Bool) M.Socksaddr {
	t.Helper()
	service, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, addr, err := service.ReadFrom(buffer)
			if err != nil {
				return
			}
			if node.openNow() && (mute == nil || !mute.Load()) {
				service.WriteTo(buffer[:n], addr)
			}
		}
	}()
	return M.ParseSocksaddrHostPort("127.0.0.1", uint16(service.LocalAddr().(*net.UDPAddr).Port))
}

// untilAnswered writes to the flow every 100 ms until it answers.
var untilAnsweredCalls atomic.Int64

func untilAnswered(t *testing.T, conn net.PacketConn, destination M.Socksaddr, within time.Duration, node *lossyNode) {
	t.Helper()
	// this call's own payload: an echo of an earlier call's datagram, still in flight or queued on conn when that
	// call returned, answers nothing asked here (it made a re-knock look answered before it was, CI flake)
	payload := []byte(fmt.Sprintf("hello %d", untilAnsweredCalls.Add(1)))
	answered := make(chan struct{}, 1)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		buffer := make([]byte, 2048)
		for {
			conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if n, _, err := conn.ReadFrom(buffer); err == nil && bytes.Equal(buffer[:n], payload) {
				select {
				case answered <- struct{}{}:
				default:
				}
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	deadline := time.After(within)
	for {
		conn.WriteTo(payload, destination.UDPAddr())
		select {
		case <-answered:
			return
		case <-time.After(100 * time.Millisecond):
		case <-deadline:
			t.Fatalf("no answer in %v; knocks udp %d tls %d tcp %d", within, node.count(CarrierUDP),
				node.count(CarrierTLS), node.count(CarrierTCP))
		}
	}
}

// A long UDP flow on a network where UDP opened the node, then UDP to the slot ports is cut and the access ends:
// the re-knock over UDP goes unanswered, and the next silence knocks over the ClientHello, which brings it back.
func TestKnockSilenceAfterCarrierCut(t *testing.T) {
	node := newLossyNode(t, CarrierUDP, CarrierTLS)
	destination := udpService(t, node, nil)
	o, _ := newCachedBox(t, Options{SPAv2: node.options, Silence: badoption.Duration(300 * time.Millisecond)},
		filepath.Join(t.TempDir(), "cache.db"))
	hooked(o, node, networkNamed("home"))
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	untilAnswered(t, conn, destination, 5*time.Second, node)
	if o.carrier() != CarrierUDP {
		t.Fatalf("carrier %v", o.carrier())
	}
	node.arrives[CarrierUDP].Store(false)
	node.reset()
	started := time.Now()
	untilAnswered(t, conn, destination, 15*time.Second, node)
	t.Logf("back after %v; knocks udp %d tls %d tcp %d", time.Since(started).Round(10*time.Millisecond),
		node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
	if node.count(CarrierTLS) != 1 || node.count(CarrierTCP) != 0 || o.carrier() != CarrierTLS {
		t.Fatalf("knocks tls %d tcp %d, carrier %v", node.count(CarrierTLS), node.count(CarrierTCP), o.carrier())
	}
	// the silence began on a proven network: the ClientHello is this core's alone (a node that restarted slowly
	// looks the same), and a dial over it confirms nothing of UDP, on the fresh knock or after a new one
	memory := o.memory()
	if _, _, loaded := memory.LoadKnockCarrier(o.memoryKey()); loaded {
		t.Fatal("a carrier of a silence on a proven network is kept")
	}
	// past the settle of a re-knock still under way (the answer may come before it ends)
	time.Sleep(time.Second)
	if took := dialTimed(t, o); took > within(time.Second) {
		t.Fatalf("a dial on the fresh knock: %v", took)
	}
	if _, _, loaded := memory.LoadKnockCarrier(o.memoryKey()); loaded {
		t.Fatal("a dial on the fresh knock kept the silence's carrier")
	}
	node.reset()
	o.forget(context.Background(), M.ParseSocksaddrHostPort("127.0.0.1", 443))
	// (forget counts the access the test closed as a failed round: the dial waits out its pause first)
	if took := dialTimed(t, o); took > within(2500*time.Millisecond) {
		t.Fatalf("the dial over the carrier in use: %v", took)
	}
	if _, _, loaded := memory.LoadKnockCarrier(o.memoryKey()); loaded || o.carrier() != CarrierTLS {
		t.Fatalf("a dial knocking over the silence's carrier alone: kept %v, carrier %v", loaded, o.carrier())
	}
}

// A carrier a silence found on a proven network is kept once a dial's hedge finds it again: the next core starts
// over UDP, cut, and the ClientHello beside it opens the node.
func TestKnockSilenceCarrierKeptByHedge(t *testing.T) {
	node := newLossyNode(t, CarrierUDP, CarrierTLS)
	destination := udpService(t, node, nil)
	path := filepath.Join(t.TempDir(), "cache.db")
	network := networkNamed("home")
	o, instance := newCachedBox(t, Options{SPAv2: node.options, Silence: badoption.Duration(300 * time.Millisecond)}, path)
	hooked(o, node, network)
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	untilAnswered(t, conn, destination, 5*time.Second, node)
	node.arrives[CarrierUDP].Store(false)
	node.reset()
	untilAnswered(t, conn, destination, 15*time.Second, node)
	conn.Close()
	if o.carrier() != CarrierTLS {
		t.Fatalf("carrier %v", o.carrier())
	}
	time.Sleep(time.Second)
	instance.Close()
	// a new core: nothing kept, UDP first, the ClientHello beside it
	node.reset()
	o, _ = newCachedBox(t, Options{SPAv2: node.options}, path)
	hooked(o, node, network)
	if _, _, loaded := o.memory().LoadKnockCarrier(o.memoryKey()); loaded {
		t.Fatal("the silence's carrier was kept")
	}
	if took := dialTimed(t, o); took > within(2500*time.Millisecond) {
		t.Fatalf("the first dial of the new core: %v", took)
	}
	if c, _, loaded := o.memory().LoadKnockCarrier(o.memoryKey()); !loaded || Carrier(c) != CarrierTLS {
		t.Fatal("the carrier the hedge found is not kept")
	}
}

// A silence's last re-knock that goes unanswered (the node down for minutes): an answer long after it, once the node
// is back and a dial opened it over UDP, is not that re-knock's.
func TestKnockSilenceLateAnswerNotCredited(t *testing.T) {
	node := newLossyNode(t, CarrierUDP, CarrierTLS, CarrierTCP)
	destination := udpService(t, node, nil)
	o, _ := newCachedBox(t, Options{SPAv2: node.options, Silence: badoption.Duration(300 * time.Millisecond)},
		filepath.Join(t.TempDir(), "cache.db"))
	hooked(o, node, networkNamed("home"))
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	w := conn.(*silentPacketConn).watchdog
	untilAnswered(t, conn, destination, 5*time.Second, node)
	// the node goes down: every re-knock of the silence unanswered, the last one too
	for c := range node.arrives {
		node.arrives[c].Store(false)
	}
	node.reset()
	for deadline := time.Now().Add(30 * time.Second); int(w.unanswered.Load()) <= len(o.carriers); {
		if time.Now().After(deadline) {
			t.Fatalf("%d unanswered re-knocks; knocks udp %d tls %d tcp %d", w.unanswered.Load(),
				node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
		}
		conn.WriteTo([]byte("hello"), destination.UDPAddr())
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("knocks udp %d tls %d tcp %d", node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
	if w.carrier.Load() != -1 {
		t.Fatalf("the last unanswered re-knock's carrier %v is still pending", Carrier(w.carrier.Load()))
	}
	// the node is back; a dial opens it over UDP, then the flow answers
	for c := range node.arrives {
		node.arrives[c].Store(true)
	}
	o.forget(context.Background(), M.ParseSocksaddrHostPort("127.0.0.1", 443))
	dialTimed(t, o)
	untilAnswered(t, conn, destination, 5*time.Second, node)
	if o.carrier() != CarrierUDP {
		t.Fatalf("carrier %v after the flow answered", o.carrier())
	}
	if _, _, loaded := o.memory().LoadKnockCarrier(o.memoryKey()); loaded {
		t.Fatal("a carrier is kept where UDP opens the node")
	}
}

// failingUDP is a dialer whose datagrams never leave (no route, a socket the system refused).
type failingUDP struct{ N.Dialer }

func (failingUDP) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("network is unreachable")
}

// A UDP knock that did not leave is no packet a connection got through after.
func TestKnockUDPNotSentNotWritten(t *testing.T) {
	node := newLossyNode(t, CarrierUDP)
	o := newBox(t, Options{SPAv2: node.options})
	o.dialer = failingUDP{o.dialer}
	destination := M.ParseSocksaddrHostPort("127.0.0.1", 443)
	if err := o.sendSPA2Packet(context.Background(), destination, CarrierUDP, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := o.lastWritten(destination, time.Time{}, time.Now(), o.generation.Load()); ok {
		t.Fatal("a datagram that did not leave counts as written")
	}
}

// The v3 half of an attempt that the outbound's own deadline ends, with no v2 half after it: a failure of the carrier
// the memory gave, which is forgotten.
func TestKnockV3HalfAloneForgetsTheCarrier(t *testing.T) {
	node := newLossyNode(t)
	options := *node.options
	options.Versions = []int{2, 3}
	o, _ := newCachedBox(t, Options{SPAv2: &options, NodeAddresses: []string{"127.0.0.1"}},
		filepath.Join(t.TempDir(), "cache.db"))
	hooked(o, node, networkNamed("home"))
	memory := o.memory()
	if err := memory.StoreKnockCarrier(o.memoryKey(), int32(CarrierTLS), time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	o.testDialPeer = func(dialCtx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		// the outbound gives the address up while the v3 half dials
		time.AfterFunc(200*time.Millisecond, func() { cancel(errOwnTimeout) })
		<-dialCtx.Done()
		return nil, dialCtx.Err()
	}
	if conn, err := o.dialSPA2(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", 443)); err == nil {
		conn.Close()
		t.Fatal("the dial went through")
	}
	if _, _, loaded := memory.LoadKnockCarrier(o.memoryKey()); loaded || o.carrier() != CarrierUDP {
		t.Fatalf("after the v3 half alone failed: kept %v, carrier %v", loaded, o.carrier())
	}
}

// Pauses the server ends by itself (no answer to a re-knock, then answers) start the count of a silence's re-knocks
// over: after two of them, a cut carrier is still left for the next one.
func TestKnockSilencePausesDoNotAddUp(t *testing.T) {
	node := newLossyNode(t, CarrierUDP, CarrierTLS)
	var mute atomic.Bool
	destination := udpService(t, node, &mute)
	o, _ := newCachedBox(t, Options{SPAv2: node.options, Silence: badoption.Duration(300 * time.Millisecond)},
		filepath.Join(t.TempDir(), "cache.db"))
	hooked(o, node, networkNamed("home"))
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	w := conn.(*silentPacketConn).watchdog
	untilAnswered(t, conn, destination, 5*time.Second, node)
	for pause := range 2 {
		// the server is silent until a re-knock went unanswered, then answers again of itself
		mute.Store(true)
		for deadline := time.Now().Add(10 * time.Second); w.unanswered.Load() == 0; {
			if time.Now().After(deadline) {
				t.Fatalf("pause %d: no unanswered re-knock", pause+1)
			}
			conn.WriteTo([]byte("hello"), destination.UDPAddr())
			time.Sleep(100 * time.Millisecond)
		}
		mute.Store(false)
		untilAnswered(t, conn, destination, 5*time.Second, node)
		if n := w.unanswered.Load(); n != 0 {
			t.Fatalf("pause %d: %d unanswered re-knocks counted after the answer", pause+1, n)
		}
	}
	if o.carrier() != CarrierUDP {
		t.Fatalf("the pauses moved the carrier to %v", o.carrier())
	}
	// then UDP is cut: the ClientHello is still tried
	node.arrives[CarrierUDP].Store(false)
	node.reset()
	untilAnswered(t, conn, destination, 20*time.Second, node)
	if node.count(CarrierTLS) != 1 || o.carrier() != CarrierTLS {
		t.Fatalf("knocks tls %d, carrier %v", node.count(CarrierTLS), o.carrier())
	}
}

// A carrier a silence found on a proven network stays out of the memory on that network: after a failed dial (the
// network unproven again), a dial over it or a flow's answer does not keep it; a hedge that finds it does.
func TestKnockUnsavedCarrierStaysUnsaved(t *testing.T) {
	node := newLossyNode(t, CarrierUDP, CarrierTLS)
	o, _ := newCachedBox(t, Options{SPAv2: node.options}, filepath.Join(t.TempDir(), "cache.db"))
	hooked(o, node, networkNamed("home"))
	ctx := context.Background()
	destination := M.ParseSocksaddrHostPort("127.0.0.1", 443)
	generation := o.generation.Load()
	memory := o.memory()
	kept := func(when string) {
		t.Helper()
		if _, _, loaded := memory.LoadKnockCarrier(o.memoryKey()); loaded {
			t.Fatalf("%s: the silence's carrier is kept", when)
		}
	}
	o.useCarrier(ctx, destination, CarrierUDP, CarrierUDP, generation, creditSave)
	o.useCarrier(ctx, destination, CarrierUDP, CarrierTLS, generation, creditProcess)
	if o.carrier() != CarrierTLS {
		t.Fatalf("carrier %v", o.carrier())
	}
	kept("the silence")
	o.dialFailed(ctx)
	o.useCarrier(ctx, destination, CarrierTLS, CarrierTLS, generation, creditSave)
	kept("a dial over it after a failed one")
	o.dialFailed(ctx)
	o.useCarrier(ctx, destination, CarrierTLS, CarrierTLS, generation, creditAnswer)
	kept("a flow's answer after a failed dial")
	o.unprove(generation)
	o.useCarrier(ctx, destination, CarrierTLS, CarrierTLS, generation, creditSave)
	kept("a dial over it after an unanswered silence")
	// a dial whose fallback moved it from UDP to the ClientHello keeps it
	o.useCarrier(ctx, destination, CarrierUDP, CarrierTLS, generation, creditSave)
	if c, _, loaded := memory.LoadKnockCarrier(o.memoryKey()); !loaded || Carrier(c) != CarrierTLS {
		t.Fatal("the carrier a fallback found is not kept")
	}
}

// firstAnswer writes to the flow every 100 ms until it answers, and reports how long that took (false: not within).
func firstAnswer(conn net.PacketConn, destination M.Socksaddr, within time.Duration) (time.Duration, bool) {
	started := time.Now()
	buffer := make([]byte, 2048)
	for time.Since(started) < within {
		conn.WriteTo([]byte("hello"), destination.UDPAddr())
		conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, _, err := conn.ReadFrom(buffer); err == nil {
			return time.Since(started), true
		}
	}
	return time.Since(started), false
}

// A UDP flow where the UDP knock is lost (Hysteria 2 on a network that cuts it): a knock over the ClientHello 1.5 s
// after it, beside the flow, which answers then; 15 s before, at the silence's re-knock. The carrier is kept.
func TestKnockHedgeUDPFlow(t *testing.T) {
	node := newLossyNode(t, CarrierTLS, CarrierTCP)
	destination := udpService(t, node, nil)
	o, _ := newCachedBox(t, Options{SPAv2: node.options, Silence: badoption.Duration(15 * time.Second)},
		filepath.Join(t.TempDir(), "cache.db"))
	log := hooked(o, node, networkNamed("home"))
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	took, ok := firstAnswer(conn, destination, 10*time.Second)
	time.Sleep(50 * time.Millisecond)
	t.Logf("first answer after %v; knocks udp %d tls %d tcp %d", took.Round(10*time.Millisecond),
		node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
	if !ok || took > within(2500*time.Millisecond) {
		t.Fatalf("first answer after %v (answered %v)", took, ok)
	}
	if node.count(CarrierUDP) != 1 || node.count(CarrierTLS) != 1 || node.count(CarrierTCP) != 0 {
		t.Fatalf("knocks udp %d tls %d tcp %d", node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
	}
	if o.carrier() != CarrierTLS {
		t.Fatalf("carrier %v", o.carrier())
	}
	if c, _, loaded := o.memory().LoadKnockCarrier(o.memoryKey()); !loaded || Carrier(c) != CarrierTLS {
		t.Fatal("the carrier is not kept")
	}
	if opened := log.matching("opened over"); len(opened) != 1 || !strings.Contains(opened[0], "opened over tls, attempt 2, ") {
		t.Fatalf("the log of the first opening: %q", opened)
	}
}

// On a network where the node opened, a flow that has no answer soon is not hedged (a slow node, a lossy network).
func TestKnockNoUDPFlowHedgeWhenProven(t *testing.T) {
	node := newLossyNode(t, CarrierUDP, CarrierTLS)
	destination := udpService(t, node, nil)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := firstAnswer(conn, destination, 3*time.Second); !ok {
		t.Fatal("no answer over UDP")
	}
	conn.Close()
	node.arrives[CarrierUDP].Store(false)
	time.Sleep(time.Second)
	node.reset()
	o.forget(context.Background(), destination)
	conn, err = o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := firstAnswer(conn, destination, 3500*time.Millisecond); ok {
		t.Fatal("an answer with the UDP knock lost")
	}
	if node.count(CarrierTLS) != 0 {
		t.Fatalf("%d ClientHellos beside a flow on a proven network", node.count(CarrierTLS))
	}
}

// 20 UDP flows at once where the UDP knock is lost: one knock over UDP, one over the ClientHello beside them, shared;
// all answer within 2.5 s.
func TestKnockHedgeUDPFlowsParallel(t *testing.T) {
	node := newLossyNode(t, CarrierTLS, CarrierTCP)
	destination := udpService(t, node, nil)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	var wg sync.WaitGroup
	var slowest atomic.Int64
	var failed atomic.Int32
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			started := time.Now()
			conn, err := o.ListenPacket(context.Background(), destination)
			if err != nil {
				failed.Add(1)
				return
			}
			defer conn.Close()
			if _, ok := firstAnswer(conn, destination, 10*time.Second); !ok {
				failed.Add(1)
				return
			}
			elapsed := int64(time.Since(started))
			for {
				old := slowest.Load()
				if elapsed <= old || slowest.CompareAndSwap(old, elapsed) {
					break
				}
			}
		}()
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	udp, tls, tcp := node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP)
	t.Logf("20 flows: the slowest %v, knocks udp %d tls %d tcp %d", time.Duration(slowest.Load()).Round(10*time.Millisecond),
		udp, tls, tcp)
	if failed.Load() != 0 {
		t.Fatalf("%d of 20 flows got no answer", failed.Load())
	}
	if time.Duration(slowest.Load()) > within(2500*time.Millisecond) {
		t.Errorf("the slowest flow answered after %v", time.Duration(slowest.Load()))
	}
	if udp != 1 || tls > 1 || tcp > 1 {
		t.Errorf("knocks udp %d tls %d tcp %d: one knock, and at most one more per carrier, for 20 flows", udp, tls, tcp)
	}
}

// serverNameOf is the server name of a ClientHello record, as crypto/tls reads it.
func serverNameOf(t *testing.T, record []byte) string {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	hello := make(chan string, 1)
	go func() {
		stdtls.Server(server, &stdtls.Config{GetConfigForClient: func(info *stdtls.ClientHelloInfo) (*stdtls.Config, error) {
			hello <- info.ServerName
			return nil, errors.New("enough")
		}}).Handshake()
		server.Close()
	}()
	go client.Write(record)
	select {
	case name := <-hello:
		return name
	case <-time.After(5 * time.Second):
		t.Fatal("crypto/tls did not read a ClientHello")
		return ""
	}
}

// A flow that writes nothing for a while after its knock (WireGuard before its first traffic) is not hedged: the
// knock over UDP opened the node, and its first answer, long after, is UDP's. Where the UDP knock is lost, the hedge
// counts from the flow's first write.
func TestKnockUDPFlowHedgeFromFirstWrite(t *testing.T) {
	node := newLossyNode(t, CarrierUDP, CarrierTLS)
	destination := udpService(t, node, nil)
	o, _ := newCachedBox(t, Options{SPAv2: node.options}, filepath.Join(t.TempDir(), "cache.db"))
	hooked(o, node, networkNamed("home"))
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second)
	if _, ok := firstAnswer(conn, destination, 2*time.Second); !ok {
		t.Fatal("no answer over UDP")
	}
	conn.Close()
	time.Sleep(50 * time.Millisecond)
	if node.count(CarrierTLS) != 0 || o.carrier() != CarrierUDP {
		t.Fatalf("a silent flow hedged: %d ClientHellos, carrier %v", node.count(CarrierTLS), o.carrier())
	}
	if _, _, loaded := o.memory().LoadKnockCarrier(o.memoryKey()); loaded {
		t.Fatal("a carrier kept where UDP opened the node")
	}

	lost := newLossyNode(t, CarrierTLS)
	destination = udpService(t, lost, nil)
	o = newBox(t, Options{SPAv2: lost.options})
	hooked(o, lost, networkNamed("home"))
	conn, err = o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(3 * time.Second)
	if lost.count(CarrierTLS) != 0 {
		t.Fatal("a flow that wrote nothing hedged")
	}
	took, ok := firstAnswer(conn, destination, 5*time.Second)
	t.Logf("first answer %v after the first write", took.Round(10*time.Millisecond))
	if !ok || took > within(2500*time.Millisecond) || lost.count(CarrierTLS) != 1 {
		t.Fatalf("first answer after %v (%v), %d ClientHellos", took, ok, lost.count(CarrierTLS))
	}
}

// The hedge of a flow keeps the flow's ctx: the ClientHello names the node as the flow's knock does.
func TestKnockUDPFlowHedgeNamesTheNode(t *testing.T) {
	node := newLossyNode(t, CarrierTLS)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	destination := M.ParseSocksaddrHostPort("127.0.0.1", 443)
	ctx := o.withServerName(context.Background(), "n3kq7p.example.com")
	if _, err := o.knock(ctx, destination, false); err != nil {
		t.Fatal(err)
	}
	hook := o.answerFor(ctx, destination, false)
	defer hook.close()
	hook.wrote([]byte("hello"), nil)
	for deadline := time.Now().Add(5 * time.Second); node.count(CarrierTLS) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no hedge")
		}
	}
	if name := serverNameOf(t, *node.lastTLS.Load()); name != "n3kq7p.example.com" {
		t.Fatalf("the hedge's ClientHello names %q", name)
	}
}

// Two flows where every carrier is cut, the second 2 s after the first (between its hedges) or 3.5 s after it (past
// its last): the second follows the first's knocks, and its hedges share the first's, sent before its own first
// write; one knock over each carrier between them.
func TestKnockUDPFlowHedgesShared(t *testing.T) {
	for _, after := range []time.Duration{2 * time.Second, 3500 * time.Millisecond} {
		t.Run(after.String(), func(t *testing.T) { udpFlowHedgesShared(t, after) })
	}
}

func udpFlowHedgesShared(t *testing.T, after time.Duration) {
	node := newLossyNode(t)
	destination := udpService(t, node, nil)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i) * after)
			conn, err := o.ListenPacket(context.Background(), destination)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			firstAnswer(conn, destination, 5*time.Second)
		}()
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	udp, tls, tcp := node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP)
	t.Logf("knocks udp %d tls %d tcp %d", udp, tls, tcp)
	if udp != 1 || tls != 1 || tcp != 1 {
		t.Fatalf("knocks udp %d tls %d tcp %d for two flows, want 1, 1, 1", udp, tls, tcp)
	}
}

// knockNow knocks over carrier at once, whatever went before.
func knockNow(t *testing.T, o *Outbound, destination M.Socksaddr, carrier Carrier) {
	t.Helper()
	if _, err := o.knockOnce(context.Background(), destination, func(*target, bool) bool { return false }, carrier,
		func(ctx context.Context, destination M.Socksaddr) error {
			return o.sendSPA2Over(ctx, destination, carrier)
		},
		false); err != nil {
		t.Fatal(err)
	}
}

// Knocks over a carrier on the network before are not this network's: a flow on a knock over the ClientHello here
// (the carrier the memory gave, its dial failed), its carrier UDP again, still hedges over bare TCP, which opens.
func TestKnockUDPFlowHedgesAfterNetworkChange(t *testing.T) {
	node := newLossyNode(t)
	destination := udpService(t, node, nil)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	// the network before: every carrier knocked over, nothing opened
	for _, c := range []Carrier{CarrierUDP, CarrierTLS, CarrierTCP} {
		knockNow(t, o, destination, c)
	}
	o.InterfaceUpdated(context.Background())
	node.arrives[CarrierTCP].Store(true)
	knockNow(t, o, destination, CarrierTLS)
	if o.carrier() != CarrierUDP {
		t.Fatalf("carrier %v", o.carrier())
	}
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	took, ok := firstAnswer(conn, destination, 6*time.Second)
	t.Logf("first answer after %v; knocks udp %d tls %d tcp %d", took.Round(10*time.Millisecond),
		node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
	if !ok || took > within(4*time.Second) {
		t.Fatalf("first answer after %v (%v)", took, ok)
	}
}

// quicLike writes to the flow as a QUIC client repeats its Initial, at 0, 1, 3 and 7 s (a PTO of 1 s, doubled), or at
// the times given, and reports when the first answer came (false: none by within).
func quicLike(conn net.PacketConn, destination M.Socksaddr, within time.Duration, repeats ...time.Duration) (time.Duration, bool) {
	if len(repeats) == 0 {
		repeats = []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second}
	}
	started := time.Now()
	answered := make(chan time.Duration, 1)
	go func() {
		buffer := make([]byte, 2048)
		conn.SetReadDeadline(started.Add(within))
		if _, _, err := conn.ReadFrom(buffer); err == nil {
			answered <- time.Since(started)
		}
		close(answered)
	}()
	for _, at := range repeats {
		select {
		case took, ok := <-answered:
			return took, ok
		case <-time.After(time.Until(started.Add(at))):
		}
		conn.WriteTo([]byte("initial"), destination.UDPAddr())
	}
	took, ok := <-answered
	return took, ok
}

// A QUIC flow where the UDP knock is lost repeats its Initial at 1 s, then 3 s: the node, open over the ClientHello
// from about 1.9 s, would answer only at the 3 s repeat. The flow's last datagram goes once more after the hedge's
// knock, the answer comes then, and the ClientHello is credited and kept; where the ClientHello leaves but does not
// open the node (cut after the TCP handshake) and bare TCP does, bare TCP is.
func TestKnockUDPFlowReplayAfterHedge(t *testing.T) {
	for _, c := range []struct {
		arrives Carrier
		within  time.Duration
	}{{CarrierTLS, 2300 * time.Millisecond}, {CarrierTCP, 3800 * time.Millisecond}} {
		t.Run(c.arrives.String(), func(t *testing.T) {
			node := newLossyNode(t, c.arrives)
			destination := udpService(t, node, nil)
			o, _ := newCachedBox(t, Options{SPAv2: node.options}, filepath.Join(t.TempDir(), "cache.db"))
			log := hooked(o, node, networkNamed("home"))
			conn, err := o.ListenPacket(context.Background(), destination)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			// the Initial's repeats at 0, 1, 3 s; where bare TCP hedges at 3 s (the first write's 3 s), the third
			// repeat comes at the same instant as that knock, and an answer to it may be the knock's (a datagram
			// sent just before it, processed just after) or not: no carrier can be credited from that, and the
			// repeat is moved to 2.7 s, which the node, still shut, does not answer
			repeats := []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second}
			if c.arrives == CarrierTCP {
				repeats[2] = 2700 * time.Millisecond
			}
			took, ok := quicLike(conn, destination, 10*time.Second, repeats...)
			time.Sleep(50 * time.Millisecond)
			t.Logf("first answer %v after the first write; knocks udp %d tls %d tcp %d", took.Round(10*time.Millisecond),
				node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
			if !ok || took > within(c.within) {
				t.Fatalf("first answer after %v (%v), want %v at most", took, ok, c.within)
			}
			if o.carrier() != c.arrives {
				t.Fatalf("carrier %v, want %v", o.carrier(), c.arrives)
			}
			if kept, _, loaded := o.memory().LoadKnockCarrier(o.memoryKey()); !loaded || Carrier(kept) != c.arrives {
				t.Fatalf("kept %v (%v), want %v", Carrier(kept), loaded, c.arrives)
			}
			if opened := log.matching("opened over"); len(opened) != 1 || !strings.Contains(opened[0], "opened over "+c.arrives.String()) {
				t.Fatalf("the log of the first opening: %q", opened)
			}
		})
	}
}

// The flow's own write after two hedges, answered: the earliest hedge whose packet left a settle before it is
// credited, the stealthier, not the last one.
func TestKnockUDPFlowCreditsEarliestSettledHedge(t *testing.T) {
	node := newLossyNode(t, CarrierTLS)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	destination := M.ParseSocksaddrHostPort("127.0.0.1", 443)
	generation := o.generation.Load()
	for _, c := range []Carrier{CarrierUDP, CarrierTLS, CarrierTCP} {
		knockNow(t, o, destination, c)
	}
	carrier, ok := o.earliestSettled(destination, time.Time{}, time.Now(), generation, CarrierUDP, 0)
	if !ok || carrier != CarrierTLS {
		t.Fatalf("credited %v (%v), want tls", carrier, ok)
	}
}

// On a proven network, a new flow's answer to its knock over UDP is UDP's, a ClientHello of a dial's hedge long before
// on the same network notwithstanding.
func TestKnockUDPFlowOldHedgeNotCredited(t *testing.T) {
	node := newLossyNode(t, CarrierUDP, CarrierTLS)
	destination := udpService(t, node, nil)
	o, _ := newCachedBox(t, Options{SPAv2: node.options}, filepath.Join(t.TempDir(), "cache.db"))
	hooked(o, node, networkNamed("home"))
	// a ClientHello of long ago on this network, then the node proven over UDP
	knockNow(t, o, destination, CarrierTLS)
	o.useCarrier(context.Background(), destination, CarrierUDP, CarrierUDP, o.generation.Load(), creditSave)
	node.reset()
	time.Sleep(2100 * time.Millisecond) // past the floor between forced knocks
	o.forget(context.Background(), destination)
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := firstAnswer(conn, destination, 3*time.Second); !ok {
		t.Fatal("no answer over UDP")
	}
	time.Sleep(50 * time.Millisecond)
	if o.carrier() != CarrierUDP {
		t.Fatalf("carrier %v", o.carrier())
	}
	if _, _, loaded := o.memory().LoadKnockCarrier(o.memoryKey()); loaded {
		t.Fatal("a carrier is kept")
	}
}

// A hedge whose ClientHello did not leave (the TCP connection to the slot port failed) credits nothing to its
// replay: the access UDP opened answers it.
func TestKnockReplayCreditsOnlyALeftPacket(t *testing.T) {
	node := newLossyNode(t, CarrierUDP)
	destination := udpService(t, node, nil)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	// the ClientHello's TCP connection fails: the hedge's knock does not leave
	o.dialer = failingTCP{o.dialer}
	ctx := context.Background()
	if _, err := o.knock(ctx, destination, false); err != nil {
		t.Fatal(err)
	}
	hook := o.answerFor(ctx, destination, false)
	defer hook.close()
	var sent atomic.Int32
	hook.send = func([]byte, net.Addr) { sent.Add(1) }
	hook.wrote([]byte("initial"), destination.UDPAddr())
	for deadline := time.Now().Add(5 * time.Second); sent.Load() == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no replay after the hedge")
		}
	}
	if replayed := hook.replayed.Load(); replayed != -1 {
		t.Fatalf("the replay credits %v, whose packet did not leave", Carrier(replayed))
	}
}

// failingTCP is a dialer whose TCP connections fail.
type failingTCP struct{ N.Dialer }

func (d failingTCP) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) == N.NetworkTCP {
		return nil, errors.New("connection refused")
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

// The ClientHello's packet left and its replay went, but no answer came (the replay or the answer lost on a lossy
// network, or the ClientHello cut by DPI after the TCP handshake): the answer to the replay after bare TCP credits
// bare TCP, a replay unanswered being a sign the ClientHello did not open.
func TestKnockUDPFlowReplayUnansweredNotCredited(t *testing.T) {
	node := newLossyNode(t, CarrierTLS, CarrierTCP)
	var mute atomic.Bool
	mute.Store(true)
	destination := udpService(t, node, &mute)
	done := make(chan struct{})
	defer close(done)
	go func() {
		// the answers are lost until bare TCP was knocked over
		for node.count(CarrierTCP) == 0 {
			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
		mute.Store(false)
	}()
	o, _ := newCachedBox(t, Options{SPAv2: node.options}, filepath.Join(t.TempDir(), "cache.db"))
	hooked(o, node, networkNamed("home"))
	conn, err := o.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	took, ok := quicLike(conn, destination, 10*time.Second)
	time.Sleep(50 * time.Millisecond)
	t.Logf("first answer %v after the first write; knocks udp %d tls %d tcp %d", took.Round(10*time.Millisecond),
		node.count(CarrierUDP), node.count(CarrierTLS), node.count(CarrierTCP))
	if !ok || o.carrier() != CarrierTCP {
		t.Fatalf("answered %v, carrier %v, want tcp", ok, o.carrier())
	}
}

// A ClientHello knocked a settle before the replay after bare TCP, by another dial or flow, with no replay of this
// flow after it: it may have opened the access, and the stealthier carrier is credited.
func TestKnockUDPFlowReplayCreditsStealthierHedge(t *testing.T) {
	node := newLossyNode(t, CarrierTLS, CarrierTCP)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	destination := M.ParseSocksaddrHostPort("127.0.0.1", 443)
	ctx := context.Background()
	if _, err := o.knock(ctx, destination, false); err != nil {
		t.Fatal(err)
	}
	hook := o.answerFor(ctx, destination, false)
	defer hook.close()
	knockNow(t, o, destination, CarrierTLS)
	knockNow(t, o, destination, CarrierTCP)
	hook.packet, hook.packetAddr = []byte("initial"), destination.UDPAddr()
	hook.send = func([]byte, net.Addr) {}
	if !hook.replay(CarrierTCP, true) {
		t.Fatal("no replay")
	}
	hook.answered()
	if o.carrier() != CarrierTLS {
		t.Fatalf("carrier %v, want tls", o.carrier())
	}
}

// A packet written at the very reading of the clock the re-knock began at (a coarse wall clock, Windows' 15.6 ms
// tick, shared one on CI) left after the re-knock all the same: its answer credits the carrier. The old code took
// the re-knock's time as nanoseconds of the wall clock and asked for a write strictly after it.
func TestKnockReknockCreditedAtTheSameReading(t *testing.T) {
	node := newLossyNode(t, CarrierUDP, CarrierTLS)
	o := newBox(t, Options{SPAv2: node.options})
	hooked(o, node, networkNamed("home"))
	destination := M.ParseSocksaddrHostPort("127.0.0.1", 443)
	generation := o.generation.Load()
	o.wrote(destination, CarrierTLS)
	target := o.target(destination.AddrString())
	target.access.Lock()
	wrote := target.wrote[CarrierTLS]
	target.access.Unlock()
	// the re-knock's own reading, equal to the write's
	reknockAt := int64(wrote.Sub(clockEpoch))
	if !fromMono(reknockAt).Equal(wrote) {
		t.Fatalf("the reading does not come back: %v, %v", fromMono(reknockAt), wrote)
	}
	if !o.wroteSince(destination, CarrierTLS, fromMono(reknockAt), generation) {
		t.Fatal("a write at the re-knock's own reading is not after it")
	}
	if o.wroteSince(destination, CarrierTLS, fromMono(reknockAt+1), generation) {
		t.Fatal("a write before the re-knock counts")
	}
	w := o.newWatchdog(destination)
	w.knocked.Store(true)
	w.carrier.Store(int32(CarrierTLS))
	w.from.Store(int32(CarrierUDP))
	w.generation.Store(generation)
	w.reknockAt.Store(reknockAt)
	w.onRead()
	if o.carrier() != CarrierTLS {
		t.Fatalf("carrier %v after the answer to a re-knock written at its own reading", o.carrier())
	}
}

// The stamps the watchdog and the flows keep order as the monotonic clock does, whatever the wall clock reads.
func TestKnockMonoStamps(t *testing.T) {
	before := time.Now()
	n := monoNow()
	after := time.Now()
	if got := fromMono(n); got.Before(before) || got.After(after) {
		t.Fatalf("%v is not between %v and %v", got, before, after)
	}
	if monoNow() < n || n < 1 {
		t.Fatal("the stamps go back or are zero")
	}
}
