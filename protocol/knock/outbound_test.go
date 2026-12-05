package knock

import (
	"context"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	singservice "github.com/sagernet/sing/service"
)

type recorder struct {
	access sync.Mutex
	events []string
}

func (r *recorder) add(event string) {
	r.access.Lock()
	r.events = append(r.events, event)
	r.access.Unlock()
}

func (r *recorder) snapshot() []string {
	r.access.Lock()
	defer r.access.Unlock()
	return append([]string(nil), r.events...)
}

func listenTCP(t *testing.T, r *recorder, name string) uint16 {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			r.add(name)
			if name == "server" {
				go func() {
					defer conn.Close()
					io.Copy(conn, conn)
				}()
			} else {
				conn.Close()
			}
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

func listenUDP(t *testing.T, r *recorder, name string, payloads chan<- string) uint16 {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, _, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			r.add(name)
			payloads <- string(buffer[:n])
		}
	}()
	return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

func newBox(t *testing.T, options Options) *Outbound {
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
			Log:       &option.LogOptions{Disabled: true},
			Outbounds: []option.Outbound{{Type: TypeKnock, Tag: "knock", Options: &options}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	outbound, loaded := instance.Outbound().Outbound("knock")
	if !loaded {
		t.Fatal("knock outbound not found")
	}
	return outbound.(*Outbound)
}

func TestKnockSequenceBeforeDial(t *testing.T) {
	r := &recorder{}
	payloads := make(chan string, 4)
	first := listenTCP(t, r, "tcp-1")
	second := listenUDP(t, r, "udp-2", payloads)
	server := listenTCP(t, r, "server")

	outbound := newBox(t, Options{
		Sequence: []Step{{Port: first}, {Port: second, Network: "udp", Payload: "6b6e6f636b"}},
		Interval: 0,
		TTL:      0,
	})
	outbound.interval = 50 * time.Millisecond
	outbound.ttl = time.Minute

	destination := M.ParseSocksaddrHostPort("127.0.0.1", server)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if payload := <-payloads; payload != "knock" {
		t.Fatalf("udp payload: %q", payload)
	}
	time.Sleep(100 * time.Millisecond)
	events := r.snapshot()
	want := []string{"tcp-1", "udp-2", "server"}
	if len(events) != len(want) {
		t.Fatalf("events: %v, want %v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events: %v, want %v", events, want)
		}
	}

	// within ttl the sequence is not repeated
	conn, err = outbound.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	time.Sleep(100 * time.Millisecond)
	if events = r.snapshot(); len(events) != 4 || events[3] != "server" {
		t.Fatalf("second dial re-knocked: %v", events)
	}
}

func TestParseSequence(t *testing.T) {
	for i, sequence := range [][]Step{
		nil,
		{{Port: 0}},
		{{Port: 1, Network: "icmp"}},
		{{Port: 1, Payload: "00"}},
		{{Port: 1, Network: "udp", Payload: "zz"}},
	} {
		if _, err := parseSequence(sequence); err == nil {
			t.Fatal("case " + strconv.Itoa(i) + ": expected error")
		}
	}
	steps, err := parseSequence([]Step{{Port: 7000}, {Port: 8000, Network: "UDP", Payload: "ff"}})
	if err != nil {
		t.Fatal(err)
	}
	if steps[0].udp || !steps[1].udp || steps[1].payload[0] != 0xff {
		t.Fatalf("unexpected steps: %+v", steps)
	}
}

func count(events []string, name string) int {
	n := 0
	for _, event := range events {
		if event == name {
			n++
		}
	}
	return n
}

func TestReknockAfterNetworkChange(t *testing.T) {
	r := &recorder{}
	knockPort := listenTCP(t, r, "knock")
	server := listenTCP(t, r, "server")
	outbound := newBox(t, Options{Sequence: []Step{{Port: knockPort}}})
	outbound.interval = 20 * time.Millisecond
	outbound.ttl = time.Minute
	destination := M.ParseSocksaddrHostPort("127.0.0.1", server)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		conn, err := outbound.DialContext(ctx, N.NetworkTCP, destination)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if i == 0 {
			outbound.InterfaceUpdated(ctx)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := count(r.snapshot(), "knock"); n != 2 {
		t.Fatalf("knocks after network change: %d, want 2", n)
	}
}

func TestReknockWhenCachedDialFails(t *testing.T) {
	r := &recorder{}
	knockPort := listenTCP(t, r, "knock")
	outbound := newBox(t, Options{Sequence: []Step{{Port: knockPort}}})
	outbound.interval = 20 * time.Millisecond
	outbound.ttl = time.Minute
	// a closed port: the dial fails although a knock is cached
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	destination := M.ParseSocksaddrHostPort("127.0.0.1", uint16(closed.Addr().(*net.TCPAddr).Port))
	closed.Close()
	ctx := context.Background()
	if _, err = outbound.knock(ctx, destination, false); err != nil {
		t.Fatal(err)
	}
	outbound.target(destination.AddrString()).lastKnock = time.Now().Add(-minReknockGap)
	if _, err = outbound.DialContext(ctx, N.NetworkTCP, destination); err == nil {
		t.Fatal("dial to a closed port succeeded")
	}
	time.Sleep(100 * time.Millisecond)
	if n := count(r.snapshot(), "knock"); n != 2 {
		t.Fatalf("knocks: %d, want a second knock after the failed dial", n)
	}
	// the retry after a fresh knock failed too, so the next dial knocks again
	if outbound.cached(destination) {
		t.Fatal("failed dial after a fresh knock kept it cached")
	}
}

// silentUDP is a server that receives but never answers.
func silentUDP(t *testing.T) M.Socksaddr {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			if _, _, err := silent.ReadFrom(buffer); err != nil {
				return
			}
		}
	}()
	return M.SocksaddrFromNet(silent.LocalAddr())
}

func newSilenceBox(t *testing.T, r *recorder) *Outbound {
	knockPort := listenTCP(t, r, "knock")
	outbound := newBox(t, Options{Sequence: []Step{{Port: knockPort}}})
	outbound.interval = 20 * time.Millisecond
	outbound.ttl = time.Minute
	outbound.silence = 150 * time.Millisecond
	return outbound
}

func TestReknockOnSilencePacketConn(t *testing.T) {
	r := &recorder{}
	outbound := newSilenceBox(t, r)
	destination := silentUDP(t)
	packetConn, err := outbound.ListenPacket(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	outbound.target(destination.AddrString()).lastKnock = time.Now().Add(-minReknockGap)
	for i := 0; i < 6; i++ {
		if _, err = packetConn.WriteTo([]byte("x"), destination.UDPAddr()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	// one knock on dial, one re-knock for the silence episode, not one per write
	if n := count(r.snapshot(), "knock"); n != 2 {
		t.Fatalf("knocks: %d, want exactly one re-knock", n)
	}
}

// WireGuard with one peer dials its UDP socket instead of listening.
func TestReknockOnSilenceDialedUDP(t *testing.T) {
	r := &recorder{}
	outbound := newSilenceBox(t, r)
	destination := silentUDP(t)
	conn, err := outbound.DialContext(context.Background(), N.NetworkUDP, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	outbound.target(destination.AddrString()).lastKnock = time.Now().Add(-minReknockGap)
	if _, err = conn.Write([]byte("handshake")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if n := count(r.snapshot(), "knock"); n != 2 {
		t.Fatalf("knocks: %d, want a re-knock for the dialed UDP session", n)
	}
}

func TestTCPConnectionsAreNotWatched(t *testing.T) {
	r := &recorder{}
	outbound := newSilenceBox(t, r)
	server := listenTCP(t, r, "server")
	conn, err := outbound.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", server))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, wrapped := conn.(*silentConn); wrapped {
		t.Fatal("tcp connection wrapped: half-close and splice would be lost")
	}
}

func TestWireGuardKeepaliveDoesNotArm(t *testing.T) {
	r := &recorder{}
	outbound := newSilenceBox(t, r)
	destination := silentUDP(t)
	conn, err := outbound.DialContext(context.Background(), N.NetworkUDP, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	keepalive := make([]byte, 32)
	keepalive[0] = 4
	keepalive[1] = 0x12 // reserved bytes
	for i := 0; i < 4; i++ {
		if _, err = conn.Write(keepalive); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if n := count(r.snapshot(), "knock"); n != 1 {
		t.Fatalf("knocks: %d, keepalives on an idle tunnel must not re-knock", n)
	}
}

func TestSkippedReknockStaysArmed(t *testing.T) {
	r := &recorder{}
	outbound := newSilenceBox(t, r)
	destination := silentUDP(t)
	conn, err := outbound.DialContext(context.Background(), N.NetworkUDP, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// the dial knocked just now, so the first silence re-knock is skipped by minReknockGap
	if _, err = conn.Write([]byte("handshake")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if conn.(*silentConn).knocked.Load() {
		t.Fatal("watchdog disarmed although nothing was knocked")
	}
}

func TestNetworkChangeDoesNotBlock(t *testing.T) {
	r := &recorder{}
	knockPort := listenTCP(t, r, "knock")
	outbound := newBox(t, Options{Sequence: []Step{{Port: knockPort}, {Port: knockPort}}})
	outbound.interval = 300 * time.Millisecond
	destination := M.ParseSocksaddrHostPort("127.0.0.1", knockPort)
	go outbound.knock(context.Background(), destination, false)
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	outbound.InterfaceUpdated(context.Background())
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("InterfaceUpdated waited %v for a knock in flight", elapsed)
	}
	time.Sleep(700 * time.Millisecond)
	// the knock started before the change must not count for the new network
	if outbound.cached(destination) {
		t.Fatal("knock from before the network change is still cached")
	}
}

func TestDefaultUDPPayloadLikeKnockClient(t *testing.T) {
	r := &recorder{}
	payloads := make(chan string, 1)
	port := listenUDP(t, r, "udp", payloads)
	outbound := newBox(t, Options{Sequence: []Step{{Port: port, Network: "udp"}}})
	outbound.interval = 10 * time.Millisecond
	if _, err := outbound.knock(context.Background(), M.ParseSocksaddrHostPort("127.0.0.1", port), false); err != nil {
		t.Fatal(err)
	}
	select {
	case payload := <-payloads:
		if payload != "\x00" {
			t.Fatalf("payload %q, want one zero byte", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("no udp knock")
	}
}

func TestStrictOrderWithShortInterval(t *testing.T) {
	r := &recorder{}
	var steps []Step
	var want []string
	names := map[uint16]string{}
	for i := 0; i < 6; i++ {
		name := "p" + strconv.Itoa(i)
		port := listenTCP(t, r, name)
		steps = append(steps, Step{Port: port})
		want = append(want, name)
		names[port] = name
	}
	outbound := newBox(t, Options{Sequence: steps})
	outbound.interval = 10 * time.Millisecond
	// the order the knock dials in; the listeners' accepts only show each port was reached (their goroutines wake
	// in no set order on a busy machine, 10 ms apart)
	dials := &orderDialer{Dialer: outbound.dialer, names: names}
	outbound.dialer = dials
	if _, err := outbound.knock(context.Background(), M.ParseSocksaddrHostPort("127.0.0.1", 1), false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if order := dials.snapshot(); !slices.Equal(order, want) {
		t.Fatalf("dialed %v, want %v", order, want)
	}
	reached := r.snapshot()
	slices.Sort(reached)
	if !slices.Equal(reached, want) {
		t.Fatalf("reached %v, want %v", reached, want)
	}
}

// orderDialer records the ports a knock dials, in order, by their listeners' names.
type orderDialer struct {
	N.Dialer
	names map[uint16]string
	recorder
}

func (d *orderDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if name, ok := d.names[destination.Port]; ok {
		d.add(name)
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

// A dropped port never answers; the attempt must end before the kernel
// retransmits the SYN (1s), whatever the interval, or knockd sees a late SYN
// to the previous port and resets the sequence.
func TestTCPAttemptEndsBeforeRetransmit(t *testing.T) {
	for _, interval := range []time.Duration{0, 10 * time.Millisecond, 200 * time.Millisecond, time.Second, time.Minute} {
		timeout := tcpAttemptTimeout(interval)
		if timeout >= time.Second || timeout < minTCPAttempt {
			t.Fatalf("interval %v: attempt timeout %v", interval, timeout)
		}
	}
}

// A session starts with no read: its creation is not an answer. Where the clock is coarse (Windows) a write right
// after the dial fell in the tick of the creation and looked answered, so the first silence was never knocked for.
func TestWatchdogStartsUnread(t *testing.T) {
	outbound := newSilenceBox(t, &recorder{})
	w := outbound.newWatchdog(M.ParseSocksaddrHostPort("127.0.0.1", 9))
	if w.lastRead.Load() != 0 {
		t.Fatal("a new session counts as read")
	}
	w.onRead()
	if w.lastRead.Load() == 0 {
		t.Fatal("a read is not noted")
	}
}

// The pause before a round after failed ones: 2 s, twice as long each time, at most 30 s; none after another network
// or a dial through; counted from one again after a quiet minute.
func TestRoundGaps(t *testing.T) {
	now := time.Now()
	book := &roundBook{hosts: make(map[string]*rounds)}
	var gaps []time.Duration
	for i := 0; i < 7; i++ {
		book.failed("192.0.2.1", now, now)
		wait, _ := book.wait("192.0.2.1", now)
		gaps = append(gaps, wait)
	}
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second,
		30 * time.Second, 30 * time.Second}
	for i := range want {
		if gaps[i] != want[i] {
			t.Fatalf("gaps %v, want %v", gaps, want)
		}
	}
	if wait, _ := book.wait("192.0.2.2", now); wait != 0 {
		t.Fatalf("another address waits %v", wait)
	}
	later := now.Add(roundQuiet + time.Second)
	book.failed("192.0.2.1", later, later)
	if wait, n := book.wait("192.0.2.1", later); wait != minRoundGap || n != 1 {
		t.Fatalf("after a quiet minute: %v, %d", wait, n)
	}
	book.newNetwork()
	if wait, _ := book.wait("192.0.2.1", later); wait != 0 {
		t.Fatalf("on another network: %v", wait)
	}
	book.failed("192.0.2.1", later, later)
	book.passed("192.0.2.1")
	if wait, _ := book.wait("192.0.2.1", later); wait != 0 {
		t.Fatalf("after a dial through: %v", wait)
	}
	var none *roundBook
	none.failed("192.0.2.1", now, now)
	if wait, _ := none.wait("192.0.2.1", now); wait != 0 {
		t.Fatal("a nil book waits")
	}
}

// Dials to a port that stays shut: the second round waits its pause, a dial whose time runs out first is refused
// without a knock, and a dial through starts the count over.
func TestRoundBackoffOnFailedDials(t *testing.T) {
	r := &recorder{}
	knockPort := listenTCP(t, r, "knock")
	outbound := newBox(t, Options{Sequence: []Step{{Port: knockPort}}})
	outbound.interval = 20 * time.Millisecond
	outbound.ttl = time.Minute
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(closed.Addr().(*net.TCPAddr).Port)
	destination := M.ParseSocksaddrHostPort("127.0.0.1", port)
	closed.Close()
	knocks := func() int {
		time.Sleep(100 * time.Millisecond)
		return count(r.snapshot(), "knock")
	}

	// the first round: the knock, the dial, the forced knock, the dial; both fail
	if _, err = outbound.DialContext(context.Background(), N.NetworkTCP, destination); err == nil {
		t.Fatal("dial to a closed port succeeded")
	}
	first := knocks()
	if first == 0 {
		t.Fatal("no knock")
	}
	// a dial with less time than the pause: refused at once, no knock
	short, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	started := time.Now()
	_, err = outbound.DialContext(short, N.NetworkTCP, destination)
	cancel()
	if err == nil || !strings.Contains(err.Error(), "the next in") || time.Since(started) > 400*time.Millisecond {
		t.Fatalf("a dial within the pause: %v after %v", err, time.Since(started))
	}
	if n := knocks(); n != first {
		t.Fatalf("knocks within the pause: %d, then %d", first, n)
	}
	// a dial with time enough: the round after the pause
	long, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	started = time.Now()
	_, err = outbound.DialContext(long, N.NetworkTCP, destination)
	cancel()
	if err == nil || time.Since(started) < minRoundGap-300*time.Millisecond {
		t.Fatalf("the second round: %v after %v", err, time.Since(started))
	}
	if n := knocks(); n <= first {
		t.Fatalf("no knock in the second round: %d", n)
	}
	if _, rounds := outbound.rounds.wait(destination.AddrString(), time.Now()); rounds != 2 {
		t.Fatalf("failed rounds: %d", rounds)
	}

	// the port opens: a dial through after the pause, and the count starts over
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Skip("the port was taken meanwhile: ", err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	long, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	conn, err := outbound.DialContext(long, N.NetworkTCP, destination)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if _, rounds := outbound.rounds.wait(destination.AddrString(), time.Now()); rounds != 0 {
		t.Fatalf("failed rounds after a dial through: %d", rounds)
	}
}

// One book for the knock outbounds of a box, another for another box's.
func TestRoundBookPerBox(t *testing.T) {
	box1 := singservice.ContextWithDefaultRegistry(context.Background())
	box2 := singservice.ContextWithDefaultRegistry(context.Background())
	if roundBookFrom(box1) != roundBookFrom(box1) {
		t.Fatal("two books in one box")
	}
	if roundBookFrom(box1) == roundBookFrom(box2) {
		t.Fatal("one book for two boxes")
	}
	if roundBookFrom(context.Background()) == nil {
		t.Fatal("no book without a registry")
	}
}

// What counts as a failed round: a dial that failed on its own, one that hung until the outbound's own deadline; not one
// its caller cancelled or ran out of time for, nor the v3 half of an attempt that goes on with v2.
func TestRoundCountsOnlyTheNodesFailure(t *testing.T) {
	r := &recorder{}
	knockPort := listenTCP(t, r, "knock")
	outbound := newBox(t, Options{Sequence: []Step{{Port: knockPort}}})
	outbound.interval = 20 * time.Millisecond
	outbound.ttl = time.Minute
	destination := M.ParseSocksaddrHostPort("127.0.0.1", 9)
	rounds := func() int {
		_, n := outbound.rounds.wait(destination.AddrString(), time.Now())
		return n
	}
	knocked := func() {
		t.Helper()
		if _, err := outbound.knock(context.Background(), destination, true); err != nil {
			t.Fatal(err)
		}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	knocked()
	outbound.forget(cancelled, destination)
	if n := rounds(); n != 0 {
		t.Fatalf("a dial its caller cancelled counted: %d", n)
	}
	knocked()
	outbound.forget(withRoundGoesOn(context.Background()), destination)
	if n := rounds(); n != 0 {
		t.Fatalf("the v3 half counted: %d", n)
	}
	knocked()
	outbound.forget(context.Background(), destination)
	if n := rounds(); n != 1 {
		t.Fatalf("a dial that failed on its own: %d", n)
	}
	// one that hung until the outbound's own deadline (a node's address, the v3 half): the knock opened nothing
	own, cancelOwn := context.WithTimeoutCause(context.Background(), time.Nanosecond, errOwnTimeout)
	defer cancelOwn()
	<-own.Done()
	knocked()
	outbound.forget(own, destination)
	if n := rounds(); n != 2 {
		t.Fatalf("a dial that hung until the outbound's deadline: %d", n)
	}
	// one out of its caller's time (a URL test of a few seconds): the caller's, not the node's
	callers, cancelCallers := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancelCallers()
	<-callers.Done()
	knocked()
	outbound.forget(callers, destination)
	if n := rounds(); n != 2 {
		t.Fatalf("a dial out of its caller's time counted: %d", n)
	}
}

// After failed rounds a round's first knock waits; the knocks within a round (forced, reknocks) do not.
func TestOnlyTheRoundsFirstKnockWaits(t *testing.T) {
	r := &recorder{}
	knockPort := listenTCP(t, r, "knock")
	outbound := newBox(t, Options{Sequence: []Step{{Port: knockPort}}})
	outbound.interval = 20 * time.Millisecond
	outbound.ttl = time.Minute
	destination := M.ParseSocksaddrHostPort("127.0.0.1", 9)
	now := time.Now()
	outbound.rounds.failed(destination.AddrString(), now, now)
	short := func() context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	if _, err := outbound.knock(short(), destination, false); err == nil || !strings.Contains(err.Error(), "the next in") {
		t.Fatalf("a round's first knock within the pause: %v", err)
	}
	if knocked, err := outbound.knock(short(), destination, true); err != nil || !knocked {
		t.Fatalf("a forced knock within the round: %v %v", knocked, err)
	}
	sent := 0
	if knocked, err := outbound.reknock(short(), destination, time.Now(), CarrierUDP,
		func(context.Context, M.Socksaddr) error { sent++; return nil }); err != nil || !knocked || sent != 1 {
		t.Fatalf("a reknock within the round: %v %v, sent %d", knocked, err, sent)
	}
}
