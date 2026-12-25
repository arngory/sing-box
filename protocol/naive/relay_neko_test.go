//go:build with_naive_outbound && with_purego && with_gvisor

package naive_test

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/naive"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// relayClient: a niko-relay outbound over a naive one to the entry; its fallback, where asked for, is direct
func relayClient(t *testing.T, port uint16, certificate []byte, app *attestApp, fallback string) adapter.Outbound {
	t.Helper()
	_, outbound := relayBox(t, port, certificate, app, fallback)
	return outbound
}

// entryClient: the naive outbound to the entry itself
func entryClient(t *testing.T, port uint16, certificate []byte, app *attestApp) adapter.Outbound {
	t.Helper()
	instance, _ := relayBox(t, port, certificate, app, "")
	outbound, _ := instance.Outbound().Outbound("entry")
	return outbound
}

func relayBox(t *testing.T, port uint16, certificate []byte, app *attestApp, fallback string) (*box.Box, adapter.Outbound) {
	t.Helper()
	return adaptiveBox(t, port, certificate, app, fallback, "")
}

func adaptiveBox(t *testing.T, port uint16, certificate []byte, app *attestApp, fallback, adaptive string) (*box.Box, adapter.Outbound) {
	t.Helper()
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	t.Cleanup(cancel)
	// no app: an entry that takes a device without a proof
	var attest *option.NaiveAttestOptions
	if app != nil {
		ctx = service.ContextWith[adapter.NikoAttest](ctx, app)
		attest = &option.NaiveAttestOptions{NodeID: attestTestNode, ListsVersion: 7, UnattestedDeny: true}
	}
	instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
		Log: &option.LogOptions{Level: "error"},
		Outbounds: []option.Outbound{
			{Type: C.TypeDirect, Tag: "node"},
			{Type: C.TypeNikoRelay, Tag: "relay", Options: &option.NikoRelayOutboundOptions{Outbound: "entry", Fallback: fallback, Adaptive: adaptive}},
			{Type: C.TypeNaive, Tag: "entry", Options: &option.NaiveOutboundOptions{
				ServerOptions:               option.ServerOptions{Server: "127.0.0.1", ServerPort: port},
				Username:                    "niko",
				Password:                    "naive-test",
				AwaitDial:                   true,
				UDPDatagram:                 true,
				ExactCertificates:           badoption.Listable[[]byte]{certificate},
				Attest:                      attest,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true}},
			}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	outbound, _ := instance.Outbound().Outbound("relay")
	return instance, outbound
}

func relayEntry(t *testing.T) (*attestNode, *attestApp, []byte) {
	t.Helper()
	return relayEntryOf(t, nekoMakePKI(t))
}

func relayEntryOf(t *testing.T, pki nekoPKI) (*attestNode, *attestApp, []byte) {
	t.Helper()
	app := newAttestApp(t)
	leaf := exactLeaf(t, pki)
	sum := sha256.Sum256(leaf)
	hash := sha256.New()
	hash.Write([]byte("app-attest-v1 binding\x00\x02\x01"))
	hash.Write(sum[:])
	node := &attestNode{key: &app.key.PublicKey, keyID: app.keyID, binding: hash.Sum(nil), strict: true}
	startAttestNode(t, pki, node)
	return node, app, leaf
}

func relayAnswer(status int, header, value string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Padding", strings.Repeat("~", 16))
		if header != "" {
			w.Header().Set(header, value)
		}
		w.WriteHeader(status)
	}
}

func TestNekoRelayTakes(t *testing.T) {
	node, app, leaf := relayEntry(t)
	outbound := relayClient(t, node.port, leaf, app, "node")
	if err := attestEcho(t, outbound, "bank-inside"); err != nil {
		t.Fatal(err)
	}
	if count, loaded := node.tags.Load("bank-inside"); !loaded || count.(*atomic.Int32).Load() != 1 {
		t.Fatal("the flow did not go through the entry with its tag")
	}
}

// What the entry says of itself leads to the fallback, what it says of the destination does not. down: the next flow
// does not ask the entry.
func TestNekoRelayAnswers(t *testing.T) {
	for _, test := range []struct {
		name          string
		status        int
		header, value string
		over, down    bool
	}{
		{"policy", 403, "Niko-Refused", "policy", true, false},
		{"attest", 403, "Niko-Refused", "attest", true, true},
		{"attest-required", 403, "Niko-Refused", "attest-required", true, true},
		{"the site's answer", 404, "", "", true, true},
		{"the password", 407, "", "", true, true},
		{"no helper", 503, "", "", true, true},
		{"a bad gateway", 502, "", "", true, true},
		{"refused", 502, "Niko-Ack", "refused", false, false},
		{"unreachable", 502, "Niko-Ack", "unreachable", false, false},
		{"denied", 502, "Niko-Ack", "denied", false, false},
		{"the destination silent", 504, "", "", false, false},
		{"the user's limit", 429, "", "", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			node, app, leaf := relayEntry(t)
			node.answer = relayAnswer(test.status, test.header, test.value)
			outbound := relayClient(t, node.port, leaf, app, "node")
			if err := attestEcho(t, outbound, "bank-inside"); (err == nil) != test.over {
				t.Fatalf("over %t: %v", err == nil, err)
			}
			asked := node.flows.Load()
			if asked == 0 {
				t.Fatal("the entry was not asked")
			}
			_ = attestEcho(t, outbound, "bank-inside")
			if down := node.flows.Load() == asked; down != test.down {
				t.Fatalf("the next flow: down %t", down)
			}
			if test.status == 503 {
				// the relay's helper restarts: asked again some seconds later
				time.Sleep(5500 * time.Millisecond)
				_ = attestEcho(t, outbound, "bank-inside")
				if node.flows.Load() == asked {
					t.Fatal("not asked again soon")
				}
			}
		})
	}
}

// An entry that cannot be used at all: another certificate, a key it does not know, nothing listening. Without a
// fallback the flow is refused.
func TestNekoRelayNotReady(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(closed.Addr().(*net.TCPAddr).Port)
	closed.Close()
	for _, name := range []string{"another certificate", "an unknown key", "nothing there"} {
		for _, fallback := range []string{"node", ""} {
			t.Run(name+", fallback "+fallback, func(t *testing.T) {
				node, app, leaf := relayEntry(t)
				port := node.port
				switch name {
				case "another certificate":
					leaf = exactLeaf(t, nekoMakePKI(t))
				case "an unknown key":
					node.unknown = true
				case "nothing there":
					port = closedPort
				}
				outbound := relayClient(t, port, leaf, app, fallback)
				if err := attestEcho(t, outbound, "bank-inside"); (err == nil) != (fallback != "") {
					t.Fatalf("over %t: %v", err == nil, err)
				}
				if node.flows.Load() != 0 {
					t.Fatal("a flow was sent to an entry that is not ready")
				}
				if err := attestEcho(t, outbound, "bank-inside"); (err == nil) != (fallback != "") {
					t.Fatalf("the next: over %t: %v", err == nil, err)
				}
			})
		}
	}
}

// An entry that takes the connection and says nothing, before the proof and after it; a new network asks it again.
func TestNekoRelaySilent(t *testing.T) {
	t.Run("before the proof", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		_, app, leaf := relayEntry(t)
		outbound := relayClient(t, uint16(listener.Addr().(*net.TCPAddr).Port), leaf, app, "node")
		for i, limit := range []time.Duration{9 * time.Second, time.Second} {
			started := time.Now()
			if err = attestEcho(t, outbound, "bank-inside"); err != nil || time.Since(started) > limit {
				t.Fatalf("flow %d after %s: %v", i, time.Since(started), err)
			}
		}
	})
	t.Run("after it", func(t *testing.T) {
		defer naive.NekoSetAwaitLimit(time.Second)()
		node, app, leaf := relayEntry(t)
		var silent atomic.Bool
		silent.Store(true)
		node.answer = func(w http.ResponseWriter, r *http.Request) {
			if silent.Load() {
				<-r.Context().Done()
				return
			}
			relayAnswer(504, "", "")(w, r)
		}
		outbound := relayClient(t, node.port, leaf, app, "node")
		if err := attestEcho(t, outbound, "bank-inside"); err != nil {
			t.Fatal(err)
		}
		asked := node.flows.Load()
		if err := attestEcho(t, outbound, "bank-inside"); err != nil || asked != 1 || node.flows.Load() != asked {
			t.Fatalf("a silent entry asked again: %d, %d, %v", asked, node.flows.Load(), err)
		}
		silent.Store(false)
		outbound.(adapter.InterfaceUpdateListener).InterfaceUpdated(context.Background())
		if err := attestEcho(t, outbound, "bank-inside"); err == nil || node.flows.Load() == asked {
			t.Fatalf("the entry was not asked on a new network: %v", err)
		}
	})
}

// A dial its caller gave up is no failure of the entry, and does not go over
func TestNekoRelayGivenUp(t *testing.T) {
	node, app, leaf := relayEntry(t)
	node.answer = func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	outbound := relayClient(t, node.port, leaf, app, "node")
	echo := nekoStartEcho(t)
	for want := int32(1); want <= 2; want++ {
		ctx, cancel := context.WithTimeout(adapter.WithContext(context.Background(), &adapter.InboundContext{Destination: echo, NikoAppSet: "bank-inside"}), time.Second)
		conn, err := outbound.DialContext(ctx, "tcp", echo)
		cancel()
		if err == nil {
			conn.Close()
			t.Fatal("went over after its caller gave up")
		}
		if node.flows.Load() != want {
			t.Fatalf("the entry was asked %d times, not %d", node.flows.Load(), want)
		}
	}
	if _, err := outbound.ListenPacket(context.Background(), M.ParseSocksaddrHostPort("127.0.0.1", 53)); err == nil {
		t.Fatal("UDP taken")
	}
}

// The entry holds another set of certificates than the profile, though it shows one of the profile's: the app hears
// that its subscription is old. A node, whose binding is a pin, says nothing to it.
func TestNekoRelayOldCertificates(t *testing.T) {
	node, app, leaf := relayEntry(t)
	node.binding = make([]byte, sha256.Size)
	outbound := relayClient(t, node.port, leaf, app, "")
	if err := attestEcho(t, outbound, "bank-inside"); err == nil {
		t.Fatal("taken with another set of certificates")
	}
	if heard := app.heard(); len(heard) == 0 || heard[0] != "attest" {
		t.Fatal("the app heard ", heard)
	}

	pki, other := nekoMakePKI(t), newAttestApp(t)
	pinned := &attestNode{key: &other.key.PublicKey, keyID: other.keyID, binding: make([]byte, sha256.Size)}
	startAttestNode(t, pki, pinned)
	if err := attestEcho(t, attestClient(t, pki, pinned.port, other), ""); err != nil {
		t.Fatal(err)
	}
	if pinned.proofs.Load() == 0 || len(other.heard()) > 0 {
		t.Fatal("proofs ", pinned.proofs.Load(), ", the app heard ", other.heard())
	}
}

// relayHeld opens a flow through the relay and keeps it
func relayHeld(t *testing.T, outbound adapter.Outbound) net.Conn {
	t.Helper()
	echo := nekoStartEcho(t)
	conn, err := outbound.DialContext(adapter.WithContext(context.Background(), &adapter.InboundContext{Destination: echo, NikoAppSet: "bank-inside"}), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func relayEchoes(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
}

// The entry's connection dies without a word (a NAT that forgot it): the flow goes to the entry on a new one, within a
// few seconds, and the next at once. Nothing goes over to the node.
func TestNekoRelayDeadConnection(t *testing.T) {
	node, app, leaf := relayEntry(t)
	var dead atomic.Bool
	port := relayLink(t, node, func(to, from net.Conn, number int, down bool) {
		defer to.Close()
		buffer := make([]byte, 32<<10)
		for {
			n, err := from.Read(buffer)
			if n > 0 && !(number == 1 && dead.Load()) {
				_, _ = to.Write(buffer[:n])
			}
			if err != nil {
				return
			}
		}
	})
	outbound := relayClient(t, port, leaf, app, "")
	relayEchoes(t, relayHeld(t, outbound))
	dead.Store(true)
	for i, limit := range []time.Duration{9 * time.Second, time.Second} {
		started := time.Now()
		if err := attestEcho(t, outbound, "bank-inside"); err != nil || time.Since(started) > limit {
			t.Fatalf("flow %d after %s: %v", i, time.Since(started), err)
		}
	}
}

// A key the relay has not learnt from its node yet: the flow is refused, and the entry is asked again some seconds later.
func TestNekoRelayLearnsKey(t *testing.T) {
	node, app, leaf := relayEntry(t)
	node.learning.Store(true)
	outbound := relayClient(t, node.port, leaf, app, "")
	if err := attestEcho(t, outbound, "bank-inside"); err == nil || !adapter.IsEntryPassing(err) {
		t.Fatalf("an unknown key: %v", err)
	}
	node.learning.Store(false)
	started := time.Now()
	for attestEcho(t, outbound, "bank-inside") != nil {
		if time.Since(started) > 8*time.Second {
			t.Fatal("the entry is not asked again soon")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if time.Since(started) < 3*time.Second {
		t.Fatal("asked again at once: ", time.Since(started))
	}
}

// Flows one after another share the entry's connection and its proof; without one for entryLinger it ends, and the next
// flow opens another.
func TestNekoRelayLinger(t *testing.T) {
	defer naive.NekoSetEntryLinger(2 * time.Second)()
	node, app, leaf := relayEntry(t)
	var opened, open atomic.Int32
	port := relayLink(t, node, func(to, from net.Conn, number int, down bool) {
		if !down {
			opened.Add(1)
			open.Add(1)
			defer open.Add(-1)
		}
		defer to.Close()
		_, _ = io.Copy(to, from)
	})
	outbound := relayClient(t, port, leaf, app, "")
	for range 3 {
		if err := attestEcho(t, outbound, "bank-inside"); err != nil {
			t.Fatal(err)
		}
		// under the linger, and together over it: each flow starts it anew
		time.Sleep(900 * time.Millisecond)
	}
	proofs := node.proofs.Load()
	if open.Load() == 0 || proofs != 1 {
		t.Fatalf("%d connections open, %d proofs", open.Load(), proofs)
	}
	before := opened.Load()
	for deadline := time.Now().Add(5 * time.Second); open.Load() != 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the entry's connection is kept without a flow")
		}
	}
	if err := attestEcho(t, outbound, "bank-inside"); err != nil {
		t.Fatal(err)
	}
	if opened.Load() == before || node.proofs.Load() != proofs+1 {
		t.Fatalf("after the linger: %d connections, %d proofs", opened.Load(), node.proofs.Load())
	}
}

// A destination that is slow to answer is waited for: the connection is alive, and stays.
func TestNekoRelaySlowDestination(t *testing.T) {
	node, app, leaf := relayEntry(t)
	node.answer = func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(7 * time.Second)
		relayAnswer(504, "", "")(w, r)
	}
	outbound := relayClient(t, node.port, leaf, app, "")
	// the first flow proves the phone and its answer comes late; the second waits on a connection long proven
	for range 2 {
		started := time.Now()
		err := attestEcho(t, outbound, "bank-inside")
		if err == nil || !adapter.IsEntryAnswer(err) || time.Since(started) < 6*time.Second {
			t.Fatalf("after %s: %v", time.Since(started), err)
		}
	}
	if node.flows.Load() != 2 {
		t.Fatal("flows asked of the entry: ", node.flows.Load())
	}
}

// A new network cuts a flow that waits for the entry: it goes to the entry again, not over to the node.
func TestNekoRelayNetworkChange(t *testing.T) {
	node, app, leaf := relayEntry(t)
	var held atomic.Bool
	held.Store(true)
	node.answer = func(w http.ResponseWriter, r *http.Request) {
		if held.Load() {
			<-r.Context().Done()
			return
		}
		relayAnswer(504, "", "")(w, r)
	}
	instance, outbound := relayBox(t, node.port, leaf, app, "node")
	done := make(chan error, 1)
	go func() { done <- attestEcho(t, outbound, "bank-inside") }()
	for node.flows.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	held.Store(false)
	for _, each := range instance.Outbound().Outbounds() {
		if listener, listens := each.(adapter.InterfaceUpdateListener); listens {
			listener.InterfaceUpdated(context.Background())
		}
	}
	if err := <-done; err == nil || !adapter.IsEntryAnswer(err) || node.flows.Load() != 2 {
		t.Fatalf("the entry was asked %d times: %v", node.flows.Load(), err)
	}
}

// A phone that signs later than a flow waits: the flows after its proof go to the entry.
func TestNekoRelayLateProof(t *testing.T) {
	node, app, leaf := relayEntry(t)
	app.delay = 7 * time.Second
	outbound := relayClient(t, node.port, leaf, app, "node")
	started := time.Now()
	if err := attestEcho(t, outbound, "bank-inside"); err != nil || time.Since(started) > 7*time.Second || node.flows.Load() != 0 {
		t.Fatalf("the first after %s, %d flows at the entry: %v", time.Since(started), node.flows.Load(), err)
	}
	for node.proofs.Load() == 0 && time.Since(started) < 12*time.Second {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if err := attestEcho(t, outbound, "bank-inside"); err != nil || node.flows.Load() != 1 {
		t.Fatalf("after the proof, %d flows at the entry: %v", node.flows.Load(), err)
	}
}

// The entry closes a connection whose last proof is 9 minutes old: an open flow keeps the proof going, and with no
// flow there is none.
func TestNekoRelayHeldFlow(t *testing.T) {
	// put back after the box is closed
	t.Cleanup(naive.NekoSetAttestTimes(3*time.Second, time.Second))
	node, app, leaf := relayEntry(t)
	outbound := relayClient(t, node.port, leaf, app, "")
	held := relayHeld(t, outbound)
	time.Sleep(5 * time.Second)
	relayEchoes(t, held)
	if proofs := node.proofs.Load(); proofs < 4 {
		t.Fatal("proofs under an open flow: ", proofs)
	}
	held.Close()
	time.Sleep(500 * time.Millisecond)
	before := node.proofs.Load()
	time.Sleep(3 * time.Second)
	if node.proofs.Load() != before {
		t.Fatal("proofs with no flow open")
	}
}

// renew: the phone registered a new key, which the relay has not learned yet
func (a *attestApp) renew(t *testing.T) {
	t.Helper()
	fresh := newAttestApp(t)
	a.previous, a.previousID = a.key, a.keyID
	a.key, a.keyID = fresh.key, fresh.keyID
}

// A relay that does not know the phone's new key yet is asked once more with the one before it.
func TestNekoRelayPreviousKey(t *testing.T) {
	node, app, leaf := relayEntry(t)
	app.renew(t)
	if err := attestEcho(t, relayClient(t, node.port, leaf, app, ""), "bank-inside"); err != nil {
		t.Fatal(err)
	}
	if node.proofs.Load() != 2 || app.register != 1 {
		t.Fatal("proofs ", node.proofs.Load(), ", registrations asked ", app.register)
	}

	node, app, leaf = relayEntry(t)
	node.unknown = true
	if err := attestEcho(t, relayClient(t, node.port, leaf, app, ""), "bank-inside"); err == nil {
		t.Fatal("an unknown key taken")
	}
	if node.proofs.Load() != 1 {
		t.Fatal("the same key was sent again: ", node.proofs.Load())
	}
}

// relayLink listens before the entry and hands each connection's bytes on through pipe, which hears its number
func relayLink(t *testing.T, node *attestNode, pipe func(to, from net.Conn, number int, down bool)) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for number := 1; ; number++ {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			server, dialErr := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(node.port))))
			if dialErr != nil {
				conn.Close()
				return
			}
			go pipe(server, conn, number, false)
			go pipe(conn, server, number, true)
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

// A download fills a slow link, and the answer to a new flow waits behind it: the connection lives, and the download
// goes on.
func TestNekoRelaySlowLink(t *testing.T) {
	node, app, leaf := relayEntry(t)
	var slow atomic.Bool
	port := relayLink(t, node, func(to, from net.Conn, number int, down bool) {
		defer to.Close()
		buffer := make([]byte, 2400)
		for {
			n, err := from.Read(buffer)
			if n > 0 {
				if down && slow.Load() {
					time.Sleep(100 * time.Millisecond)
				}
				_, _ = to.Write(buffer[:n])
			}
			if err != nil {
				return
			}
		}
	})
	const size = 200 << 10
	source, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	go func() {
		conn, acceptErr := source.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write(make([]byte, size))
		_, _ = io.Copy(io.Discard, conn)
	}()
	outbound := relayClient(t, port, leaf, app, "")
	destination := M.SocksaddrFromNet(source.Addr())
	download, err := outbound.DialContext(adapter.WithContext(context.Background(), &adapter.InboundContext{Destination: destination, NikoAppSet: "bank-inside"}), "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	defer download.Close()
	slow.Store(true)
	second := make(chan error, 1)
	go func() {
		time.Sleep(200 * time.Millisecond)
		second <- attestEcho(t, outbound, "bank-inside")
	}()
	if n, readErr := io.ReadFull(download, make([]byte, size)); readErr != nil {
		t.Fatalf("the download was cut at %d of %d: %v", n, size, readErr)
	}
	slow.Store(false)
	if err = <-second; err != nil {
		t.Fatal(err)
	}
}

// A signature that hangs says nothing of the entry: a flow waits for its destination's answer, the others go on.
func TestNekoRelayHungSignature(t *testing.T) {
	t.Cleanup(naive.NekoSetAttestTimes(time.Minute, 500*time.Millisecond))
	node, app, leaf := relayEntry(t)
	var slow atomic.Bool
	node.answer = func(w http.ResponseWriter, r *http.Request) {
		if slow.Load() {
			time.Sleep(4 * time.Second)
			relayAnswer(504, "", "")(w, r)
			return
		}
		node.relay(w, r)
	}
	outbound := relayClient(t, node.port, leaf, app, "node")
	held := relayHeld(t, outbound)
	app.hang.Store(true)
	defer app.hang.Store(false)
	// the repeated proof is let go, the app's signature still out
	time.Sleep(16500 * time.Millisecond)
	slow.Store(true)
	if err := attestEcho(t, outbound, "bank-inside"); err == nil || !adapter.IsEntryAnswer(err) {
		t.Fatal("not the destination's answer: ", err)
	}
	relayEchoes(t, held)
}

// A connection that dies between the proof and the flow's answer is a dead one too.
func TestNekoRelayDiesAfterProof(t *testing.T) {
	node, app, leaf := relayEntry(t)
	port := relayLink(t, node, func(to, from net.Conn, number int, down bool) {
		defer to.Close()
		buffer := make([]byte, 32<<10)
		for {
			n, err := from.Read(buffer)
			if n > 0 && !(number == 1 && down && node.flows.Load() > 0) {
				_, _ = to.Write(buffer[:n])
			}
			if err != nil {
				return
			}
		}
	})
	started := time.Now()
	if err := attestEcho(t, relayClient(t, port, leaf, app, ""), "bank-inside"); err != nil || time.Since(started) > 9*time.Second {
		t.Fatalf("after %s: %v", time.Since(started), err)
	}
}

// An upload fills a slow link, and a new flow's request waits behind it in the socket's queue: nothing comes from the
// entry, but the queue moves, so the connection lives and the upload goes on. A queue that stands still is a dead
// connection as before.
func TestNekoRelaySlowUpload(t *testing.T) {
	for _, dies := range []bool{false, true} {
		t.Run("dies "+strconv.FormatBool(dies), func(t *testing.T) {
			node, app, leaf := relayEntry(t)
			var slow, dead atomic.Bool
			var links atomic.Int32
			over := make(chan struct{})
			t.Cleanup(func() { close(over) })
			port := relayLink(t, node, func(to, from net.Conn, number int, down bool) {
				defer to.Close()
				if !down {
					links.Add(1)
					_ = from.(*net.TCPConn).SetReadBuffer(8 << 10)
				}
				buffer := make([]byte, 2400)
				for {
					if number == 1 && dead.Load() {
						<-over
						return
					}
					n, err := from.Read(buffer)
					if n > 0 {
						if !down && number == 1 && slow.Load() {
							time.Sleep(100 * time.Millisecond)
						}
						_, _ = to.Write(buffer[:n])
					}
					if err != nil {
						return
					}
				}
			})
			const size = 300 << 10
			sink, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			got := make(chan int64, 1)
			go func() {
				conn, acceptErr := sink.Accept()
				if acceptErr != nil {
					return
				}
				defer conn.Close()
				n, _ := io.CopyN(io.Discard, conn, size)
				got <- n
			}()
			outbound := relayClient(t, port, leaf, app, "")
			destination := M.SocksaddrFromNet(sink.Addr())
			upload, err := outbound.DialContext(adapter.WithContext(context.Background(), &adapter.InboundContext{Destination: destination, NikoAppSet: "bank-inside"}), "tcp", destination)
			if err != nil {
				t.Fatal(err)
			}
			defer upload.Close()
			slow.Store(true)
			go func() {
				_, _ = upload.Write(make([]byte, size))
			}()
			time.Sleep(300 * time.Millisecond)
			dead.Store(dies)
			started := time.Now()
			second := make(chan error, 1)
			go func() { second <- attestEcho(t, outbound, "bank-inside") }()
			if dies {
				if err = <-second; err != nil || time.Since(started) > 9*time.Second || links.Load() != 2 {
					t.Fatalf("after %s, %d connections: %v", time.Since(started), links.Load(), err)
				}
				return
			}
			select {
			case n := <-got:
				if n != size || links.Load() != 1 {
					t.Fatalf("the upload was cut at %d of %d, %d connections", n, size, links.Load())
				}
			case <-time.After(40 * time.Second):
				t.Fatal("the upload did not arrive")
			}
			slow.Store(false)
			<-second
		})
	}
}

// A connection whose last stream was a proof's ends after entryLinger too.
func TestNekoRelayLingerAfterProof(t *testing.T) {
	for _, name := range []string{"a proof without a flow", "a proof that outlives the flow"} {
		t.Run(name, func(t *testing.T) {
			// after the box is closed: its timer may read it to the end
			t.Cleanup(naive.NekoSetEntryLinger(time.Second))
			node, app, leaf := relayEntry(t)
			var silent atomic.Bool
			if name != "a proof without a flow" {
				app.delay = time.Second
				node.answer = func(w http.ResponseWriter, r *http.Request) {
					if !silent.Load() {
						node.relay(w, r)
						return
					}
					time.Sleep(3500 * time.Millisecond)
					relayAnswer(504, "", "")(w, r)
				}
			}
			var open atomic.Int32
			port := relayLink(t, node, func(to, from net.Conn, number int, down bool) {
				if !down {
					open.Add(1)
					defer open.Add(-1)
				}
				defer to.Close()
				_, _ = io.Copy(to, from)
			})
			outbound := relayClient(t, port, leaf, app, "")
			if name == "a proof without a flow" {
				node.learning.Store(true)
				_ = attestEcho(t, outbound, "bank-inside")
			} else {
				if err := attestEcho(t, outbound, "bank-inside"); err != nil {
					t.Fatal(err)
				}
				silent.Store(true)
				_ = attestEcho(t, outbound, "bank-inside")
			}
			for started := time.Now(); open.Load() != 0; time.Sleep(50 * time.Millisecond) {
				if time.Since(started) > 5*time.Second {
					t.Fatal("the connection stays: ", open.Load())
				}
			}
		})
	}
}
