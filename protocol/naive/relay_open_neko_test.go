//go:build with_naive_outbound && with_purego && with_gvisor

package naive_test

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/naive"
)

// A relay's entry that takes a device without a proof (relay-entry-v1 §7.1, class 2): a computer, a phone that does not
// prove itself. What the entry says leads where it does for a proven phone, and the entry's silence is told from a
// destination's without a proof to ask with.

func openEntry(t *testing.T) (*attestNode, []byte) {
	t.Helper()
	node, _, leaf := relayEntry(t)
	node.strict, node.open = false, true
	return node, leaf
}

func TestNekoRelayOpenAnswers(t *testing.T) {
	for _, test := range []struct {
		name          string
		status        int
		header, value string
		over, down    bool
	}{
		{"policy", 403, "Niko-Refused", "policy", true, false},
		{"attest", 403, "Niko-Refused", "attest", true, true},
		{"the site's answer", 404, "", "", true, true},
		{"refused", 502, "Niko-Ack", "refused", false, false},
		{"the destination silent", 504, "", "", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			node, leaf := openEntry(t)
			node.answer = relayAnswer(test.status, test.header, test.value)
			outbound := relayClient(t, node.port, leaf, nil, "node")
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
		})
	}
	t.Run("taken", func(t *testing.T) {
		node, leaf := openEntry(t)
		if err := attestEcho(t, relayClient(t, node.port, leaf, nil, ""), "bank-inside"); err != nil || node.flows.Load() != 1 {
			t.Fatal(node.flows.Load(), err)
		}
		node.tags.Range(func(tag, _ any) bool {
			t.Fatal("a flow with a set's tag and no proof: ", tag)
			return false
		})
	})
}

// A connection that died without a word: the flow goes to the entry on a new one, not over to the node.
func TestNekoRelayOpenDeadConnection(t *testing.T) {
	node, leaf := openEntry(t)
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
	outbound := relayClient(t, port, leaf, nil, "")
	relayEchoes(t, relayHeld(t, outbound))
	dead.Store(true)
	for i, limit := range []time.Duration{9 * time.Second, time.Second} {
		started := time.Now()
		if err := attestEcho(t, outbound, "bank-inside"); err != nil || time.Since(started) > limit {
			t.Fatalf("flow %d after %s: %v", i, time.Since(started), err)
		}
	}
}

// An entry that takes the connection and never says a word goes over within seconds, and the next flow at once.
func TestNekoRelayOpenSilent(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, leaf := openEntry(t)
	outbound := relayClient(t, uint16(listener.Addr().(*net.TCPAddr).Port), leaf, nil, "node")
	for i, limit := range []time.Duration{9 * time.Second, time.Second} {
		started := time.Now()
		if err = attestEcho(t, outbound, "bank-inside"); err != nil || time.Since(started) > limit {
			t.Fatalf("flow %d after %s: %v", i, time.Since(started), err)
		}
	}
}

// A destination slow to answer is waited for: the entry has said it is there.
func TestNekoRelayOpenSlowDestination(t *testing.T) {
	node, leaf := openEntry(t)
	node.answer = func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(7 * time.Second)
		relayAnswer(504, "", "")(w, r)
	}
	outbound := relayClient(t, node.port, leaf, nil, "node")
	started := time.Now()
	err := attestEcho(t, outbound, "bank-inside")
	if err == nil || !adapter.IsEntryAnswer(err) || time.Since(started) < 6*time.Second || node.flows.Load() != 1 || node.asked.Load() == 0 {
		t.Fatalf("after %s, %d flows, asked %d: %v", time.Since(started), node.flows.Load(), node.asked.Load(), err)
	}
}

// UDP goes through the entry; where nothing passes over UDP it is refused while the entry takes TCP, which is asked as
// nothing has told that yet; with no entry it goes where the TCP does.
func TestNekoRelayOpenUDP(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(1500*time.Millisecond, time.Second)()
	destination := udpEchoServer(t)
	node, _, leaf := relayUDPEntry(t)
	node.strict, node.open = false, true
	if answer := relayUDP(t, relayClient(t, node.port, leaf, nil, "node"), destination); answer != "PING" || node.udpProofs.Load() != 0 {
		t.Fatalf("%s, %d proofs", answer, node.udpProofs.Load())
	}
	node, leaf = openEntry(t)
	if answer := relayUDP(t, relayClient(t, node.port, leaf, nil, "node"), destination); answer != "refused" || node.asked.Load() == 0 {
		t.Fatalf("TCP alone: %s, asked %d", answer, node.asked.Load())
	}
	if answer := relayUDP(t, relayClient(t, nekoFreePort(t, "tcp"), leaf, nil, "node"), destination); answer != "ping" {
		t.Fatal("no entry: ", answer)
	}
}

// An entry that refuses the device takes no TCP either, and one that says nothing is waited for once: the UDP goes where
// the TCP does.
func TestNekoRelayOpenUDPFollows(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(1500*time.Millisecond, time.Second)()
	destination := udpEchoServer(t)
	node, leaf := openEntry(t)
	node.stranger = true
	outbound := relayClient(t, node.port, leaf, nil, "node")
	for range 2 {
		if answer := relayUDP(t, outbound, destination); answer != "ping" {
			t.Fatal("refused by the entry: ", answer)
		}
	}
	if node.asked.Load() != 1 {
		t.Fatal("asked ", node.asked.Load(), " times")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	outbound = relayClient(t, uint16(listener.Addr().(*net.TCPAddr).Port), leaf, nil, "node")
	for i, limit := range []time.Duration{10 * time.Second, time.Second} {
		started := time.Now()
		if answer := relayUDP(t, outbound, destination); answer != "ping" || time.Since(started) > limit {
			t.Fatalf("socket %d after %s: %s", i, time.Since(started), answer)
		}
	}
}

// What the policy refused is remembered of the set and the destination together, and a refusal for a reason this core
// does not know leads nowhere.
func TestNekoRelayAdaptiveFlows(t *testing.T) {
	node, app, leaf := relayEntry(t)
	node.answer = func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Niko-App-Set") {
		case "bank-a":
			relayAnswer(403, "Niko-Refused", "policy")(w, r)
		case "bank-b":
			node.relay(w, r)
		default:
			relayAnswer(403, "Niko-Refused", "later")(w, r)
		}
	}
	_, outbound := adaptiveBox(t, node.port, leaf, app, "", "node")
	echo := nekoStartEcho(t)
	dial := func(set string) error {
		conn, err := outbound.DialContext(adapter.WithContext(context.Background(),
			&adapter.InboundContext{Destination: echo, NikoAppSet: set}), "tcp", echo)
		if err != nil {
			return err
		}
		defer conn.Close()
		relayEchoes(t, conn)
		return nil
	}
	for i, test := range []struct {
		set   string
		asked int32
	}{{"bank-a", 1}, {"bank-b", 2}, {"bank-a", 2}, {"bank-b", 3}} {
		if err := dial(test.set); err != nil || node.flows.Load() != test.asked {
			t.Fatalf("flow %d: asked %d times: %v", i, node.flows.Load(), err)
		}
	}
	if err := dial("bank-c"); err == nil {
		t.Fatal("over by the adaptive way for an unknown reason")
	}
}

// The administrator's adaptive mode: a destination the entry's policy refuses goes to the node, asked of the entry
// once; an entry that is away does not send it there.
func TestNekoRelayAdaptive(t *testing.T) {
	node, leaf := openEntry(t)
	node.answer = relayAnswer(403, "Niko-Refused", "policy")
	_, outbound := adaptiveBox(t, node.port, leaf, nil, "", "node")
	echo := nekoStartEcho(t)
	for range 2 {
		conn, err := outbound.DialContext(context.Background(), "tcp", echo)
		if err != nil {
			t.Fatal(err)
		}
		relayEchoes(t, conn)
		conn.Close()
	}
	if node.flows.Load() != 1 {
		t.Fatal("the entry was asked ", node.flows.Load(), " times")
	}
	node.answer = relayAnswer(403, "Niko-Refused", "attest")
	_, outbound = adaptiveBox(t, node.port, leaf, nil, "", "node")
	if err := attestEcho(t, outbound, ""); err == nil {
		t.Fatal("over by the adaptive way, though the entry refuses the device")
	}
	_, outbound = adaptiveBox(t, nekoFreePort(t, "tcp"), leaf, nil, "", "node")
	if err := attestEcho(t, outbound, ""); err == nil {
		t.Fatal("over by the adaptive way with no entry")
	}
}
