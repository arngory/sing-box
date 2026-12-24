//go:build with_naive_outbound && with_purego && with_gvisor

package naive_test

import (
	"context"
	"crypto/sha256"
	"net"
	"net/http"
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
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	t.Cleanup(cancel)
	ctx = service.ContextWith[adapter.NikoAttest](ctx, app)
	instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
		Log: &option.LogOptions{Level: "error"},
		Outbounds: []option.Outbound{
			{Type: C.TypeDirect, Tag: "node"},
			{Type: C.TypeNikoRelay, Tag: "relay", Options: &option.NikoRelayOutboundOptions{Outbound: "entry", Fallback: fallback}},
			{Type: C.TypeNaive, Tag: "entry", Options: &option.NaiveOutboundOptions{
				ServerOptions:               option.ServerOptions{Server: "127.0.0.1", ServerPort: port},
				Username:                    "niko",
				Password:                    "naive-test",
				AwaitDial:                   true,
				ExactCertificates:           badoption.Listable[[]byte]{certificate},
				Attest:                      &option.NaiveAttestOptions{NodeID: attestTestNode, ListsVersion: 7, UnattestedDeny: true},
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
	return outbound
}

func relayEntry(t *testing.T) (*attestNode, *attestApp, []byte) {
	t.Helper()
	pki, app := nekoMakePKI(t), newAttestApp(t)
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
