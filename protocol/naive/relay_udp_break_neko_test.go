//go:build with_naive_outbound && with_purego && with_gvisor

package naive_test

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/naive"
)

// The box closes while sockets are being opened: the engine must not go under them.
func TestNekoRelayUDPCloseWhileOpening(t *testing.T) {
	destination := udpEchoServer(t)
	for range 15 {
		node, app, leaf := relayUDPEntry(t)
		instance, outbound := relayBox(t, node.port, leaf, app, "")
		if _, err := relaySocket(t, outbound, destination); err != nil {
			t.Fatal(err)
		}
		var group sync.WaitGroup
		for range 8 {
			group.Go(func() {
				ctx, cancel := context.WithTimeout(adapter.WithContext(context.Background(), &adapter.InboundContext{Destination: destination, NikoAppSet: "bank-inside"}), 5*time.Second)
				defer cancel()
				if conn, err := outbound.ListenPacket(ctx, destination); err == nil {
					conn.Close()
				}
				if conn, err := outbound.DialContext(ctx, "tcp", destination); err == nil {
					conn.Close()
				}
			})
		}
		started := time.Now()
		instance.Close()
		if took := time.Since(started); took > 5*time.Second {
			t.Fatal("closed in ", took)
		}
		group.Wait()
	}
}

// brokenOnce: a TCP way to the entry whose first connection breaks in the middle of the handshake
func brokenOnce(t *testing.T, node *attestNode) uint16 {
	return relayLink(t, node, func(to, from net.Conn, number int, down bool) {
		if number == 1 {
			_, _ = io.ReadAtLeast(from, make([]byte, 4096), 100)
			to.Close()
			from.Close()
			return
		}
		_, _ = io.Copy(to, from)
	})
}

// A TCP connection that breaks once says nothing of the entry to the UDP either: it is asked once more, and neither
// goes to the node.
func TestNekoRelayUDPAsksTCPTwice(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(time.Second, time.Second)()
	node, app, leaf := relayEntry(t)
	outbound := relayClient(t, brokenOnce(t, node), leaf, app, "node")
	if answer := relayUDP(t, outbound, udpEchoServer(t)); answer != "refused" {
		t.Fatal(answer)
	}
	if err := attestEcho(t, outbound, "bank-inside"); err != nil || node.flows.Load() != 1 {
		t.Fatalf("TCP: %v, %d flows at the entry", err, node.flows.Load())
	}
}

// The network changes while the UDP asks whether the entry takes TCP: the last network's failure sends nothing to the
// node.
func TestNekoRelayUDPNetworkChangeAsking(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(500*time.Millisecond, time.Second)()
	node, app, leaf := relayEntry(t)
	var open atomic.Bool
	port := relayLink(t, node, func(to, from net.Conn, number int, down bool) {
		if !open.Load() {
			time.Sleep(10 * time.Second)
			return
		}
		_, _ = io.Copy(to, from)
	})
	instance, outbound := relayBox(t, port, leaf, app, "node")
	entry, _ := instance.Outbound().Outbound("entry")
	time.AfterFunc(2*time.Second, func() {
		open.Store(true)
		outbound.(adapter.InterfaceUpdateListener).InterfaceUpdated(context.Background())
		entry.(adapter.InterfaceUpdateListener).InterfaceUpdated(context.Background())
	})
	if answer := relayUDP(t, outbound, udpEchoServer(t)); answer != "refused" {
		t.Fatal(answer)
	}
}

// A proof that takes longer than a socket waits: the next socket goes over it as soon as it is there.
func TestNekoRelayUDPSlowProof(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(time.Second, time.Second)()
	node, app, leaf := relayUDPEntry(t)
	app.delay = 1500 * time.Millisecond
	outbound := relayClient(t, node.port, leaf, app, "")
	destination := udpEchoServer(t)
	if answer := relayUDP(t, outbound, destination); answer != "refused" {
		t.Fatal(answer)
	}
	time.Sleep(1500 * time.Millisecond)
	if answer := relayUDP(t, outbound, destination); answer != "PING" || node.udpProofs.Load() != 1 {
		t.Fatalf("%s, %d proofs", answer, node.udpProofs.Load())
	}
}

// TCP and UDP prove the phone at once to a relay that knows only the key before: each has that key's signature.
func TestNekoRelayUDPPreviousKey(t *testing.T) {
	destination := udpEchoServer(t)
	for range 4 {
		node, app, leaf := relayUDPEntry(t)
		app.renew(t)
		app.delay = 60 * time.Millisecond
		outbound := relayClient(t, node.port, leaf, app, "node")
		var group sync.WaitGroup
		group.Go(func() {
			if err := attestEcho(t, outbound, "bank-inside"); err != nil || node.flows.Load() == 0 {
				t.Errorf("TCP: %v, %d flows", err, node.flows.Load())
			}
		})
		group.Go(func() {
			if answer := relayUDP(t, outbound, destination); answer != "PING" {
				t.Error("UDP: ", answer)
			}
		})
		group.Wait()
	}
}

// The entry dies after it served TCP, and only UDP is asked for since: the UDP finds that out, and goes where the TCP
// would.
func TestNekoRelayUDPEntryDies(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(time.Second, time.Second)()
	node, app, leaf := relayEntry(t)
	var dead atomic.Bool
	var access sync.Mutex
	var conns []net.Conn
	port := relayLink(t, node, func(to, from net.Conn, number int, down bool) {
		if dead.Load() {
			to.Close()
			from.Close()
			return
		}
		access.Lock()
		conns = append(conns, to, from)
		access.Unlock()
		_, _ = io.Copy(to, from)
	})
	outbound := relayClient(t, port, leaf, app, "node")
	if err := attestEcho(t, outbound, "bank-inside"); err != nil {
		t.Fatal(err)
	}
	dead.Store(true)
	access.Lock()
	for _, conn := range conns {
		conn.Close()
	}
	access.Unlock()
	destination := udpEchoServer(t)
	if answer := relayUDP(t, outbound, destination); answer != "refused" {
		t.Fatal("at once: ", answer)
	}
	time.Sleep(31 * time.Second)
	if answer := relayUDP(t, outbound, destination); answer != "ping" {
		t.Fatal("later: ", answer)
	}
}

// The app does not come back from a signature: new sockets fail, the open one lives on.
func TestNekoRelayUDPHungSignature(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(2*time.Second, time.Second)()
	restore := naive.NekoSetAttestTimes(300*time.Millisecond, 4*time.Minute)
	node, app, leaf := relayUDPEntry(t)
	outbound := entryClient(t, node.port, leaf, app)
	restore()
	destination := udpEchoServer(t)
	held, err := relaySocket(t, outbound, destination)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	app.hang.Store(true)
	defer app.hang.Store(false)
	for started := time.Now(); time.Since(started) < 20*time.Second; {
		if answer, askErr := relayAsk(held, destination); askErr != nil || answer != "PING" {
			t.Fatalf("after %s the open socket: %q, %v", time.Since(started), answer, askErr)
		}
		if _, err = relaySocket(t, outbound, destination); err == nil {
			t.Fatal("a socket with no proof")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if node.udpConns.Load() != 1 {
		t.Fatal("connections: ", node.udpConns.Load())
	}
}

// A network that drops UDP without a word: refused after the wait, and the next one at once.
func TestNekoRelayUDPDropped(t *testing.T) {
	defer naive.NekoSetEntryUDPTimes(1500*time.Millisecond, time.Second)()
	node, app, leaf := relayEntry(t)
	silent, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", portText(node.port)))
	if err != nil {
		t.Skip(err)
	}
	defer silent.Close()
	outbound := relayClient(t, node.port, leaf, app, "node")
	destination := udpEchoServer(t)
	for i, limits := range [][2]time.Duration{{1400 * time.Millisecond, 5 * time.Second}, {0, 300 * time.Millisecond}} {
		started := time.Now()
		answer := relayUDP(t, outbound, destination)
		if took := time.Since(started); answer != "refused" || took < limits[0] || took > limits[1] {
			t.Fatalf("%d: %s after %s", i, answer, took)
		}
	}
	// a new network is asked anew
	outbound.(adapter.InterfaceUpdateListener).InterfaceUpdated(context.Background())
	started := time.Now()
	if answer := relayUDP(t, outbound, destination); answer != "refused" || time.Since(started) < 1400*time.Millisecond {
		t.Fatalf("a new network: %s after %s", answer, time.Since(started))
	}
}
