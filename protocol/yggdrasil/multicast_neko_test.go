//go:build with_yggdrasil

package yggdrasil

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/multicast"
)

// The entries as yggdrasil-go's module takes them: an interface named, a password it can hold.
func TestNekoYggdrasilMulticastSetup(t *testing.T) {
	setup, _, err := multicastSetup([]option.YggdrasilMulticastOptions{{Interface: "^wlan[0-9]+$", Beacon: true, Listen: true, Password: "p"}})
	if err != nil || len(setup) != 1 {
		t.Fatal(setup, err)
	}
	entry := setup[0].(multicast.MulticastInterface)
	if !entry.Regex.MatchString("wlan0") || entry.Regex.MatchString("tun0") || !entry.Beacon || !entry.Listen || entry.Password != "p" {
		t.Fatalf("%+v", entry)
	}
	for _, bad := range []option.YggdrasilMulticastOptions{
		{},
		{Interface: "("},
		{Interface: "eth0", Password: strings.Repeat("x", 65)},
	} {
		if _, _, err := multicastSetup([]option.YggdrasilMulticastOptions{bad}); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
}

// An interface with an IPv6 link-local address that takes multicast: where the beacons go. None: the live test
// cannot run here (a container without IPv6); CI's runners have one.
func multicastInterface() string {
	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&net.FlagLoopback != 0 ||
			iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			if prefix, ok := address.(*net.IPNet); ok && prefix.IP.To4() == nil && prefix.IP.IsLinkLocalUnicast() {
				return iface.Name
			}
		}
	}
	return ""
}

// Two nodes that know the password find each other on the local network and link, through the dialer the
// peers' links take; a node with another password is heard but never linked.
func TestNekoYggdrasilMulticastPeers(t *testing.T) {
	iface := multicastInterface()
	if iface == "" {
		t.Skip("no interface with an IPv6 link-local address and multicast")
	}
	dialed := make(chan string, 16)
	newNode := func(seed, password string) *core.Core {
		privateKey, err := parsePrivateKey(strings.Repeat(seed, 32))
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := selfSignedCertificate(privateKey)
		if err != nil {
			t.Fatal(err)
		}
		logger := &coreLogger{log.NewNOPFactory().Logger()}
		node, err := core.New(certificate, logger, core.LinkDialer{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				select {
				case dialed <- address:
				default:
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(node.Stop)
		setup, _, err := multicastSetup([]option.YggdrasilMulticastOptions{{
			Interface: "^" + iface + "$", Beacon: true, Listen: true, Password: password,
		}})
		if err != nil {
			t.Fatal(err)
		}
		mc, err := multicast.New(node, logger, setup...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mc.Stop() })
		return node
	}
	a := newNode("a1", "the user's")
	b := newNode("b2", "the user's")
	stranger := newNode("c3", "someone else's")
	linked := func(node, to *core.Core) bool {
		for _, info := range node.GetPeers() {
			if info.Up && string(info.Key) == string(to.PublicKey()) {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(30 * time.Second)
	for !(linked(a, b) && linked(b, a)) {
		if time.Now().After(deadline) {
			t.Fatalf("no link between the user's nodes on %s: %+v", iface, a.GetPeers())
		}
		time.Sleep(200 * time.Millisecond)
	}
	select {
	case address := <-dialed:
		if !strings.Contains(address, "%") {
			t.Errorf("a link-local peer dialled without its interface: %s", address)
		}
	default:
		t.Error("the link did not go through the peers' dialer")
	}
	// the stranger's beacon is heard, its password is not the user's: it never links with them
	time.Sleep(3 * time.Second)
	if linked(a, stranger) || linked(stranger, a) || linked(b, stranger) {
		t.Fatalf("a node with another password linked: %+v", stranger.GetPeers())
	}
}

func TestNekoYggdrasilLocalLink(t *testing.T) {
	for _, host := range []string{"[fe80::1%eth0]:9001", "[fe80::1%Беспроводная сеть]:9001", "[fe80::1%Ethernet (2)]:9001", "[fe80::1%a#b[1]]:9001"} {
		written := (&url.URL{Scheme: "tls", Host: host}).String()
		link, address := localLink(written)
		if link == nil || link.String() != written || link.Host != host || !address.IsLinkLocalUnicast() ||
			!strings.Contains(host, "%"+address.Zone()+"]") {
			t.Errorf("%s: %v %v", written, link, address)
		}
	}
	for _, other := range []string{"tls://ygg.example.com:443", "socks://127.0.0.1:1080/example.com:443", ""} {
		if link, address := localLink(other); address.IsLinkLocalUnicast() {
			t.Errorf("%s: %v %v", other, link, address)
		}
	}
}

// SetMulticast on a node that runs: found with the user's password, another one takes over at once, and off closes the
// listener the beacons named, which yggdrasil-go's own Stop leaves open.
func TestNekoYggdrasilMulticastSwitch(t *testing.T) {
	iface := multicastInterface()
	if iface == "" {
		t.Skip("no interface with an IPv6 link-local address and multicast")
	}
	entries := func(password string) []option.YggdrasilMulticastOptions {
		return []option.YggdrasilMulticastOptions{{Interface: "^" + regexp.QuoteMeta(iface) + "$", Beacon: true, Listen: true, Password: password}}
	}
	newNode := func(seed string) (*Endpoint, chan string) {
		dialed := make(chan string, 64)
		privateKey, err := parsePrivateKey(strings.Repeat(seed, 32))
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := selfSignedCertificate(privateKey)
		if err != nil {
			t.Fatal(err)
		}
		logger := log.NewNOPFactory().Logger()
		node, err := core.New(certificate, &coreLogger{logger}, core.LinkDialer{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				select {
				case dialed <- address:
				default:
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(node.Stop)
		return &Endpoint{core: node, logger: logger}, dialed
	}
	within := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); !done(); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	a, dialed := newNode("d4")
	b, _ := newNode("e5")
	if err := a.SetMulticast(entries("first")); err == nil {
		t.Fatal("taken before the start")
	}
	a.started.Store(true)
	b.started.Store(true)
	if err := a.SetMulticast([]option.YggdrasilMulticastOptions{{Interface: "("}}); err == nil {
		t.Fatal("a bad expression taken")
	}
	for _, node := range []*Endpoint{a, b} {
		if err := node.SetMulticast(entries("first")); err != nil {
			t.Fatal(err)
		}
	}
	running := a.multicast
	if err := a.SetMulticast(entries("first")); err != nil || a.multicast != running {
		t.Fatal("the same entries started it anew: ", err)
	}
	var address string
	select {
	case address = <-dialed:
	case <-time.After(30 * time.Second):
		t.Fatal("the other node was not found")
	}
	answers := func() bool {
		conn, err := net.DialTimeout("tcp", address, time.Second)
		if err == nil {
			conn.Close()
		}
		return err == nil
	}
	if !answers() {
		t.Fatal("the listener of the beacon does not answer: ", address)
	}
	linked := func() bool {
		up := func(e *Endpoint) bool {
			return slices.ContainsFunc(e.core.GetPeers(), func(p core.PeerInfo) bool { return p.Up && len(p.Key) > 0 })
		}
		return up(a) && up(b)
	}
	within("no link", linked)
	for _, p := range b.core.GetPeers() {
		t.Logf("the link came in: %v", p.Inbound)
	}
	old := b.multicast
	if err := b.SetMulticast(nil); err != nil || b.multicast != nil {
		t.Fatal("not off: ", err)
	}
	// the link goes with it, on both sides
	for _, node := range []*Endpoint{b, a} {
		within("a link stays", func() bool { return len(node.core.GetPeers()) == 0 })
	}
	within("the listener is still open", func() bool { return !answers() })
	within("it still runs", func() bool { return !old.IsStarted() })
	// off and on with another password: only a node that has it too is called
	for len(dialed) > 0 {
		<-dialed
	}
	if err := b.SetMulticast(entries("second")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4 * time.Second)
	for len(dialed) > 0 {
		if again := <-dialed; again != address {
			t.Fatal("called with the old password: ", again)
		}
	}
	if err := a.SetMulticast(entries("second")); err != nil {
		t.Fatal(err)
	}
	within("not found with the new password", func() bool {
		for len(dialed) > 0 {
			if <-dialed != address {
				return true
			}
		}
		return false
	})
	if err := a.SetMulticast(nil); err != nil {
		t.Fatal(err)
	}
	_ = b.SetMulticast(nil)
}
