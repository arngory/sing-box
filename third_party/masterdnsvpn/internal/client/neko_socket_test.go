package client

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"masterdnsvpn-go/internal/logger"
)

// neko: the address the session's unconnected sockets are bound for: the first active resolver's but loopback,
// multicast and unspecified ones (no interface is bound for those); "" where none is left or where the resolvers lie
// on different interfaces' networks.
func TestNekoPickSessionResolver(t *testing.T) {
	links := map[string]string{"192.168.1.1": "wlan0", "192.168.1.2": "wlan0", "10.0.0.1": "eth0"}
	var snapshots, lookups int
	onLink := func() func(netip.Addr) string {
		snapshots++
		return func(addr netip.Addr) string {
			lookups++
			return links[addr.String()]
		}
	}
	conn := func(ip string) Connection {
		return Connection{Resolver: ip, ResolverPort: 53, ResolverLabel: formatResolverEndpoint(ip, 53)}
	}
	c := &Client{}
	for _, tc := range []struct {
		name        string
		connections []Connection
		want        string
	}{
		{"none", nil, ""},
		{"public", []Connection{conn("8.8.8.8"), conn("1.1.1.1")}, "8.8.8.8:53"},
		{"loopback first", []Connection{conn("127.0.0.53"), conn("8.8.8.8")}, "8.8.8.8:53"},
		{"loopback, multicast, unspecified only", []Connection{conn("127.0.0.53"), conn("::1"), conn("224.0.0.251"),
			conn("0.0.0.0")}, ""},
		{"one LAN", []Connection{conn("192.168.1.1"), conn("192.168.1.2")}, "192.168.1.1:53"},
		{"a LAN and beyond it", []Connection{conn("192.168.1.1"), conn("8.8.8.8")}, ""},
		{"two LANs", []Connection{conn("192.168.1.1"), conn("10.0.0.1")}, ""},
		{"IPv4-mapped loopback", []Connection{conn("::ffff:127.0.0.1"), conn("8.8.4.4")}, "8.8.4.4:53"},
	} {
		if got := c.pickSessionResolver(tc.connections, onLink); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	// the interfaces listed once, each address looked up once, however many domains it serves; none listed where no
	// resolver needs them
	snapshots, lookups = 0, 0
	var many []Connection
	for range 2 {
		for _, ip := range []string{"192.168.1.1", "192.168.1.2", "8.8.8.8", "127.0.0.53"} {
			many = append(many, conn(ip))
		}
	}
	if got := c.pickSessionResolver(many, onLink); got != "" || snapshots != 1 || lookups != 3 {
		t.Errorf("domains x resolvers: %q, the interfaces listed %d times, %d lookups", got, snapshots, lookups)
	}
	snapshots = 0
	c.pickSessionResolver([]Connection{conn("127.0.0.53")}, onLink)
	if snapshots != 0 {
		t.Errorf("the interfaces listed for a loopback resolver alone")
	}
}

// neko: a pass of rebindTunnelSockets lists the interfaces once for all its sockets, all of them bound for the same
// resolver, and warns once where the resolvers lie on different interfaces' networks.
func TestNekoRebindOnePass(t *testing.T) {
	var logged bytes.Buffer
	log := logger.NewWithWriter("test", "WARN", &logged)
	balancer := NewBalancer(0, log)
	var connections []*Connection
	for _, domain := range []string{"a.example", "b.example"} {
		for _, ip := range []string{"192.168.1.1", "10.0.0.1"} {
			connections = append(connections, &Connection{Domain: domain, Resolver: ip, ResolverPort: 53,
				ResolverLabel: formatResolverEndpoint(ip, 53), Key: makeConnectionKey(ip, 53, domain)})
		}
	}
	balancer.SetConnections(connections)
	for _, conn := range connections {
		balancer.SetConnectionValidity(conn.Key, true)
	}
	snapshots := 0
	saved := snapshotLinks
	defer func() { snapshotLinks = saved }()
	snapshotLinks = func() func(netip.Addr) string {
		snapshots++
		return func(addr netip.Addr) string { return map[string]string{"192.168.1.1": "wlan0"}[addr.String()] }
	}
	var remotes []string
	c := &Client{log: log, balancer: balancer, resolverConns: map[string]chan pooledUDPConn{}}
	c.SetSocketControl(func(network, address string, rc syscall.RawConn) error {
		remotes = append(remotes, address)
		return nil
	})
	for range 4 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		slot := new(atomic.Pointer[net.UDPConn])
		slot.Store(conn)
		c.tunnelSlots = append(c.tunnelSlots, slot)
	}
	c.rebindTunnelSockets()
	defer c.closeTunnelSockets()
	if snapshots != 1 || len(remotes) != 4 {
		t.Fatalf("the interfaces listed %d times, Control had %d sockets", snapshots, len(remotes))
	}
	for _, remote := range remotes {
		// different interfaces: the default one, the sockets with their own address
		if remote != "0.0.0.0:0" {
			t.Fatalf("Control had %q", remotes)
		}
	}
	if n := strings.Count(logged.String(), "different interfaces"); n != 1 {
		t.Fatalf("warned %d times:\n%s", n, logged.String())
	}
}

// neko: a change of network closes the resolvers' pooled sockets (bound to the old uplink), the session's sockets or not.
func TestNekoRebindClosesPooledSockets(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	pool := make(chan pooledUDPConn, 1)
	pool <- pooledUDPConn{conn: conn, pooledAt: time.Now()}
	c := &Client{resolverConns: map[string]chan pooledUDPConn{"192.0.2.53:53": pool}}
	c.rebindTunnelSockets()
	if len(pool) != 0 || len(c.resolverConns) != 0 {
		t.Fatalf("pooled %d, pools %d", len(pool), len(c.resolverConns))
	}
	if _, err = conn.WriteToUDP([]byte{0}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); err == nil {
		t.Fatal("the pooled socket is still open")
	}
}
