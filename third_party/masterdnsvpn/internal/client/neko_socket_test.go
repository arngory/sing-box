package client

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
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
		{"IPv6 loopback first", []Connection{conn("::1"), conn("2001:db8::53")}, "[2001:db8::53]:53"},
		{"IPv4-mapped loopback only", []Connection{conn("::ffff:127.0.0.1")}, ""},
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

// neko: the first loopback resolver of the connections, and whether the loopback ones are all of them: a local stub, a
// test relay, an IPv6 or IPv4-mapped loopback address; a resolver that is no address is no one's.
func TestNekoLoopbackResolver(t *testing.T) {
	conn := func(ip string) Connection {
		return Connection{Resolver: ip, ResolverPort: 53, ResolverLabel: formatResolverEndpoint(ip, 53)}
	}
	for _, tc := range []struct {
		name        string
		connections []Connection
		first       string
		only        bool
	}{
		{"none", nil, "", false},
		{"public", []Connection{conn("192.0.2.1"), conn("2001:db8::1")}, "", false},
		{"stub", []Connection{conn("127.0.0.53")}, "127.0.0.53:53", true},
		{"IPv6 loopback", []Connection{conn("::1")}, "[::1]:53", true},
		{"IPv4-mapped loopback", []Connection{conn("::ffff:127.0.0.1")}, "[::ffff:127.0.0.1]:53", true},
		{"two domains", []Connection{conn("127.0.0.1"), conn("127.0.0.1"), conn("::1")}, "127.0.0.1:53", true},
		{"mixed", []Connection{conn("192.0.2.1"), conn("127.0.0.53")}, "127.0.0.53:53", false},
		{"mixed, IPv6", []Connection{conn("::1"), conn("2001:db8::1")}, "[::1]:53", false},
		{"a name is no address", []Connection{{Resolver: "resolver.example", ResolverLabel: "resolver.example:53"},
			conn("127.0.0.1")}, "127.0.0.1:53", true},
		{"no label", []Connection{{Resolver: "127.0.0.1"}}, "", false},
	} {
		if first, only := loopbackResolver(tc.connections); first != tc.first || only != tc.only {
			t.Errorf("%s: %q, %v; want %q, %v", tc.name, first, only, tc.first, tc.only)
		}
	}
}

// neko: a balancer of the resolvers, the ones of active valid.
func nekoBalancer(resolvers map[string]int, active ...string) *Balancer {
	balancer := NewBalancer(0, nil)
	var connections []*Connection
	for ip, port := range resolvers {
		connections = append(connections, &Connection{Domain: "a.example", Resolver: ip, ResolverPort: port,
			ResolverLabel: formatResolverEndpoint(ip, port), Key: makeConnectionKey(ip, port, "a.example")})
	}
	balancer.SetConnections(connections)
	for _, conn := range connections {
		for _, ip := range active {
			if conn.Resolver == ip {
				balancer.SetConnectionValidity(conn.Key, true)
			}
		}
	}
	return balancer
}

// neko: what the session's sockets are opened for: the loopback resolvers alone are the remote of all of them (no
// interface bound), whichever of them is active; next to others the sockets are for the active others, the default
// interface where none is, and the loopback ones have a socket of their own; none of them, none of it. The
// configured resolvers decide, not the active: one that is inactive now may be active in the session's time.
func TestNekoSessionResolvers(t *testing.T) {
	saved := snapshotLinks
	defer func() { snapshotLinks = saved }()
	snapshotLinks = func() func(netip.Addr) string { return func(netip.Addr) string { return "" } }
	for _, tc := range []struct {
		name         string
		resolvers    map[string]int
		active       []string
		remote, loop string
	}{
		{"loopback only", map[string]int{"127.0.0.53": 53}, []string{"127.0.0.53"}, "127.0.0.53:53", ""},
		{"loopback only, none active", map[string]int{"127.0.0.53": 53}, nil, "127.0.0.53:53", ""},
		{"IPv6 loopback only", map[string]int{"::1": 5353}, []string{"::1"}, "[::1]:5353", ""},
		{"IPv4-mapped loopback only", map[string]int{"::ffff:127.0.0.1": 5353}, []string{"::ffff:127.0.0.1"},
			"[::ffff:127.0.0.1]:5353", ""},
		{"public only", map[string]int{"192.0.2.53": 53}, []string{"192.0.2.53"}, "192.0.2.53:53", ""},
		{"mixed", map[string]int{"127.0.0.53": 53, "192.0.2.53": 53}, []string{"127.0.0.53", "192.0.2.53"},
			"192.0.2.53:53", "127.0.0.53:53"},
		{"mixed, only the loopback one active", map[string]int{"127.0.0.53": 53, "192.0.2.53": 53}, []string{"127.0.0.53"},
			"", "127.0.0.53:53"},
		{"mixed, only the other active", map[string]int{"127.0.0.53": 53, "192.0.2.53": 53}, []string{"192.0.2.53"},
			"192.0.2.53:53", "127.0.0.53:53"},
	} {
		c := &Client{balancer: nekoBalancer(tc.resolvers, tc.active...)}
		if remote, loop := c.sessionResolvers(); remote != tc.remote || loop != tc.loop {
			t.Errorf("%s: %q, %q; want %q, %q", tc.name, remote, loop, tc.remote, tc.loop)
		}
	}
	if remote, loop := (&Client{}).sessionResolvers(); remote != "" || loop != "" {
		t.Errorf("no balancer: %q, %q", remote, loop)
	}
}

// neko: the bug as it bit: with the resolvers loopback, the session's sockets were opened for "" and the embedding
// program bound them to the uplink (here as the test's nekoBindToUplink does where the kernel lets it), which cannot
// send to 127.0.0.1: nothing left after the session's init. Now a loopback resolver alone has all the sockets with a
// loopback remote, no interface bound, and a datagram for it reaches it; next to others the workers' sockets are
// bound for the others and the loopback one has a socket of its own, the writers send its datagrams from.
func TestNekoLoopbackSessionSockets(t *testing.T) {
	saved := snapshotLinks
	defer func() { snapshotLinks = saved }()
	snapshotLinks = func() func(netip.Addr) string { return func(netip.Addr) string { return "" } }

	type controlled struct{ network, remote, bound string }
	for _, tc := range []struct {
		name     string
		network  string // the resolver's socket
		listenIP string
		resolver string // the configured address of it
		others   bool
	}{
		{"loopback only", "udp4", "127.0.0.1", "127.0.0.1", false},
		{"IPv6 loopback only", "udp6", "::1", "::1", false},
		{"IPv4-mapped loopback only", "udp4", "127.0.0.1", "::ffff:127.0.0.1", false},
		{"loopback and others", "udp4", "127.0.0.1", "127.0.0.1", true},
		{"IPv6 loopback and others", "udp6", "::1", "::1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: net.ParseIP(tc.listenIP)})
			if err != nil {
				t.Skipf("no %s on this host: %v", tc.listenIP, err)
			}
			defer resolver.Close()
			resolverAddr := resolver.LocalAddr().(*net.UDPAddr)
			resolvers := map[string]int{tc.resolver: resolverAddr.Port}
			active := []string{tc.resolver}
			if tc.others {
				resolvers["192.0.2.53"] = 53
				active = append(active, "192.0.2.53")
			}
			var access sync.Mutex
			var calls []controlled
			c := &Client{balancer: nekoBalancer(resolvers, active...)}
			c.SetSocketControl(func(network, remote string, rc syscall.RawConn) error {
				bound := nekoBindToUplink(remote, rc)
				access.Lock()
				calls = append(calls, controlled{network, remote, bound})
				access.Unlock()
				return nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			const workers = 2
			conns, loopbackConn, err := c.openTunnelSockets(ctx, workers)
			if err != nil {
				t.Fatal(err)
			}
			c.tunnelConns, c.loopbackConn = conns, loopbackConn
			defer c.closeTunnelSockets()

			loopbackLabel := formatResolverEndpoint(tc.resolver, resolverAddr.Port)
			if !tc.others {
				// all the sockets for the loopback resolver, none bound
				if loopbackConn != nil || len(calls) != workers {
					t.Fatalf("loopback socket %v, Control had %d sockets: %v", loopbackConn, len(calls), calls)
				}
				for _, call := range calls {
					if call.remote != loopbackLabel || call.bound != "" {
						t.Fatalf("Control had %+v, want the remote %q, unbound", call, loopbackLabel)
					}
				}
				if _, err = conns[0].WriteToUDP([]byte("query"), resolverAddr); err != nil {
					t.Fatal(err)
				}
				nekoExpectDatagram(t, resolver, conns[0].LocalAddr().(*net.UDPAddr).Port)
				return
			}

			// the workers' sockets for the other resolver, bound where the test can; the loopback resolver's own
			if loopbackConn == nil || len(calls) != workers+1 {
				t.Fatalf("loopback socket %v, Control had %d sockets: %v", loopbackConn, len(calls), calls)
			}
			for _, call := range calls[:workers] {
				if call.remote != "192.0.2.53:53" {
					t.Fatalf("a worker's socket for %q", call.remote)
				}
			}
			if last := calls[workers]; last.remote != loopbackLabel || last.bound != "" {
				t.Fatalf("the loopback socket: %+v, want the remote %q, unbound", last, loopbackLabel)
			}
			if calls[0].bound != "" {
				// the premise, as the kernel does it: the write of a socket bound to the uplink succeeds and the
				// datagram does not arrive
				if _, err = conns[0].WriteToUDP([]byte("query"), resolverAddr); err != nil {
					t.Fatal(err)
				}
				_ = resolver.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				if n, _, err := resolver.ReadFromUDP(make([]byte, 64)); err == nil {
					t.Logf("a socket bound to %s reached the loopback resolver (%d bytes): the binding does not bite here", calls[0].bound, n)
				}
			}
			// the writer sends what is for the loopback resolver from its socket, whichever worker has it
			c.log = logger.NewWithWriter("test", "WARN", &bytes.Buffer{})
			c.encodedTXChannel = make(chan writerTask, 1)
			slot := new(atomic.Pointer[net.UDPConn])
			slot.Store(conns[0])
			c.asyncWG.Add(1)
			go c.asyncWriterWorker(ctx, 0, slot, loopbackConn)
			c.encodedTXChannel <- writerTask{frames: []encodedOutboundDatagram{{addr: resolverAddr, packet: []byte("query")}}}
			nekoExpectDatagram(t, resolver, loopbackConn.LocalAddr().(*net.UDPAddr).Port)
			cancel()
			c.asyncWG.Wait()
		})
	}
}

// neko: the resolver has a datagram from the port within a moment.
func nekoExpectDatagram(t *testing.T, resolver *net.UDPConn, port int) {
	t.Helper()
	_ = resolver.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, from, err := resolver.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("the loopback resolver had nothing: %v", err)
	}
	if string(buf[:n]) != "query" || from.Port != port {
		t.Fatalf("the resolver had %q from port %d, want from %d", buf[:n], from.Port, port)
	}
}
