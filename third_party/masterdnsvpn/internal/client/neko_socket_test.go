package client

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// neko: the address the session's unconnected sockets are bound for: the first active resolver's but loopback,
// multicast and unspecified ones (no interface is bound for those); "" where none is left or where the resolvers lie
// on different interfaces' networks.
func TestNekoPickSessionResolver(t *testing.T) {
	links := map[string]string{"192.168.1.1": "wlan0", "192.168.1.2": "wlan0", "10.0.0.1": "eth0"}
	onLink := func(addr netip.Addr) string { return links[addr.String()] }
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
