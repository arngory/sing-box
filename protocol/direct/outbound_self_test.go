package direct_test

import (
	"context"
	"github.com/miekg/dns"
	C "github.com/sagernet/sing-box/constant"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

const selfRefused = "this machine itself"

// selfServers are what a connection must not reach: a TCP and a UDP listener of this machine that answer "self" to
// whoever reaches them, on loopback (both families where there are both) and on an address of a network, if the
// machine has one.
type selfServers struct {
	tcp, udp uint16
	loopback []netip.Addr
	network  netip.Addr
	packets  chan netip.Addr
	accepted atomic.Int32
	ports    map[string]int
	dns      string
}

func startSelfServers(t *testing.T) *selfServers {
	servers := &selfServers{packets: make(chan netip.Addr, 64)}
	first, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	servers.tcp = uint16(first.Addr().(*net.TCPAddr).Port)
	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	servers.udp = uint16(packets.LocalAddr().(*net.UDPAddr).Port)
	servers.loopback = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	listeners, sockets := []net.Listener{first}, []net.PacketConn{packets}
	also := []netip.Addr{netip.IPv6Loopback()}
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Is4() && !prefix.Addr().IsLoopback() && !prefix.Addr().IsLinkLocalUnicast() {
			also = append(also, prefix.Addr())
			break
		}
	}
	for _, address := range also {
		listener, err := net.Listen("tcp", net.JoinHostPort(address.String(), strconv.Itoa(int(servers.tcp))))
		if err != nil {
			t.Log("no listener on ", address, ": ", err)
			continue
		}
		socket, err := net.ListenPacket("udp", net.JoinHostPort(address.String(), strconv.Itoa(int(servers.udp))))
		if err != nil {
			listener.Close()
			t.Log("no socket on ", address, ": ", err)
			continue
		}
		listeners, sockets = append(listeners, listener), append(sockets, socket)
		if address.IsLoopback() {
			servers.loopback = append(servers.loopback, address)
		} else {
			servers.network = address
		}
	}
	for _, listener := range listeners {
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				servers.accepted.Add(1)
				conn.Write([]byte("self"))
				conn.Close()
			}
		}()
	}
	for _, socket := range sockets {
		t.Cleanup(func() { socket.Close() })
		go func() {
			buffer := make([]byte, 64)
			for {
				_, _, err := socket.ReadFrom(buffer)
				if err != nil {
					return
				}
				servers.packets <- M.AddrFromNet(socket.LocalAddr())
			}
		}()
	}
	return servers
}

func (s *selfServers) arrived(wait time.Duration) bool {
	select {
	case <-s.packets:
		return true
	case <-time.After(wait):
		return false
	}
}

// selfFreePort is a port the core can take a moment later: below the ones the system gives to connections (from 32768 on
// Linux), any of which may take a port of theirs in between.
func selfFreePort(t *testing.T) int {
	for range 100 {
		port := 20000 + rand.IntN(12000)
		listener, err := net.Listen("tcp4", "0.0.0.0:"+strconv.Itoa(port))
		if err == nil {
			listener.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// selfCore is a whole core: three inbounds, of which the direct outbound refuses "forward" this machine always and
// "shared" for clients that are not on loopback, and names that resolve here.
func selfCore(t *testing.T, servers *selfServers, outbound string) (context.Context, adapter.Outbound, error) {
	return selfCoreWith(t, servers, outbound, "")
}

// selfCoreWith: more inbounds (a JSON list ending in a comma) beside the three.
func selfCoreWith(t *testing.T, servers *selfServers, outbound, more string) (context.Context, adapter.Outbound, error) {
	return selfCoreRoute(t, servers, outbound, more, "")
}

// selfCoreRoute: and the route's rules (a JSON list of them). The ports of the inbounds are in servers.ports.
func selfCoreRoute(t *testing.T, servers *selfServers, outbound, more, rules string) (context.Context, adapter.Outbound, error) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = include.Context(ctx)
	names := `"self.test": ["127.0.0.1", "::1"], "self4.test": "127.0.0.1", "any.test": ["0.0.0.0", "::"], "mapped.test": "::ffff:127.0.0.1"`
	if servers.network.IsValid() {
		names += `, "network.test": "` + servers.network.String() + `"`
	}
	inbounds := more
	servers.ports = make(map[string]int)
	for _, tag := range []string{"forward", "shared", "free"} {
		servers.ports[tag] = selfFreePort(t)
		inbounds += `{"type": "mixed", "tag": "` + tag + `", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(servers.ports[tag]) + `},`
	}
	var options option.Options
	require.NoError(t, options.UnmarshalJSONContext(ctx, []byte(`{
		"log": {"disabled": true},
		"dns": {"servers": [`+servers.dns+`{"type": "hosts", "tag": "names", "predefined": {`+names+`}}]},
		"inbounds": [`+inbounds[:len(inbounds)-1]+`],
		"outbounds": [`+outbound+`],
		"route": {"rules": [`+rules+`]}
	}`)))
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return nil, nil, err
	}
	t.Cleanup(func() { instance.Close() })
	err = instance.Start()
	if err != nil {
		return nil, nil, err
	}
	built, loaded := service.FromContext[adapter.OutboundManager](ctx).Outbound("direct")
	require.True(t, loaded)
	return ctx, built, nil
}

const selfOutbound = `{"type": "direct", "tag": "direct", "refuse_self_inbounds": ["forward"], "refuse_self_remote_inbounds": "shared"}`

func selfFrom(ctx context.Context, inbound, source string) context.Context {
	address := M.ParseSocksaddrHostPort(source, 40000)
	return adapter.WithContext(ctx, &adapter.InboundContext{Inbound: inbound, Source: address, Peer: address})
}

// selfWays are the outbound's ways to a socket, as the route takes them: the stream ones answer with what the server
// said, the packet ones send a datagram to the destination and say whether one arrived.
type selfWay func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error)

func selfWays(t *testing.T, built adapter.Outbound, servers *selfServers) (streams, packets map[string]selfWay) {
	parallel, network, withDestination := built.(N.ParallelDialer), built.(dialer.ParallelNetworkDialer), built.(dialer.PacketDialerWithDestination)
	said := func(conn net.Conn, err error) (bool, error) {
		if err != nil {
			return false, err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		answer, _ := io.ReadAll(conn)
		return string(answer) == "self", nil
	}
	sent := func(conn net.PacketConn, to netip.Addr, port uint16, err error) (bool, error) {
		if err != nil {
			return false, err
		}
		defer conn.Close()
		for len(servers.packets) > 0 {
			<-servers.packets
		}
		_, err = conn.WriteTo([]byte("ping"), M.SocksaddrFrom(to, port).UDPAddr())
		require.NoError(t, err)
		return servers.arrived(300 * time.Millisecond), nil
	}
	target := func(destination M.Socksaddr, addresses []netip.Addr) netip.Addr {
		if destination.IsIP() {
			return destination.Addr
		}
		return addresses[0]
	}
	streams = map[string]selfWay{
		"DialContext": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error) {
			return said(built.DialContext(ctx, N.NetworkTCP, destination))
		},
		"DialParallel": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error) {
			return said(parallel.DialParallel(ctx, N.NetworkTCP, destination, addresses))
		},
		"DialParallelNetwork": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error) {
			return said(network.DialParallelNetwork(ctx, N.NetworkTCP, destination, addresses, nil, 0))
		},
		// a name the outbound looks up itself: what a route without a resolve hands it
		"DialParallelNetwork of a name": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error) {
			return said(network.DialParallelNetwork(ctx, N.NetworkTCP, destination, nil, nil, 0))
		},
	}
	packets = map[string]selfWay{
		"ListenPacket": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error) {
			conn, err := built.ListenPacket(ctx, destination)
			return sent(conn, target(destination, addresses), destination.Port, err)
		},
		"ListenPacketWithDestination": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error) {
			conn, _, err := withDestination.ListenPacketWithDestination(ctx, destination)
			return sent(conn, target(destination, addresses), destination.Port, err)
		},
		"ListenSerialNetworkPacket": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error) {
			conn, _, err := network.ListenSerialNetworkPacket(ctx, destination, addresses, nil)
			return sent(conn, target(destination, addresses), destination.Port, err)
		},
		"ListenSerialNetworkPacket of a name": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error) {
			conn, _, err := network.ListenSerialNetworkPacket(ctx, destination, nil, nil)
			return sent(conn, target(destination, addresses), destination.Port, err)
		},
		// a connected datagram socket: the route's udp_connect
		"DialParallelNetwork of UDP": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (bool, error) {
			conn, err := network.DialParallelNetwork(ctx, N.NetworkUDP, destination, addresses, nil, 0)
			if err != nil {
				return false, err
			}
			defer conn.Close()
			for len(servers.packets) > 0 {
				<-servers.packets
			}
			_, err = conn.Write([]byte("ping"))
			require.NoError(t, err)
			return servers.arrived(300 * time.Millisecond), nil
		},
	}
	return
}

// A real outbound in a real core, with listeners of this machine behind every destination. A connection of a refused
// inbound reaches none of them, whatever the destination is written as and whichever way the route opens it; the
// same connection of an inbound that is not refused, and of the shared one from loopback, reaches each: nothing but
// the option stands between.
func TestOutboundRefuseSelf(t *testing.T) {
	servers := startSelfServers(t)
	ctx, built, err := selfCore(t, servers, selfOutbound)
	require.NoError(t, err)
	streams, packets := selfWays(t, built, servers)
	type destination struct {
		host      string
		addresses []netip.Addr
	}
	destinations := []destination{
		{"127.0.0.1", nil},
		{"self4.test", servers.loopback[:1]},
		{"self.test", servers.loopback},
	}
	if len(servers.loopback) > 1 {
		destinations = append(destinations, destination{"::1", nil})
	} else {
		t.Log("no IPv6 loopback on this machine")
	}
	if servers.network.IsValid() {
		destinations = append(destinations, destination{servers.network.String(), nil}, destination{"network.test", []netip.Addr{servers.network}})
	} else {
		t.Log("no address of a network on this machine: only loopback is tried")
	}
	// a client on this machine's own network is a remote one: its source is the machine's own address
	ownLAN := "198.51.100.7"
	if servers.network.IsValid() {
		ownLAN = servers.network.String()
	}
	refused := map[string]context.Context{
		"forward from loopback":        selfFrom(ctx, "forward", "127.0.0.1"),
		"forward from elsewhere":       selfFrom(ctx, "forward", "192.0.2.7"),
		"shared from elsewhere":        selfFrom(ctx, "shared", "192.0.2.7"),
		"shared from its own LAN":      selfFrom(ctx, "shared", ownLAN),
		"shared, loopback by a header": adapter.WithContext(ctx, &adapter.InboundContext{Inbound: "shared", Source: M.ParseSocksaddrHostPort("127.0.0.1", 40000), Peer: M.ParseSocksaddrHostPort("192.0.2.7", 40000)}),
		"shared from nobody":           adapter.WithContext(ctx, &adapter.InboundContext{Inbound: "shared"}),
		"forward handed by a detour":   adapter.WithContext(ctx, &adapter.InboundContext{Inbound: "free", LastInbound: "forward"}),
	}
	let := map[string]context.Context{
		"free":                      selfFrom(ctx, "free", "192.0.2.7"),
		"shared from loopback":      selfFrom(ctx, "shared", "127.0.0.1"),
		"shared from IPv6 loopback": selfFrom(ctx, "shared", "::1"),
		"no inbound":                ctx,
	}
	for _, to := range destinations {
		for _, ways := range []struct {
			ways map[string]selfWay
			port uint16
		}{{streams, servers.tcp}, {packets, servers.udp}} {
			target := M.ParseSocksaddrHostPort(to.host, ways.port)
			for way, open := range ways.ways {
				if target.IsIP() && (way == "DialParallelNetwork of a name" || way == "ListenSerialNetworkPacket of a name") {
					continue
				}
				for who, from := range refused {
					reached, err := open(from, target, to.addresses)
					require.ErrorContains(t, err, selfRefused, "%s to %s, %s", way, to.host, who)
					require.ErrorContains(t, err, "is not let to", "%s to %s, %s", way, to.host, who)
					require.False(t, reached)
				}
				for who, from := range let {
					reached, err := open(from, target, to.addresses)
					require.NoError(t, err, "%s to %s, %s", way, to.host, who)
					require.True(t, reached, "%s to %s, %s", way, to.host, who)
				}
			}
		}
	}
	// the unspecified address and the mapped loopback, which a connect takes for this machine: refused as written
	// and as a name's answer
	for _, host := range []string{"0.0.0.0", "::", "::ffff:127.0.0.1", "any.test", "mapped.test", "127.0.0.53", "127.255.255.254"} {
		target := M.ParseSocksaddrHostPort(host, servers.tcp)
		for _, way := range []string{"DialContext", "DialParallelNetwork of a name"} {
			if target.IsIP() && way != "DialContext" {
				continue
			}
			_, err := streams[way](refused["forward from loopback"], target, nil)
			require.ErrorContains(t, err, selfRefused, "%s to %s", way, host)
		}
		target.Port = servers.udp
		_, err := packets["ListenPacket"](refused["shared from elsewhere"], target, servers.loopback)
		require.ErrorContains(t, err, selfRefused, host)
	}
}

// An association opened for another machine: the socket is not connected, and a later datagram of the same client
// that names this machine is dropped, not sent. The same datagram of a client that is let is delivered.
func TestOutboundRefuseSelfLaterPacket(t *testing.T) {
	servers := startSelfServers(t)
	ctx, built, err := selfCore(t, servers, selfOutbound)
	require.NoError(t, err)
	network := built.(dialer.ParallelNetworkDialer)
	elsewhere := M.ParseSocksaddrHostPort("192.0.2.1", 9)
	open := map[string]func(ctx context.Context) (net.PacketConn, error){
		"ListenPacket": func(ctx context.Context) (net.PacketConn, error) { return built.ListenPacket(ctx, elsewhere) },
		"ListenSerialNetworkPacket": func(ctx context.Context) (net.PacketConn, error) {
			conn, _, err := network.ListenSerialNetworkPacket(ctx, elsewhere, nil, nil)
			return conn, err
		},
	}
	// the socket is an IPv4 one, opened for an IPv4 destination
	self := []netip.Addr{servers.loopback[0]}
	if servers.network.IsValid() {
		self = append(self, servers.network)
	}
	for way, listen := range open {
		for who, guarded := range map[string]bool{"forward": true, "shared": true, "free": false} {
			conn, err := listen(selfFrom(ctx, who, "192.0.2.7"))
			require.NoError(t, err, "%s %s", way, who)
			for round := 0; round < 2; round++ {
				for _, address := range self {
					for len(servers.packets) > 0 {
						<-servers.packets
					}
					n, err := conn.WriteTo([]byte("ping"), M.SocksaddrFrom(address, servers.udp).UDPAddr())
					require.NoError(t, err, "%s %s", way, who)
					require.Equal(t, 4, n)
					require.Equal(t, !guarded, servers.arrived(300*time.Millisecond), "%s %s to %s", way, who, address)
				}
			}
			conn.Close()
		}
	}
}

// What the option is not built with: an inbound that is not there (it would refuse nothing), and a dialer in another
// network namespace. With it the outbound is what it was: its ICMP port is still made of the default dialer.
func TestOutboundRefuseSelfOptions(t *testing.T) {
	servers := startSelfServers(t)
	_, _, err := selfCore(t, servers, `{"type": "direct", "tag": "direct", "refuse_self_inbounds": ["forward", "nowhere"]}`)
	require.ErrorContains(t, err, "refuse_self: inbound not found: nowhere")
	_, _, err = selfCore(t, servers, `{"type": "direct", "tag": "direct", "refuse_self_remote_inbounds": ["nowhere"]}`)
	require.ErrorContains(t, err, "refuse_self: inbound not found: nowhere")
	_, _, err = selfCore(t, servers, `{"type": "direct", "tag": "direct", "refuse_self_inbounds": ["forward"], "netns": "other"}`)
	require.ErrorContains(t, err, "refuse_self is not for a dialer in another network namespace")
	_, _, err = selfCore(t, servers, `{"type": "direct", "tag": "direct", "refuse_self_inbounds": ["forward"], "detour": "other"}`)
	require.ErrorContains(t, err, "`detour` is not supported in direct context")
	for outbound, empty := range map[string]bool{selfOutbound: false, `{"type": "direct", "tag": "direct"}`: true} {
		_, built, err := selfCore(t, servers, outbound)
		require.NoError(t, err)
		require.Equal(t, adapter.PreMatchFlow, built.(adapter.FlowOutbound).PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("192.0.2.1")))
		require.Equal(t, empty, built.(dialer.DirectDialer).IsEmpty(), outbound)
	}
}

// Another outbound that dials through this one as its detour: its server's address is checked for the inbound of
// the connection it carries (the direct outbound with the option is no empty one to detour to, either).
func TestOutboundRefuseSelfDetour(t *testing.T) {
	servers := startSelfServers(t)
	ctx, _, err := selfCore(t, servers, selfOutbound+`, {"type": "socks", "tag": "via", "server": "127.0.0.1", "server_port": `+
		strconv.Itoa(int(servers.tcp))+`, "detour": "direct"}`)
	require.NoError(t, err)
	via, loaded := service.FromContext[adapter.OutboundManager](ctx).Outbound("via")
	require.True(t, loaded)
	for _, from := range []context.Context{selfFrom(ctx, "forward", "127.0.0.1"), selfFrom(ctx, "shared", "192.0.2.7")} {
		_, err = via.DialContext(from, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443))
		require.ErrorContains(t, err, selfRefused)
		require.ErrorContains(t, err, "is not let to")
	}
	// the server is dialed for a client that is let, which gets no answer of a socks server: not a refusal
	_, err = via.DialContext(selfFrom(ctx, "free", "192.0.2.7"), N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "is not let to")
}

// A datagram of a net.UDPAddr of no IP is the unspecified address to a socket: dropped on the outbound's own
// ListenPacket, which gives the association back as it is (no iponly over it).
func TestOutboundRefuseSelfNoAddress(t *testing.T) {
	servers := startSelfServers(t)
	ctx, built, err := selfCore(t, servers, selfOutbound)
	require.NoError(t, err)
	for who, guarded := range map[string]bool{"forward": true, "shared": true, "free": false} {
		conn, err := built.ListenPacket(selfFrom(ctx, who, "192.0.2.7"), M.ParseSocksaddrHostPort("192.0.2.1", 9))
		require.NoError(t, err, who)
		for len(servers.packets) > 0 {
			<-servers.packets
		}
		_, err = conn.WriteTo([]byte("ping"), &net.UDPAddr{Port: int(servers.udp)})
		require.NoError(t, err, who)
		require.Equal(t, !guarded, servers.arrived(300*time.Millisecond), who)
		conn.Close()
	}
}

// What a client writes is no address of its own. Through an inbound whose transport takes the source from
// X-Forwarded-For, or an HTTP proxy that does, a client that is not on loopback is refused whatever it says; one
// that is on loopback is let, and a header does not make it a remote one.
func TestOutboundRefuseSelfForwardedFor(t *testing.T) {
	servers := startSelfServers(t)
	if !servers.network.IsValid() {
		t.Skip("no address of a network on this machine: no client of its own that is not on loopback")
	}
	lan := servers.network.String()
	proxy := func(forwarded string) string {
		target := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(servers.tcp)))
		header := ""
		if forwarded != "" {
			header = "X-Forwarded-For: " + forwarded + "\r\n"
		}
		return "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n" + header + "Connection: close\r\n\r\n"
	}
	send := func(address string, port int, request string) bool {
		before := servers.accepted.Load()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(address, strconv.Itoa(port)), time.Second)
		require.NoError(t, err)
		defer conn.Close()
		_, err = conn.Write([]byte(request))
		require.NoError(t, err)
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.ReadAll(conn)
		return servers.accepted.Load() != before
	}
	// the HTTP proxy itself (mixed), open to the network
	wide := selfFreePort(t)
	_, _, err := selfCoreWith(t, servers, `{"type": "direct", "tag": "direct", "refuse_self_remote_inbounds": ["wide"]}`,
		`{"type": "mixed", "tag": "wide", "listen": "0.0.0.0", "listen_port": `+strconv.Itoa(wide)+`},`)
	require.NoError(t, err)
	for _, forwarded := range []string{"", "127.0.0.1", "::1", "192.0.2.7, 127.0.0.1", "127.0.0.1, 192.0.2.7"} {
		require.False(t, send(lan, wide, proxy(forwarded)), "mixed, X-Forwarded-For: %q", forwarded)
	}
	require.True(t, send("127.0.0.1", wide, proxy("")), "loopback client")
	require.True(t, send("127.0.0.1", wide, proxy("192.0.2.7")), "loopback client with a header")

	// a vmess websocket server (a transport that reads the header), reached by this instance's own vmess client,
	// whose websocket request says what it likes: straight to the direct outbound, and by a detour into the proxy
	const uuid = "5d4bd3e1-9a2b-4c64-a71e-0e1c1f4f1b2a"
	for _, detour := range []bool{false, true} {
		for _, control := range []bool{false, true} {
			front, back, entry := selfFreePort(t), selfFreePort(t), selfFreePort(t)
			listed, destination := `"front"`, M.ParseSocksaddrHostPort("127.0.0.1", servers.tcp)
			more := `{"type": "vmess", "tag": "front", "listen": "0.0.0.0", "listen_port": ` + strconv.Itoa(front) +
				`, "users": [{"uuid": "` + uuid + `"}], "transport": {"type": "ws"}`
			rules := `{"inbound": ["entry"], "outbound": "client"}`
			request := ""
			if detour {
				// the proxy is the detour of the websocket server: what the stream carries is its HTTP proxy request
				more += `, "detour": "back"},{"type": "mixed", "tag": "back", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(back) + `},`
				listed = `"back"`
				destination = M.ParseSocksaddrHostPort("127.0.0.1", 1)
				request = proxy("")
			} else {
				more += `},`
			}
			more += `{"type": "direct", "tag": "entry", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(entry) +
				`, "override_address": "` + destination.AddrString() + `", "override_port": ` + strconv.Itoa(int(destination.Port)) + `},`
			if control {
				listed = `"free"`
			}
			_, _, err = selfCoreRoute(t, servers, `{"type": "direct", "tag": "direct", "refuse_self_remote_inbounds": [`+listed+`]},
			{"type": "vmess", "tag": "client", "server": "`+lan+`", "server_port": `+strconv.Itoa(front)+`, "uuid": "`+uuid+`",
			"transport": {"type": "ws", "headers": {"X-Forwarded-For": "127.0.0.1"}}}`, more, rules)
			require.NoError(t, err, "detour %v", detour)
			if !detour {
				request = proxy("")
				// no HTTP proxy in front: the stream is what the destination gets, so ask it for nothing but a connection
				request = "ping"
			}
			// the control: the same chain with the check on another inbound reaches the server, so the refusal is the check's
			require.Equal(t, control, send("127.0.0.1", entry, request), "vmess over ws, X-Forwarded-For: 127.0.0.1, detour %v, control %v", detour, control)
		}
	}
}

// A SOCKS5 UDP association is its TCP control connection's: the client that opened it is the one whose address on
// the wire counts, not a datagram's. Through a mixed inbound open to a network, a loopback client's datagram to this
// machine is let and the one of a client on a network's address is refused.
func TestOutboundRefuseSelfSocksUDP(t *testing.T) {
	servers := startSelfServers(t)
	if !servers.network.IsValid() {
		t.Skip("no address of a network on this machine: no client of its own that is not on loopback")
	}
	wide := selfFreePort(t)
	_, _, err := selfCoreWith(t, servers, `{"type": "direct", "tag": "direct", "refuse_self_remote_inbounds": ["wide"]}`,
		`{"type": "mixed", "tag": "wide", "listen": "0.0.0.0", "listen_port": `+strconv.Itoa(wide)+`},`)
	require.NoError(t, err)
	associate := func(host string) bool {
		control, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(wide)), time.Second)
		require.NoError(t, err)
		defer control.Close()
		control.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = control.Write([]byte{5, 1, 0})
		require.NoError(t, err)
		reply := make([]byte, 2)
		_, err = io.ReadFull(control, reply)
		require.NoError(t, err)
		_, err = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
		require.NoError(t, err)
		answer := make([]byte, 10)
		_, err = io.ReadFull(control, answer)
		require.NoError(t, err)
		require.Equal(t, byte(0), answer[1], "UDP ASSOCIATE")
		relay := &net.UDPAddr{IP: net.ParseIP(host), Port: int(answer[8])<<8 | int(answer[9])}
		client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
		require.NoError(t, err)
		defer client.Close()
		for len(servers.packets) > 0 {
			<-servers.packets
		}
		datagram := append([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(servers.udp >> 8), byte(servers.udp)}, "ping"...)
		for range 3 {
			_, err = client.WriteToUDP(datagram, relay)
			require.NoError(t, err)
			if servers.arrived(300 * time.Millisecond) {
				return true
			}
		}
		return false
	}
	require.True(t, associate("127.0.0.1"), "a loopback client")
	require.False(t, associate(servers.network.String()), "a client on a network's address")
}

// A UDP inbound's datagram says nothing by its source address (it can be forged): the listener's bound address does.
// Bound to loopback, every datagram is this machine's and a loopback client's is let; bound to 0.0.0.0, a loopback
// client's is a remote one's too, and so is a client of a network's address.
func TestOutboundRefuseSelfUDPInbound(t *testing.T) {
	servers := startSelfServers(t)
	if !servers.network.IsValid() {
		t.Skip("no address of a network on this machine: no client of its own that is not on loopback")
	}
	for _, listen := range []string{"127.0.0.1", "0.0.0.0"} {
		port := selfFreePort(t)
		_, _, err := selfCoreWith(t, servers, `{"type": "direct", "tag": "direct", "refuse_self_remote_inbounds": ["udpin"]}`,
			`{"type": "direct", "tag": "udpin", "network": "udp", "listen": "`+listen+`", "listen_port": `+strconv.Itoa(port)+
				`, "override_address": "127.0.0.1", "override_port": `+strconv.Itoa(int(servers.udp))+`},`)
		require.NoError(t, err)
		send := func(from, to string) bool {
			client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(from)})
			require.NoError(t, err)
			defer client.Close()
			for len(servers.packets) > 0 {
				<-servers.packets
			}
			for range 3 {
				_, err = client.WriteToUDP([]byte("ping"), &net.UDPAddr{IP: net.ParseIP(to), Port: port})
				require.NoError(t, err)
				if servers.arrived(300 * time.Millisecond) {
					return true
				}
			}
			return false
		}
		require.Equal(t, listen == "127.0.0.1", send("127.0.0.1", "127.0.0.1"), "a loopback client of a listener on %s", listen)
		if listen == "0.0.0.0" {
			require.False(t, send(servers.network.String(), servers.network.String()), "a client on a network's address")
		}
	}
}

// A DNS server's address is the configuration's, not the client's: one at 127.0.0.1 that detours to a direct outbound
// with refuse_self is reached for a query of a listed inbound as for any other, whichever opened the connection first.
func TestOutboundRefuseSelfDNSServer(t *testing.T) {
	answers := make(chan struct{}, 64)
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, from, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			var query dns.Msg
			if query.Unpack(buffer[:n]) != nil {
				continue
			}
			response := new(dns.Msg)
			response.SetReply(&query)
			if query.Question[0].Qtype == dns.TypeA {
				response.Answer = append(response.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.99"),
				})
			}
			packed, _ := response.Pack()
			server.WriteTo(packed, from)
			answers <- struct{}{}
		}
	}()
	for _, order := range [][]string{{"free", "forward"}, {"forward", "free"}, {"forward"}} {
		servers := startSelfServers(t)
		servers.dns = `{"type": "udp", "tag": "resolver", "server": "127.0.0.1", "server_port": ` +
			strconv.Itoa(server.LocalAddr().(*net.UDPAddr).Port) + `, "detour": "direct"},`
		ctx, _, err := selfCore(t, servers, selfOutbound)
		require.NoError(t, err, order)
		transport, loaded := service.FromContext[adapter.DNSTransportManager](ctx).Transport("resolver")
		require.True(t, loaded)
		for _, who := range order {
			addresses, err := service.FromContext[adapter.DNSRouter](ctx).Lookup(selfFrom(ctx, who, "192.0.2.7"), "name.test", adapter.DNSQueryOptions{
				Transport: transport, Strategy: C.DomainStrategyIPv4Only, DisableCache: true,
			})
			require.NoError(t, err, "%v: from %s", order, who)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.99")}, addresses, "%v: from %s", order, who)
		}
	}
}
