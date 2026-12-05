package dialer

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// selfUnder is the dialer under the check: it opens nothing and keeps what it was asked for.
type selfUnder struct {
	access  sync.Mutex
	dialed  [][]netip.Addr
	packets []*selfSocket
}

type selfSocket struct {
	net.PacketConn
	access sync.Mutex
	sent   []netip.AddrPort
	batch  bool
}

func selfPort(destination netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
}

func (s *selfSocket) note(destination netip.AddrPort) {
	s.access.Lock()
	defer s.access.Unlock()
	s.sent = append(s.sent, selfPort(destination))
}

func (s *selfSocket) taken() []netip.AddrPort {
	s.access.Lock()
	defer s.access.Unlock()
	sent := s.sent
	s.sent = nil
	return sent
}

func (s *selfSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.note(M.SocksaddrFromNet(addr).AddrPort())
	return len(p), nil
}

func (s *selfSocket) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	s.note(destination.AddrPort())
	buffer.Release()
	return nil
}

func (s *selfSocket) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, net.ErrClosed
}
func (s *selfSocket) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (s *selfSocket) Close() error                             { return nil }
func (s *selfSocket) LocalAddr() net.Addr                      { return &net.UDPAddr{} }
func (s *selfSocket) SetDeadline(time.Time) error              { return nil }
func (s *selfSocket) SetReadDeadline(time.Time) error          { return nil }
func (s *selfSocket) SetWriteDeadline(time.Time) error         { return nil }

type selfBatchSocket struct{ *selfSocket }

func (s selfBatchSocket) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	return selfBatch(s), true
}

type selfBatch struct{ *selfSocket }

func (s selfBatch) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	for index, destination := range destinations {
		s.note(destination.AddrPort())
		buffers[index].Release()
	}
	return nil
}

func (u *selfUnder) note(destination M.Socksaddr, addresses []netip.Addr) {
	u.access.Lock()
	defer u.access.Unlock()
	if len(addresses) == 0 {
		addresses = []netip.Addr{destination.Addr}
	}
	u.dialed = append(u.dialed, addresses)
}

func (u *selfUnder) taken() [][]netip.Addr {
	u.access.Lock()
	defer u.access.Unlock()
	dialed := u.dialed
	u.dialed = nil
	return dialed
}

func (u *selfUnder) socket(batch bool) net.PacketConn {
	u.access.Lock()
	defer u.access.Unlock()
	socket := &selfSocket{batch: batch}
	u.packets = append(u.packets, socket)
	if batch {
		return selfBatchSocket{socket}
	}
	return socket
}

func (u *selfUnder) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	u.note(destination, nil)
	return nil, nil
}

func (u *selfUnder) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	u.note(destination, nil)
	return u.socket(false), nil
}

func (u *selfUnder) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	u.note(destination, destinationAddresses)
	return nil, nil
}

func (u *selfUnder) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	u.note(destination, destinationAddresses)
	if len(destinationAddresses) == 0 {
		destinationAddresses = []netip.Addr{destination.Addr}
	}
	return u.socket(true), destinationAddresses[0], nil
}

// The machine of the tests: an interface with documentation addresses, and a kernel that reaches one more from itself
// (an address no list has: Android's case).
const (
	selfLAN4   = "192.0.2.10"
	selfLAN6   = "2001:db8::10"
	selfLink   = "fe80::10"
	selfKernel = "198.51.100.10"
)

func selfTest(inbounds, remote []string) (*selfDialer, *selfUnder) {
	under := &selfUnder{}
	d := newSelfDialer(context.Background(), under, RefuseSelf{Inbounds: inbounds, RemoteInbounds: remote})
	d.interfaces = func() []control.Interface {
		return []control.Interface{
			{Name: "lo", Index: 1, Flags: net.FlagLoopback, Addresses: []netip.Prefix{
				netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("10.99.0.1/16"),
			}},
			{Name: "eth0", Index: 2, Addresses: []netip.Prefix{
				netip.MustParsePrefix(selfLAN4 + "/24"), netip.MustParsePrefix(selfLAN6 + "/64"), netip.MustParsePrefix(selfLink + "/64"),
			}},
		}
	}
	d.reaches = func(address netip.Addr) bool { return address.WithZone("") == netip.MustParseAddr(selfKernel) }
	d.broadcasts = func(netip.Addr) bool { return false }
	return d, under
}

func selfContext(inbound, source string) context.Context {
	metadata := &adapter.InboundContext{Inbound: inbound}
	if source != "" {
		metadata.Source = M.SocksaddrFrom(netip.MustParseAddr(source), 40000)
		metadata.Peer = metadata.Source
	}
	return adapter.WithContext(context.Background(), metadata)
}

func selfAddresses(list ...string) []netip.Addr {
	addresses := make([]netip.Addr, 0, len(list))
	for _, address := range list {
		addresses = append(addresses, netip.MustParseAddr(address))
	}
	return addresses
}

// Every form of this machine, and the addresses beside them that are somebody else's.
func TestSelfAddresses(t *testing.T) {
	t.Parallel()
	d, _ := selfTest([]string{"in"}, nil)
	for _, address := range []string{
		"127.0.0.1", "127.0.0.53", "127.255.255.254", "::1", "0.0.0.0", "::",
		"::ffff:127.0.0.1", "::ffff:127.9.9.9", "::ffff:0.0.0.0", "::%eth0", "::1%eth0", selfLAN6 + "%eth1",
		selfLAN4, "::ffff:" + selfLAN4, selfLAN6, selfLink, selfLink + "%eth0", selfLink + "%eth1",
		selfKernel, "::ffff:" + selfKernel,
	} {
		require.Equal(t, selfMachine, d.refuse(netip.MustParseAddr(address)), address)
	}
	for _, address := range []string{"fe80::11"} {
		require.Equal(t, selfLinkLocal, d.refuse(netip.MustParseAddr(address)), address)
	}
	// a group's datagram is looped back to this machine's own listeners
	for _, address := range []string{
		"224.0.0.251", "239.255.255.250", "224.0.0.1", "239.1.2.3", "ff02::fb", "ff02::1", "ff01::1", "ff05::c", "ff0e::1",
		"::ffff:224.0.0.251", "ff02::fb%eth0",
	} {
		require.Equal(t, selfMulticast, d.refuse(netip.MustParseAddr(address)), address)
	}
	// the broadcasts: all of IPv4, the last and the first address of an interface's prefix (not of a /31, a /32)
	for _, address := range []string{"255.255.255.255", "::ffff:255.255.255.255", "192.0.2.255", "192.0.2.0"} {
		require.Equal(t, selfBroadcast, d.refuse(netip.MustParseAddr(address)), address)
	}
	// a prefix of a loopback interface is this machine's whole, not 127/8 alone
	for _, address := range []string{"127.0.0.2", "127.1.2.3", "10.99.0.2", "10.99.7.7", "10.99.200.1", "10.99.0.0", "10.99.255.255"} {
		require.Equal(t, selfMachine, d.refuse(netip.MustParseAddr(address)), address)
	}
	for _, address := range []string{
		"192.0.2.11", "192.0.2.1", "192.0.2.254", "2001:db8::11", "fe80::11%eth0", "198.51.100.11", "128.0.0.1", "126.255.255.255",
		"1.0.0.0", "::2", "::ffff:192.0.2.11", "64:ff9b::7f00:1", "169.254.1.1", "240.0.0.1", "192.0.3.255", "10.98.255.255", "10.100.0.0", "8.8.8.8", "2606:4700::1111",
	} {
		require.Empty(t, d.refuse(netip.MustParseAddr(address)), address)
	}
	require.Empty(t, d.refuse(netip.Addr{}))
}

// A /31 or a /32 has no broadcast: its neighbour's address is dialed, and a point-to-point peer is not this machine.
func TestSelfNoBroadcast(t *testing.T) {
	t.Parallel()
	d, _ := selfTest([]string{"in"}, nil)
	d.interfaces = func() []control.Interface {
		return []control.Interface{{Name: "ppp0", Addresses: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.40/31"), netip.MustParsePrefix("192.0.2.50/32"),
		}}}
	}
	for _, address := range []string{"192.0.2.41", "192.0.2.51", "192.0.2.49"} {
		require.Empty(t, d.refuse(netip.MustParseAddr(address)), address)
	}
	require.Equal(t, selfMachine, d.refuse(netip.MustParseAddr("192.0.2.40")))
	require.Equal(t, selfMachine, d.refuse(netip.MustParseAddr("192.0.2.50")))
	require.Equal(t, selfBroadcast, d.refuse(netip.MustParseAddr("255.255.255.255")))
}

// The kernel's own answer, on the machine the test runs on: every address of its interfaces is reached from itself,
// an address of the documentation ranges is not. The interface list is not asked.
func TestSelfKernel(t *testing.T) {
	t.Parallel()
	d := newSelfDialer(context.Background(), &selfUnder{}, RefuseSelf{Inbounds: []string{"in"}})
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Skip("this machine's interfaces are not read: ", err)
	}
	var own int
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := networkInterface.Addrs()
		require.NoError(t, err)
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			require.NoError(t, err)
			ownAddress := prefix.Addr()
			if ownAddress.Is6() && ownAddress.IsLinkLocalUnicast() {
				ownAddress = ownAddress.WithZone(networkInterface.Name)
			}
			require.Equal(t, selfMachine, d.refuse(ownAddress), "an address of %s", networkInterface.Name)
			if !ownAddress.IsLoopback() {
				require.True(t, reachesItself(ownAddress), "an address of %s", networkInterface.Name)
				own++
			}
		}
	}
	t.Log("addresses of this machine beside loopback: ", own)
	for _, address := range []string{"192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1"} {
		require.False(t, reachesItself(netip.MustParseAddr(address)), address)
		require.Empty(t, d.refuse(netip.MustParseAddr(address)), address)
	}
}

// Whose connections are refused: an inbound of the first list always, one of the second unless its client is on
// loopback, and nobody else's.
func TestSelfInbounds(t *testing.T) {
	t.Parallel()
	d, _ := selfTest([]string{"forward"}, []string{"shared"})
	require.Empty(t, d.inbound(context.Background()))
	for _, source := range []string{"", "127.0.0.1", "::1", "192.0.2.7", "::ffff:127.0.0.1"} {
		require.Equal(t, "forward", d.inbound(selfContext("forward", source)), source)
		require.Empty(t, d.inbound(selfContext("other", source)), source)
		require.Empty(t, d.inbound(selfContext("", source)), source)
	}
	for _, source := range []string{"127.0.0.1", "127.8.8.8", "::1", "::ffff:127.0.0.1"} {
		require.Empty(t, d.inbound(selfContext("shared", source)), source)
	}
	// no source is not a local one, nor is this machine's address on a network
	for _, source := range []string{"", "192.0.2.7", selfLAN4, "2001:db8::7", "::ffff:192.0.2.7", "0.0.0.0", "::"} {
		require.Equal(t, "shared", d.inbound(selfContext("shared", source)), source)
	}
	// an inbound that lets its client say its source (X-Forwarded-For): the address on the wire is the one asked, and
	// no known one is a remote one
	peered := func(source, peer string) context.Context {
		metadata := &adapter.InboundContext{Inbound: "shared"}
		if source != "" {
			metadata.Source = M.SocksaddrFrom(netip.MustParseAddr(source), 40000)
		}
		if peer != "" {
			metadata.Peer = M.SocksaddrFrom(netip.MustParseAddr(peer), 40001)
		}
		return adapter.WithContext(context.Background(), metadata)
	}
	require.Equal(t, "shared", d.inbound(peered("127.0.0.1", "192.0.2.7")))
	require.Equal(t, "shared", d.inbound(peered("127.0.0.1", selfLAN4)))
	require.Equal(t, "shared", d.inbound(peered("127.0.0.1", "")))
	require.Equal(t, "shared", d.inbound(peered("::1", "")))
	require.Empty(t, d.inbound(peered("192.0.2.7", "127.0.0.1")))
	require.Empty(t, d.inbound(peered("192.0.2.7", "::1")))
	require.Empty(t, d.inbound(peered("", "127.0.0.1")))
	// handed over by a detour: the inbound it came in by still counts
	detoured := adapter.WithContext(context.Background(), &adapter.InboundContext{Inbound: "other", LastInbound: "forward"})
	require.Equal(t, "forward", d.inbound(detoured))
	detoured = adapter.WithContext(context.Background(), &adapter.InboundContext{
		Inbound: "other", LastInbound: "shared", Source: M.ParseSocksaddrHostPort("192.0.2.7", 40000),
	})
	require.Equal(t, "shared", d.inbound(detoured))
}

// Each way to a stream socket: an address given, the addresses a resolve handed over or the dialer's own lookup
// returned. This machine's are not dialed; of a name's addresses the others are.
func TestSelfDial(t *testing.T) {
	t.Parallel()
	d, under := selfTest([]string{"forward"}, []string{"shared"})
	name := M.ParseSocksaddrHostPort("self.test", 80)
	type dial func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) error
	ways := map[string]dial{
		"DialContext": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) error {
			if len(addresses) != 1 {
				return nil
			}
			_, err := d.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(addresses[0], 80))
			return err
		},
		"DialParallelNetwork": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) error {
			_, err := d.DialParallelNetwork(ctx, N.NetworkTCP, destination, addresses, nil, 0)
			return err
		},
		"DialParallelNetwork of an address": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) error {
			if len(addresses) != 1 {
				return nil
			}
			_, err := d.DialParallelNetwork(ctx, N.NetworkUDP, M.SocksaddrFrom(addresses[0], 80), nil, nil, 0)
			return err
		},
		"ListenPacket": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) error {
			if len(addresses) != 1 {
				return nil
			}
			_, err := d.ListenPacket(ctx, M.SocksaddrFrom(addresses[0], 80))
			return err
		},
		"ListenSerialNetworkPacket": func(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) error {
			_, _, err := d.ListenSerialNetworkPacket(ctx, destination, addresses, nil)
			return err
		},
	}
	for way, dial := range ways {
		for _, self := range [][]string{
			{"127.0.0.1"}, {"::1"}, {"0.0.0.0"}, {"::"}, {"::ffff:127.0.0.1"}, {selfLAN4}, {selfLAN6}, {selfKernel}, {"fe80::11"},
			{"127.0.0.1", "::1"}, {selfLAN4, "127.0.0.2", "::"},
		} {
			for _, ctx := range []context.Context{selfContext("forward", "127.0.0.1"), selfContext("shared", "192.0.2.7")} {
				err := dial(ctx, name, selfAddresses(self...))
				if len(self) > 1 && way != "DialParallelNetwork" && way != "ListenSerialNetworkPacket" {
					continue
				}
				require.ErrorContains(t, err, "is not let to "+self[0], "%s %v", way, self)
				require.ErrorContains(t, err, "inbound/", "%s %v", way, self)
				require.Empty(t, under.taken(), "%s %v", way, self)
			}
			// the same from its own machine through the shared inbound, from another inbound, and with no inbound
			for _, ctx := range []context.Context{selfContext("shared", "127.0.0.1"), selfContext("other", "192.0.2.7"), context.Background()} {
				require.NoError(t, dial(ctx, name, selfAddresses(self...)), "%s %v", way, self)
				if len(self) > 1 && way != "DialParallelNetwork" && way != "ListenSerialNetworkPacket" {
					continue
				}
				require.Equal(t, [][]netip.Addr{selfAddresses(self...)}, under.taken(), "%s %v", way, self)
			}
		}
		// somebody else's address goes down as it came
		for _, ctx := range []context.Context{selfContext("forward", "127.0.0.1"), selfContext("shared", "192.0.2.7")} {
			require.NoError(t, dial(ctx, name, selfAddresses("192.0.2.1")), way)
			require.Equal(t, [][]netip.Addr{selfAddresses("192.0.2.1")}, under.taken(), way)
		}
	}
	// a name with this machine among its addresses: the others are dialed, in their order
	for _, way := range []string{"DialParallelNetwork", "ListenSerialNetworkPacket"} {
		mixed := selfAddresses("127.0.0.1", "192.0.2.1", "::1", selfLAN6, "2001:db8::1", "::ffff:127.0.0.1")
		require.NoError(t, ways[way](selfContext("forward", "127.0.0.1"), name, mixed), way)
		require.Equal(t, [][]netip.Addr{selfAddresses("192.0.2.1", "2001:db8::1")}, under.taken(), way)
		require.NoError(t, ways[way](selfContext("other", "127.0.0.1"), name, mixed), way)
		require.Equal(t, [][]netip.Addr{mixed}, under.taken(), way)
	}
}

// An association is asked for every datagram: the socket was opened for another machine, a later packet names this
// one and is dropped, by each of the ways a packet is written; the packets beside it go out.
func TestSelfPackets(t *testing.T) {
	t.Parallel()
	d, under := selfTest([]string{"forward"}, []string{"shared"})
	other := M.ParseSocksaddrHostPort("192.0.2.1", 53)
	open := map[string]func(ctx context.Context) (net.PacketConn, error){
		"ListenPacket": func(ctx context.Context) (net.PacketConn, error) {
			return d.ListenPacket(ctx, other)
		},
		"ListenSerialNetworkPacket": func(ctx context.Context) (net.PacketConn, error) {
			conn, _, err := d.ListenSerialNetworkPacket(ctx, M.ParseSocksaddrHostPort("other.test", 53), selfAddresses("192.0.2.1"), nil)
			return conn, err
		},
		// no destination yet: the socket is opened, and each packet answers for itself
		"ListenPacket of no address": func(ctx context.Context) (net.PacketConn, error) {
			return d.ListenPacket(ctx, M.Socksaddr{})
		},
	}
	self := []string{"127.0.0.1", "::1", "0.0.0.0", "::", "::ffff:127.0.0.1", selfLAN4, selfLAN6, selfKernel, "fe80::11", "127.0.0.53",
		"224.0.0.251", "239.255.255.250", "ff02::fb", "255.255.255.255", "192.0.2.255", "127.9.9.9"}
	for way, listen := range open {
		for _, guarded := range []bool{true, false} {
			ctx := selfContext("shared", "192.0.2.7")
			if !guarded {
				ctx = selfContext("shared", "127.0.0.1")
			}
			conn, err := listen(ctx)
			require.NoError(t, err, way)
			under.taken()
			socket := under.packets[len(under.packets)-1]
			_, wrapped := conn.(*selfPacketConn)
			require.Equal(t, guarded, wrapped, way)
			packetConn := bufio.NewPacketConn(conn)
			var want []netip.AddrPort
			send := func(address string) {
				destination := M.ParseSocksaddrHostPort(address, 53)
				n, err := conn.WriteTo([]byte("ping"), destination.UDPAddr())
				require.NoError(t, err, "%s %s", way, address)
				require.Equal(t, 4, n)
				require.NoError(t, packetConn.WritePacket(buf.As([]byte("ping")), destination), "%s %s", way, address)
				sent := 2
				if writer, created := bufio.CreatePacketBatchWriter(packetConn); created {
					require.True(t, socket.batch, way)
					require.NoError(t, writer.WritePacketBatch(
						[]*buf.Buffer{buf.As([]byte("ping")), buf.As([]byte("ping")), buf.As([]byte("ping"))},
						[]M.Socksaddr{destination, other, destination},
					), "%s %s", way, address)
					want = append(want, selfPort(other.AddrPort()))
					sent += 2
				} else {
					require.False(t, socket.batch, way)
				}
				if !guarded || address == "192.0.2.1" || address == "192.0.2.2" {
					for range sent {
						want = append(want, selfPort(destination.AddrPort()))
					}
				}
			}
			send("192.0.2.1")
			for _, address := range self {
				send(address)
				// asked once, answered the same again
				send(address)
			}
			send("192.0.2.2")
			require.ElementsMatch(t, want, socket.taken(), "%s guarded=%v", way, guarded)
			// a writer that goes round the check is not offered
			_, created := bufio.CreateConnectedPacketBatchWriter(packetConn)
			require.False(t, created, way)
		}
	}
	// more destinations than an association remembers: each is still answered right
	conn, err := d.ListenPacket(selfContext("forward", "127.0.0.1"), other)
	require.NoError(t, err)
	socket := under.packets[len(under.packets)-1]
	for round := 0; round < 3; round++ {
		for last := 1; last <= 2*selfAsked; last++ {
			for _, address := range []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 1, byte(last)}), netip.AddrFrom4([4]byte{203, 0, 113, byte(last)})} {
				_, err := conn.WriteTo([]byte("ping"), M.SocksaddrFrom(address, 53).UDPAddr())
				require.NoError(t, err)
			}
		}
	}
	sent := socket.taken()
	require.Len(t, sent, 3*2*selfAsked)
	for _, destination := range sent {
		require.True(t, netip.MustParsePrefix("203.0.113.0/24").Contains(destination.Addr()), destination)
	}
}

// The check is built only into a dialer with sockets of its own and in this network namespace, and the default
// dialer stays in reach under it.
func TestSelfOptions(t *testing.T) {
	t.Parallel()
	refuse := RefuseSelf{Inbounds: []string{"in"}}
	_, err := NewWithOptions(Options{Context: context.Background(), Options: option.DialerOptions{Detour: "out"}, RefuseSelf: refuse})
	require.ErrorContains(t, err, "not for one with a detour")
	_, err = NewWithOptions(Options{Context: context.Background(), DefaultOutbound: true, RefuseSelf: refuse})
	require.ErrorContains(t, err, "not for one with a detour")
	require.True(t, RefuseSelf{}.Empty())
	require.False(t, RefuseSelf{RemoteInbounds: []string{"in"}}.Empty())
	d, under := selfTest([]string{"in"}, nil)
	require.Same(t, under, d.Upstream().(*selfUnder))
}

// A loopback interface's prefix is this machine's at any length: both addresses of a /31 alias on lo.
func TestSelfLoopbackPointToPoint(t *testing.T) {
	t.Parallel()
	d, _ := selfTest([]string{"in"}, nil)
	d.interfaces = func() []control.Interface {
		return []control.Interface{{Name: "lo", Index: 1, Flags: net.FlagLoopback, Addresses: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("10.77.0.0/31"), netip.MustParsePrefix("fd00:77::/127"),
		}}}
	}
	for _, address := range []string{"10.77.0.0", "10.77.0.1", "fd00:77::", "fd00:77::1"} {
		require.Equal(t, selfMachine, d.refuse(netip.MustParseAddr(address)), address)
	}
	require.Empty(t, d.refuse(netip.MustParseAddr("10.77.0.2")))
}

// The IPv6 subnet-router anycast address of a prefix this machine is on (a router joins it, and its wildcard
// listeners get a datagram to it), fe80:: of any link; not the address beside them, nor a /127's or /128's.
func TestSelfAnycast(t *testing.T) {
	t.Parallel()
	d, _ := selfTest([]string{"in"}, nil)
	d.interfaces = func() []control.Interface {
		return []control.Interface{{Name: "br0", Addresses: []netip.Prefix{
			netip.MustParsePrefix("2001:db8:1::10/64"), netip.MustParsePrefix("fd00:5::7/48"), netip.MustParsePrefix("fe80::10/64"),
			netip.MustParsePrefix("2001:db8:9::2/127"), netip.MustParsePrefix("2001:db8:a::3/128"),
		}}}
	}
	for _, address := range []string{
		"2001:db8:1::", "2001:db8:1::%br0", "2001:db8:1::%eth1", "fd00:5::", "fe80::", "fe80::%br0", "fe80::%eth7",
	} {
		require.Equal(t, selfAnycast, d.refuse(netip.MustParseAddr(address)), address)
	}
	for _, address := range []string{"2001:db8:1::1", "2001:db8:2::", "fd00:6::", "2001:db8:9::", "2001:db8:a::", "fe80::1%eth0"} {
		require.NotEqual(t, selfAnycast, d.refuse(netip.MustParseAddr(address)), address)
	}
	// fe80:: is no list's: refused as well where the list is empty
	d.interfaces = func() []control.Interface { return nil }
	require.Equal(t, selfAnycast, d.refuse(netip.MustParseAddr("fe80::%eth0")))
}

// macOS: lo0 has fe80::1/64, and the zones are stripped before: only that address and the zone of lo0 are this
// machine's, not every link-local address of another interface.
func TestSelfLoopbackLinkLocal(t *testing.T) {
	t.Parallel()
	d, _ := selfTest([]string{"in"}, nil)
	d.interfaces = func() []control.Interface {
		return []control.Interface{
			{Name: "lo0", Index: 1, Flags: net.FlagLoopback, Addresses: []netip.Prefix{
				netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("fe80::1/64"),
			}},
			{Name: "en0", Index: 4},
			{Name: "en1", Index: 5},
		}
	}
	// the exact address, lo0 by name or by index (leading zeros, a rest after the digits: the socket layer reads the
	// digits it starts with), and what names no link, which is ambiguous: none, an unknown name, a word
	for _, address := range []string{
		"fe80::1", "fe80::1%en0", "fe80::2%lo0", "fe80::2%1", "fe80::2%01", "fe80::2%001", "fe80::2%1x",
		"fe80::2", "fe80::2%bogus", "fe80::2%0", "fe80::2%00", "fe80::2%x1",
	} {
		require.Equal(t, selfMachine, d.refuse(netip.MustParseAddr(address)), address)
	}
	for _, address := range []string{"fe80::2%en0", "fe80::2%en1", "fe80::2%4", "fe80::2%04", "fe80::2%0005", "fe80::2%7", "fe80::2%4x"} {
		require.Empty(t, d.refuse(netip.MustParseAddr(address)), address)
	}
	// another link's address with a zone that names no link is no link's: refused as a link-local address
	d.interfaces = func() []control.Interface {
		return []control.Interface{{Name: "en0", Index: 4}}
	}
	require.Equal(t, selfLinkLocal, d.refuse(netip.MustParseAddr("fe80::2%bogus")))
	require.Equal(t, selfLinkLocal, d.refuse(netip.MustParseAddr("fe80::2%00")))
	require.Empty(t, d.refuse(netip.MustParseAddr("fe80::2%en0")))
	require.Empty(t, d.refuse(netip.MustParseAddr("fe80::2%04")))
}

// A datagram with no valid address is dropped, not let through: a net.UDPAddr of a nil IP is the unspecified
// address to a socket, and a name is no address.
func TestSelfPacketNoAddress(t *testing.T) {
	t.Parallel()
	d, under := selfTest([]string{"in"}, nil)
	conn, err := d.ListenPacket(selfContext("in", "192.0.2.7"), M.ParseSocksaddrHostPort("192.0.2.1", 53))
	require.NoError(t, err)
	socket := under.packets[len(under.packets)-1]
	for _, destination := range []net.Addr{&net.UDPAddr{Port: 53}, &net.UDPAddr{IP: net.IP{}, Port: 53}} {
		n, err := conn.WriteTo([]byte("ping"), destination)
		require.NoError(t, err)
		require.Equal(t, 4, n)
	}
	require.NoError(t, bufio.NewPacketConn(conn).WritePacket(buf.As([]byte("ping")), M.ParseSocksaddrHostPort("other.test", 53)))
	require.NoError(t, bufio.NewPacketConn(conn).WritePacket(buf.As([]byte("ping")), M.Socksaddr{}))
	require.Empty(t, socket.taken())
}

// The kernel's own answer for a broadcast, with no interface list (Android's case): the address of a subnet's end is
// refused for the connect a socket without SO_BROADCAST is denied, and a host's unicast address is not.
func TestSelfBroadcastKernel(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("the kernel is asked on linux")
	}
	d := newSelfDialer(context.Background(), &selfUnder{}, RefuseSelf{Inbounds: []string{"in"}})
	require.Equal(t, selfBroadcast, d.refuse(netip.MustParseAddr("255.255.255.255")))
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Skip("this machine's interfaces are not read: ", err)
	}
	var tried int
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 || networkInterface.Flags&net.FlagLoopback != 0 || networkInterface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addresses, _ := networkInterface.Addrs()
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 30 {
				continue
			}
			end := lastAddress(prefix.Masked())
			require.True(t, reachesBroadcast(end), "the broadcast of %s: %s", networkInterface.Name, end)
			require.Equal(t, selfBroadcast, d.refuse(end), end.String())
			require.False(t, reachesBroadcast(prefix.Addr()), "an address of %s", networkInterface.Name)
			tried++
		}
	}
	t.Log("subnet broadcasts tried: ", tried)
}

// A packet association opened for the legacy UoT's 0.0.0.0:0 has no destination yet: it is let, its datagrams are
// asked each; a stream or an association for an unspecified address with a port is not.
func TestSelfPlaceholder(t *testing.T) {
	t.Parallel()
	d, under := selfTest([]string{"in"}, nil)
	ctx := selfContext("in", "192.0.2.7")
	conn, err := d.ListenPacket(ctx, M.ParseSocksaddrHostPort("0.0.0.0", 0))
	require.NoError(t, err)
	socket := under.packets[len(under.packets)-1]
	_, err = conn.WriteTo([]byte("ping"), M.ParseSocksaddrHostPort("127.0.0.1", 53).UDPAddr())
	require.NoError(t, err)
	_, err = conn.WriteTo([]byte("ping"), M.ParseSocksaddrHostPort("192.0.2.1", 53).UDPAddr())
	require.NoError(t, err)
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")}, socket.taken())
	_, _, err = d.ListenSerialNetworkPacket(ctx, M.ParseSocksaddrHostPort("0.0.0.0", 0), nil, nil)
	require.NoError(t, err)
	_, err = d.ListenPacket(ctx, M.ParseSocksaddrHostPort("0.0.0.0", 53))
	require.ErrorContains(t, err, selfMachine)
	_, err = d.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("0.0.0.0", 0))
	require.ErrorContains(t, err, selfMachine)
}

// The verdicts of an association are kept for its latest destinations, not wholesale for 64 and then none: an
// address asked again and again is asked once, and a change of the interfaces makes them all be asked again.
func TestSelfVerdicts(t *testing.T) {
	t.Parallel()
	d, under := selfTest([]string{"in"}, nil)
	var (
		access sync.Mutex
		asked  = make(map[netip.Addr]int)
		own    = netip.MustParseAddr("203.0.113.77")
	)
	d.reaches = func(address netip.Addr) bool {
		access.Lock()
		defer access.Unlock()
		asked[address]++
		return address == own && asked[address] > 1
	}
	conn, err := d.ListenPacket(selfContext("in", "192.0.2.7"), M.ParseSocksaddrHostPort("198.51.100.1", 53))
	require.NoError(t, err)
	socket := under.packets[len(under.packets)-1]
	hot := netip.MustParseAddr("198.18.0.1")
	write := func(address netip.Addr) {
		_, err := conn.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 53)))
		require.NoError(t, err)
	}
	for index := range 3 * selfAsked {
		write(hot)
		write(netip.AddrFrom4([4]byte{198, 19, byte(index >> 8), byte(index)}))
	}
	require.Equal(t, 1, asked[hot], "an address in use stays among the verdicts")
	require.LessOrEqual(t, len(conn.(*selfPacketConn).asked), selfAsked)
	require.LessOrEqual(t, conn.(*selfPacketConn).order.Len(), selfAsked)
	socket.taken()
	// "not self" is kept, until the interfaces change: the address is this machine's from the second question on
	write(own)
	write(own)
	require.Len(t, socket.taken(), 2)
	d.generation.Add(1)
	write(own)
	require.Empty(t, socket.taken())
	require.Equal(t, 2, asked[own])
}

// A verdict asked against the interfaces of before a change is not kept under the interfaces of after it. While
// the first question is on its way the interfaces change and another datagram of the association is asked (which
// moves the association to the new interfaces): the old answer is used for its datagram and asked again for the next.
func TestSelfVerdictsChange(t *testing.T) {
	t.Parallel()
	d, under := selfTest([]string{"in"}, nil)
	var (
		access sync.Mutex
		asked  = make(map[netip.Addr]int)
		conn   net.PacketConn
	)
	slow := netip.MustParseAddr("198.18.0.9")
	other := netip.MustParseAddr("198.18.0.10")
	d.reaches = func(address netip.Addr) bool {
		access.Lock()
		asked[address]++
		first := address == slow && asked[address] == 1
		access.Unlock()
		if first {
			d.generation.Add(1)
			_, err := conn.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(other, 53)))
			require.NoError(t, err)
		}
		return false
	}
	var err error
	conn, err = d.ListenPacket(selfContext("in", "192.0.2.7"), M.ParseSocksaddrHostPort("198.51.100.1", 53))
	require.NoError(t, err)
	socket := under.packets[len(under.packets)-1]
	for range 3 {
		_, err = conn.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(slow, 53)))
		require.NoError(t, err)
	}
	require.Len(t, socket.taken(), 4)
	// asked again after the change (the first verdict was not kept), then kept
	require.Equal(t, 2, asked[slow])
}
