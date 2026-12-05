package dialer

import (
	"container/list"
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// RefuseSelf (Niko) is the direct outbound's refuse_self_inbounds and refuse_self_remote_inbounds (option/direct.go):
// for a connection of one of these inbounds the dialer opens nothing, and sends no datagram, to this machine itself.
type RefuseSelf struct {
	// Inbounds: every connection of these
	Inbounds []string
	// RemoteInbounds: of these, the connections whose client is not on loopback
	RemoteInbounds []string
	Logger         logger.ContextLogger
}

func (r RefuseSelf) Empty() bool {
	return len(r.Inbounds) == 0 && len(r.RemoteInbounds) == 0
}

const (
	selfMachine   = "this machine itself"
	selfMulticast = "a multicast group, whose datagram this machine's own listeners get back (IP_MULTICAST_LOOP)"
	selfBroadcast = "a broadcast address, whose datagram this machine's own listeners get too"
	selfAnycast   = "an IPv6 subnet-router anycast address, which this machine joins for each prefix it is on"
	selfLinkLocal = "a link-local address of no named interface, this machine's as well as another's"
	// the discard port: the kernel is asked for a route, nothing is sent
	selfProbePort = 9
	// the destinations one association is answered for from memory
	selfAsked = 64
)

// selfDialer stands between a dialer's lookups and its sockets: NewWithOptions puts the resolving dialer over it and
// the default dialer under it. What reaches it is therefore always an address, whoever named it: the client, a
// route's resolve, the dialer's own lookup of a name (resolve.go), which is the one nothing above can check. There
// is no other way from the outbound to a socket.
type selfDialer struct {
	dialer     ParallelNetworkDialer
	logger     logger.ContextLogger
	always     map[string]bool
	remote     map[string]bool
	interfaces func() []control.Interface
	reaches    func(address netip.Addr) bool
	broadcasts func(address netip.Addr) bool
	// generation counts the changes of the interfaces: a verdict of an earlier one is not kept
	generation atomic.Uint64
}

var _ ParallelNetworkDialer = (*selfDialer)(nil)

func newSelfDialer(ctx context.Context, dialer ParallelNetworkDialer, options RefuseSelf) *selfDialer {
	d := &selfDialer{
		dialer:     dialer,
		logger:     options.Logger,
		always:     make(map[string]bool),
		remote:     make(map[string]bool),
		interfaces: func() []control.Interface { return nil },
		reaches:    reachesItself,
		broadcasts: reachesBroadcast,
	}
	if d.logger == nil {
		d.logger = log.NewNOPFactory().Logger()
	}
	for _, tag := range options.Inbounds {
		d.always[tag] = true
	}
	for _, tag := range options.RemoteInbounds {
		d.remote[tag] = true
	}
	if networkManager := service.FromContext[adapter.NetworkManager](ctx); networkManager != nil {
		// read at each question, never kept: the list is the network manager's, as fresh as its monitor makes it
		d.interfaces = func() []control.Interface { return networkManager.InterfaceFinder().Interfaces() }
		if finder := networkManager.InterfaceFinder(); finder != nil {
			finder.RegisterInterfaceUpdateCallback(func([]control.Interface) { d.generation.Add(1) })
		}
	}
	return d
}

type configDestinationKey struct{}

// ConfigDestination marks the dials of a DNS transport: where they go is the configuration's, not the client's whose
// query opened the connection (which one that is depends on who asked first), so the self check leaves them.
func ConfigDestination(dialer N.Dialer) N.Dialer {
	return &configDialer{dialer}
}

type configDialer struct {
	dialer N.Dialer
}

func (d *configDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.dialer.DialContext(context.WithValue(ctx, configDestinationKey{}, true), network, destination)
}

func (d *configDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.dialer.ListenPacket(context.WithValue(ctx, configDestinationKey{}, true), destination)
}

func (d *configDialer) Upstream() any {
	return d.dialer
}

// inbound is the inbound a connection is refused this machine for, or none. The inbound it came in by counts and so
// does the one that handed it over by a detour. A client is local only by a loopback address on the wire (Peer): a
// connection with no known one, or with this machine's address on a network, is a remote one.
func (d *selfDialer) inbound(ctx context.Context) string {
	// a destination the configuration chose (a DNS server's address) is no client's, whoever's query opened it
	if ctx.Value(configDestinationKey{}) != nil {
		return ""
	}
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		return ""
	}
	// the address on the wire of the first hop, never the Source: an inbound takes that from headers its client
	// writes (X-Forwarded-For). A connection of no known peer (an inbound the listener did not accept it for) is
	// a remote one
	local := metadata.Peer.IsValid() && metadata.Peer.Addr.Unmap().IsLoopback()
	for _, tag := range [2]string{metadata.Inbound, metadata.LastInbound} {
		if tag == "" {
			continue
		}
		if d.always[tag] || d.remote[tag] && !local {
			return tag
		}
	}
	return ""
}

// refuse says why an address is not dialed, or nothing. This machine is: loopback and the unspecified address, which
// a connect takes for loopback, in their IPv4-mapped forms too; an address one of its interfaces has; and an address
// the kernel reaches from itself. The last two say the same where both answer: the list is the network manager's,
// and a platform gives it none (Android) or late (a second after the network changed), the kernel answers always.
// A multicast address is refused too: the kernel loops a datagram to a group back to the sockets of this machine
// that joined it (mDNS, SSDP), and Go leaves the loop on. So is the IPv4 broadcast: 255.255.255.255 and, of each
// IPv4 prefix of an interface, its last address and its network address (SO_BROADCAST is set on UDP sockets), and
// any address inside a prefix of a loopback interface. These cannot be told from the kernel's answer: a connected
// probe names the interface's address as the source, not the destination. They are asked of the interface list,
// which Android does not give; a netlink route-type question (RTN_LOCAL, RTN_BROADCAST, RTN_MULTICAST) would
// answer it on Linux but is denied to an Android app, and is no answer on the other platforms, so one portable
// check was kept. The IPv6 subnet-router anycast address (RFC 4291 2.6.1: the prefix itself, and fe80:: on every
// link) is refused with them: a router (forwarding on: OpenWrt, tethering, Docker) joins it for each on-link
// prefix and its wildcard listeners get a datagram to it, while the kernel probe answers with the interface's
// address. fe80:: is refused without the list, the prefixes of the other interfaces only with it, so where the
// list is empty (Android) the prefix's anycast address stays open, as the subnet broadcast does.
// What is not asked, whoever the client is: ICMP flows (icmpPort, PreMatchFlow) never reach this dialer, only a TUN
// makes them; and an association's verdict for a destination is kept until 64 others have been asked (selfAsked),
// so an address this machine gets in that time is the previous one's answer.
// A link-local address without its interface is refused with them: the dialer picks the interface under us, and
// the address is this machine's on one link and somebody else's on another.
func (d *selfDialer) refuse(address netip.Addr) string {
	address = address.Unmap()
	if !address.IsValid() {
		return ""
	}
	// a zone says something of a link-local address only: "::%eth0" is "::" to a connect
	bare := address.WithZone("")
	if bare.IsLoopback() || bare.IsUnspecified() {
		return selfMachine
	}
	if bare.IsMulticast() {
		return selfMulticast
	}
	if bare == netip.MustParseAddr("fe80::") {
		return selfAnycast
	}
	if bare.Is4() && bare == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return selfBroadcast
	}
	interfaces := d.interfaces()
	// the link a zone names, as the socket layer reads it: 0 is none (an empty zone, an unknown name, a word)
	var link int
	if bare.Is6() {
		link = zoneIndex(address.Zone(), interfaces)
	}
	for _, networkInterface := range interfaces {
		loopback := networkInterface.Flags&net.FlagLoopback != 0
		for _, prefix := range networkInterface.Addresses {
			own := prefix.Addr().Unmap().WithZone("")
			if own == bare {
				return selfMachine
			}
			prefix = netip.PrefixFrom(own, prefix.Bits()).Masked()
			// a loopback interface's prefix is this machine's whole, of any length (a /31 or /32 alias too); a
			// link-scoped one (macOS: lo0 has fe80::1/64) only on that interface's own link, as zones are stripped
			// (the zone is the interface's name or its index, as a dialer takes both; none says no link: refused as lo's)
			if loopback && prefix.Contains(bare) && (!own.Is6() || !own.IsLinkLocalUnicast() || link == 0 || link == networkInterface.Index) {
				return selfMachine
			}
			if own.Is6() && !own.Is4In6() && prefix.Bits() <= 126 && bare == prefix.Addr() {
				return selfAnycast
			}
			// a /31 or /32 has no network or broadcast address: both of a /31 are hosts
			if bare.Is4() && own.Is4() && prefix.Bits() <= 30 && prefix.Contains(bare) &&
				(bare == prefix.Addr() || bare == lastAddress(prefix)) {
				return selfBroadcast
			}
		}
	}
	if isLinkScoped(address) && link == 0 {
		return selfLinkLocal
	}
	if d.reaches(address) {
		return selfMachine
	}
	if d.broadcasts(address) {
		return selfBroadcast
	}
	return ""
}

// zoneIndex reads a zone as a connect does (net's zoneCache.index): an interface's name, from the list given and else
// from the system; else the decimal digits it starts with, leading zeros and a rest after them allowed ("01", "1x"),
// at most 1<<30; else 0, which is no link. A zone that names no link is as ambiguous as none: the kernel may pick
// the loopback's, so what is refused for a loopback's link is refused for it.
func zoneIndex(zone string, interfaces []control.Interface) int {
	if zone == "" {
		return 0
	}
	for _, networkInterface := range interfaces {
		if networkInterface.Name == zone {
			return networkInterface.Index
		}
	}
	if networkInterface, err := net.InterfaceByName(zone); err == nil {
		return networkInterface.Index
	}
	var index int
	for i := 0; i < len(zone) && '0' <= zone[i] && zone[i] <= '9'; i++ {
		index = index*10 + int(zone[i]-'0')
		if index >= 1<<30 {
			return 1 << 30
		}
	}
	return index
}

// lastAddress is the broadcast address of an IPv4 prefix.
func lastAddress(prefix netip.Prefix) netip.Addr {
	bytes := prefix.Addr().As4()
	for bit := prefix.Bits(); bit < 32; bit++ {
		bytes[bit/8] |= 0x80 >> (bit % 8)
	}
	return netip.AddrFrom4(bytes)
}

// reachesItself asks the kernel which address it would send to this one from: a route to an address of the machine
// is a local one, and its source is that address (or loopback). A UDP socket is connected for the answer and closed;
// no packet leaves. An address there is no route to is nobody's.
func reachesItself(address netip.Addr) bool {
	conn, err := net.DialUDP(N.NetworkUDP, nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, selfProbePort)))
	if err != nil {
		return false
	}
	defer conn.Close()
	source := M.AddrFromNet(conn.LocalAddr()).Unmap().WithZone("")
	return source.IsValid() && (source.IsLoopback() || source == address.Unmap().WithZone(""))
}

// others is what of a destination is dialed: all of it for a connection that is none of the inbounds', the addresses
// without this machine's own for one that is, and an error where none is left. A name's addresses are taken one by
// one, as a route's reject by address would not: the public address of a name that has loopback beside it is dialed.
func (d *selfDialer) others(ctx context.Context, destination M.Socksaddr, addresses []netip.Addr) (string, []netip.Addr, error) {
	inbound := d.inbound(ctx)
	if inbound == "" {
		return "", addresses, nil
	}
	asked := addresses
	if len(asked) == 0 {
		if !destination.IsIP() {
			// nothing to connect to: the dialer under refuses a name, and a packet socket is checked by the packet
			return inbound, addresses, nil
		}
		asked = []netip.Addr{destination.Addr}
	}
	var (
		kept    []netip.Addr
		refused []string
	)
	for _, address := range asked {
		if reason := d.refuse(address); reason != "" {
			refused = append(refused, F.ToString(address, " (", reason, ")"))
			continue
		}
		kept = append(kept, address)
	}
	if len(refused) == 0 {
		return inbound, addresses, nil
	}
	if len(kept) == 0 {
		return inbound, nil, E.New("inbound/", inbound, " is not let to ", strings.Join(refused, ", "))
	}
	d.logger.InfoContext(ctx, "inbound/", inbound, " is not let to ", strings.Join(refused, ", "), ": left out")
	return inbound, kept, nil
}

func (d *selfDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	_, _, err := d.others(ctx, destination, nil)
	if err != nil {
		return nil, err
	}
	return d.dialer.DialContext(ctx, network, destination)
}

func (d *selfDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	_, destinationAddresses, err := d.others(ctx, destination, destinationAddresses)
	if err != nil {
		return nil, err
	}
	return d.dialer.DialParallelNetwork(ctx, network, destination, destinationAddresses, strategy, fallbackDelay)
}

// placeholder: a packet association opened for 0.0.0.0:0 (the legacy UoT's) names no destination yet; each datagram
// is asked for by its own address.
func placeholder(destination M.Socksaddr) M.Socksaddr {
	if destination.IsIP() && destination.Addr.IsUnspecified() && destination.Port == 0 {
		return M.Socksaddr{}
	}
	return destination
}

func (d *selfDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	inbound, _, err := d.others(ctx, placeholder(destination), nil)
	if err != nil {
		return nil, err
	}
	conn, err := d.dialer.ListenPacket(ctx, destination)
	if err != nil || inbound == "" {
		return conn, err
	}
	return d.packetConn(ctx, inbound, conn), nil
}

func (d *selfDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	inbound, destinationAddresses, err := d.others(ctx, placeholder(destination), destinationAddresses)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	conn, address, err := d.dialer.ListenSerialNetworkPacket(ctx, destination, destinationAddresses, strategy)
	if err != nil || inbound == "" {
		return conn, address, err
	}
	return d.packetConn(ctx, inbound, conn), address, nil
}

func (d *selfDialer) Upstream() any {
	return d.dialer
}

// selfPacketConn is an association of one of the inbounds: its socket is not connected, so the address it was opened
// for says nothing of the next datagram's. Each one is asked for, and one to this machine is dropped as if sent.
type selfPacketConn struct {
	N.NetPacketConn
	ctx     context.Context
	dialer  *selfDialer
	inbound string
	access  sync.Mutex
	asked   map[netip.Addr]*list.Element
	order   *list.List
	seen    uint64
	told    atomic.Bool
}

func (d *selfDialer) packetConn(ctx context.Context, inbound string, conn net.PacketConn) *selfPacketConn {
	return &selfPacketConn{
		NetPacketConn: bufio.NewPacketConn(conn),
		ctx:           ctx,
		dialer:        d,
		inbound:       inbound,
		asked:         make(map[netip.Addr]*list.Element),
		order:         list.New(),
		seen:          d.generation.Load(),
	}
}

type selfVerdict struct {
	address netip.Addr
	refused bool
}

// drop: the answer for an address is asked once for an association (a question to the kernel costs more than the
// datagram), for its last destinations.
func (c *selfPacketConn) drop(destination M.Socksaddr) bool {
	// what is no valid address is this machine's to a socket (a nil IP of a net.UDPAddr is the unspecified address)
	// and is dropped: a check that cannot read the destination does not let it pass
	if !destination.Addr.IsValid() {
		if c.told.CompareAndSwap(false, true) {
			c.dialer.logger.ErrorContext(c.ctx, "inbound/", c.inbound, " is not let to a datagram of no valid address (", destination, "): packets dropped")
		} else {
			c.dialer.logger.DebugContext(c.ctx, "dropped packet to no valid address")
		}
		return true
	}
	address := destination.Addr.Unmap()
	c.access.Lock()
	// the verdicts are of the network of their time: a change of the interfaces forgets them
	if generation := c.dialer.generation.Load(); generation != c.seen {
		c.seen = generation
		clear(c.asked)
		c.order.Init()
	}
	var (
		refused bool
		reason  string
		// the network the verdict is asked against
		seen = c.seen
	)
	element, known := c.asked[address]
	if known {
		c.order.MoveToFront(element)
		refused = element.Value.(selfVerdict).refused
	}
	c.access.Unlock()
	if !known {
		reason = c.dialer.refuse(address)
		refused = reason != ""
		c.access.Lock()
		// a verdict of the interfaces of before a change is used for this datagram and not kept
		_, again := c.asked[address]
		if !again && c.dialer.generation.Load() == seen && c.seen == seen {
			c.asked[address] = c.order.PushFront(selfVerdict{address, refused})
			for c.order.Len() > selfAsked {
				oldest := c.order.Back()
				delete(c.asked, oldest.Value.(selfVerdict).address)
				c.order.Remove(oldest)
			}
		}
		c.access.Unlock()
	}
	if !refused {
		return false
	}
	if reason == "" {
		reason = selfMachine
	}
	if c.told.CompareAndSwap(false, true) {
		c.dialer.logger.ErrorContext(c.ctx, "inbound/", c.inbound, " is not let to ", destination, " (", reason, "): packets dropped")
	} else {
		c.dialer.logger.DebugContext(c.ctx, "dropped packet to ", destination)
	}
	return true
}

func (c *selfPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if c.drop(M.SocksaddrFromNet(addr)) {
		return len(p), nil
	}
	return c.NetPacketConn.WriteTo(p, addr)
}

func (c *selfPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if c.drop(destination) {
		buffer.Release()
		return nil
	}
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *selfPacketConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	writer, created := bufio.CreatePacketBatchWriter(c.NetPacketConn)
	if !created {
		return nil, false
	}
	return &selfPacketBatchWriter{c, writer}, true
}

func (c *selfPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *selfPacketConn) Upstream() any {
	return c.NetPacketConn
}

type selfPacketBatchWriter struct {
	*selfPacketConn
	writer N.PacketBatchWriter
}

func (w *selfPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	writeIndex := 0
	for index, destination := range destinations {
		if w.drop(destination) {
			buffers[index].Release()
			continue
		}
		buffers[writeIndex] = buffers[index]
		destinations[writeIndex] = destination
		writeIndex++
	}
	if writeIndex == 0 {
		return nil
	}
	return w.writer.WritePacketBatch(buffers[:writeIndex], destinations[:writeIndex])
}

var (
	_ N.NetPacketConn           = (*selfPacketConn)(nil)
	_ N.PacketBatchWriteCreator = (*selfPacketConn)(nil)
)
