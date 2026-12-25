//go:build with_yggdrasil

// Package yggdrasil is an endpoint on the Yggdrasil mesh network (neko): the
// yggdrasil-go core (vendored in third_party, LGPLv3 with its linking exception)
// peers through sing-box dialers, and the WireGuard gVisor stack carries TCP and
// UDP to and from the node's 200::/7 address.
package yggdrasil

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/Arceliar/phony"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/ipv6rwc"
	"github.com/yggdrasil-network/yggdrasil-go/src/multicast"
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.YggdrasilEndpointOptions](registry, C.TypeYggdrasil, NewEndpoint)
}

var _ adapter.Endpoint = (*Endpoint)(nil)

var (
	// the whole Yggdrasil address space
	yggdrasilPrefix = netip.MustParsePrefix("200::/7")
	localHost       = netip.AddrFrom4([4]byte{127, 0, 0, 1})
)

type Endpoint struct {
	endpoint.Adapter
	ctx       context.Context
	router    adapter.Router
	logger    logger.ContextLogger
	core      *core.Core
	rwc       *ipv6rwc.ReadWriteCloser
	device    wireguard.Device
	address   netip.Addr
	started   atomic.Bool
	closed    chan struct{}
	dnsRouter adapter.DNSRouter
	peers     []*url.URL
	// inboundListed: only packets from inboundSources reach the stack, and the answers to what this node dialled
	// ([dialed]: netip.Addr → struct{}), never a new flow from those (neko)
	inboundListed  bool
	inboundSources []netip.Prefix
	dialedAccess   sync.RWMutex
	dialed         map[netip.Addr]time.Time
	// pumpIn holds it while it hands a packet to the device; Close takes it before it closes the device, so no
	// packet reaches a closed device (gVisor's stack has no dispatcher then and panics) (neko)
	delivering sync.Mutex
	// the local network's peers (neko): started with the endpoint, changed by SetMulticast, stopped before its core
	multicastAccess  sync.Mutex
	multicastOptions []option.YggdrasilMulticastOptions
	multicast        *localPeers
}

const (
	// an address this node dialled: its answers come in for this long after the last packet this node sent it (a
	// connection that runs for hours keeps it), and at most this many at once (neko)
	dialedFor = 10 * time.Minute
	dialedMax = 4096
)

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.YggdrasilEndpointOptions) (adapter.Endpoint, error) {
	privateKey, err := parsePrivateKey(options.PrivateKey)
	if err != nil {
		return nil, err
	}
	certificate, err := selfSignedCertificate(privateKey)
	if err != nil {
		return nil, E.Cause(err, "create the node certificate")
	}
	peerDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: true,
	})
	if err != nil {
		return nil, err
	}
	tlsClient, err := linkTLSClient(options.TLSFingerprint)
	if err != nil {
		return nil, err
	}
	setup := []core.SetupOption{
		// before the peers: their links dial through it
		core.LinkDialer{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return peerDialer.DialContext(ctx, network, M.ParseSocksaddr(address))
			},
			ListenPacket: func(ctx context.Context, network, address string) (net.PacketConn, error) {
				return peerDialer.ListenPacket(ctx, M.ParseSocksaddr(address))
			},
			TLSClient: tlsClient,
		},
		core.NodeInfoPrivacy(options.NodeInfoPrivacy),
		core.DebugPrivacy(options.DebugPrivacy),
	}
	if len(options.NodeInfo) > 0 {
		setup = append(setup, core.NodeInfo(options.NodeInfo))
	}
	for _, rawKey := range options.AllowedPublicKeys {
		key, err := hex.DecodeString(rawKey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, E.New("invalid allowed public key: ", rawKey)
		}
		setup = append(setup, core.AllowedPublicKey(key))
	}
	for _, listen := range options.Listen {
		setup = append(setup, core.ListenAddress(listen))
	}
	if pq, err := pqSetup(options.PQ); err != nil {
		return nil, err
	} else if pq != nil {
		setup = append(setup, *pq)
	}
	// peers are added in Start: the core dials them at once, and resolving a peer name
	// needs the DNS router, which is not running yet here
	peers := make([]*url.URL, 0, len(options.Peers))
	for _, peer := range options.Peers {
		peerURL, err := parsePeer(peer)
		if err != nil {
			return nil, err
		}
		peers = append(peers, peerURL)
	}
	if _, _, err = multicastSetup(options.Multicast); err != nil {
		return nil, err
	}
	yggCore, err := core.New(certificate, &coreLogger{logger}, setup...)
	if err != nil {
		return nil, E.Cause(err, "start the Yggdrasil core")
	}
	address, _ := netip.AddrFromSlice(yggCore.Address())
	rwc := ipv6rwc.NewReadWriteCloser(yggCore)
	ep := &Endpoint{
		Adapter:   endpoint.NewAdapterWithDialerOptions(C.TypeYggdrasil, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		ctx:       ctx,
		router:    router,
		logger:    logger,
		core:      yggCore,
		rwc:       rwc,
		address:   address,
		closed:    make(chan struct{}),
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		peers:     peers,

		multicastOptions: options.Multicast,
	}
	ep.inboundListed = options.InboundListed
	ep.inboundSources = options.InboundSources
	udpTimeout := time.Duration(options.UDPTimeout)
	if udpTimeout == 0 {
		udpTimeout = C.UDPTimeout
	}
	ep.device, err = wireguard.NewDevice(wireguard.DeviceOptions{
		Context:        ctx,
		Logger:         logger,
		Handler:        ep,
		UDPTimeout:     udpTimeout,
		ICMPTimeout:    C.ICMPTimeout,
		MTU:            uint32(rwc.MTU()),
		Address:        []netip.Prefix{netip.PrefixFrom(address, 128)},
		AllowedAddress: []netip.Prefix{yggdrasilPrefix},
	})
	if err != nil {
		yggCore.Stop()
		return nil, E.Cause(err, "create the network stack")
	}
	logger.Info("Yggdrasil address ", address, ", public key ", hex.EncodeToString(yggCore.PublicKey()))
	return ep, nil
}

// parsePrivateKey reads the 64-byte ed25519 key yggdrasil-go keeps in its config, or a 32-byte seed.
func parsePrivateKey(raw string) (ed25519.PrivateKey, error) {
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, E.New("private key is not hex")
	}
	switch len(key) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(key), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(key), nil
	default:
		return nil, E.New("private key must be 64 bytes (128 hex digits) or a 32-byte seed")
	}
}

// selfSignedCertificate is the node's TLS identity, as yggdrasil-go makes it from its key.
func selfSignedCertificate(privateKey ed25519.PrivateKey) (*tls.Certificate, error) {
	publicKey := privateKey.Public().(ed25519.PublicKey)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: hex.EncodeToString(publicKey)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: privateKey}, nil
}

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if err := e.device.Start(); err != nil {
		return err
	}
	scope.Add(e.Close)
	go e.pumpOut()
	go e.pumpIn()
	e.started.Store(true)
	for _, peer := range e.peers {
		err := e.core.AddPeer(peer, "")
		if err != nil && !errors.Is(err, core.ErrLinkAlreadyConfigured) {
			return E.Cause(err, "add peer ", peer.Redacted())
		}
	}
	e.multicastAccess.Lock()
	defer e.multicastAccess.Unlock()
	if len(e.multicastOptions) > 0 {
		mc, err := e.findLocalPeers(e.multicastOptions)
		if err != nil {
			// the mesh's peers still work: a local network that refuses the group is said, not fatal
			e.logger.Warn("multicast on the local network: ", err)
		} else {
			e.multicast = mc
		}
	}
	return nil
}

// localPeers is yggdrasil-go's multicast with the expressions its entries name their interfaces by (neko).
type localPeers struct {
	*multicast.Multicast
	interfaces []*regexp.Regexp
}

func (e *Endpoint) findLocalPeers(entries []option.YggdrasilMulticastOptions) (*localPeers, error) {
	setup, interfaces, err := multicastSetup(entries)
	if err != nil {
		return nil, err
	}
	mc, err := multicast.New(e.core, &coreLogger{e.logger}, setup...)
	if err != nil {
		return nil, err
	}
	return &localPeers{mc, interfaces}, nil
}

// SetMulticast replaces the entries of a running endpoint, none turning the local network's peers off (neko): no beacon
// goes out after it by the entries before, whose listeners close and which hear no other node within two seconds. The
// links made on an interface no entry names any more close; another password leaves them. The same entries again change
// nothing.
func (e *Endpoint) SetMulticast(entries []option.YggdrasilMulticastOptions) error {
	if _, _, err := multicastSetup(entries); err != nil {
		return err
	}
	e.multicastAccess.Lock()
	defer e.multicastAccess.Unlock()
	if !e.started.Load() {
		return E.New("Yggdrasil is not running")
	}
	if slices.Equal(entries, e.multicastOptions) && (e.multicast != nil || len(entries) == 0) {
		return nil
	}
	e.multicastOptions = slices.Clone(entries)
	if e.multicast != nil {
		e.multicast.retire(func() {
			// one taken by a listener before it closed
			e.multicastAccess.Lock()
			defer e.multicastAccess.Unlock()
			e.dropLocalLinks()
		})
		e.multicast = nil
	}
	e.dropLocalLinks()
	if len(entries) == 0 {
		return nil
	}
	mc, err := e.findLocalPeers(entries)
	if err != nil {
		return E.Cause(err, "multicast on the local network")
	}
	e.multicast = mc
	return nil
}

// every interface has a name
var noInterface = regexp.MustCompile(`^$`)

// dropLocalLinks closes the links multicast made on the interfaces that no entry names now. Both sides' are known by a
// link-local address and its interface; a peer the config names is kept apart by yggdrasil-go, which has no interface
// for it.
func (e *Endpoint) dropLocalLinks() {
	_, named, err := multicastSetup(e.multicastOptions)
	if err != nil {
		return
	}
	conns := map[string]net.Conn{}
	for _, peer := range e.core.PacketConn.PacketConn.Debug.GetPeers() {
		if peer.Conn != nil {
			conns[peer.Conn.RemoteAddr().String()] = peer.Conn
		}
	}
	for _, peer := range e.core.GetPeers() {
		link, address := localLink(peer.URI)
		if !address.IsLinkLocalUnicast() || address.Zone() == "" ||
			slices.ContainsFunc(named, func(name *regexp.Regexp) bool { return name.MatchString(address.Zone()) }) {
			continue
		}
		var err error
		if !peer.Inbound {
			err = e.core.RemovePeer(link, address.Zone())
		} else if conn := conns[link.Host]; conn != nil {
			// RemovePeer has no way to end a link that came in (it panics)
			err = conn.Close()
		}
		if err != nil && !errors.Is(err, core.ErrLinkNotConfigured) && !errors.Is(err, net.ErrClosed) {
			e.logger.Debug("close a link on the local network: ", err)
		}
	}
}

// localLink reads a link's URI as yggdrasil-go writes it. url.Parse refuses the zone of an interface whose name is not
// ASCII ("Беспроводная сеть" of a Russian Windows), though url.URL writes it.
func localLink(uri string) (link *url.URL, address netip.Addr) {
	scheme, host, _ := strings.Cut(uri, "://")
	host, err := url.PathUnescape(host)
	if err != nil {
		return nil, netip.Addr{}
	}
	at, err := netip.ParseAddrPort(host)
	if err != nil {
		return nil, netip.Addr{}
	}
	return &url.URL{Scheme: scheme, Host: host}, at.Addr()
}

// handshakeOver: a link taken before the listeners closed is known to the core by then, or gone (yggdrasil-go's six
// seconds).
const handshakeOver = 7 * time.Second

// retire ends it while the core goes on. yggdrasil-go's Stop leaves the listeners open for the core to close, but its
// next round closes those of an interface no entry names any more: none is named from now on, and it is stopped once
// that round has been. closed is called then, and once more for the links that were being made.
func (p *localPeers) retire(closed func()) {
	phony.Block(p.Multicast, func() {
		for _, name := range p.interfaces {
			*name = *noInterface
		}
	})
	go func() {
		// a round is at most two seconds away
		for range 50 {
			if len(p.Interfaces()) == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = p.Stop()
		closed()
		time.Sleep(handshakeOver)
		closed()
	}()
}

// multicastSetup reads the multicast entries as yggdrasil-go's module takes them, with their interfaces' expressions
// (neko).
func multicastSetup(entries []option.YggdrasilMulticastOptions) (setup []multicast.SetupOption, interfaces []*regexp.Regexp, err error) {
	for _, entry := range entries {
		if entry.Interface == "" {
			return nil, nil, E.New("multicast: an entry names no interface")
		}
		regex, err := regexp.Compile(entry.Interface)
		if err != nil {
			return nil, nil, E.Cause(err, "multicast: interface ", entry.Interface)
		}
		if len(entry.Password) > 64 {
			return nil, nil, E.New("multicast: the password is longer than 64 bytes")
		}
		setup = append(setup, multicast.MulticastInterface{
			Regex:    regex,
			Beacon:   entry.Beacon,
			Listen:   entry.Listen,
			Port:     entry.Port,
			Priority: entry.Priority,
			Password: entry.Password,
		})
		interfaces = append(interfaces, regex)
	}
	return setup, interfaces, nil
}

// parsePeer checks a peer URI before the start, where the core would only refuse it later.
func parsePeer(raw string) (*url.URL, error) {
	peerURL, err := url.Parse(raw)
	if err != nil {
		return nil, E.Cause(err, "parse peer ", raw)
	}
	switch peerURL.Scheme {
	case "tcp", "tls", "quic", "ws", "wss", "socks", "sockstls":
	default:
		return nil, E.New("peer ", raw, ": unsupported scheme ", peerURL.Scheme)
	}
	if peerURL.Host == "" {
		return nil, E.New("peer ", raw, ": missing host:port")
	}
	for _, key := range peerURL.Query()["key"] {
		if decoded, err := hex.DecodeString(key); err != nil || len(decoded) != ed25519.PublicKeySize {
			return nil, E.New("peer ", raw, ": key must be 64 hex digits")
		}
	}
	return peerURL, nil
}

// pumpOut moves the stack's outgoing packets into the mesh. It reads until the device is closed, also while the
// endpoint closes, and drops them then (neko): the stack may answer a packet pumpIn is delivering into a full queue,
// and Close waits for that delivery before it closes the device, so the queue must keep draining.
func (e *Endpoint) pumpOut() {
	mtu := e.rwc.MTU()
	bufs := [][]byte{make([]byte, mtu)}
	sizes := make([]int, 1)
	for {
		count, err := e.device.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		if count == 0 {
			continue
		}
		select {
		case <-e.closed:
			continue
		default:
		}
		e.sending(bufs[0][:sizes[0]])
		_, _ = e.rwc.Write(bufs[0][:sizes[0]])
	}
}

// pumpIn hands packets from the mesh to the stack. One buffer for all of them (neko): the device takes a packet
// before Write returns (gVisor's stack copies it into its own buffer, a system tun writes it out), so a copy per
// packet would only cost the allocation.
func (e *Endpoint) pumpIn() {
	buf := make([]byte, e.rwc.MTU())
	packets := [][]byte{nil}
	for {
		n, err := e.rwc.Read(buf)
		if err != nil {
			return
		}
		if !e.admits(buf[:n]) {
			continue
		}
		packets[0] = buf[:n]
		if !e.deliver(packets) {
			return
		}
	}
}

// deliver hands packets to the device unless the endpoint is closing; false once it is.
func (e *Endpoint) deliver(packets [][]byte) bool {
	e.delivering.Lock()
	defer e.delivering.Unlock()
	select {
	case <-e.closed:
		return false
	default:
	}
	if _, err := e.device.Write(packets, 0); err != nil {
		e.logger.Debug("yggdrasil: deliver: ", err)
	}
	return true
}

// Peers is the state of the node's peer links (neko): the configured peers with whether each is up, its latency and
// its last error, and the inbound ones. A client checks public peers with a node of its own before it takes them.
func (e *Endpoint) Peers() []core.PeerInfo {
	return e.core.GetPeers()
}

func (e *Endpoint) Close() error {
	select {
	case <-e.closed:
		return nil
	default:
		close(e.closed)
	}
	e.started.Store(false)
	e.multicastAccess.Lock()
	if e.multicast != nil {
		// its listeners go with the core
		_ = e.multicast.Stop()
		e.multicast = nil
	}
	e.multicastAccess.Unlock()
	e.core.Stop()
	e.rwc.Close()
	// a packet pumpIn read before the close is delivered or dropped before the device goes
	e.delivering.Lock()
	defer e.delivering.Unlock()
	return e.device.Close()
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !e.started.Load() {
		return nil, E.New("Yggdrasil is not ready yet")
	}
	if destination.IsDomain() {
		addresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv6Only})
		if err != nil {
			return nil, err
		}
		e.noteDialed(addresses...)
		return N.DialSerial(ctx, e.device, network, destination, addresses)
	}
	if !yggdrasilPrefix.Contains(destination.Addr) {
		return nil, E.New("yggdrasil: ", destination.Addr, " is not a Yggdrasil address (200::/7)")
	}
	e.logger.InfoContext(ctx, "outbound connection to ", destination)
	e.noteDialed(destination.Addr)
	return e.device.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !e.started.Load() {
		return nil, E.New("Yggdrasil is not ready yet")
	}
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if destination.IsIP() {
		e.noteDialed(destination.Addr)
	}
	return e.device.ListenPacket(ctx, destination)
}

// noteDialed keeps the addresses this node dials: with inbound_sources their answers still come in (neko).
func (e *Endpoint) noteDialed(addresses ...netip.Addr) {
	if !e.inboundListed {
		return
	}
	now := time.Now()
	e.dialedAccess.Lock()
	defer e.dialedAccess.Unlock()
	if e.dialed == nil {
		e.dialed = make(map[netip.Addr]time.Time)
	}
	if len(e.dialed)+len(addresses) > dialedMax {
		for address, at := range e.dialed {
			if now.Sub(at) > dialedFor {
				delete(e.dialed, address)
			}
		}
	}
	for _, address := range addresses {
		address = address.Unmap()
		if _, ok := e.dialed[address]; !ok && len(e.dialed) >= dialedMax {
			// full of addresses dialled within dialedFor: the one longest quiet goes, the new dial is answered
			var oldest netip.Addr
			var oldestAt time.Time
			for a, at := range e.dialed {
				if !oldest.IsValid() || at.Before(oldestAt) {
					oldest, oldestAt = a, at
				}
			}
			delete(e.dialed, oldest)
		}
		e.dialed[address] = now
	}
}

// answering: an address this node dialled within dialedFor.
func (e *Endpoint) answering(address netip.Addr) bool {
	e.dialedAccess.RLock()
	defer e.dialedAccess.RUnlock()
	at, ok := e.dialed[address]
	return ok && time.Since(at) <= dialedFor
}

// sending renews a dialled address this node sends a packet to, at most once a minute: what it still talks to
// stays answered (neko).
func (e *Endpoint) sending(packet []byte) {
	if !e.inboundListed || len(packet) < 40 || packet[0]>>4 != 6 {
		return
	}
	destination := netip.AddrFrom16([16]byte(packet[24:40]))
	now := time.Now()
	e.dialedAccess.RLock()
	at, ok := e.dialed[destination]
	e.dialedAccess.RUnlock()
	if !ok || now.Sub(at) < time.Minute {
		return
	}
	e.dialedAccess.Lock()
	if _, ok = e.dialed[destination]; ok {
		e.dialed[destination] = now
	}
	e.dialedAccess.Unlock()
}

// listed: inbound_sources has the address.
func (e *Endpoint) listed(address netip.Addr) bool {
	return slices.ContainsFunc(e.inboundSources, func(prefix netip.Prefix) bool { return prefix.Contains(address) })
}

// admits a packet from the mesh to the stack (neko): with inbound_sources, only from a listed address or one this
// node dialled. Any other sender gets no answer at all, not to a SYN (JudgeFlow), nor to a segment of no connection
// (the stack's reset) or an echo request, also at the node's /64.
func (e *Endpoint) admits(packet []byte) bool {
	if !e.inboundListed {
		return true
	}
	if len(packet) < 40 || packet[0]>>4 != 6 {
		return false
	}
	source := netip.AddrFrom16([16]byte(packet[8:24]))
	if e.listed(source) {
		return true
	}
	return e.answering(source)
}

// tun.Handler: connections from the mesh to this node's address

func (e *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	// from an address not listed, to any address of this node, the one this node dialled too: no answer at all,
	// not even a reset (neko)
	if e.inboundListed && !e.listed(source.Addr()) {
		return tun.FlowVerdict{Action: tun.ActionDrop}
	}
	if destination.Addr() != e.address {
		return tun.FlowVerdict{Action: tun.ActionReject}
	}
	return tun.FlowVerdict{Action: tun.ActionAccept}
}

func (e *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
}

func (e *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	// a connection to this node is a connection to the local host; IPv4 loopback, where
	// local services listen far more often than on ::1
	metadata.OriginDestination = destination
	metadata.Destination = M.SocksaddrFrom(localHost, destination.Port)
	e.logger.InfoContext(ctx, "inbound connection from ", source, " to port ", destination.Port)
	e.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (e *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	metadata.OriginDestination = destination
	metadata.Destination = M.SocksaddrFrom(localHost, destination.Port)
	conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination)
	e.logger.InfoContext(ctx, "inbound packet connection from ", source, " to port ", destination.Port)
	e.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

// coreLogger hands the core's log lines to sing-box.
type coreLogger struct{ logger.ContextLogger }

func (l *coreLogger) Printf(format string, args ...any) { l.Info(fmt.Sprintf(format, args...)) }
func (l *coreLogger) Println(args ...any)               { l.Info(fmt.Sprint(args...)) }
func (l *coreLogger) Infof(format string, args ...any)  { l.Info(fmt.Sprintf(format, args...)) }
func (l *coreLogger) Infoln(args ...any)                { l.Info(fmt.Sprint(args...)) }
func (l *coreLogger) Warnf(format string, args ...any)  { l.Warn(fmt.Sprintf(format, args...)) }
func (l *coreLogger) Warnln(args ...any)                { l.Warn(fmt.Sprint(args...)) }
func (l *coreLogger) Errorf(format string, args ...any) { l.Error(fmt.Sprintf(format, args...)) }
func (l *coreLogger) Errorln(args ...any)               { l.Error(fmt.Sprint(args...)) }
func (l *coreLogger) Debugf(format string, args ...any) { l.Debug(fmt.Sprintf(format, args...)) }
func (l *coreLogger) Debugln(args ...any)               { l.Debug(fmt.Sprint(args...)) }
func (l *coreLogger) Traceln(args ...any)               { l.Trace(fmt.Sprint(args...)) }

// pqSetup: the core's option for the endpoint's pq (ironwood's hybrid post-quantum sessions): none for off, answer
// only, or on.
func pqSetup(mode string) (*core.PQSessions, error) {
	switch mode {
	case "", "off":
		return nil, nil
	case "answer":
		return &core.PQSessions{AnswerOnly: true}, nil
	case "on":
		return &core.PQSessions{}, nil
	default:
		return nil, E.New("yggdrasil pq: off, answer or on, not ", mode)
	}
}
