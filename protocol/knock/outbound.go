// Package knock implements a port knocking outbound.
//
// The outbound is used as the `detour` of a proxy outbound. Before dialing the
// proxy server it sends a sequence of TCP SYNs / UDP datagrams to the same host,
// so a knockd-style firewall opens the real port for this client. A "spa" step
// sends one authenticated, non-replayable datagram instead (spa.go); "spa1m" the same with the
// time masked.
//
// A knock is repeated when the session breaks: after a default network change
// (new client address), when a dial fails on a cached knock, and once per
// silence episode when a connection gets no reply for `silence` after sending.
// SPA v2 knocks over the next carrier beside a dial that has not connected soon
// after the knock, and keeps the carrier that opened the node (hedge.go).
package knock

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const TypeKnock = "knock"

const (
	maxSteps        = 32
	defaultInterval = 200 * time.Millisecond
	defaultTTL      = 10 * time.Second
	maxPayload      = 1024
	// lower bound between forced knocks to the same host
	minReknockGap = 2 * time.Second
	// After a round of knocks that a dial did not get through (the node down, its port shut, the access refused), the
	// next round to that address waits: 2 s, then twice as long each time, at most 30 s. It spares the node's quotas
	// and the neighbours behind one CGNAT address, who share its rate limit. A dial through, another network or a
	// quiet minute starts it over (roundBook).
	minRoundGap = 2 * time.Second
	maxRoundGap = 30 * time.Second
	roundQuiet  = time.Minute
	// A TCP knock is abandoned before the kernel retransmits its SYN (initial
	// RTO is 1s): knockd counts any TCP packet, and a late SYN to the previous
	// port resets the sequence. The floor leaves time for protect() + connect().
	minTCPAttempt = 100 * time.Millisecond
	maxTCPAttempt = 800 * time.Millisecond
	// time for the server to run its start command before the real connection
	minSettle = 150 * time.Millisecond
)

// what the reference `knock` client sends to a UDP port
var defaultUDPPayload = []byte{0}

type Step struct {
	Port    uint16 `json:"port"`
	Network string `json:"network,omitempty"`
	Payload string `json:"payload,omitempty"`
}

type Options struct {
	option.DialerOptions
	Sequence []Step             `json:"sequence"`
	Interval badoption.Duration `json:"interval,omitempty"`
	TTL      badoption.Duration `json:"ttl,omitempty"`
	// Silence re-knocks once when a connection gets no reply this long after
	// sending. Zero disables it.
	Silence badoption.Duration `json:"silence,omitempty"`
	// SPAv2 replaces the sequence with raycontrol SPA v2 (spa2.go).
	SPAv2 *SPAv2Options `json:"spa_v2,omitempty"`
	// UDPPorts: UDP services of the node whose port rotates (udpports.go), SPA v2 only.
	UDPPorts []UDPPortSchedule `json:"udp_ports,omitempty"`
	// Hosts, when set, are the only ones knocked at (names or addresses); everything else is dialled plainly. A
	// name also covers the addresses it resolves to with this outbound's resolver, since a caller may resolve it
	// before dialling (a DNS server's domain_resolver, yggdrasil-go's quic://). A Yggdrasil endpoint dials the node
	// and, as a fallback, the node's public peers through this outbound: the peers must never get its SPA.
	Hosts []string `json:"hosts,omitempty"`
	// NodeAddresses: names-v1 (names.go), the node's addresses from its signed data. A name dialled through this
	// outbound is resolved once per attempt and knocked and dialled at an address of the answer only if it is one of
	// them; else, and when the name does not resolve, at these. Ignored with a detour, which resolves the name.
	NodeAddresses []string `json:"node_addresses,omitempty"`
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, TypeKnock, New)
}

type step struct {
	port    uint16
	udp     bool
	payload []byte
	// a Niko SPA v1 key: the datagram is built for each knock (spa.go)
	spaKey []byte
	// spaMasked: SPA v1m, the time masked (spa.go)
	spaMasked bool
}

// target is the knock state of one server address. The lock only guards the
// fields; it is never held while knocking.
type target struct {
	access    sync.Mutex
	lastKnock time.Time
	// the last knock over each SPA v2 carrier (reknock), and the network it went on (overAt)
	lastByCarrier       [3]time.Time
	byCarrierGeneration [3]uint64
	// when the last knock was sent (lastKnock is when it ended, the settle after it included), its carrier and
	// network (hedge.go)
	lastSent       time.Time
	lastCarrier    Carrier
	sentGeneration uint64
	// SPA v2: when a packet over each carrier last left (its TCP connection made and written for the TCP ones) and
	// on which network: what a connection got through after (hedge.go)
	wrote           [3]time.Time
	wroteGeneration [3]uint64
	generation      uint64
	inflight        chan struct{}
	// SPA v2: the access is renewed while the host is in use
	lastUse time.Time
	active  int
	renew   *time.Timer
	// SPA v3: v2 opened this address of the signed data after v3 did not (spa-v3 §6 p. 3): its knocks are v2 until
	// v2Until on that network (v2Generation), then v3 is tried again
	v2Until      time.Time
	v2Generation uint64
	// the last v2 packet sent here on a node that takes v3 (alone in a hold, beside v3 after it, a fallback's) and
	// its network: access it opened is v2's, so a dial on it proves nothing of v3 (v3Alone)
	lastV2At         time.Time
	lastV2Generation uint64
	// the last dial through after a knock of this outbound (passed)
	passedAt time.Time
	// the knock of a v3 half that failed, its round not yet counted (forgetBefore, endRound)
	pendingRound time.Time
}

// overAt is when the last knock over carrier on the network of generation ended (zero: none on it); t.access is
// held. Another carrier's knock on this network does not make an older one over this carrier this network's.
func (t *target) overAt(carrier Carrier, generation uint64) time.Time {
	if t.byCarrierGeneration[carrier] != generation {
		return time.Time{}
	}
	return t.lastByCarrier[carrier]
}

// roundBook holds the failed rounds of knocks to each address for all the knock outbounds of a box: the node's quota
// of knocks per device and its rate limit count every outbound's knocks, the profiles' and the tests' alike. Locked
// after a target's lock, never before. A nil book keeps nothing.
type roundBook struct {
	access sync.Mutex
	hosts  map[string]*rounds
	// a network change (any outbound's) starts every count over
	network uint64
}

// rounds: the rounds that failed in a row to one address on one network, the last at lastFailed; the next starts no
// sooner than next.
type rounds struct {
	failed     int
	network    uint64
	lastFailed time.Time
	next       time.Time
}

// roundBookAccess orders the outbounds of a box looking for their book.
var roundBookAccess sync.Mutex

// roundBookFrom is the box's book, made by its first knock outbound; without a registry in ctx, a book of its own.
func roundBookFrom(ctx context.Context) *roundBook {
	roundBookAccess.Lock()
	defer roundBookAccess.Unlock()
	if book := service.PtrFromContext[roundBook](ctx); book != nil {
		return book
	}
	book := &roundBook{hosts: make(map[string]*rounds)}
	if service.RegistryFromContext(ctx) != nil {
		service.MustRegisterPtr(ctx, book)
	}
	return book
}

// failed counts a round to host, its knock sent at knockedAt, as failed and sets when the next may start.
func (b *roundBook) failed(host string, knockedAt, now time.Time) {
	if b == nil {
		return
	}
	b.access.Lock()
	defer b.access.Unlock()
	r := b.hosts[host]
	if r == nil {
		r = &rounds{}
		b.hosts[host] = r
	}
	if r.network != b.network || now.Sub(r.lastFailed) > roundQuiet {
		r.failed = 0
	}
	r.network, r.lastFailed = b.network, now
	r.failed++
	gap := maxRoundGap
	if r.failed <= 5 {
		gap = min(minRoundGap<<(r.failed-1), maxRoundGap)
	}
	r.next = knockedAt.Add(gap)
}

// passed: a dial to host got through after a knock; its next failure counts from one.
func (b *roundBook) passed(host string) {
	if b == nil {
		return
	}
	b.access.Lock()
	delete(b.hosts, host)
	b.access.Unlock()
}

// wait is how long a new round to host must wait, and how many failed before it.
func (b *roundBook) wait(host string, now time.Time) (time.Duration, int) {
	if b == nil {
		return 0, 0
	}
	b.access.Lock()
	defer b.access.Unlock()
	r := b.hosts[host]
	if r == nil || r.network != b.network {
		return 0, 0
	}
	return r.next.Sub(now), r.failed
}

// newNetwork starts every count over.
func (b *roundBook) newNetwork() {
	if b == nil {
		return
	}
	b.access.Lock()
	b.network++
	clear(b.hosts)
	b.access.Unlock()
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	ctx            context.Context
	logger         logger.ContextLogger
	dialer         N.Dialer
	hasDetour      bool
	detour         string
	domainResolver *option.DomainResolveOptions
	steps          []step
	spa2           *spa2Params
	udpPorts       map[uint16]*portSchedule
	// the SPA v2 carrier that opened the node on this network (spa-v2.md §10); on a network change and in a new
	// core the first of carriers again, or the one the cache file keeps for the network (hedge.go)
	spa2Carrier atomic.Int32
	carriers    []Carrier
	interval    time.Duration
	ttl         time.Duration
	silence     time.Duration

	// bumped on network changes, knocks of an older generation are stale
	generation atomic.Uint64

	access  sync.Mutex
	targets map[string]*target
	// the failed rounds of the box's knock outbounds (roundBook)
	rounds *roundBook
	// TCP connections to a node still waiting for its first bytes (handshakes.go)
	handshakes handshakeGate
	// SPA v2: the state of the network in use, what the memory of carriers gave for it (hedge.go)
	sessionAccess sync.Mutex
	session       netSession

	// the only hosts knocked at (Options.Hosts); nil: all
	hosts *knockHosts
	// the node's addresses (Options.NodeAddresses, names.go); nil: names are resolved as any other
	node *nodeAddresses
	// the node's signed addresses (node_addresses) with or without a detour: SPA v3 knocks at them through one, and
	// only at them does v2 follow a v3 that opened nothing (spa3.go)
	signedAddrs *nodeAddresses
	// tests: the dial after the knock (a node that drops the SYN until the right knock)
	testDialPeer func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)
	// tests: the network in use (hedge.go)
	testNetwork func() string
}

// knockHosts: Options.Hosts, names in lower case and addresses, with what the names resolved to
type knockHosts struct {
	names map[string]bool
	addrs map[netip.Addr]bool

	access  sync.Mutex
	lookups map[string]*hostLookup
}

type hostLookup struct {
	// what the name resolved to last; a failed lookup keeps them (the node's addresses stay knocked at)
	addrs []netip.Addr
	// the last successful lookup, and the last one at all
	resolved, tried time.Time
	// closed when the running lookup ends: the dials that wait take its result
	inflight chan struct{}
}

const (
	// what a listed name resolved to counts this long for an address it does not hold
	hostLookupTTL = 5 * time.Minute
	// an address matching none of them looks the names up again, at most this often
	hostLookupRetry = 10 * time.Second
	// a lookup holds a dial this long at most (the name may be what this network drops)
	hostLookupTimeout = 3 * time.Second
)

func parseHosts(hosts []string) *knockHosts {
	if len(hosts) == 0 {
		return nil
	}
	h := &knockHosts{names: map[string]bool{}, addrs: map[netip.Addr]bool{}, lookups: map[string]*hostLookup{}}
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
		if host == "" {
			continue
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			h.addrs[addr.Unmap()] = true
		} else {
			h.names[host] = true
		}
	}
	return h
}

// plain: a destination outside Options.Hosts, dialled without a knock. An address is matched against the listed
// addresses and what the listed names resolve to; a name that does not resolve covers nothing
func (o *Outbound) plain(ctx context.Context, destination M.Socksaddr) bool {
	h := o.hosts
	if h == nil {
		return false
	}
	if destination.IsFqdn() {
		return !h.names[strings.ToLower(strings.TrimSuffix(destination.Fqdn, "."))]
	}
	addr := destination.Addr.Unmap()
	// nothing to knock at (ListenPacket on 0.0.0.0) is left to the dial path, as without a list
	if !addr.IsValid() || addr.IsUnspecified() || h.addrs[addr] {
		return false
	}
	for name := range h.names {
		if slices.Contains(o.hostAddrs(ctx, name, addr), addr) {
			return false
		}
	}
	return true
}

// hostAddrs: what the listed name resolves to, from the cache while it holds [want] and is fresh, or was looked up
// less than hostLookupRetry ago; otherwise looked up again, one lookup per name at a time. A failed lookup keeps
// the addresses of the last good one
func (o *Outbound) hostAddrs(ctx context.Context, name string, want netip.Addr) []netip.Addr {
	h := o.hosts
	h.access.Lock()
	l := h.lookups[name]
	if l == nil {
		l = &hostLookup{}
		h.lookups[name] = l
	}
	if !l.tried.IsZero() && (time.Since(l.tried) < hostLookupRetry ||
		time.Since(l.resolved) < hostLookupTTL && slices.Contains(l.addrs, want)) {
		addrs := l.addrs
		h.access.Unlock()
		return addrs
	}
	if wait := l.inflight; wait != nil {
		h.access.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
		}
		h.access.Lock()
		addrs := l.addrs
		h.access.Unlock()
		return addrs
	}
	done := make(chan struct{})
	l.inflight = done
	h.access.Unlock()

	lookupCtx, cancel := context.WithTimeout(ctx, hostLookupTimeout)
	resolved, err := o.lookup(lookupCtx, name)
	cancel()
	if err != nil {
		o.logger.DebugContext(ctx, "knock: resolve ", name, ": ", err)
	}

	h.access.Lock()
	defer h.access.Unlock()
	now := time.Now()
	l.tried = now
	if err == nil && len(resolved) > 0 {
		// a copy: the resolver's slice may be its cache
		addrs := make([]netip.Addr, 0, len(resolved))
		for _, addr := range resolved {
			addrs = append(addrs, addr.Unmap())
		}
		l.addrs, l.resolved = addrs, now
	}
	l.inflight = nil
	close(done)
	return l.addrs
}

func New(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	var (
		steps []step
		spa2  *spa2Params
		err   error
	)
	if options.SPAv2 != nil {
		if len(options.Sequence) > 0 {
			return nil, E.New("knock: spa_v2 and sequence are exclusive")
		}
		spa2, err = parseSPAv2(*options.SPAv2)
	} else {
		steps, err = parseSequence(options.Sequence)
	}
	if err != nil {
		return nil, err
	}
	udpPorts, err := parseUDPPorts(options.UDPPorts, spa2)
	if err != nil {
		return nil, err
	}
	node, err := parseNodeAddresses(options.NodeAddresses)
	if err != nil {
		return nil, err
	}
	signedAddrs := node
	if options.Detour != "" {
		// through a detour (a chain's later hop, a mesh) the name is the detour's to resolve, as resolve() leaves
		// it: a lookup here would ask the local network for the node behind the chain (neko)
		node = nil
	}
	interval := time.Duration(options.Interval)
	if interval <= 0 {
		interval = defaultInterval
	}
	ttl := time.Duration(options.TTL)
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if spa2 != nil {
		// the server's window; renewals (spa2.go) keep it open while in use
		ttl = spa2.access() * 9 / 10
	}
	silence := time.Duration(options.Silence)
	if silence < 0 {
		silence = 0
	}
	// Without a detour the server address is resolved here, so that the knocks
	// and the real connection go to the same IP.
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, false)
	if err != nil {
		return nil, err
	}
	// SPA v2: the carriers the node takes, in their order (UDP for port knocking and SPA v1)
	carriers := []Carrier{CarrierUDP}
	if options.SPAv2 != nil {
		carriers = options.SPAv2.CarrierOrder()
	}
	o := &Outbound{
		Adapter:        outbound.NewAdapterWithDialerOptions(TypeKnock, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		ctx:            ctx,
		logger:         logger,
		dialer:         outboundDialer,
		hasDetour:      options.Detour != "",
		detour:         options.Detour,
		domainResolver: options.DomainResolver,
		steps:          steps,
		spa2:           spa2,
		udpPorts:       udpPorts,
		interval:       interval,
		ttl:            ttl,
		silence:        silence,
		hosts:          parseHosts(options.Hosts),
		node:           node,
		signedAddrs:    signedAddrs,
		targets:        make(map[string]*target),
		rounds:         roundBookFrom(ctx),
		carriers:       carriers,
	}
	o.spa2Carrier.Store(int32(carriers[0]))
	return o, nil
}

func parseSequence(sequence []Step) ([]step, error) {
	if len(sequence) == 0 {
		return nil, E.New("knock: empty sequence")
	}
	if len(sequence) > maxSteps {
		return nil, E.New("knock: too many steps: ", len(sequence))
	}
	steps := make([]step, 0, len(sequence))
	for i, s := range sequence {
		if s.Port == 0 {
			return nil, E.New("knock: step ", i+1, ": missing port")
		}
		var parsed step
		parsed.port = s.Port
		switch strings.ToLower(s.Network) {
		case "", N.NetworkTCP:
		case N.NetworkUDP:
			parsed.udp = true
		case "spa", "spa1m":
			parsed.udp = true
			key, err := hex.DecodeString(s.Payload)
			if err != nil || len(key) != spaKeySize {
				return nil, E.New("knock: step ", i+1, ": spa needs a 32-byte hex key")
			}
			parsed.spaKey = key
			parsed.spaMasked = strings.EqualFold(s.Network, "spa1m")
			steps = append(steps, parsed)
			continue
		default:
			return nil, E.New("knock: step ", i+1, ": unknown network: ", s.Network)
		}
		if s.Payload != "" {
			if !parsed.udp {
				return nil, E.New("knock: step ", i+1, ": payload is only supported for udp")
			}
			payload, err := hex.DecodeString(s.Payload)
			if err != nil {
				return nil, E.Cause(err, "knock: step ", i+1, ": decode payload")
			}
			if len(payload) > maxPayload {
				return nil, E.New("knock: step ", i+1, ": payload too large")
			}
			parsed.payload = payload
		}
		steps = append(steps, parsed)
	}
	return steps, nil
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	plain := o.plain(ctx, destination)
	if o.node != nil && !plain {
		return o.dialNode(ctx, network, destination)
	}
	if targets := o.detourTargets(destination); targets != nil && !plain {
		return o.dialTargets(o.withServerName(ctx, destination.Fqdn), network, targets)
	}
	if destination.IsFqdn() {
		ctx = o.withServerName(ctx, destination.Fqdn)
	}
	destination, err := o.resolve(ctx, destination)
	if err != nil {
		return nil, err
	}
	if plain {
		return o.dialer.DialContext(ctx, network, destination)
	}
	return o.dialResolved(ctx, network, destination)
}

// dialResolved knocks at an address and dials it
func (o *Outbound) dialResolved(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if o.spa2 != nil {
		return o.dialSPA2(ctx, network, destination)
	}
	knocked, err := o.knock(ctx, destination, false)
	if err != nil {
		return nil, err
	}
	conn, err := o.dialer.DialContext(ctx, network, destination)
	if err != nil && !knocked {
		// the cached knock may be stale (window closed, server restarted): knock and retry once
		o.logger.DebugContext(ctx, "dial after cached knock failed, knocking again: ", err)
		if _, knockErr := o.knock(ctx, destination, true); knockErr != nil {
			return nil, err
		}
		conn, err = o.dialer.DialContext(ctx, network, destination)
	}
	if err != nil {
		// the port may need a moment more, knock again on the next attempt
		o.forget(ctx, destination)
		return nil, err
	}
	o.passed(destination)
	if N.NetworkName(network) == N.NetworkUDP {
		// e.g. WireGuard with one peer dials its UDP socket
		return o.watchConn(conn, destination), nil
	}
	// A broken TCP session errors out and the reconnect knocks; established
	// TCP survives a closed window via conntrack, and silence after a write is
	// normal there (uploads), so TCP connections are returned unwrapped.
	return conn, nil
}

func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	plain := o.plain(ctx, destination)
	var err error
	if o.node != nil && !plain && knockable(destination) {
		// a datagram's peer is one address: the first of the attempt (UDP tells nothing of the next one's need)
		targets, name := o.nodeTargets(ctx, destination)
		if len(targets) == 0 {
			return nil, E.New("knock: no address for ", destination)
		}
		ctx = o.withServerName(ctx, name)
		destination = targets[0]
	} else if targets := o.detourTargets(destination); targets != nil && !plain {
		// SPA v3 through a detour: the node's first signed address (spa-v3 §6)
		ctx = o.withServerName(ctx, destination.Fqdn)
		destination = targets[0]
	} else {
		if destination.IsFqdn() {
			ctx = o.withServerName(ctx, destination.Fqdn)
		}
		destination, err = o.resolve(ctx, destination)
		if err != nil {
			return nil, err
		}
	}
	// e.g. multi-peer WireGuard listens on 0.0.0.0, there is nothing to knock at
	if plain || !knockable(destination) {
		return o.dialer.ListenPacket(ctx, destination)
	}
	_, err = o.knock(ctx, destination, false)
	if err != nil {
		return nil, err
	}
	packetConn, err := o.dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	if o.spa2 != nil {
		// the flow's first answer shows which carrier opened the node (hedge.go)
		packetConn = o.trackPacketConn(packetConn, destination, o.answerFor(ctx, destination, o.knockedV2(ctx, destination)))
	}
	if o.silence <= 0 {
		return packetConn, nil
	}
	return &silentPacketConn{PacketConn: packetConn, watchdog: o.newWatchdog(destination)}, nil
}

// InterfaceUpdated is called when the default network changes. The server
// only opened the port for the old client address, so every knock is stale.
// It must not block: sing-box calls it from ResetNetwork.
func (o *Outbound) InterfaceUpdated(ctx context.Context) {
	// a new network: the first carrier again, or the one the memory keeps for it (hedge.go), which the first knock
	// of the new generation looks up; set before the generation turns, so that it never undoes that
	o.spa2Carrier.Store(int32(o.carriers[0]))
	o.generation.Add(1)
	o.rounds.newNetwork()
	if o.spa2 != nil {
		// SPA v2: hosts in use get a packet from the new address at once
		go o.renewInUse()
	}
}

func knockable(destination M.Socksaddr) bool {
	if destination.Port == 0 {
		return false
	}
	return destination.IsFqdn() || destination.Addr.IsValid() && !destination.Addr.IsUnspecified()
}

func (o *Outbound) resolve(ctx context.Context, destination M.Socksaddr) (M.Socksaddr, error) {
	if !destination.IsFqdn() || o.hasDetour {
		return destination, nil
	}
	addresses, err := o.lookup(ctx, destination.Fqdn)
	if err != nil {
		return M.Socksaddr{}, err
	}
	if len(addresses) == 0 {
		return M.Socksaddr{}, E.New("knock: no address for ", destination.Fqdn)
	}
	return M.SocksaddrFrom(addresses[0], destination.Port), nil
}

// lookup resolves a name with this outbound's resolver (domain_resolver)
func (o *Outbound) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	queryOptions, err := dialer.NewDNSQueryOptions(o.ctx, o.domainResolver, false)
	if err != nil {
		return nil, err
	}
	return service.FromContext[adapter.DNSRouter](o.ctx).Lookup(ctx, name, queryOptions)
}

func (o *Outbound) target(host string) *target {
	o.access.Lock()
	defer o.access.Unlock()
	t, loaded := o.targets[host]
	if !loaded {
		t = &target{}
		o.targets[host] = t
	}
	return t
}

func (o *Outbound) forget(ctx context.Context, destination M.Socksaddr) {
	o.forgetBefore(ctx, destination, time.Now())
}

// errOwnTimeout is the cause of a dial the outbound gave up on by its own deadline: a node's address (dialTargets), the
// v3 half of an attempt (dialSPA2). A knock that opened nothing runs into it (the SYN dropped).
var errOwnTimeout = errors.New("knock: no answer in the time the outbound gives")

// nodesFailure: whether a dial that failed under ctx says anything of the node. A dial that failed on its own does
// (a refusal, or the dialer's own timeout on a dropped SYN), and one the outbound gave up on (errOwnTimeout); one
// its caller ended does not: cancelled (a lost happy-eyeballs race, a closed connection), or out of the caller's time
// (a URL test of a few seconds on a node alive but slow must not hold every profile's dials back).
func nodesFailure(ctx context.Context) bool {
	return ctx.Err() == nil || errors.Is(context.Cause(ctx), errOwnTimeout)
}

// roundGoesOnKey marks a dial whose failure is not the round's end: the v3 half of an attempt that tries v2 next
// (dialSPA2)
type roundGoesOnKey struct{}

func withRoundGoesOn(ctx context.Context) context.Context {
	return context.WithValue(ctx, roundGoesOnKey{}, true)
}

func roundGoesOn(ctx context.Context) bool {
	goesOn, _ := ctx.Value(roundGoesOnKey{}).(bool)
	return goesOn
}

// forgetBefore drops the knock unless it finished after attempt, the start of
// the dial that failed: a knock sent after it (by a parallel dial) is not
// disproved by this failure, and dropping it would make every dial knock anew.
//
// The knock dropped is a failed round (roundBook.failed) when it was one of this network and no dial got through after it:
// a knock that opened the access and then ran out is no failure. The parallel dials that fail with it count once,
// the first drops it. Only a dial that says something of the node counts (nodesFailure). The v3 half of an attempt
// that goes on with v2 (roundGoesOn) leaves its round pending: the v2 half counts it, or endRound when no v2 comes.
func (o *Outbound) forgetBefore(ctx context.Context, destination M.Socksaddr, attempt time.Time) {
	t := o.target(destination.AddrString())
	t.access.Lock()
	if !t.lastKnock.After(attempt) {
		if !t.lastKnock.IsZero() && t.generation == o.generation.Load() && t.passedAt.Before(t.lastKnock) &&
			nodesFailure(ctx) {
			if roundGoesOn(ctx) {
				t.pendingRound = t.lastKnock
			} else {
				o.rounds.failed(destination.AddrString(), t.lastKnock, time.Now())
				t.pendingRound = time.Time{}
			}
		}
		t.lastKnock = time.Time{}
	}
	t.access.Unlock()
}

// endRound counts the round the v3 half left pending (forgetBefore) when no v2 half comes after it, under the same
// rules: a knock of this network, nothing through since, a failure that says something of the node.
func (o *Outbound) endRound(ctx context.Context, destination M.Socksaddr) {
	t := o.target(destination.AddrString())
	t.access.Lock()
	if !t.pendingRound.IsZero() && t.generation == o.generation.Load() && t.passedAt.Before(t.pendingRound) &&
		nodesFailure(ctx) {
		o.rounds.failed(destination.AddrString(), t.pendingRound, time.Now())
	}
	t.pendingRound = time.Time{}
	t.access.Unlock()
}

// passed: a dial after a knock got through; the next failure counts from one.
func (o *Outbound) passed(destination M.Socksaddr) {
	t := o.target(destination.AddrString())
	t.access.Lock()
	t.passedAt = time.Now()
	t.pendingRound = time.Time{}
	o.rounds.passed(destination.AddrString())
	t.access.Unlock()
}

// cached reports whether a knock to the host is still considered valid.
func (o *Outbound) cached(destination M.Socksaddr) bool {
	t := o.target(destination.AddrString())
	t.access.Lock()
	defer t.access.Unlock()
	return !t.lastKnock.IsZero() && t.generation == o.generation.Load() && time.Since(t.lastKnock) < o.ttl
}

// knock sends the sequence to the host unless a knock is still valid (with
// force: unless it was sent just now) and reports whether it sent one.
// Concurrent callers share one knock in flight.
//
// A round's first knock (not forced) waits the pause after failed rounds (roundBook); the knocks within a round (a
// forced one after a cached knock failed, the reknocks over the carriers), renewals and the watchdog's do not.
func (o *Outbound) knock(ctx context.Context, destination M.Socksaddr, force bool) (bool, error) {
	// the carrier the memory keeps for this network, before the first knock on it (hedge.go)
	o.recall()
	return o.knockOver(ctx, destination, force, o.carrier())
}

// knockOver is knock over the given SPA v2 carrier (the sequence for port knocking and SPA v1).
func (o *Outbound) knockOver(ctx context.Context, destination M.Socksaddr, force bool, carrier Carrier) (bool, error) {
	send := o.sendSequence
	if o.spa2 != nil {
		send = func(ctx context.Context, destination M.Socksaddr) error {
			return o.sendSPA2Over(ctx, destination, carrier)
		}
	}
	return o.knockOnce(ctx, destination, func(t *target, waited bool) bool {
		since := time.Since(t.lastKnock)
		// after waiting for a knock in flight: re-check, it may have failed or become stale
		return since < o.ttl && (!force || waited) || since < minReknockGap
	}, carrier, send, !force)
}

// carrier is the SPA v2 carrier in use on this network (UDP for SPA v1 and port knocking).
func (o *Outbound) carrier() Carrier {
	return Carrier(o.spa2Carrier.Load())
}

// reknock sends again over carrier after a dial that started at attempt
// failed, unless a knock over the same carrier finished after that (a parallel
// dial already sent one, which this dial did not wait for): a slot turn that
// breaks many dials at once sends one packet, not one per dial.
func (o *Outbound) reknock(ctx context.Context, destination M.Socksaddr, attempt time.Time, carrier Carrier, send func(context.Context, M.Socksaddr) error) (bool, error) {
	return o.knockOnce(ctx, destination, func(t *target, _ bool) bool {
		return t.overAt(carrier, o.generation.Load()).After(attempt)
	}, carrier, send, false)
}

// knockOnce runs send unless fresh (called under the target's lock, only for a
// knock of this network) says the access is fresh; concurrent callers share
// one send in flight and re-check after it. A paced send waits the pause after failed rounds.
func (o *Outbound) knockOnce(ctx context.Context, destination M.Socksaddr, fresh func(t *target, waited bool) bool, carrier Carrier, send func(context.Context, M.Socksaddr) error, paced bool) (bool, error) {
	t := o.target(destination.AddrString())
	waited := false
	for {
		t.access.Lock()
		generation := o.generation.Load()
		if !t.lastKnock.IsZero() && t.generation == generation && fresh(t, waited) {
			t.access.Unlock()
			return false, nil
		}
		if t.inflight == nil {
			// a round after failed ones waits its turn; a caller whose time runs out first is told so at once
			if wait, rounds := o.rounds.wait(destination.AddrString(), time.Now()); paced && wait > 0 {
				t.access.Unlock()
				if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
					return false, E.New("knock: ", destination.AddrString(), " did not open after ", rounds,
						" round(s), the next in ", wait.Round(100*time.Millisecond))
				}
				if err := sleep(ctx, wait); err != nil {
					return false, err
				}
				continue
			}
			done := make(chan struct{})
			t.inflight = done
			// an answer may come before the send returns (the settle after the packet)
			sent := time.Now()
			t.lastSent, t.lastCarrier, t.sentGeneration = sent, carrier, generation
			t.access.Unlock()
			if o.spa2 != nil {
				o.countKnock(sent)
			}
			err := send(ctx, destination)
			t.access.Lock()
			t.inflight = nil
			if err == nil {
				// a network change during the knock leaves it stale
				t.lastKnock = time.Now()
				t.lastByCarrier[carrier] = t.lastKnock
				t.byCarrierGeneration[carrier] = generation
				t.generation = generation
				if o.spa2 != nil {
					o.scheduleRenewal(t, destination)
				}
			}
			t.access.Unlock()
			close(done)
			return err == nil, err
		}
		inflight := t.inflight
		t.access.Unlock()
		select {
		case <-inflight:
			waited = true
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
}

// sendSequence knocks the steps strictly in order: a step starts only after
// the previous one is over and at least `interval` after it started.
func (o *Outbound) sendSequence(ctx context.Context, destination M.Socksaddr) error {
	if o.spa2 != nil {
		return o.sendSPA2(ctx, destination)
	}
	o.logger.InfoContext(ctx, "knocking ", destination.AddrString(), " (", len(o.steps), " steps)")
	for i, s := range o.steps {
		started := time.Now()
		o.send(ctx, M.Socksaddr{Addr: destination.Addr, Fqdn: destination.Fqdn, Port: s.port}, s)
		if i == len(o.steps)-1 {
			break
		}
		err := sleep(ctx, o.interval-time.Since(started))
		if err != nil {
			return err
		}
	}
	// give the firewall time to apply the rule before the real connection
	return sleep(ctx, max(o.interval, minSettle))
}

// send knocks one step; it reports whether a UDP datagram failed to leave (a TCP step's answer means nothing).
func (o *Outbound) send(ctx context.Context, destination M.Socksaddr, s step) error {
	if s.udp {
		packetConn, err := o.dialer.ListenPacket(ctx, destination)
		if err != nil {
			o.logger.DebugContext(ctx, "knock udp ", destination, ": ", err)
			return err
		}
		defer packetConn.Close()
		var addr net.Addr = destination
		if destination.IsIP() {
			addr = destination.UDPAddr()
		}
		payload := s.payload
		if s.spaKey != nil {
			payload = spaPacket(s.spaKey, s.spaMasked)
		} else if len(payload) == 0 {
			payload = defaultUDPPayload
		}
		_, err = packetConn.WriteTo(payload, addr)
		if err != nil {
			o.logger.DebugContext(ctx, "knock udp ", destination, ": ", err)
		}
		return err
	}
	// Like `knock`: one SYN, no waiting for the handshake. A dropped port
	// never answers, so the attempt is cut before the SYN is retransmitted.
	dialCtx, cancel := context.WithTimeout(ctx, tcpAttemptTimeout(o.interval))
	defer cancel()
	conn, err := o.dialer.DialContext(dialCtx, N.NetworkTCP, destination)
	if err == nil {
		// an open knock port; knockd needs `tcpflags = syn` to ignore our FIN
		conn.Close()
	}
	return nil
}

func tcpAttemptTimeout(interval time.Duration) time.Duration {
	return min(max(interval, minTCPAttempt), maxTCPAttempt)
}

func sleep(ctx context.Context, duration time.Duration) error {
	if duration <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// watchdog re-knocks a UDP session once when data was sent but nothing came
// back for `silence`, then checks after another `silence` whether the server
// answers again. It re-arms only after a reply, so a dead server is knocked
// once per session. Long-lived UDP transports (WireGuard, QUIC) keep one
// socket and never dial again, so this is their only way back.
type watchdog struct {
	outbound    *Outbound
	destination M.Socksaddr
	lastRead    atomic.Int64
	pending     atomic.Bool
	knocked     atomic.Bool
	closed      atomic.Bool
	// SPA v2: the carrier of the re-knock under way (-1: none), the one in use then, when it began and on which
	// network (hedge.go)
	carrier, from atomic.Int32
	reknockAt     atomic.Int64
	generation    atomic.Uint64
	// SPA v2: the re-knocks of this silence that went unanswered, and whether the last one moved the carrier; the
	// watchdog arms again after each (hedge.go silenceCarrier), at most once per carrier and once more
	unanswered atomic.Int32
	rotated    atomic.Bool
	// whether the silence began on a network where a connection had got through: its carrier is not kept then
	silenceProven atomic.Bool
}

func (o *Outbound) newWatchdog(destination M.Socksaddr) *watchdog {
	// neko: no read yet. The time of creation stood here, and where the clock is coarse (Windows) a write right
	// after the dial (WireGuard's handshake) fell in the same tick: it looked answered, and the first silence of the
	// session was never knocked for
	w := &watchdog{outbound: o, destination: destination}
	w.carrier.Store(-1)
	return w
}

func (w *watchdog) onRead() {
	w.lastRead.Store(time.Now().UnixNano())
	// any answer ends the silence, a re-knock's or not
	if w.unanswered.Load() != 0 {
		w.unanswered.Store(0)
	}
	if w.knocked.CompareAndSwap(true, false) {
		o := w.outbound
		o.logger.Info("server ", w.destination.AddrString(), " answers again after re-knock")
		// SPA v2: the re-knock's carrier opened it, and is used on this network from now on
		// only when its packet left before this answer: an answer to the access before it proves nothing
		if carrier := w.carrier.Swap(-1); carrier >= 0 &&
			o.wroteSince(w.destination, Carrier(carrier), time.Unix(0, w.reknockAt.Load()), w.generation.Load()) {
			kind := creditSave
			if w.silenceProven.Load() {
				kind = creditProcess
			}
			o.useCarrier(o.ctx, w.destination, Carrier(w.from.Load()), Carrier(carrier), w.generation.Load(), kind)
		}
	}
}

// isWireGuardKeepalive matches an empty WireGuard transport message: the
// peer does not answer it, so it must not arm the watchdog. Bytes 1-3 may
// carry "reserved" values.
func isWireGuardKeepalive(p []byte) bool {
	return len(p) == 32 && p[0] == 4
}

func (w *watchdog) onWrite(p []byte) {
	if isWireGuardKeepalive(p) || w.knocked.Load() || !w.pending.CompareAndSwap(false, true) {
		return
	}
	sentAt := time.Now().UnixNano()
	time.AfterFunc(w.outbound.silence, func() {
		w.pending.Store(false)
		if w.closed.Load() || w.lastRead.Load() >= sentAt || !w.knocked.CompareAndSwap(false, true) {
			return
		}
		o := w.outbound
		ctx, cancel := context.WithTimeout(o.ctx, o.interval*time.Duration(len(o.steps)+2)+5*time.Second)
		defer cancel()
		// SPA v2, while no connection got through on this network: over the carrier after the last one (hedge.go),
		// whose access did not come back
		o.recall()
		from := o.carrier()
		carrier, rotate := o.silenceCarrier(w.destination)
		w.from.Store(int32(from))
		w.reknockAt.Store(time.Now().UnixNano())
		if generation := o.generation.Load(); w.generation.Swap(generation) != generation {
			// a silence on another network: nothing of the last one's re-knocks counts
			w.unanswered.Store(0)
		}
		w.rotated.Store(rotate)
		if w.unanswered.Load() == 0 {
			// the first re-knock of this silence
			w.silenceProven.Store(!rotate)
		}
		if rotate {
			w.carrier.Store(int32(carrier))
		}
		knocked, err := o.knockOver(ctx, w.destination, true, carrier)
		if err != nil || !knocked {
			// nothing sent (another session knocked just now): stay armed
			w.carrier.Store(-1)
			w.knocked.Store(false)
			return
		}
		if o.spa2 != nil {
			o.logger.Warn("no reply from ", w.destination.AddrString(), " for ", o.silence, ", knocked again over ", carrier)
		} else {
			o.logger.Warn("no reply from ", w.destination.AddrString(), " for ", o.silence, ", knocked again")
		}
		// from when the knock began: an answer may come during the settle after the packet, before knockOver returns
		knockedAt := w.reknockAt.Load()
		time.AfterFunc(o.silence, func() {
			if !w.closed.Load() && w.lastRead.Load() < knockedAt {
				o.logger.Warn("still no reply from ", w.destination.AddrString(), " after re-knock")
				// an answer from now on is not this re-knock's
				w.carrier.Store(-1)
				// SPA v2: the watchdog arms again for the next silence. Where a connection got through on this
				// network the carrier in use is knocked over twice (a node restarting is far likelier than a cut
				// carrier); the second unanswered makes the network unproven again, and the silences after it
				// knock over the next carriers. One knock per carrier and one more for a dead node, per flow
				if o.spa2 != nil && len(o.carriers) > 1 {
					unanswered := int(w.unanswered.Add(1))
					if unanswered <= len(o.carriers) {
						if !w.rotated.Load() && unanswered >= 2 {
							o.unprove(w.generation.Load())
						}
						w.knocked.Store(false)
					}
				}
			}
		})
	})
}

func (o *Outbound) watchConn(conn net.Conn, destination M.Socksaddr) net.Conn {
	if o.silence <= 0 {
		return conn
	}
	return &silentConn{Conn: conn, watchdog: o.newWatchdog(destination)}
}

type silentConn struct {
	net.Conn
	*watchdog
}

func (c *silentConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.onRead()
	}
	return n, err
}

func (c *silentConn) Write(p []byte) (int, error) {
	c.onWrite(p)
	return c.Conn.Write(p)
}

func (c *silentConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

type silentPacketConn struct {
	net.PacketConn
	*watchdog
}

func (c *silentPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.onRead()
	}
	return n, addr, err
}

func (c *silentPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.onWrite(p)
	return c.PacketConn.WriteTo(p, addr)
}

func (c *silentPacketConn) Close() error {
	c.closed.Store(true)
	return c.PacketConn.Close()
}
