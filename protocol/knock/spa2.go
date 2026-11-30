package knock

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/crypto/chacha20poly1305"
)

// raycontrol SPA v2 (arngory/raycontrol docs/spec/spa-v2.md, frozen for R0):
// one XChaCha20-Poly1305 packet of a random length, sealed with a per-epoch
// key of the device, sent to the port of the current time slot. Test vectors:
// testdata/spa_v2_vectors.json, copied from raycontrol internal/spa/testdata.
//
// SPA v3 (docs/spec/spa-v3.md, raycontrol v0.35.0) is v2 with the address the
// packet goes to (dst) under the tag: a node that takes v3 (Versions) gets it
// at an address, and opens only for its own, so a knock caught at a forged
// address is of no use elsewhere. Vectors: testdata/spa_v3_vectors.json.

const (
	spa2Version    = 0x02
	spa3Version    = 0x03
	spa3DstSize    = 16
	spa3Header     = 1 + 8 + 2 + 1 + 1 + spa3DstSize
	spa2NonceSize  = 24
	spa2TagSize    = 16
	spa2KeySize    = 32
	spa2NodeIDSize = 16
	spa2Header     = 1 + 8 + 2 + 1 + 1
	spa2MaxScope   = 16
	spa2KeyInfo    = "raycontrol-spa-v2 key"
	spa2PortInfo   = "raycontrol-spa-v2 port"
	spa2AADLabel   = "raycontrol-spa-v2"
	// the server default when the packet asks for 0
	spa2DefaultTTL = 10 * time.Minute
	// the node reads the TCP carrier for at most 3 s
	spa2TCPTimeout = 3 * time.Second
)

// SPAv2Options are the node parameters and the device key from the
// registration package (spa-v2.md §1, §8).
type SPAv2Options struct {
	NodeID    string `json:"node_id"`
	EpochLen  uint32 `json:"epoch_len_s"`
	SlotLen   uint32 `json:"slot_len_s"`
	PortKey   string `json:"port_key"`
	PortBase  uint16 `json:"port_base"`
	PortRange uint16 `json:"port_range"`
	LenMin    int    `json:"len_min"`
	LenMax    int    `json:"len_max"`
	DeviceKey string `json:"device_key,omitempty"`
	// DeviceKeyRef names a key set with SetDeviceKey, so the key stays out of the config
	DeviceKeyRef string   `json:"device_key_ref,omitempty"`
	Scope        []uint16 `json:"scope,omitempty"`
	// TTL is the access time asked for, seconds; 0 = the server default (10 min)
	TTL uint16 `json:"ttl_s,omitempty"`
	// Carriers the node takes, in the order to try them (the subscription's spa.carriers, raycontrol v0.10.1):
	// "udp", "tls", "tcp"; none = an older node, all three in that order. The outbound tries only these; one-off
	// requests try the others last (TryCarriers)
	Carriers []string `json:"carriers,omitempty"`
	// Relay: these are the parameters of a relay in front of the node (relay-v1 §3), knocked at with K_relay
	Relay *SPARelay `json:"relay,omitempty"`
	// Versions the node (or the relay) takes (spa-v3 §5, raycontrol v0.35.0): with 3, a knock at an address is v3
	// and names it; none = [2]
	Versions []int `json:"versions,omitempty"`
}

// SPARelay names the relay and the node behind it: K_relay = HKDF-SHA256(device key, the exit's node_id,
// "raycontrol-relay-v1" || the relay's node_id || relay id). The device key itself opens nothing at a relay.
type SPARelay struct {
	ExitNodeID string `json:"exit_node_id"`
	ID         string `json:"id"`
}

const relayKeyInfo = "raycontrol-relay-v1"

// RelayKey is K_relay of relay-v1 §3.
func RelayKey(deviceKey, exitNodeID, relayNodeID []byte, relayID string) ([]byte, error) {
	info := append(append([]byte(relayKeyInfo), relayNodeID...), relayID...)
	return hkdf.Key(sha256.New, deviceKey, exitNodeID, string(info), spa2KeySize)
}

// CarrierOrder is the order to try the carriers in: the node's list (unknown names left out), or UDP, ClientHello,
// bare TCP for a node that sends none.
func (o SPAv2Options) CarrierOrder() []Carrier {
	var order []Carrier
	for _, name := range o.Carriers {
		for _, c := range Carriers {
			if c.String() == name && !slices.Contains(order, c) {
				order = append(order, c)
			}
		}
	}
	if len(order) == 0 {
		return Carriers
	}
	return order
}

// TryCarriers is the order for a one-off request (the subscription, the API, the probe): the node's carriers first,
// then UDP or the ClientHello it did not list as a last resort. The list is the one of the last subscription, and
// only a subscription brings a new one: a node that changed it must still be reachable when the old one fails.
// Bare TCP never goes to a node whose list leaves it out: random bytes as the first data of a TCP connection are
// the class of traffic censors drop on sight (RAYCONTROL.md §22.2.3), and such a node does not read it.
func (o SPAv2Options) TryCarriers() []Carrier {
	order := o.CarrierOrder()
	for _, c := range Carriers {
		if c == CarrierTCP && len(o.Carriers) > 0 {
			continue
		}
		if !slices.Contains(order, c) {
			order = append(order, c)
		}
	}
	return order
}

// FetchCarriers is the order of the knocks before a one-off request: TryCarriers, with UDP twice, as the slot may
// turn.
func (o SPAv2Options) FetchCarriers() []Carrier {
	var out []Carrier
	for _, c := range o.TryCarriers() {
		out = append(out, c)
		if c == CarrierUDP {
			out = append(out, c)
		}
	}
	return out
}

type spa2Params struct {
	nodeID    [spa2NodeIDSize]byte
	epochLen  uint64
	slotLen   uint64
	portKey   [spa2KeySize]byte
	portBase  uint16
	portRange uint16
	lenMin    int
	lenMax    int
	deviceKey [spa2KeySize]byte
	scope     []uint16
	ttl       uint16
	// v3: the node takes SPA v3 (Versions has 3) and its lengths fit the address (spa-v3 §2)
	v3 bool
}

func decodeHexInto(dst []byte, s, name string) error {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != len(dst) {
		return E.New("spa_v2: ", name, " must be ", len(dst)*2, " hex digits")
	}
	copy(dst, raw)
	return nil
}

// deviceKeys holds device keys by reference (SetDeviceKey), hex.
var deviceKeys sync.Map

// SetDeviceKey stores the device key for spa_v2.device_key_ref; an empty key removes it.
func SetDeviceKey(ref, keyHex string) {
	if keyHex == "" {
		deviceKeys.Delete(ref)
		return
	}
	deviceKeys.Store(ref, keyHex)
}

// DeviceKey is the device key stored for ref (SetDeviceKey), 32 bytes: other users of the node's key
// (dnsauth-v1 of DNS tunnels) take it by the same reference as SPA.
func DeviceKey(ref string) ([]byte, error) {
	key, loaded := deviceKeys.Load(ref)
	if !loaded {
		return nil, E.New("no device key for ", ref)
	}
	return hex.DecodeString(key.(string))
}

// RetainDeviceKeys forgets every stored device key whose reference is not in
// refs. Outbounds already created keep their own copy, and keys still in refs
// stay, so this is safe while boxes are being built and run.
func RetainDeviceKeys(refs []string) {
	keep := make(map[string]bool, len(refs))
	for _, ref := range refs {
		keep[ref] = true
	}
	deviceKeys.Range(func(ref, _ any) bool {
		if !keep[ref.(string)] {
			deviceKeys.Delete(ref)
		}
		return true
	})
}

func parseSPAv2(o SPAv2Options) (*spa2Params, error) {
	if o.DeviceKey == "" && o.DeviceKeyRef != "" {
		key, loaded := deviceKeys.Load(o.DeviceKeyRef)
		if !loaded {
			return nil, E.New("spa_v2: no device key for ", o.DeviceKeyRef)
		}
		o.DeviceKey = key.(string)
	}
	p := &spa2Params{
		epochLen:  uint64(o.EpochLen),
		slotLen:   uint64(o.SlotLen),
		portBase:  o.PortBase,
		portRange: o.PortRange,
		lenMin:    o.LenMin,
		lenMax:    o.LenMax,
		scope:     o.Scope,
		ttl:       o.TTL,
	}
	for _, field := range []struct {
		dst  []byte
		s    string
		name string
	}{{p.nodeID[:], o.NodeID, "node_id"}, {p.portKey[:], o.PortKey, "port_key"}, {p.deviceKey[:], o.DeviceKey, "device_key"}} {
		if err := decodeHexInto(field.dst, field.s, field.name); err != nil {
			return nil, err
		}
	}
	if o.Relay != nil {
		var exit [16]byte
		if err := decodeHexInto(exit[:], o.Relay.ExitNodeID, "relay.exit_node_id"); err != nil {
			return nil, err
		}
		if o.Relay.ID == "" {
			return nil, E.New("spa_v2: relay without an id")
		}
		key, err := RelayKey(p.deviceKey[:], exit[:], p.nodeID[:], o.Relay.ID)
		if err != nil {
			return nil, err
		}
		copy(p.deviceKey[:], key)
	}
	switch {
	case p.epochLen == 0 || p.slotLen == 0:
		return nil, E.New("spa_v2: epoch_len_s and slot_len_s must be positive")
	case p.portRange == 0 || int(p.portBase)+int(p.portRange) > 65536:
		return nil, E.New("spa_v2: invalid port range")
	case p.lenMin < spa2NonceSize+spa2TagSize+spa2Header+2*len(p.scope) || p.lenMax < p.lenMin || p.lenMax > 512:
		return nil, E.New("spa_v2: invalid packet length bounds for this scope")
	case len(p.scope) > spa2MaxScope:
		return nil, E.New("spa_v2: scope has more than ", spa2MaxScope, " services")
	}
	// a node always leaves room for the address (len_max ≥ 117, spa-v3 §2); lengths that do not are knocked v2
	p.v3 = slices.Contains(o.Versions, 3) && p.lenMax >= p.minLen(true)
	return p, nil
}

// minLen is the shortest packet for this scope, v3 (with the address) or v2.
func (p *spa2Params) minLen(v3 bool) int {
	header := spa2Header
	if v3 {
		header = spa3Header
	}
	return spa2NonceSize + spa2TagSize + header + 2*len(p.scope)
}

func be64(v uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, v)
}

func (p *spa2Params) epoch(t time.Time) uint64 { return uint64(t.Unix()) / p.epochLen }
func (p *spa2Params) slot(t time.Time) uint64  { return uint64(t.Unix()) / p.slotLen }

// port of a slot: base + BE64(HMAC-SHA256(port_key, label || BE64(slot))[0:8]) mod range
func (p *spa2Params) port(slot uint64) uint16 {
	return slotPort(p.portKey[:], p.portBase, p.portRange, slot)
}

// epochKey = HKDF-SHA256(ikm = device_key, salt = node_id, info = label || BE64(epoch), 32)
func (p *spa2Params) epochKey(epoch uint64) ([]byte, error) {
	return hkdf.Key(sha256.New, p.deviceKey[:], p.nodeID[:], spa2KeyInfo+string(be64(epoch)), spa2KeySize)
}

// seal builds a packet of exactly length bytes for the time now: v3 for dst (the address it goes to), v2 without.
func (p *spa2Params) seal(now time.Time, nonce []byte, length int, dst netip.Addr) ([]byte, error) {
	v3 := dst.IsValid()
	if length < max(p.lenMin, p.minLen(v3)) || length > p.lenMax {
		return nil, E.New("spa_v2: packet length out of range")
	}
	plaintext := make([]byte, length-spa2NonceSize-spa2TagSize)
	plaintext[0] = spa2Version
	binary.BigEndian.PutUint64(plaintext[1:9], uint64(now.Unix()))
	binary.BigEndian.PutUint16(plaintext[9:11], p.ttl)
	plaintext[11] = 0
	plaintext[12] = byte(len(p.scope))
	header := spa2Header
	if v3 {
		// the address as the node compares it: IPv4 as ::ffff:a.b.c.d, no zone (spa-v3 §2, §3)
		plaintext[0] = spa3Version
		a := dst.WithZone("").As16()
		copy(plaintext[spa2Header:spa3Header], a[:])
		header = spa3Header
	}
	for i, id := range p.scope {
		binary.BigEndian.PutUint16(plaintext[header+2*i:], id)
	}
	key, err := p.epochKey(p.epoch(now))
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	aad := append([]byte(spa2AADLabel), p.nodeID[:]...)
	return aead.Seal(append(make([]byte, 0, length), nonce...), nonce, plaintext, aad), nil
}

func randomInt(n int64) int64 {
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return 0
	}
	return v.Int64()
}

// packet returns the port of the current slot and a fresh packet of a random length, v3 for dst (valid) and v2
// without; the length uniform in [max(len_min, the shortest for the version), len_max] (spa-v3 §2).
func (p *spa2Params) packet(now time.Time, dst netip.Addr) (uint16, []byte, error) {
	nonce := make([]byte, spa2NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return 0, nil, err
	}
	low := max(p.lenMin, p.minLen(dst.IsValid()))
	length := low + int(randomInt(int64(p.lenMax-low+1)))
	packet, err := p.seal(now, nonce, length, dst)
	return p.port(p.slot(now)), packet, err
}

// access is how long the server keeps the address allowed.
func (p *spa2Params) access() time.Duration {
	if p.ttl == 0 {
		return spa2DefaultTTL
	}
	return time.Duration(p.ttl) * time.Second
}

// settle is the random pause between the packet and the connection (spa-v2.md §7).
func spa2Settle() time.Duration {
	return 150*time.Millisecond + time.Duration(randomInt(251))*time.Millisecond
}

// renewIn is when to renew: at a random point from half the access time to 80 % of it, so a renewal does not line
// up with connections, and no later than min(30 s, half the access) before its end (raycontrol v0.35.1, spa-v2 §6
// p. 9: a knock that would move the end less than that is not taken, and the access it leaves runs that much short
// of a whole one); never sooner than 2 s, which a node counts within its 32 knocks a minute that change its table.
// The rule leaves one point for an access of a minute or less: half of it (sooner, the node does not take the knock),
// so there the renewal has no spread.
func (p *spa2Params) renewIn() time.Duration {
	access := p.access()
	from := access / 2
	until := min(access*8/10, access-min(30*time.Second, access/2))
	return max(from+time.Duration(randomInt(int64(until-from)+1)), minRenewal)
}

// minRenewal: renewals of a very short access (under about 4 s) come no more than every 2 s, within the node's limit
const minRenewal = 2 * time.Second

// sendSPA2 sends one packet to the port of the current slot over the carrier
// in use, then waits a random 150-400 ms before the connection may start.
func (o *Outbound) sendSPA2(ctx context.Context, destination M.Socksaddr) error {
	return o.sendSPA2Over(ctx, destination, o.carrier())
}

// sendSPA2Over sends the packet over UDP or, where unknown UDP is cut, in a TCP
// connection to the same slot port (spa-v2.md §10): as a ClientHello (§10.1)
// or bare for nodes before raycontrol v0.10.0, then close; the node answers
// nothing and resets.
func (o *Outbound) sendSPA2Over(ctx context.Context, destination M.Socksaddr, carrier Carrier) error {
	dst := o.spaDst(ctx, destination)
	if dst.IsValid() && renewalFrom(ctx) && o.hadV2(destination) {
		// a renewal where v2 opened before on this network and its hold ran out: v2 beside v3, so a node still
		// rolled back stays open (a renewal is not a dial: it cannot tell v3 went unheard); one settle for the two
		if err := o.sendSPA2Packet(ctx, destination, carrier, netip.Addr{}); err != nil {
			return err
		}
	}
	if err := o.sendSPA2Packet(ctx, destination, carrier, dst); err != nil {
		return err
	}
	return sleep(ctx, spa2Settle())
}

// sendSPA2Packet sends one packet, v3 for dst and v2 without, over the carrier; the settle is the caller's.
func (o *Outbound) sendSPA2Packet(ctx context.Context, destination M.Socksaddr, carrier Carrier, dst netip.Addr) error {
	port, packet, err := o.spa2.packet(time.Now(), dst)
	if err != nil {
		return err
	}
	if !dst.IsValid() && o.spa2.v3 {
		o.sentV2(destination)
	}
	target := M.Socksaddr{Addr: destination.Addr, Fqdn: destination.Fqdn, Port: port}
	if carrier == CarrierUDP {
		o.logger.DebugContext(ctx, "SPA v", spaVersionOf(dst), " to ", destination.AddrString(), " port ", port)
		// a datagram that did not leave (no route, a socket the system refused) opened nothing
		if o.send(ctx, target, step{port: port, udp: true, payload: packet}) == nil {
			o.wrote(destination, carrier)
		}
		return nil
	}
	serverName := serverNameFrom(ctx)
	if serverName == "" && o.node != nil {
		// a renewal: the name the node was last resolved by
		serverName = o.node.serverName()
	}
	payload, err := carrierPayload(carrier, packet, serverName)
	if err != nil {
		return err
	}
	o.logger.DebugContext(ctx, "SPA v", spaVersionOf(dst), " over ", carrier, " to ", destination.AddrString(), " port ", port)
	dialCtx, cancel := context.WithTimeout(ctx, spa2TCPTimeout)
	conn, err := o.dialer.DialContext(dialCtx, N.NetworkTCP, target)
	cancel()
	if err != nil {
		o.logger.DebugContext(ctx, "SPA v2 over ", carrier, ": ", err)
	} else {
		conn.SetWriteDeadline(time.Now().Add(spa2TCPTimeout))
		if _, err := conn.Write(payload); err == nil {
			o.wrote(destination, carrier)
		}
		if closer, ok := conn.(interface{ CloseWrite() error }); ok {
			closer.CloseWrite()
		}
		conn.Close()
	}
	return nil
}

// dialSPA2Once dials after SPA v2 (spa-v2.md §7, §10): while no dial got through on this network, a dial that has not
// connected soon after the knock knocks over the next carriers beside it (dialHedged, hedge.go); on a failed dial one
// more packet over the carrier in use (the slot may have turned), then the carriers after it in turn (UDP,
// ClientHello, bare TCP). The one that worked is kept until the network changes, and in the cache file for this
// network. The version of its knocks: spaDst (spa3.go). It reports the carrier of the knock the connection followed.
func (o *Outbound) dialSPA2Once(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, Carrier, error) {
	if _, err := o.knock(ctx, destination, false); err != nil {
		return nil, 0, err
	}
	// the retries are shared with parallel dials (reknock): a packet sent after this dial started serves it
	// too, so a slot turn that breaks many dials sends one packet, not one per dial
	generation := o.generation.Load()
	from := o.carrier()
	attempt := time.Now()
	conn, opener, hedged, err := o.dialHedged(ctx, network, destination, from)
	current := o.carrier()
	order := o.carriers
	if err != nil {
		from, opener = current, current
		o.logger.DebugContext(ctx, "dial after SPA failed, sending it once more: ", err)
		if _, knockErr := o.reknock(ctx, destination, attempt, current, o.sendSPA2); knockErr == nil {
			attempt = time.Now()
			conn, err = o.dialPeer(ctx, network, destination)
		}
	}
	for _, carrier := range order[slices.Index(order, current)+1:] {
		if err == nil {
			break
		}
		if slices.Contains(hedged, carrier) {
			// knocked over beside this dial already: one knock per carrier and dial
			continue
		}
		o.logger.DebugContext(ctx, "dial after SPA over ", Carrier(o.spa2Carrier.Load()), " failed, trying ", carrier, ": ", err)
		_, knockErr := o.reknock(ctx, destination, attempt, carrier, func(ctx context.Context, destination M.Socksaddr) error {
			return o.sendSPA2Over(ctx, destination, carrier)
		})
		if knockErr != nil {
			continue
		}
		attempt = time.Now()
		conn, err = o.dialPeer(ctx, network, destination)
		// a knock over this carrier after the earlier ones failed opened it (this dial's or a parallel one's)
		opener = carrier
	}
	if err != nil {
		o.forgetBefore(ctx, destination, attempt)
		o.dialFailed(ctx)
		return nil, 0, err
	}
	o.passed(destination)
	var answer *answerHook
	if N.NetworkName(network) == N.NetworkUDP {
		// a UDP dial proves nothing of the knock: the flow's first answer does
		answer = o.answerFor(ctx, destination, o.knockedV2(ctx, destination))
	} else {
		o.useCarrier(ctx, destination, from, opener, generation, creditSave)
	}
	// a new TCP connection waits its turn to say hello past a burst's first eight, while three to the node have not
	// heard from it yet (R5, handshakes.go);
	// the dial itself is not held, so the SPA retries of parallel dials stay shared
	if N.NetworkName(network) == N.NetworkTCP {
		release, err := o.handshakes.acquire(ctx, destination.String())
		if err != nil {
			conn.Close()
			return nil, 0, err
		}
		conn = &gatedConn{Conn: conn, release: release}
	}
	o.touch(destination)
	conn = o.trackConn(conn, destination, answer)
	if N.NetworkName(network) == N.NetworkUDP {
		return o.watchConn(conn, destination), opener, nil
	}
	return conn, opener, nil
}

// dialPeer dials the service; a UDP flow to a service with a rotating port
// (spa-v2.md §11) goes to the current slot's port and keeps it.
func (o *Outbound) dialPeer(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if o.testDialPeer != nil {
		return o.testDialPeer(ctx, network, destination)
	}
	schedule := o.udpPorts[destination.Port]
	if schedule == nil || N.NetworkName(network) != N.NetworkUDP || !destination.IsIP() {
		return o.dialer.DialContext(ctx, network, destination)
	}
	packetConn, err := o.dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	port := schedule.port(time.Now())
	o.logger.DebugContext(ctx, "UDP ", destination, " goes to the slot port ", port, " for this flow's life")
	conn := newSlotUDPConn(packetConn, destination, port)
	return conn, nil
}

// touch records that access to the host is fresh and keeps it renewed.
func (o *Outbound) touch(destination M.Socksaddr) {
	t := o.target(destination.AddrString())
	t.access.Lock()
	defer t.access.Unlock()
	if t.lastKnock.IsZero() || t.generation != o.generation.Load() {
		t.lastKnock = time.Now()
		t.generation = o.generation.Load()
		o.scheduleRenewal(t, destination)
	}
}

// scheduleRenewal arms the renewal of a host's access; t.access is held.
func (o *Outbound) scheduleRenewal(t *target, destination M.Socksaddr) {
	if t.renew != nil {
		t.renew.Stop()
	}
	t.renew = time.AfterFunc(o.spa2.renewIn(), func() {
		if o.ctx.Err() != nil || !o.inUse(t) {
			return
		}
		ctx, cancel := context.WithTimeout(withRenewal(o.ctx), 10*time.Second)
		defer cancel()
		if _, err := o.knock(ctx, destination, true); err != nil {
			o.logger.Debug("SPA v2 renewal for ", destination.AddrString(), ": ", err)
		}
	})
}

func (o *Outbound) inUse(t *target) bool {
	t.access.Lock()
	defer t.access.Unlock()
	return t.active > 0 || time.Since(t.lastUse) < o.spa2.access()
}

// renewInUse sends a packet for every host in use, after a network change.
func (o *Outbound) renewInUse() {
	o.access.Lock()
	hosts := make(map[string]*target, len(o.targets))
	for host, t := range o.targets {
		hosts[host] = t
	}
	o.access.Unlock()
	for host, t := range hosts {
		if !o.inUse(t) {
			continue
		}
		ctx, cancel := context.WithTimeout(withRenewal(o.ctx), 10*time.Second)
		if _, err := o.knock(ctx, M.ParseSocksaddrHostPort(host, 0), true); err != nil {
			o.logger.Debug("SPA v2 after a network change, ", host, ": ", err)
		}
		cancel()
	}
}

func (o *Outbound) use(destination M.Socksaddr, delta int) {
	t := o.target(destination.AddrString())
	t.access.Lock()
	t.active += delta
	t.lastUse = time.Now()
	t.access.Unlock()
}

func (o *Outbound) trackConn(conn net.Conn, destination M.Socksaddr, answer *answerHook) net.Conn {
	o.use(destination, 1)
	if answer != nil {
		answer.send = func(p []byte, _ net.Addr) { conn.Write(p) }
	}
	return &trackedConn{Conn: conn, done: func() { o.use(destination, -1) }, answer: answer}
}

func (o *Outbound) trackPacketConn(conn net.PacketConn, destination M.Socksaddr, answer *answerHook) net.PacketConn {
	o.use(destination, 1)
	if answer != nil {
		answer.send = func(p []byte, addr net.Addr) { conn.WriteTo(p, addr) }
	}
	return &trackedPacketConn{PacketConn: conn, done: func() { o.use(destination, -1) }, answer: answer}
}

type trackedConn struct {
	net.Conn
	once sync.Once
	done func()
	// a UDP flow: its first answer (hedge.go)
	answer *answerHook
}

func (c *trackedConn) Write(p []byte) (int, error) {
	c.answer.wrote(p, nil)
	return c.Conn.Write(p)
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.answer.answered()
	}
	return n, err
}

func (c *trackedConn) Close() error {
	c.once.Do(c.done)
	c.answer.close()
	return c.Conn.Close()
}

func (c *trackedConn) Upstream() any { return c.Conn }

type trackedPacketConn struct {
	net.PacketConn
	once   sync.Once
	done   func()
	answer *answerHook
}

func (c *trackedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.answer.wrote(p, addr)
	return c.PacketConn.WriteTo(p, addr)
}

func (c *trackedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.answer.answered()
	}
	return n, addr, err
}

func (c *trackedPacketConn) Close() error {
	c.once.Do(c.done)
	c.answer.close()
	return c.PacketConn.Close()
}

func (c *trackedPacketConn) Upstream() any { return c.PacketConn }

// SPAv2Packet returns the slot port and a fresh packet for the options at now
// (the subscription fetch sends it outside an outbound): v3 at host, an
// address, when the options' node takes it (spa-v3 §3), else v2. A node that
// takes v3 is never knocked v2 at a name, which whoever answers its lookup
// would get (§6 p. 4): the caller resolves it and knocks at an address.
func SPAv2Packet(options SPAv2Options, host string, now time.Time) (uint16, []byte, error) {
	p, err := parseSPAv2(options)
	if err != nil {
		return 0, nil, err
	}
	var dst netip.Addr
	if p.v3 {
		addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			return 0, nil, E.New("spa_v3: knock at ", host, ", a name: resolve it first")
		}
		dst = DstOf(addr)
	}
	return p.packet(now, dst)
}

// SendSPAv2 sends one packet for options to host at the port of the slot of
// now, over UDP or as the first data of a TCP connection, as a ClientHello or
// bare (spa-v2.md §10, §10.1), and
// waits 300 ms for the node to apply it (§7). For requests made outside an
// outbound: the subscription and the remote API.
func SendSPAv2(ctx context.Context, dialer *net.Dialer, host string, options SPAv2Options, carrier Carrier, now time.Time) error {
	return SendSPAv2Named(ctx, dialer, host, "", options, carrier, now)
}

// SendSPAv2Named is SendSPAv2 to an address the caller resolved serverName to (names-v1 §5 p. 6): the ClientHello
// carrier names it (no server_name when it is empty or an address).
func SendSPAv2Named(ctx context.Context, dialer *net.Dialer, host string, serverName string, options SPAv2Options, carrier Carrier, now time.Time) error {
	port, packet, err := SPAv2Packet(options, host, now)
	if err != nil {
		return err
	}
	payload, err := carrierPayload(carrier, packet, serverName)
	if err != nil {
		return err
	}
	dialCtx, cancel := context.WithTimeout(ctx, spa2TCPTimeout)
	conn, err := dialer.DialContext(dialCtx, carrier.network(), net.JoinHostPort(host, strconv.Itoa(int(port))))
	cancel()
	if err == nil {
		conn.SetWriteDeadline(time.Now().Add(spa2TCPTimeout))
		conn.Write(payload)
		conn.Close()
	}
	select {
	case <-time.After(300 * time.Millisecond):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
