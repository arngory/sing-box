package knock

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// The first connection to a node on a network, neko. A knock that does not arrive (UDP cut on the way) showed only as
// a dial that hung until the dialer's connect timeout (5 s), twice over the carrier, before the next one was tried:
// 10-16 s before the first connection of a fresh core. Now:
//   - a dial after a knock that has not connected in hedgeDelay sends a knock over the next carrier beside it, and a
//     second dial after that knock; the first dial goes on (a lossy network's SYN retransmits are not cut), and the
//     first of them to connect is taken. Each carrier once per dial, shared with parallel dials as reknock is; only
//     while no dial got through on this network;
//   - the carrier that opened the node is kept in the cache file for the network and the node, and the next core
//     on that network knocks over it first (carrierMemory);
//   - a UDP flow's re-knock on silence goes over the next carrier (watchdog).

// hedgeDelay: a dial after a knock that has not connected this long knocks over the next carrier beside it. A knock
// that arrived opens the access within milliseconds, and the SYN after it is answered within a round trip.
// clockEpoch anchors the nanosecond counts the atomics below keep (monoNow): they are read back as times with a
// monotonic reading (fromMono), so they order against time.Now() as it does. A UnixNano count has only the wall
// clock, which on Windows ticks every 15.6 ms: a re-knock and the packet it sent shared a reading, and the packet
// looked no later than the re-knock. Nothing of these is persisted; the carrier memory keeps wall times.
var clockEpoch = time.Now()

// monoNow is the time since clockEpoch in nanoseconds, at least 1 (0 means unset).
func monoNow() int64 { return max(int64(time.Since(clockEpoch)), 1) }

func fromMono(n int64) time.Time { return clockEpoch.Add(time.Duration(n)) }

const hedgeDelay = 1500 * time.Millisecond

// carrierMemoryAge: a carrier kept longer than this is forgotten, and the first one is tried again (UDP may have
// come back on that network).
const carrierMemoryAge = 24 * time.Hour

// carrierMemory is what the cache file keeps of the carriers (experimental/cachefile, knock.go): by a key that is a
// hash of the node and the network, no address in it.
type carrierMemory interface {
	LoadKnockCarrier(key string) (carrier int32, learned time.Time, loaded bool)
	StoreKnockCarrier(key string, carrier int32, learned time.Time) error
	DeleteKnockCarrier(key string) error
}

// netSession is the outbound's state for one network (a generation): what the memory gave, the knocks, the first
// opening. Under Outbound.sessionAccess, which is taken after a target's lock, never before.
type netSession struct {
	generation uint64
	started    bool
	// key: the memory's key on this network ("" while the network is unknown); stored: what the memory holds for it
	key       string
	stored    Carrier
	hasStored bool
	// remembered: the carrier the memory gave for this network, in use until a dial proves or disproves it
	remembered    Carrier
	hasRemembered bool
	// proven: a dial got through on this network and none failed since (no hedging then)
	proven  bool
	learned Carrier
	// unsaved: learned is not in the memory (a silence's re-knock on a network once proven gave it, creditProcess);
	// it stays so for the network, proven or not, until another carrier is learned or a dial's hedge or fallback
	// finds it
	unsaved bool
	// the first knock on this network and how many went; whether the node opened yet (the log of the first opening)
	firstKnock time.Time
	knocks     int
	opened     bool
}

// sessionLocked is the session of the network in use, a new one after a network change. A session whose network
// was not known yet (the core's network environment is set a moment after it starts) looks the memory up again.
func (o *Outbound) sessionLocked() *netSession {
	s := &o.session
	generation := o.generation.Load()
	if !s.started || s.generation != generation {
		*s = netSession{generation: generation, started: true}
	}
	if s.key == "" && !s.proven {
		o.recallLocked(s)
	}
	return s
}

// recallLocked looks up the carrier the memory keeps for this network and puts it in use.
func (o *Outbound) recallLocked(s *netSession) {
	s.key = o.memoryKey()
	memory := o.memory()
	if s.key == "" || memory == nil {
		return
	}
	value, learned, loaded := memory.LoadKnockCarrier(s.key)
	if !loaded {
		return
	}
	carrier := Carrier(value)
	age := time.Since(learned)
	if age > carrierMemoryAge || age < -time.Hour || !slices.Contains(o.carriers, carrier) {
		// stale, from a clock gone wrong, or of a list the node no longer gives: the first carrier again. The
		// write waits for a commit, which no knock waits for
		go memory.DeleteKnockCarrier(s.key)
		return
	}
	s.stored, s.hasStored = carrier, true
	if carrier == o.carriers[0] {
		return
	}
	s.remembered, s.hasRemembered = carrier, true
	o.spa2Carrier.Store(int32(carrier))
	o.logger.Debug("knock: ", o.Tag(), ": ", carrier, " opened the node on this network before, knocking over it first")
}

// recall puts in use what the memory keeps for this network (SPA v2), before a knock reads the carrier.
func (o *Outbound) recall() {
	if o.spa2 == nil {
		return
	}
	o.sessionAccess.Lock()
	o.sessionLocked()
	o.sessionAccess.Unlock()
}

// memory is the box's cache file, when it has one.
func (o *Outbound) memory() carrierMemory {
	memory, _ := service.FromContext[adapter.CacheFile](o.ctx).(carrierMemory)
	return memory
}

// memoryKey hashes the node (its SPA node_id, the detour it is reached by) and the network in use; "" while the
// network is not known.
func (o *Outbound) memoryKey() string {
	network := o.networkID()
	if network == "" {
		return ""
	}
	digest := sha256.New()
	digest.Write([]byte("niko knock carrier\x00"))
	digest.Write(o.spa2.nodeID[:])
	digest.Write([]byte("\x00" + o.detour + "\x00" + network))
	return hex.EncodeToString(digest.Sum(nil)[:16])
}

// networkID names the network in use as the core knows it: its environment (a hash of the gateways, the Wi-Fi's
// SSID or the gateway's hardware address, route/network_environment.go) and the default interface. "" when the
// environment is not known yet.
func (o *Outbound) networkID() string {
	if o.testNetwork != nil {
		return o.testNetwork()
	}
	networkManager := service.FromContext[adapter.NetworkManager](o.ctx)
	if networkManager == nil {
		return ""
	}
	environment := networkManager.NetworkEnvironment()
	if environment == 0 {
		return ""
	}
	var name string
	if networkManager.InterfaceMonitor() != nil {
		if iface := networkManager.DefaultNetworkInterface(); iface != nil {
			name = iface.Name
		}
	}
	return strconv.FormatUint(environment, 16) + " " + name
}

// countKnock: a knock went at sent on this network.
func (o *Outbound) countKnock(sent time.Time) {
	o.sessionAccess.Lock()
	s := o.sessionLocked()
	if s.firstKnock.IsZero() {
		s.firstKnock = sent
	}
	s.knocks++
	o.sessionAccess.Unlock()
}

// credit is how much a connection through after a knock says of its carrier.
type credit int

const (
	// creditSave: a TCP dial, or a silence's re-knock on a network no connection had got through on: kept in the
	// memory. A dial over a carrier creditProcess gave, which no hedge or fallback moved, does not keep it: such a
	// dial knocks over it alone, or not at all on a fresh knock, and tells nothing of the first carrier
	creditSave credit = iota
	// creditAnswer: a UDP flow's first answer: kept, unless it is the carrier creditProcess gave
	creditAnswer
	// creditProcess: a silence's re-knock on a network once proven (the node restarted, most likely, and the
	// first carrier works): used by this core alone, until the network changes or the core restarts, unless a
	// dial's hedge or fallback finds it again
	creditProcess
)

// useCarrier: a dial (or a UDP flow's answer) that began on the network of generation got through after a knock over
// carrier, while from was in use. The carrier is used on this network from now on and, as kind says, kept in the
// memory; the first carrier is no news to keep. Of a network left since, it says nothing of the one in use.
func (o *Outbound) useCarrier(ctx context.Context, destination M.Socksaddr, from, carrier Carrier, generation uint64, kind credit) {
	if o.spa2 == nil || generation != o.generation.Load() {
		return
	}
	if from != carrier && o.spa2Carrier.CompareAndSwap(int32(from), int32(carrier)) {
		o.logger.InfoContext(ctx, "SPA v2 goes over ", carrier, " on this network (", from, " did not open ", destination.AddrString(), ")")
	}
	o.sessionAccess.Lock()
	s := o.sessionLocked()
	if s.unsaved && s.learned == carrier && (kind != creditSave || from == carrier) {
		// the carrier creditProcess gave stays unsaved on this network, a failed dial or an unanswered silence
		// between notwithstanding: only a hedge or a fallback that moves a dial to it keeps it
		s.proven = true
		o.sessionAccess.Unlock()
		return
	}
	if s.proven && s.learned == carrier && !s.unsaved {
		o.sessionAccess.Unlock()
		return
	}
	s.proven, s.learned = true, carrier
	s.unsaved = kind == creditProcess
	if s.unsaved {
		o.sessionAccess.Unlock()
		return
	}
	if key := o.memoryKey(); key != s.key && key != "" {
		// the network became known after the session began
		s.key, s.hasStored = key, false
		if memory := o.memory(); memory != nil {
			if value, _, loaded := memory.LoadKnockCarrier(key); loaded {
				s.stored, s.hasStored = Carrier(value), true
			}
		}
	}
	key := s.key
	var store, forget bool
	switch {
	case key == "":
	case carrier == o.carriers[0]:
		forget = s.hasStored
		s.hasStored = false
	case !s.hasStored || s.stored != carrier:
		store = true
		s.stored, s.hasStored = carrier, true
	}
	o.sessionAccess.Unlock()
	memory := o.memory()
	if memory == nil {
		return
	}
	var err error
	if forget {
		err = memory.DeleteKnockCarrier(key)
	} else if store {
		err = memory.StoreKnockCarrier(key, int32(carrier), time.Now())
	}
	if err != nil {
		o.logger.DebugContext(ctx, "knock: keep the carrier: ", err)
	}
}

// dialFailed: a dial on this network said the node did not open (nodesFailure). Dials hedge again; a carrier the
// memory gave and no dial proved is forgotten, and the first carrier is used again.
func (o *Outbound) dialFailed(ctx context.Context) {
	// the v3 half of an attempt that goes on with v2 (spa3.go): the version failed, not the carrier; v2 tells
	if o.spa2 == nil || !nodesFailure(ctx) || roundGoesOn(ctx) {
		return
	}
	o.sessionAccess.Lock()
	s := o.sessionLocked()
	wasProven := s.proven
	s.proven = false
	remembered := s.hasRemembered && !wasProven
	var key string
	if remembered {
		s.hasRemembered, s.hasStored = false, false
		key = s.key
	}
	carrier := s.remembered
	o.sessionAccess.Unlock()
	if !remembered {
		return
	}
	if o.spa2Carrier.CompareAndSwap(int32(carrier), int32(o.carriers[0])) {
		o.logger.InfoContext(ctx, "knock: ", o.Tag(), ": ", carrier, " kept for this network did not open the node, ", o.carriers[0], " first again")
	}
	if memory := o.memory(); memory != nil && key != "" {
		memory.DeleteKnockCarrier(key)
	}
}

// unprove: a UDP flow's re-knock on the network of generation went unanswered; dials hedge again, and its next
// silence knocks over the next carrier.
func (o *Outbound) unprove(generation uint64) {
	o.sessionAccess.Lock()
	if s := o.sessionLocked(); s.generation == generation {
		s.proven = false
	}
	o.sessionAccess.Unlock()
}

// opened logs the node's first opening on this network: the carrier, the attempt (the knocks sent on this network
// up to it), the time from the first knock, whether v2 followed v3, and whether the carrier came from the memory.
// No address: the outbound's tag names the node.
func (o *Outbound) opened(ctx context.Context, carrier Carrier, v2 bool, generation uint64) {
	if o.spa2 == nil {
		return
	}
	o.sessionAccess.Lock()
	s := o.sessionLocked()
	if s.opened || s.generation != generation {
		o.sessionAccess.Unlock()
		return
	}
	s.opened = true
	knocks, first := s.knocks, s.firstKnock
	remembered := s.hasRemembered && s.remembered == carrier
	o.sessionAccess.Unlock()
	var elapsed int64
	if !first.IsZero() {
		elapsed = time.Since(first).Milliseconds()
	}
	o.logger.InfoContext(ctx, "knock: ", o.Tag(), " opened over ", carrier, ", attempt ", knocks, ", ",
		elapsed, " ms after the first knock, v2 fallback ", yesNo(v2), ", carrier from memory ", yesNo(remembered))
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// knockedV2 reports whether a dial's knocks at destination are v2 on a node that takes v3 (the fallback, or an
// address that keeps v2 after it).
func (o *Outbound) knockedV2(ctx context.Context, destination M.Socksaddr) bool {
	return o.spa2 != nil && o.spa2.v3 && destination.IsIP() && !o.spaDst(ctx, destination).IsValid()
}

// answerHook runs once, on a UDP flow's first answer: a UDP dial proves nothing of the knock, an answer does.
type answerHook struct {
	done atomic.Bool
	fn   func()
	// closed on the first answer or when the flow closes: the flow's hedges stop (hedgeFlow)
	stop     chan struct{}
	stopOnce sync.Once
	// the flow's first and last writes (monoNow): its hedges count from the first, an answer is to a write before it
	firstWrite, lastWrite atomic.Int64
	written               chan struct{}
	// a hedged flow's last datagram, sent once more after each hedge's knock (replay), by send; replayed is the
	// carrier of the hedge whose replay is the flow's last write (-1: the flow's own)
	hedged       atomic.Bool
	packetAccess sync.Mutex
	packet       []byte
	packetAddr   net.Addr
	send         func(p []byte, addr net.Addr)
	replayed     atomic.Int32
	replayAt     atomic.Int64
	// the carriers whose hedge's replay went (a bit each): one not answered then did not open the access
	replays atomic.Uint32
}

// wrote: the flow sent p (to addr), which the node may answer.
func (h *answerHook) wrote(p []byte, addr net.Addr) {
	if h == nil || h.done.Load() {
		return
	}
	now := monoNow()
	h.lastWrite.Store(now)
	h.replayed.Store(-1)
	if h.hedged.Load() {
		// a copy: the caller reuses its buffer, and a replay may be sending the last one
		packet := append([]byte(nil), p...)
		h.packetAccess.Lock()
		h.packet, h.packetAddr = packet, addr
		h.packetAccess.Unlock()
	}
	if h.firstWrite.Load() == 0 && h.firstWrite.CompareAndSwap(0, now) {
		close(h.written)
	}
}

// replay sends the flow's last datagram once more, after the knock over carrier opened the access: a QUIC client
// repeats its Initial ever more rarely (1 s, 2 s, 4 s), and the flow would wait for it. A packet the node got twice
// is dropped as a duplicate (QUIC's packet numbers, WireGuard's initiation timestamp and counters).
// An answer to it credits carrier only when credit says its packet left (a TCP carrier whose connection failed sent
// nothing, and the access another knock opened answers the replay as well).
func (h *answerHook) replay(carrier Carrier, credit bool) bool {
	if h.done.Load() || h.send == nil {
		return false
	}
	h.packetAccess.Lock()
	packet, addr := h.packet, h.packetAddr
	h.packetAccess.Unlock()
	if packet == nil {
		return false
	}
	now := monoNow()
	for {
		mask := h.replays.Load()
		if h.replays.CompareAndSwap(mask, mask|1<<carrier) {
			break
		}
	}
	if credit {
		h.replayAt.Store(now)
		h.replayed.Store(int32(carrier))
	} else {
		h.replayed.Store(-1)
	}
	h.lastWrite.Store(monoNow())
	h.send(packet, addr)
	return true
}

func (h *answerHook) answered() {
	if h != nil && !h.done.Load() && h.done.CompareAndSwap(false, true) {
		h.close()
		h.fn()
	}
}

// close: the flow closed.
func (h *answerHook) close() {
	if h != nil {
		h.stopOnce.Do(func() { close(h.stop) })
	}
}

// answerFor: on the first answer of a UDP flow to destination, the carrier of the last packet that left for it before
// the answer opened the node. Called right after the flow's knock, it also hedges the flow (hedgeFlow).
func (o *Outbound) answerFor(ctx context.Context, destination M.Socksaddr, v2 bool) *answerHook {
	if o.spa2 == nil {
		return nil
	}
	ctx = context.WithoutCancel(ctx)
	from, generation := o.carrier(), o.generation.Load()
	hook := &answerHook{stop: make(chan struct{}), written: make(chan struct{})}
	hook.replayed.Store(-1)
	// the knock the flow follows: a packet that left before it opened nothing for this flow
	knockedAt := o.knockedOver(destination, from)
	since := knockedAt
	if since.IsZero() {
		since = time.Now()
	}
	hook.fn = func() {
		// the answer is to the flow's last write before it at the latest: a packet that left after that write
		// opened nothing for it. A replay after a hedge's knock is that hedge's; to the flow's own write, the
		// earliest hedge whose packet left a settle before it (the stealthier: a wrong one is moved on by a hedge
		// or a failed dial within seconds, a wrong bare TCP would be kept a day), else the last packet before it
		at := time.Now()
		if last := hook.lastWrite.Load(); last != 0 {
			at = fromMono(last)
		}
		var carrier Carrier
		ok := false
		if replayed := hook.replayed.Load(); replayed >= 0 {
			// a stealthier hedge whose packet left a settle before the replay may have opened the access: it is
			// credited if no replay went after it (one that went and was not answered says it did not open: a
			// ClientHello cut after the TCP handshake leaves locally all the same)
			carrier, ok = Carrier(replayed), true
			replayAt := fromMono(hook.replayAt.Load()).Add(-minSettle)
			if earlier, found := o.earliestSettled(destination, since, replayAt, generation, from, hook.replays.Load()); found &&
				slices.Index(o.carriers, earlier) < slices.Index(o.carriers, carrier) {
				carrier = earlier
			}
		}
		if !ok && hook.hedged.Load() {
			carrier, ok = o.earliestSettled(destination, since, at.Add(-minSettle), generation, from, hook.replays.Load())
		}
		if !ok {
			carrier, ok = o.lastWritten(destination, since, at, generation)
		}
		if !ok {
			carrier = from
		}
		o.useCarrier(ctx, destination, from, carrier, generation, creditAnswer)
		o.opened(ctx, carrier, v2, generation)
	}
	o.hedgeFlow(ctx, destination, from, generation, knockedAt, hook)
	return hook
}

// hedgeFlow: a UDP flow (Hysteria 2, naive over HTTP/3, WireGuard) has no dial that fails, only answers that do not
// come. While no connection got through on this network, a flow that has had no answer hedgeDelay after its first
// write knocks over the next carrier, and so on, each carrier once, as a TCP dial's hedges (dialHedged), shared with
// the parallel flows and dials; the flow goes on, and its next packet passes once the access is open. A flow that
// writes nothing (WireGuard before its first traffic) is not hedged. Its first answer credits the carrier whose packet
// left last before the flow's last write (answerFor). The knocks keep the flow's ctx: the name for the ClientHello,
// v2 after the fallback.
//
// knockedAt is when the knock the flow follows, over its carrier, ended (another flow's or dial's, on a cached
// knock): a hedge knock after it, by any of them, before the flow's first write as well, serves the flow too.
// Knocks at an address go one at a time, so the last knock over any carrier would serve only the last carrier.
func (o *Outbound) hedgeFlow(ctx context.Context, destination M.Socksaddr, current Carrier, generation uint64, knockedAt time.Time, hook *answerHook) {
	hedges := o.unprovenHedges(current)
	if len(hedges) == 0 {
		return
	}
	hook.hedged.Store(true)
	go func() {
		select {
		case <-hook.written:
		case <-hook.stop:
			return
		case <-o.ctx.Done():
			return
		}
		base := fromMono(hook.firstWrite.Load())
		fresh := base
		if !knockedAt.IsZero() && knockedAt.Before(base) {
			fresh = knockedAt
		}
		for i, carrier := range hedges {
			timer := time.NewTimer(time.Until(base.Add(time.Duration(i+1) * hedgeDelay)))
			select {
			case <-timer.C:
			case <-hook.stop:
				timer.Stop()
				return
			case <-o.ctx.Done():
				timer.Stop()
				return
			}
			o.sessionAccess.Lock()
			s := o.sessionLocked()
			proven := s.proven || s.generation != generation
			o.sessionAccess.Unlock()
			if proven {
				// another flow or a dial got through, or the network changed
				return
			}
			o.logger.DebugContext(ctx, "no answer ", hedgeDelay, " after the knock, knocking over ", carrier, " beside the flow")
			knockCtx, cancel := context.WithTimeout(ctx, spa2TCPTimeout+time.Second)
			stopKnock := context.AfterFunc(o.ctx, cancel)
			_, err := o.knockOnce(knockCtx, destination, func(t *target, _ bool) bool {
				return t.overAt(carrier, generation).After(fresh)
			}, carrier, func(ctx context.Context, destination M.Socksaddr) error {
				return o.sendSPA2Over(ctx, destination, carrier)
			}, false)
			stopKnock()
			cancel()
			select {
			case <-hook.stop:
				return
			default:
			}
			if err == nil && generation == o.generation.Load() &&
				hook.replay(carrier, o.wroteSince(destination, carrier, fresh, generation)) {
				o.logger.DebugContext(ctx, "the flow's last datagram once more after the knock over ", carrier)
			}
		}
	}()
}

// earliestSettled is the carrier but from and those in skip (a bit each) whose last packet for destination on the
// network of generation left first, after since and no later than at; false: none.
func (o *Outbound) earliestSettled(destination M.Socksaddr, since, at time.Time, generation uint64, from Carrier, skip uint32) (Carrier, bool) {
	t := o.target(destination.AddrString())
	t.access.Lock()
	defer t.access.Unlock()
	var first time.Time
	var carrier Carrier
	for c := range t.wrote {
		if Carrier(c) == from || skip&(1<<c) != 0 || t.wroteGeneration[c] != generation || !t.wrote[c].After(since) ||
			t.wrote[c].After(at) {
			continue
		}
		if first.IsZero() || t.wrote[c].Before(first) {
			first, carrier = t.wrote[c], Carrier(c)
		}
	}
	return carrier, !first.IsZero()
}

// wrote: a packet over carrier left for destination (sendSPA2Packet).
func (o *Outbound) wrote(destination M.Socksaddr, carrier Carrier) {
	t := o.target(destination.AddrString())
	t.access.Lock()
	t.wrote[carrier], t.wroteGeneration[carrier] = time.Now(), o.generation.Load()
	t.access.Unlock()
}

// wroteSince reports whether a packet over carrier left for destination after since, on the network of generation.
func (o *Outbound) wroteSince(destination M.Socksaddr, carrier Carrier, since time.Time, generation uint64) bool {
	t := o.target(destination.AddrString())
	t.access.Lock()
	defer t.access.Unlock()
	// not After: a write at the very reading of since (a coarse clock, or a fast one) counts. since is taken before
	// the packet is sent, so a write that reads the same cannot have preceded it
	return t.wroteGeneration[carrier] == generation && !t.wrote[carrier].Before(since)
}

// lastWritten is the carrier of the last packet that left for destination after since and before at, on the network
// of generation.
func (o *Outbound) lastWritten(destination M.Socksaddr, since, at time.Time, generation uint64) (Carrier, bool) {
	t := o.target(destination.AddrString())
	t.access.Lock()
	defer t.access.Unlock()
	var last time.Time
	var carrier Carrier
	for c := range t.wrote {
		if t.wroteGeneration[c] == generation && t.wrote[c].After(since) && t.wrote[c].After(last) && t.wrote[c].Before(at) {
			last, carrier = t.wrote[c], Carrier(c)
		}
	}
	return carrier, !last.IsZero()
}

// lastCarrier is the carrier of the last knock at destination on this network (the one in use without one).
func (o *Outbound) lastCarrier(destination M.Socksaddr) Carrier {
	t := o.target(destination.AddrString())
	t.access.Lock()
	defer t.access.Unlock()
	if t.lastSent.IsZero() || t.sentGeneration != o.generation.Load() {
		return o.carrier()
	}
	return t.lastCarrier
}

// silenceCarrier: a UDP flow's re-knock on silence goes over the carrier after the last knock's (SPA v2; wraps
// around) while no connection got through on this network: the last one's access did not come back. On a network
// where one did, over the carrier in use: a silence there is a short outage or the node's restart far more often
// than a carrier cut, and every such silence would move the carrier. Only after two re-knocks over it went
// unanswered in one silence does the network count as unproven (outbound.go, the watchdog), and the next silence
// moves on. rotate reports which.
func (o *Outbound) silenceCarrier(destination M.Socksaddr) (carrier Carrier, rotate bool) {
	if o.spa2 == nil || len(o.carriers) < 2 {
		return o.carrier(), false
	}
	o.sessionAccess.Lock()
	proven := o.sessionLocked().proven
	o.sessionAccess.Unlock()
	if proven {
		return o.carrier(), false
	}
	index := slices.Index(o.carriers, o.lastCarrier(destination))
	return o.carriers[(index+1)%len(o.carriers)], true
}

// hedgeCarriers: the carriers a TCP dial after a knock over current may knock over beside it, in their order, while
// no dial got through on this network. A UDP dial connects at once and is not hedged.
func (o *Outbound) hedgeCarriers(network string, current Carrier) []Carrier {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil
	}
	return o.unprovenHedges(current)
}

// unprovenHedges: the carriers but current, in their order, while no connection got through on this network (SPA v2).
func (o *Outbound) unprovenHedges(current Carrier) []Carrier {
	if o.spa2 == nil || len(o.carriers) < 2 {
		return nil
	}
	o.sessionAccess.Lock()
	proven := o.sessionLocked().proven
	o.sessionAccess.Unlock()
	if proven {
		return nil
	}
	var hedges []Carrier
	for _, c := range o.carriers {
		if c != current {
			hedges = append(hedges, c)
		}
	}
	return hedges
}

// knockedOver is when the last knock over carrier at destination on this network ended (zero: none on it).
func (o *Outbound) knockedOver(destination M.Socksaddr, carrier Carrier) time.Time {
	t := o.target(destination.AddrString())
	t.access.Lock()
	defer t.access.Unlock()
	return t.overAt(carrier, o.generation.Load())
}

// lastSent is when the last knock at destination on this network was sent (zero: none).
func (o *Outbound) lastSent(destination M.Socksaddr) time.Time {
	t := o.target(destination.AddrString())
	t.access.Lock()
	defer t.access.Unlock()
	if t.sentGeneration != o.generation.Load() {
		return time.Time{}
	}
	return t.lastSent
}

type dialResult struct {
	conn  net.Conn
	err   error
	first bool
	// a hedge's: the carrier of the knock it dialled after
	carrier Carrier
	// when the dial ended
	at time.Time
}

// errHedgeSkipped: a hedge that dialled nothing, the knock over its carrier came before the dial began
var errHedgeSkipped = errors.New("knock: hedge skipped")

// dialHedged dials destination after a knock over current. While the dial has not connected, each hedgeDelay after
// the knock it follows one more carrier is knocked over (hedgeCarriers) and dialled after; the first connection is
// taken, the others closed. The first dial is never cut short: a SYN it sends again after the access opened gets
// through as well. It reports the carrier that opened the node and the carriers knocked over beside the dial. The
// opener is a hedge dial's own carrier; for the first dial, the carrier of the last hedge packet that left before it
// connected (its SYN sent again after that packet may be the first through), else current.
func (o *Outbound) dialHedged(ctx context.Context, network string, destination M.Socksaddr, current Carrier) (net.Conn, Carrier, []Carrier, error) {
	hedges := o.hedgeCarriers(network, current)
	if len(hedges) == 0 {
		conn, err := o.dialPeer(ctx, network, destination)
		return conn, current, nil, err
	}
	generation := o.generation.Load()
	attempt := time.Now()
	// the knock this dial follows: its own, or a parallel dial's moments ago
	base := o.lastSent(destination)
	if base.IsZero() || attempt.Sub(base) > hedgeDelay {
		base = attempt
	}
	dialCtx, cancel := context.WithCancel(ctx)
	results := make(chan dialResult, 1+len(hedges))
	pending := 1
	go func() {
		conn, err := o.dialPeer(dialCtx, network, destination)
		results <- dialResult{conn: conn, err: err, first: true, at: time.Now()}
	}()
	timer := time.NewTimer(time.Until(base.Add(hedgeDelay)))
	defer timer.Stop()
	next := 0
	var firstErr, otherErr error
	for {
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				cancel()
				go closeLosers(results, pending)
				opener := r.carrier
				if r.first {
					opener = current
					var last time.Time
					for _, c := range hedges[:next] {
						t := o.target(destination.AddrString())
						t.access.Lock()
						wrote, ok := t.wrote[c], t.wroteGeneration[c] == generation
						t.access.Unlock()
						if ok && wrote.After(base) && wrote.Before(r.at) && wrote.After(last) {
							last, opener = wrote, c
						}
					}
				}
				return r.conn, opener, hedges[:next], nil
			}
			if r.first {
				firstErr = r.err
			} else if otherErr == nil && !errors.Is(r.err, errHedgeSkipped) {
				otherErr = r.err
			}
			if pending == 0 {
				cancel()
				if firstErr == nil {
					firstErr = otherErr
				}
				return nil, current, hedges[:next], firstErr
			}
		case <-timer.C:
			if ctx.Err() != nil || next >= len(hedges) {
				continue
			}
			carrier := hedges[next]
			next++
			pending++
			go func() {
				results <- o.hedge(ctx, dialCtx, network, destination, base, attempt, carrier)
			}()
			if next < len(hedges) {
				timer.Reset(time.Until(base.Add(time.Duration(next+1) * hedgeDelay)))
			}
		}
	}
}

// hedge knocks over carrier unless a knock over it went after base (a parallel dial's, shared as reknock does), then
// dials; a knock over it that ended before this dial began leaves nothing to dial after. The knock runs under the
// caller's ctx, not the dial's: when another dial connects first, a knock parallel dials wait for still ends.
func (o *Outbound) hedge(ctx, dialCtx context.Context, network string, destination M.Socksaddr, base, attempt time.Time, carrier Carrier) dialResult {
	knocked, err := o.knockOnce(ctx, destination, func(t *target, _ bool) bool {
		return t.overAt(carrier, o.generation.Load()).After(base)
	}, carrier, func(ctx context.Context, destination M.Socksaddr) error {
		return o.sendSPA2Over(ctx, destination, carrier)
	}, false)
	if err != nil {
		return dialResult{err: err}
	}
	if !knocked {
		t := o.target(destination.AddrString())
		t.access.Lock()
		before := t.overAt(carrier, o.generation.Load()).Before(attempt)
		t.access.Unlock()
		if before {
			return dialResult{err: errHedgeSkipped}
		}
	}
	if dialCtx.Err() != nil {
		return dialResult{err: dialCtx.Err()}
	}
	o.logger.DebugContext(ctx, "no connection ", hedgeDelay, " after the knock, dialling after one over ", carrier, " beside it")
	conn, err := o.dialPeer(dialCtx, network, destination)
	return dialResult{conn: conn, err: err, carrier: carrier, at: time.Now()}
}

// closeLosers closes the connections of the dials still under way that connect after the first.
func closeLosers(results <-chan dialResult, pending int) {
	for ; pending > 0; pending-- {
		if r := <-results; r.err == nil {
			r.conn.Close()
		}
	}
}
