package group

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterNikoRelay(registry *outbound.Registry) {
	outbound.Register[option.NikoRelayOutboundOptions](registry, C.TypeNikoRelay, NewRelay)
}

var (
	_ adapter.Referrer                = (*Relay)(nil)
	_ adapter.InterfaceUpdateListener = (*Relay)(nil)
)

// relayReadyWait bounds the first flow's wait for the entry: the knock, TLS and the phone's proof. The proof goes on
// after it, for the flows to come.
var relayReadyWait = 6 * time.Second

// relayStall: a flow without an answer for this long asks whether the entry's connection is alive, and relayProbeWait
// bounds the entry's answer to that. A connection dies without a word where a NAT forgets it or the relay restarts, and
// the next one works. Together they are under relayReadyWait.
var (
	relayStall     = 3 * time.Second
	relayProbeWait = 2500 * time.Millisecond
)

// relayDownFor: an entry that did not take the device is not asked again for this long
var relayDownFor = 30 * time.Second

// relayPassingFor: the same for a refusal that ends by itself in seconds (adapter.EntryPassing). One that has gone on for
// relayPassingLimit is like any other: each question costs the phone a signature. After relayPassingGap without one it
// counts anew
var (
	relayPassingFor   = 5 * time.Second
	relayPassingLimit = 2 * time.Minute
	relayPassingGap   = 10 * time.Minute
)

// Relay leads flows to a relay's own entry, and to the fallback where the entry does not take them: it is silent,
// refuses TLS or the password, or answers 403 with Niko-Refused. The destination's own refusal is the flow's answer,
// never a reason for another country. Nothing goes direct.
//
// Not an adapter.OutboundGroup: the router resolves a group to its member before the dial, and what decides here is
// the dial.
type Relay struct {
	outbound.Adapter
	manager     adapter.OutboundManager
	logger      logger.ContextLogger
	entryTag    string
	fallbackTag string
	adaptiveTag string
	entry       adapter.Outbound
	fallback    adapter.Outbound
	adaptive    adapter.Outbound

	access sync.Mutex
	// elsewhere: what the entry's policy refused, for the adaptive way, and until when (under access)
	elsewhere map[relayFlow]time.Time
	// tcp and udp: whether the entry takes each, they are connections of their own (under access)
	tcp, udp relayDown
	// network goes up with each new network and each reset of the entry's connections: a failure on the ones before
	// says nothing of the ones now
	network uint64
	// worked: the entry has taken a flow, or proved the phone, on the connections of this network. seen: when it was last
	// known to (takesTCP)
	worked bool
	seen   time.Time
}

// relayDown is what an entry that did not take the device is remembered by.
type relayDown struct {
	// until is on the wall clock: the monotonic one stands still while the device sleeps
	until time.Time
	why   error
	// unready: it was not ready in time; a proof that came after all ends that
	unready bool
	// passingSince: when the refusals of adapter.EntryPassing in a row began
	passingSince time.Time
}

func (d *relayDown) set(unready bool, why error) {
	now, downFor := time.Now().Round(0), relayDownFor
	if adapter.IsEntryPassing(why) {
		if d.passingSince.IsZero() || now.Sub(d.until) > relayPassingGap {
			d.passingSince = now
		}
		if now.Sub(d.passingSince) < relayPassingLimit {
			downFor = relayPassingFor
		}
	}
	d.until, d.why, d.unready = now.Add(downFor), why, unready
}

func (d *relayDown) now() bool { return time.Now().Round(0).Before(d.until) }

func NewRelay(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.NikoRelayOutboundOptions) (adapter.Outbound, error) {
	if options.Outbound == "" {
		return nil, E.New("missing outbound")
	}
	dependencies := []string{options.Outbound}
	if options.Fallback != "" {
		if options.Fallback == options.Outbound {
			return nil, E.New("the fallback is the outbound itself: ", options.Fallback)
		}
		dependencies = append(dependencies, options.Fallback)
	}
	if options.Adaptive != "" {
		if options.Adaptive == options.Outbound {
			return nil, E.New("the adaptive way is the outbound itself: ", options.Adaptive)
		}
		if options.Adaptive != options.Fallback {
			dependencies = append(dependencies, options.Adaptive)
		}
	}
	return &Relay{
		Adapter:     outbound.NewAdapter(C.TypeNikoRelay, tag, []string{N.NetworkTCP, N.NetworkUDP}, dependencies),
		manager:     service.FromContext[adapter.OutboundManager](ctx),
		logger:      logger,
		entryTag:    options.Outbound,
		fallbackTag: options.Fallback,
		adaptiveTag: options.Adaptive,
	}, nil
}

func (r *Relay) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	var loaded bool
	if r.entry, loaded = r.manager.Outbound(r.entryTag); !loaded {
		return E.New("outbound not found: ", r.entryTag)
	}
	if r.fallbackTag != "" {
		if r.fallback, loaded = r.manager.Outbound(r.fallbackTag); !loaded {
			return E.New("fallback not found: ", r.fallbackTag)
		}
	}
	if r.adaptiveTag != "" {
		if r.adaptive, loaded = r.manager.Outbound(r.adaptiveTag); !loaded {
			return E.New("adaptive outbound not found: ", r.adaptiveTag)
		}
	}
	return nil
}

// References leaves the entry out: it keeps no idle connection for long (naive.entryLinger) and proves on a flow's demand, not on the timer, for
// the few apps that use it.
func (r *Relay) References() ([]string, []string) {
	var tags []string
	for _, tag := range []string{r.fallbackTag, r.adaptiveTag} {
		if tag != "" && !common.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	return tags, nil
}

const (
	// relayElsewhereLimit bounds the memory of refused destinations: past it, all are asked again
	relayElsewhereLimit = 4096
	// relayElsewhereFor: the policy refuses everything too while the relay has not read its lists yet, or does not know
	// its country, and nothing tells the end of that
	relayElsewhereFor = 10 * time.Minute
)

// relayFlow is what the entry's policy decides by: the destination, and the app set that a proven phone's flow names
type relayFlow struct{ set, destination string }

func relayFlowOf(ctx context.Context, destination M.Socksaddr) relayFlow {
	flow := relayFlow{destination: destination.String()}
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		flow.set = metadata.NikoAppSet
	}
	return flow
}

// goesElsewhere: the entry's policy has refused this flow before, and the adaptive way takes it
func (r *Relay) goesElsewhere(flow relayFlow) bool {
	if r.adaptive == nil {
		return false
	}
	r.access.Lock()
	defer r.access.Unlock()
	return time.Now().Round(0).Before(r.elsewhere[flow])
}

// setElsewhere is true where err is the refusal of the entry's policy and the adaptive way takes the flow
func (r *Relay) setElsewhere(flow relayFlow, err error) bool {
	if r.adaptive == nil || !adapter.IsEntryPolicy(err) {
		return false
	}
	r.access.Lock()
	defer r.access.Unlock()
	if r.elsewhere == nil || len(r.elsewhere) >= relayElsewhereLimit {
		r.elsewhere = make(map[relayFlow]time.Time)
	}
	r.elsewhere[flow] = time.Now().Round(0).Add(relayElsewhereFor)
	return true
}

func (r *Relay) InterfaceUpdated(ctx context.Context) {
	r.access.Lock()
	r.renewed()
	r.access.Unlock()
}

// renewed: the entry's connections are new ones from now on (under access)
func (r *Relay) renewed() {
	r.network++
	r.worked = false
	r.tcp.until, r.udp.until = time.Time{}, time.Time{}
}

// reset closes the entry's connections of network, unless they are gone already
func (r *Relay) reset(network uint64) {
	r.access.Lock()
	current := r.network == network
	if current {
		r.renewed()
	}
	r.access.Unlock()
	if current {
		r.entry.(adapter.EntryOutbound).EntryReset()
	}
}

func (r *Relay) state() (network uint64, worked bool, down error) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.tcp.now() {
		if entry, asks := r.entry.(adapter.EntryOutbound); r.tcp.unready && asks && entry.EntryProven() {
			r.tcp.until = time.Time{}
		} else {
			down = r.tcp.why
		}
	}
	return r.network, r.worked, down
}

func (r *Relay) setWorked(network uint64) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.network == network {
		r.worked, r.seen = true, time.Now().Round(0)
		r.tcp.passingSince = time.Time{}
	}
}

// setDown is false where the network has changed since
func (r *Relay) setDown(network uint64, unready bool, why error) bool {
	r.access.Lock()
	defer r.access.Unlock()
	if r.network != network {
		return false
	}
	r.tcp.set(unready, why)
	return true
}

// relayGivenUp: the caller has. Its time may run out for the flow a moment before its context says so
func relayGivenUp(ctx context.Context) bool {
	deadline, hasDeadline := ctx.Deadline()
	return ctx.Err() != nil || hasDeadline && !time.Now().Before(deadline)
}

func (r *Relay) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
	case N.NetworkUDP:
		packetConn, err := r.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(packetConn, destination), nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	flow := relayFlowOf(ctx, destination)
	if r.goesElsewhere(flow) {
		return r.adaptive.DialContext(ctx, network, destination)
	}
	conn, err := r.dialEntry(ctx, network, destination)
	if err == nil {
		return conn, nil
	}
	if relayGivenUp(ctx) || adapter.IsEntryAnswer(err) {
		return nil, err
	}
	if r.setElsewhere(flow, err) {
		r.logger.InfoContext(ctx, "the relay's entry is not for ", destination, ", to ", r.adaptiveTag)
		return r.adaptive.DialContext(ctx, network, destination)
	}
	if r.fallback == nil {
		return nil, E.Cause(err, "the relay's entry, no fallback")
	}
	r.logger.InfoContext(ctx, "the relay's entry does not take ", destination, ", to ", r.fallbackTag, ": ", err)
	return r.fallback.DialContext(ctx, network, destination)
}

// relayTries: a dial through the entry, and once more on a new connection; a third for a network that changes meanwhile
const relayTries = 3

// dialEntry opens the flow at the entry. A connection that broke or fell silent is not the entry's failure: the flow is
// asked once more on a new one. So is a flow that a new network cut off.
func (r *Relay) dialEntry(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	for try, again := 1, true; ; try++ {
		generation, _, down := r.state()
		if down != nil {
			return nil, down
		}
		conn, result, err := r.tryEntry(ctx, network, destination, generation)
		if err == nil {
			return conn, nil
		}
		if relayGivenUp(ctx) || result == relayAnswered || result == relayRefusedFlow {
			return nil, err
		}
		// worked, before this try or within it: a silent connection then is one that died
		now, worked, _ := r.state()
		if now != generation {
			if try < relayTries {
				continue
			}
			return nil, err
		}
		if again && (result == relayBroken || result == relayDead && worked) {
			again = false
			if result == relayDead {
				r.logger.DebugContext(ctx, "the relay's entry is silent, a new connection: ", err)
				r.reset(generation)
			}
			continue
		}
		// a proof that holds already and a silent entry: that proof is no word of the entry's to come back at
		unready := result == relayUnready || result == relayDead && !r.entry.(adapter.EntryOutbound).EntryProven()
		if !r.setDown(generation, unready, err) && try < relayTries {
			continue
		}
		return nil, err
	}
}

type relayResult int

const (
	// the destination's answer, or the user's limit
	relayAnswered relayResult = iota
	// the entry does not take this flow, and may take the next one
	relayRefusedFlow
	// the entry does not take the device, or says nothing to the flow though it is there
	relayRefused
	// the entry is there, but the phone has not proved itself in time
	relayUnready
	// the connection broke, or there was none
	relayBroken
	// nothing is heard from the entry at all
	relayDead
)

func (r *Relay) tryEntry(ctx context.Context, network string, destination M.Socksaddr, generation uint64) (net.Conn, relayResult, error) {
	entry, asks := r.entry.(adapter.EntryOutbound)
	if !asks {
		conn, err := r.entry.DialContext(adapter.ContextWithAnswerRequired(ctx), network, destination)
		return conn, relayResultOf(err, relayRefused), err
	}
	type opened struct {
		conn    net.Conn
		unready bool
		err     error
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ready := make(chan struct{})
	result := make(chan opened, 1)
	go func() {
		readyCtx, readyCancel := context.WithTimeout(dialCtx, relayReadyWait)
		err := entry.EntryReady(readyCtx)
		readyCancel()
		if err != nil {
			result <- opened{unready: true, err: E.Cause(err, "not ready")}
			return
		}
		if entry.EntryProves() {
			r.setWorked(generation)
		}
		close(ready)
		conn, err := entry.DialContext(adapter.ContextWithAnswerRequired(dialCtx), network, destination)
		result <- opened{conn: conn, err: err}
	}()
	stall := time.NewTimer(relayStall)
	defer stall.Stop()
	// since: the entry has been waited for since then; opening: the flow itself has
	since, opening, wait := time.Now(), time.Time{}, relayStall
	var probed chan error
	for {
		select {
		case <-ready:
			// the wait for the flow begins: what came for the proof says nothing of it
			ready = nil
			since, probed = time.Now(), nil
			opening = since
			stall.Reset(relayStall)
		case done := <-result:
			if done.unready {
				return nil, relayResultOf(done.err, relayUnready), done.err
			}
			expired := relayRefused
			if !opening.IsZero() && entry.EntryHeard(opening) {
				// the entry serves other flows, on a slow link perhaps: this one had no answer in time
				expired = relayRefusedFlow
			}
			outcome := relayResultOf(done.err, expired)
			if outcome == relayAnswered || outcome == relayRefusedFlow {
				r.setWorked(generation)
			}
			return done.conn, outcome, done.err
		case <-stall.C:
			if entry.EntryHeard(since) {
				since = time.Now()
				stall.Reset(wait)
				continue
			}
			asked := make(chan error, 1)
			probed = asked
			go func() {
				probeCtx, probeCancel := context.WithTimeout(dialCtx, relayProbeWait)
				defer probeCancel()
				asked <- entry.EntryAlive(probeCtx)
			}()
		case err := <-probed:
			probed = nil
			if err == nil || adapter.IsEntryRefused(err) {
				// alive: the flow waits for its destination, and is asked about less often, as each time costs the
				// phone a signature
				since, wait = time.Now(), 2*relayStall
				stall.Reset(wait)
				continue
			}
			// the dial goes on to its end by itself: what it opens now is closed
			go func() {
				if late := <-result; late.conn != nil {
					late.conn.Close()
				}
			}()
			return nil, relayDead, E.Cause(err, "no answer")
		}
	}
}

// relayResultOf sorts a dial's error; expired: what it is when our own time ran out.
func relayResultOf(err error, expired relayResult) relayResult {
	var refusal adapter.EntryRefusal
	switch {
	case err == nil || adapter.IsEntryAnswer(err):
		return relayAnswered
	case errors.As(err, &refusal):
		if refusal.EntryRefused() {
			return relayRefused
		}
		return relayRefusedFlow
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		return expired
	default:
		return relayBroken
	}
}

// ListenPacket opens a UDP socket at the entry. The fallback has it only where it has the app's TCP too: UDP that does
// not pass, in a network that lets none out, is refused while the entry takes the TCP, or the service would see the
// app come from two countries at once.
func (r *Relay) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	// what the entry's policy refuses goes the adaptive way, as the TCP does
	flow := relayFlowOf(ctx, destination)
	if r.goesElsewhere(flow) {
		return r.adaptive.ListenPacket(ctx, destination)
	}
	var err error
	for try := 1; ; try++ {
		if _, _, err = r.state(); err != nil && r.fallback != nil {
			break
		}
		var conn net.PacketConn
		conn, err = r.listenEntry(ctx, destination)
		if err == nil {
			return conn, nil
		}
		if relayGivenUp(ctx) || adapter.IsEntryAnswer(err) {
			return nil, err
		}
		if r.setElsewhere(flow, err) {
			r.logger.InfoContext(ctx, "the relay's entry is not for UDP to ", destination, ", to ", r.adaptiveTag)
			return r.adaptive.ListenPacket(ctx, destination)
		}
		if r.fallback == nil {
			return nil, E.Cause(err, "the relay's entry, no fallback")
		}
		if relayRefusesFlow(err) {
			break
		}
		takes, changed := r.takesTCP(ctx)
		if relayGivenUp(ctx) {
			return nil, err
		}
		if changed && try < relayTries {
			continue
		}
		if takes || changed {
			return nil, E.Cause(err, "the relay's entry takes TCP alone")
		}
		break
	}
	r.logger.InfoContext(ctx, "the relay's entry does not take UDP to ", destination, ", to ", r.fallbackTag, ": ", err)
	return r.fallback.ListenPacket(ctx, destination)
}

// relayRefusesFlow: the refusal is of the flow's destination or set, as a TCP flow would have it, not of the device
func relayRefusesFlow(err error) bool {
	return relayResultOf(err, relayRefused) == relayRefusedFlow
}

func (r *Relay) listenEntry(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !common.Contains(r.entry.Network(), N.NetworkUDP) {
		return nil, E.New("UDP is not supported by outbound: ", r.entryTag)
	}
	for try := 1; ; try++ {
		r.access.Lock()
		if entry, asks := r.entry.(adapter.EntryOutbound); r.udp.unready && asks && r.udp.now() && entry.EntryUDPProven() {
			r.udp.until = time.Time{}
		}
		network, down, why := r.network, r.udp.now(), r.udp.why
		r.access.Unlock()
		if down {
			return nil, why
		}
		conn, err := r.entry.ListenPacket(ctx, destination)
		r.access.Lock()
		same := r.network == network
		if same && err == nil {
			r.udp = relayDown{}
		} else if same && !relayGivenUp(ctx) && !adapter.IsEntryAnswer(err) && !relayRefusesFlow(err) {
			// a proof that was not made in time goes on, and the UDP is taken again once it is there
			entry, asks := r.entry.(adapter.EntryOutbound)
			unready := asks && relayResultOf(err, relayUnready) == relayUnready && !entry.EntryUDPProven()
			r.udp.set(unready, err)
		}
		r.access.Unlock()
		if err == nil || same || relayGivenUp(ctx) || try == relayTries {
			return conn, err
		}
	}
}

// takesTCP: the entry takes the device's TCP. It is asked where that is not known, or not of late: with no TCP flow
// of the app's since, nothing else would find it gone. changed: the network is another one now, and nothing is said of
// it.
func (r *Relay) takesTCP(ctx context.Context) (takes, changed bool) {
	entry, asks := r.entry.(adapter.EntryOutbound)
	for again, renewed := true, false; ; {
		network, worked, down := r.state()
		if down != nil || !asks {
			return down == nil, false
		}
		if worked {
			if r.seenLately(entry) {
				return true, false
			}
			aliveCtx, cancel := context.WithTimeout(ctx, relayStall+relayProbeWait)
			err := entry.EntryAlive(aliveCtx)
			cancel()
			if relayGivenUp(ctx) {
				return false, false
			}
			if err == nil {
				r.setWorked(network)
				return true, false
			}
			if adapter.IsEntryRefused(err) {
				return false, !r.setDown(network, false, err)
			}
			if renewed {
				return false, true
			}
			// a connection that died, or the entry did: a new one tells
			renewed = true
			r.logger.DebugContext(ctx, "the relay's entry is silent, a new connection: ", err)
			r.reset(network)
			continue
		}
		readyCtx, cancel := context.WithTimeout(ctx, relayReadyWait)
		err := entry.EntryReady(readyCtx)
		cancel()
		if err == nil && !entry.EntryProves() {
			// nothing has been asked of it so far
			aliveCtx, aliveCancel := context.WithTimeout(ctx, relayReadyWait)
			err = entry.EntryAlive(aliveCtx)
			aliveCancel()
		}
		if err == nil {
			r.setWorked(network)
			return true, false
		}
		if relayGivenUp(ctx) {
			return false, false
		}
		result := relayResultOf(err, relayUnready)
		if now, _, _ := r.state(); now == network && again && result == relayBroken {
			// as a TCP flow would (dialEntry)
			again = false
			continue
		}
		// without a proof to wait for, its silence is as a TCP flow's (dialEntry)
		return false, !r.setDown(network, result == relayUnready && entry.EntryProves(), err)
	}
}

// seenLately: the entry has served the device within relayDownFor, as long as a failure is remembered for
func (r *Relay) seenLately(entry adapter.EntryOutbound) bool {
	since := time.Now().Round(0).Add(-relayDownFor)
	r.access.Lock()
	seen := r.seen
	r.access.Unlock()
	return seen.After(since) || entry.EntryHeard(since)
}
