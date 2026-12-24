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
	entry       adapter.Outbound
	fallback    adapter.Outbound

	access sync.Mutex
	// downUntil is on the wall clock: the monotonic one stands still while the device sleeps
	downUntil time.Time
	downWhy   error
	// downUnready: it was not ready in time; a proof that came after all ends that
	downUnready bool
	// network goes up with each new network and each reset of the entry's connections: a failure on the ones before
	// says nothing of the ones now
	network uint64
	// worked: the entry has taken a flow, or proved the phone, on the connections of this network
	worked bool
}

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
	return &Relay{
		Adapter:     outbound.NewAdapter(C.TypeNikoRelay, tag, []string{N.NetworkTCP}, dependencies),
		manager:     service.FromContext[adapter.OutboundManager](ctx),
		logger:      logger,
		entryTag:    options.Outbound,
		fallbackTag: options.Fallback,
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
	return nil
}

// References leaves the entry out: it keeps no idle connection and proves on a flow's demand, not on the timer, for
// the few apps that use it.
func (r *Relay) References() ([]string, []string) {
	if r.fallbackTag == "" {
		return nil, nil
	}
	return []string{r.fallbackTag}, nil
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
	r.downUntil = time.Time{}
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
	if time.Now().Round(0).Before(r.downUntil) {
		if entry, asks := r.entry.(adapter.EntryOutbound); r.downUnready && asks && entry.EntryProven() {
			r.downUntil = time.Time{}
		} else {
			down = r.downWhy
		}
	}
	return r.network, r.worked, down
}

func (r *Relay) setWorked(network uint64) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.network == network {
		r.worked = true
	}
}

// setDown is false where the network has changed since
func (r *Relay) setDown(network uint64, unready bool, why error) bool {
	r.access.Lock()
	defer r.access.Unlock()
	if r.network != network {
		return false
	}
	r.downUntil = time.Now().Round(0).Add(relayDownFor)
	r.downWhy = why
	r.downUnready = unready
	return true
}

func (r *Relay) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	conn, err := r.dialEntry(ctx, network, destination)
	if err == nil {
		return conn, nil
	}
	if ctx.Err() != nil || adapter.IsEntryAnswer(err) {
		return nil, err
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
		generation, worked, down := r.state()
		if down != nil {
			return nil, down
		}
		conn, result, err := r.tryEntry(ctx, network, destination, generation)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || result == relayAnswered || result == relayRefusedFlow {
			return nil, err
		}
		if now, _, _ := r.state(); now != generation {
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
		if !r.setDown(generation, result == relayUnready || result == relayDead, err) && try < relayTries {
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
	// started before the dial: an answer to anything after it says that the connection is alive
	started := time.Now()
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan opened, 1)
	go func() {
		readyCtx, readyCancel := context.WithTimeout(dialCtx, relayReadyWait)
		err := entry.EntryReady(readyCtx)
		readyCancel()
		if err != nil {
			result <- opened{unready: true, err: E.Cause(err, "not ready")}
			return
		}
		r.setWorked(generation)
		conn, err := entry.DialContext(adapter.ContextWithAnswerRequired(dialCtx), network, destination)
		result <- opened{conn: conn, err: err}
	}()
	stall := time.NewTimer(relayStall)
	defer stall.Stop()
	var probed chan error
	for {
		select {
		case done := <-result:
			if done.unready {
				return nil, relayResultOf(done.err, relayUnready), done.err
			}
			return done.conn, relayResultOf(done.err, relayRefused), done.err
		case <-stall.C:
			probed = make(chan error, 1)
			go func() {
				probeCtx, probeCancel := context.WithTimeout(dialCtx, relayProbeWait)
				defer probeCancel()
				probed <- entry.EntryAlive(probeCtx, started)
			}()
		case err := <-probed:
			if err == nil {
				// alive: the flow waits for its destination
				probed = nil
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

func (r *Relay) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("UDP is not supported by outbound: ", r.Tag())
}
