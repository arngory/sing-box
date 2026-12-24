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
	// network goes up with each new network: a failure on the one before says nothing of this one
	network uint64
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
	r.network++
	r.downUntil = time.Time{}
	r.access.Unlock()
}

func (r *Relay) state() (network uint64, down error) {
	r.access.Lock()
	defer r.access.Unlock()
	if time.Now().Round(0).Before(r.downUntil) {
		down = r.downWhy
	}
	return r.network, down
}

func (r *Relay) setDown(network uint64, why error) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.network == network {
		r.downUntil = time.Now().Round(0).Add(relayDownFor)
		r.downWhy = why
	}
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

func (r *Relay) dialEntry(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	generation, down := r.state()
	if down != nil {
		return nil, down
	}
	if entry, asks := r.entry.(adapter.EntryOutbound); asks {
		readyCtx, cancel := context.WithTimeout(ctx, relayReadyWait)
		err := entry.EntryReady(readyCtx)
		cancel()
		if err != nil {
			err = E.Cause(err, "not ready")
			if ctx.Err() == nil {
				r.setDown(generation, err)
			}
			return nil, err
		}
	}
	conn, err := r.entry.DialContext(adapter.ContextWithAnswerRequired(ctx), network, destination)
	if err == nil {
		return conn, nil
	}
	if ctx.Err() == nil && !adapter.IsEntryAnswer(err) {
		var refusal adapter.EntryRefusal
		if !errors.As(err, &refusal) || refusal.EntryRefused() {
			r.setDown(generation, err)
		}
	}
	return nil, err
}

func (r *Relay) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("UDP is not supported by outbound: ", r.Tag())
}
