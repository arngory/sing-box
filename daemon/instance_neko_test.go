package daemon

import (
	"context"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/protocol/direct"
)

// a core of a direct outbound alone: include's registries import this package (service/api)
func directContext() context.Context {
	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	return box.Context(context.Background(), inbound.NewRegistry(), outbounds, endpoint.NewRegistry(),
		dns.NewTransportRegistry(), service.NewRegistry(), certificate.NewRegistry())
}

// a core that may start: a direct outbound and the local DNS the router falls back to
func startableContext() context.Context {
	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	transports := dns.NewTransportRegistry()
	local.RegisterTransport(transports)
	return box.Context(context.Background(), inbound.NewRegistry(), outbounds, endpoint.NewRegistry(), transports,
		service.NewRegistry(), certificate.NewRegistry())
}

// niko: a request holding the core outside the daemon's lifecycle lock (Hold): Close cancels the core's context first,
// waits for the holder to let go, then closes; once stopping, the core is not held again.
func TestNekoInstanceHold(t *testing.T) {
	s := NewStartedService(ServiceOptions{Context: directContext(), LogMaxLines: 10})
	instance, err := s.newInstance(context.Background(), `{"log": {"level": "error"}, "outbounds": [{"type": "direct"}]}`, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	release, held := instance.Hold()
	if !held {
		t.Fatal("a fresh core: not held")
	}
	closed := make(chan error, 1)
	go func() { closed <- instance.Close() }()
	select {
	case <-instance.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not cancel the core's context first")
	}
	select {
	case err := <-closed:
		t.Fatalf("closed under a holder: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if _, again := instance.Hold(); again {
		t.Fatal("a stopping core held again")
	}
	release()
	release()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end after the holder let go")
	}
}

// niko: CoreState: the status and a generation that grows with each of its changes, through a start, a reload and
// a stop.
func TestNekoCoreState(t *testing.T) {
	s := NewStartedService(ServiceOptions{Context: startableContext(), LogMaxLines: 10})
	state := func(wantStatus ServiceStatus_Type, wantGeneration uint64) {
		t.Helper()
		if status, generation := s.CoreState(); status != wantStatus || generation != wantGeneration {
			t.Fatalf("%v %d, want %v %d", status, generation, wantStatus, wantGeneration)
		}
	}
	state(ServiceStatus_IDLE, 0)
	config := `{"log": {"level": "error"}, "outbounds": [{"type": "direct"}]}`
	if err := s.StartOrReloadService(context.Background(), config, nil); err != nil {
		t.Fatal(err)
	}
	// STARTING, STARTED
	state(ServiceStatus_STARTED, 2)
	if err := s.StartOrReloadService(context.Background(), config, nil); err != nil {
		t.Fatal(err)
	}
	// STOPPING, STARTING, STARTED
	state(ServiceStatus_STARTED, 5)
	if err := s.CloseService(); err != nil {
		t.Fatal(err)
	}
	// STOPPING, IDLE
	state(ServiceStatus_IDLE, 7)
	// a stop of no core changes nothing
	if err := s.CloseService(); err != nil {
		t.Fatal(err)
	}
	state(ServiceStatus_IDLE, 7)
	// a config the core refuses: STARTING, FATAL
	if err := s.StartOrReloadService(context.Background(), `{"outbounds": [{"type": "nothing"}]}`, nil); err == nil {
		t.Fatal("a config of no such outbound started")
	}
	state(ServiceStatus_FATAL, 9)
}
