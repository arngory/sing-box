package daemon

import (
	"context"
	"fmt"
	"net"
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
	"github.com/sagernet/sing-box/protocol/mixed"
)

// a core of a direct outbound alone: include's registries import this package (service/api)
func directContext() context.Context {
	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	return box.Context(context.Background(), inbound.NewRegistry(), outbounds, endpoint.NewRegistry(),
		dns.NewTransportRegistry(), service.NewRegistry(), certificate.NewRegistry())
}

// a core that may start: a direct outbound, a mixed inbound, and the local DNS the router falls back to
func startableContext() context.Context {
	inbounds := inbound.NewRegistry()
	mixed.RegisterInbound(inbounds)
	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	transports := dns.NewTransportRegistry()
	local.RegisterTransport(transports)
	return box.Context(context.Background(), inbounds, outbounds, endpoint.NewRegistry(), transports,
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

// niko: CoreState: the status, whether a core may hold its TUN (live), and a generation that grows with each change
// of either, through a start, a reload, a stop and a failed start.
func TestNekoCoreState(t *testing.T) {
	s := NewStartedService(ServiceOptions{Context: startableContext(), LogMaxLines: 10})
	state := func(wantStatus ServiceStatus_Type, wantLive bool, wantGeneration uint64) {
		t.Helper()
		if status, live, generation := s.CoreState(); status != wantStatus || live != wantLive || generation != wantGeneration {
			t.Fatalf("%v %v %d, want %v %v %d", status, live, generation, wantStatus, wantLive, wantGeneration)
		}
	}
	state(ServiceStatus_IDLE, false, 0)
	config := `{"log": {"level": "error"}, "outbounds": [{"type": "direct"}]}`
	if err := s.StartOrReloadService(context.Background(), config, nil); err != nil {
		t.Fatal(err)
	}
	// STARTING, live, STARTED
	state(ServiceStatus_STARTED, true, 3)
	if err := s.StartOrReloadService(context.Background(), config, nil); err != nil {
		t.Fatal(err)
	}
	// STOPPING, the old core closed (not live), STARTING, live, STARTED
	state(ServiceStatus_STARTED, true, 8)
	if err := s.CloseService(); err != nil {
		t.Fatal(err)
	}
	// STOPPING, closed, IDLE
	state(ServiceStatus_IDLE, false, 11)
	// a stop of no core changes nothing
	if err := s.CloseService(); err != nil {
		t.Fatal(err)
	}
	state(ServiceStatus_IDLE, false, 11)
	// a config the core refuses: STARTING, FATAL, no core
	if err := s.StartOrReloadService(context.Background(), `{"outbounds": [{"type": "nothing"}]}`, nil); err == nil {
		t.Fatal("a config of no such outbound started")
	}
	state(ServiceStatus_FATAL, false, 13)
	// a core whose start fails (a listen on a port taken): live from its setting until its close, FATAL stays after
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	port := taken.Addr().(*net.TCPAddr).Port
	failing := fmt.Sprintf(`{"log": {"level": "error"}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": %d}],
		"outbounds": [{"type": "direct"}]}`, port)
	if err := s.StartOrReloadService(context.Background(), failing, nil); err == nil {
		t.Fatal("a listen on a taken port started")
	}
	// STARTING, live, FATAL, closed: not live, the generation past the close
	state(ServiceStatus_FATAL, false, 17)
}
