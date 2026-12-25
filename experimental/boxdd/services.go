package boxdd

// niko: boxdd as a package (Niko's docs/desktop/STAGE3.md, slice 1). A program builds its daemon from it with gRPC
// services of its own beside the daemon's, each with a policy for who may call its methods; cmd/boxdd passes none and
// is upstream's boxdd.

import (
	"context"
	"runtime"
	"strings"
	"time"

	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Options are what a program adds to the daemon.
type Options struct {
	// Names are the daemon's on the system (names.go); the zero value is upstream's.
	Names    Names
	Services []Service
	// LogFilter, where set, is what the core's log becomes before the daemon keeps it or sends it (SubscribeLog), and
	// what a report's logs and config snapshot become before they are read or exported (niko: the redaction of
	// secrets, libcore/nikoredact). nil is upstream's: all as it is.
	LogFilter func(text string) string
}

// Service is a gRPC service the daemon serves beside its own, through the same listener, credentials and
// interceptors.
type Service struct {
	Desc *grpc.ServiceDesc
	// New makes the implementation once the daemon is built; what it may use of the daemon is Host.
	New func(host Host) (any, error)
	// Policy is who may call the service's methods; Methods overrides it for a method by its name (a unary method's
	// MethodName, a stream's StreamName). The zero policy refuses.
	Policy  MethodPolicy
	Methods map[string]MethodPolicy
}

// MethodPolicy is who may call a method of an added service.
type MethodPolicy int

const (
	// PolicyRefuse: no one, as a method the daemon does not know.
	PolicyRefuse MethodPolicy = iota
	// PolicyCaller: any caller the daemon verified (on Windows the installed client, on Linux a local process by its
	// credentials), as DesktopService.
	PolicyCaller
	// PolicyOwner: the daemon's owner only, under its lifecycle lock, as StartedService and ManagedService.
	PolicyOwner
	// PolicyOwnerUnlocked: the daemon's owner only, checked under the lifecycle lock and run outside it: for a long
	// read of the running core (a lookup through its DNS), which a stop, a start or the service's own shutdown must
	// not wait for. Such a method takes the running core for itself and ends with its context.
	PolicyOwnerUnlocked
)

// Host is what an added service sees of the daemon.
type Host interface {
	// Context is the daemon's: its services and platform interface, not a running core's.
	Context() context.Context
	// StartedService runs the core: its RunningInstance is the core running now, or nil.
	StartedService() *daemon.StartedService
	Logger() log.ContextLogger
	// Caller is the caller of ctx (a method's of the added service, or its stream's context) as the daemon verified it
	// from the call's transport, as its own policy takes it: never from the request or its metadata. Unauthenticated
	// when the transport named no one.
	Caller(ctx context.Context) (Caller, error)
	// UserDirectory is a user's own directory in the daemon's working directory, where the daemon keeps that user's
	// config and start options: <working directory>/users/<sha256 of the user's id>. A service keeps its data for the
	// user in a directory of its own inside it. Only the daemon writes there: a daemon as root on Linux, in development
	// mode too, takes a working directory only of root's, no other user writing in it or in a directory above, no link
	// on its path (preparePlatformWorkingDirectory); on Windows the service's is SYSTEM's and the administrators' (its DACL,
	// inherited). So no user can put a link in the path the daemon then follows. Not made here: the service makes its
	// directory 0700 itself.
	UserDirectory(userID string) string
	// StartService starts or reloads the core with a config for the caller of ctx, as DesktopService.StartService
	// does with no options: the caller becomes the daemon's owner, the stored start options stay, and the config is
	// kept for the daemon's next start. With a systemProxy, that is the owner's system proxy while the core runs, as a
	// TUN's platform.http_proxy is (SystemProxy). PermissionDenied when another user owns the daemon; the core's own
	// error for a config it refuses. It takes the lifecycle lock: a method that calls it is not PolicyOwner's.
	// A guard is asked under that lock, before anything of the running core is touched, and its error is the answer: a
	// start of the service's own sees there a stop of the user's that held the lock before it. nil: none.
	StartService(ctx context.Context, configContent string, systemProxy *SystemProxy, guard func() error) error
	// Lifecycle counts what was asked of the core under the lifecycle lock, whatever came of it: each start or reload
	// (once its guard let it go on) and each stop. A service that starts the core by itself tells so, in its guard, that
	// the user stopped or started it since: one more than it had seen is its own start's.
	Lifecycle() uint64
	// OnClose has done called when the daemon closes, once the core has ended (a call may be on its way still):
	// for what a service keeps in memory and saves now and then. The daemon waits for it closeServicesTimeout at the
	// most, all the services' together (a Windows service has 3 seconds to stop). Called from New.
	OnClose(done func())
	// Private: the daemon runs without a service, as the user whose window started it (private.go): it can open no TUN.
	Private() bool
}

// Caller is who called an added service's method, as the daemon verified it.
type Caller struct {
	// UserID is the user as the daemon's own policy (the owner's check) takes it: on Linux the uid, in decimal, of the
	// socket's peer (SO_PEERCRED); on Windows the SID of the token of the client the pipe verified; "local" in
	// development mode.
	UserID string
	// Directory is the user's own directory in the daemon's working directory (Host.UserDirectory).
	Directory string
	// Development: the call came without transport credentials, which the daemon takes for the user "local": in
	// development mode (--listen, TCP) any process that reaches the address, no one verified.
	Development bool
}

// SystemProxy is a system proxy a core's start asks for, as a TUN's platform.http_proxy (an HTTP proxy of the
// config's, often its mixed inbound): set by the daemon for its owner, not for the user the daemon runs as (SYSTEM,
// root), as the inbound's own set_system_proxy would be. Kept with the start options, it is set again when the daemon
// starts the core again; ManagedService.SetSystemProxyEnabled turns it off and on, and a stop takes it away. The
// bypass list is Windows' alone (Linux's settings take none). A config whose TUN sets platform.http_proxy has the
// system proxy already: one asked beside it is refused (InvalidArgument).
type SystemProxy struct {
	Server       string   `json:"server"`
	Port         uint16   `json:"port"`
	BypassDomain []string `json:"bypass_domain,omitempty"`
}

// setSystemProxyLocked has the platform set the system proxy asked, after the core started: refused where the
// config's TUN took it, an error where the platform has none (Linux without gsettings or kwriteconfig).
func (d *Daemon) setSystemProxyLocked(p *SystemProxy) error {
	proxyStatus, err := d.platform.SystemProxyStatus()
	if err != nil {
		return err
	}
	if proxyStatus.Available {
		return errTunSystemProxy
	}
	if runtime.GOOS != "windows" && len(p.BypassDomain) > 0 {
		d.logger.Warn("system proxy: the bypass list applies on Windows only")
	}
	err = d.platform.ProcessPlatformOptions(p.platformOptions())
	if err != nil {
		return E.Cause(err, "set system proxy")
	}
	proxyStatus, err = d.platform.SystemProxyStatus()
	if err != nil {
		return err
	}
	if !proxyStatus.Available {
		return E.New("set system proxy: this system has none the daemon can set")
	}
	return nil
}

var errTunSystemProxy = status.Error(codes.InvalidArgument, "the config already sets tun.platform.http_proxy")

// configSetsSystemProxy: a TUN of the config sets the system proxy itself (platform.http_proxy). A config the core
// cannot read sets none here; the core refuses it.
func (d *Daemon) configSetsSystemProxy(configContent string) bool {
	options, err := json.UnmarshalExtendedContext[option.Options](d.ctx, []byte(configContent))
	if err != nil {
		return false
	}
	for _, inbound := range options.Inbounds {
		tun, isTun := inbound.Options.(*option.TunInboundOptions)
		if isTun && tun.Platform != nil && tun.Platform.HTTPProxy != nil && tun.Platform.HTTPProxy.Enabled {
			return true
		}
	}
	return false
}

func (p *SystemProxy) platformOptions() option.TunPlatformOptions {
	return option.TunPlatformOptions{HTTPProxy: &option.HTTPProxyOptions{
		Enabled:       true,
		ServerOptions: option.ServerOptions{Server: p.Server, ServerPort: p.Port},
		BypassDomain:  p.BypassDomain,
	}}
}

// the services Main was given; newDaemon registers them
var addedServices []Service

func (d *Daemon) Context() context.Context {
	return d.ctx
}

func (d *Daemon) StartedService() *daemon.StartedService {
	return d.startedService
}

func (d *Daemon) Logger() log.ContextLogger {
	return d.logger
}

func (d *Daemon) Caller(ctx context.Context) (Caller, error) {
	return callerFromContext(ctx)
}

// callerFromContext is the caller of ctx as peerIdentityFromContext has it: the identity the transport credentials
// put in the peer's AuthInfo at the handshake, else the platform's fallback (development mode's "local"); nothing of
// the request's.
func callerFromContext(ctx context.Context) (Caller, error) {
	identity, err := peerIdentityFromContext(ctx)
	if err != nil {
		return Caller{}, status.Error(codes.Unauthenticated, err.Error())
	}
	if identity.UserID == "" {
		return Caller{}, status.Error(codes.Unauthenticated, "the caller has no user")
	}
	_, verified := peerAuthInfoFromContext(ctx)
	return Caller{
		UserID:      identity.UserID,
		Directory:   userWorkingDirectory(identity.UserID),
		Development: !verified,
	}, nil
}

func (d *Daemon) Private() bool {
	return privateMode
}

func (d *Daemon) UserDirectory(userID string) string {
	return userWorkingDirectory(userID)
}

func (d *Daemon) Lifecycle() uint64 { return d.lifecycleSteps.Load() }

func (d *Daemon) OnClose(done func()) { d.onClose = append(d.onClose, done) }

// closeServicesTimeout is the most a close waits for the added services (Host.OnClose).
const closeServicesTimeout = time.Second

func (d *Daemon) closeServices() {
	if len(d.onClose) == 0 {
		return
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for _, done := range d.onClose {
			done()
		}
	}()
	select {
	case <-ended:
	case <-time.After(closeServicesTimeout):
		d.logger.Error("the added services did not close in time")
	}
}

func (d *Daemon) StartService(ctx context.Context, configContent string, systemProxy *SystemProxy, guard func() error) error {
	identity, err := peerIdentityFromContext(ctx)
	if err != nil {
		return status.Error(codes.Unauthenticated, err.Error())
	}
	return d.startServiceFor(ctx, identity, configContent, nil, systemProxy, guard)
}

// registerServices makes and registers the added services, refusing one whose name is taken or whose Methods name a
// method it has not.
func (d *Daemon) registerServices(services []Service, setServing func(string)) error {
	taken := make(map[string]bool)
	for name := range d.server.GetServiceInfo() {
		taken[name] = true
	}
	for _, added := range services {
		if added.Desc == nil || added.New == nil {
			return E.New("an added service without its description or constructor")
		}
		name := added.Desc.ServiceName
		if taken[name] {
			return E.New("service ", name, ": the name is taken")
		}
		taken[name] = true
		for method := range added.Methods {
			if !serviceHasMethod(added.Desc, method) {
				return E.New("service ", name, ": no method ", method)
			}
		}
		implementation, err := added.New(d)
		if err != nil {
			return E.Cause(err, "service ", name)
		}
		d.server.RegisterService(added.Desc, implementation)
		setServing(name)
	}
	d.services = services
	return nil
}

func serviceHasMethod(desc *grpc.ServiceDesc, name string) bool {
	for _, method := range desc.Methods {
		if method.MethodName == name {
			return true
		}
	}
	for _, stream := range desc.Streams {
		if stream.StreamName == name {
			return true
		}
	}
	return false
}

// methodPolicy is the policy of an added service's method; false: the method is not an added service's.
func (d *Daemon) methodPolicy(method string) (MethodPolicy, bool) {
	for _, added := range d.services {
		name, found := strings.CutPrefix(method, "/"+added.Desc.ServiceName+"/")
		if !found {
			continue
		}
		if policy, overridden := added.Methods[name]; overridden {
			return policy, true
		}
		return added.Policy, true
	}
	return PolicyRefuse, false
}

// ownerProtected: the method is the owner's and runs under the lifecycle lock: the daemon's StartedService and
// ManagedService, an added service's with PolicyOwner.
func (d *Daemon) ownerProtected(method string) bool {
	if ownerProtectedMethod(method) {
		return true
	}
	policy, added := d.methodPolicy(method)
	return added && policy == PolicyOwner
}

// ownerChecked: the method is the owner's, checked under the lifecycle lock and run outside it (PolicyOwnerUnlocked).
func (d *Daemon) ownerChecked(method string) bool {
	policy, added := d.methodPolicy(method)
	return added && policy == PolicyOwnerUnlocked
}
