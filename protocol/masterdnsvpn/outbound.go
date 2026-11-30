//go:build with_masterdnsvpn

package masterdnsvpn

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/dnstt"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"

	"masterdnsvpn-go/embed"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.MasterDNSVPNOutboundOptions](registry, C.TypeMasterDNSVPN, NewOutbound)
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
)

// Outbound runs the MasterDnsVPN client in process and hands it connections through
// in-memory pipes: no loopback port another app could use or take over.
type Outbound struct {
	outbound.Adapter
	ctx     context.Context
	logger  logger.ContextLogger
	options embed.Options
	dialer  *dialer.DefaultDialer
	tcpMode bool
	conns   chan net.Conn
	// the network changed: the client's session sockets opened anew (embed.Options.NetworkChanged)
	networkChanged chan struct{}

	access sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MasterDNSVPNOutboundOptions) (adapter.Outbound, error) {
	if len(options.Domains) == 0 {
		return nil, E.New("missing domains")
	}
	if len(options.Resolvers) == 0 {
		return nil, E.New("missing resolvers")
	}
	mode := strings.ToLower(options.Mode)
	switch mode {
	case "", "socks5":
		mode = "SOCKS5"
	case "tcp":
		mode = "TCP"
	default:
		return nil, E.New("unknown mode ", options.Mode, " (expected socks5 or tcp)")
	}
	config := make(map[string]any, len(options.Extra)+5)
	for key, value := range options.Extra {
		config[strings.ToUpper(key)] = value
	}
	config["DOMAINS"] = options.Domains
	config["PROTOCOL_TYPE"] = mode
	config["DATA_ENCRYPTION_METHOD"] = options.EncryptionMethod
	config["ENCRYPTION_KEY"] = options.EncryptionKey
	switch options.Seal {
	case "":
	case "optional", "required":
		config["NIKO_MDSEAL"] = options.Seal
	default:
		return nil, E.New("seal ", options.Seal, " (expected optional or required)")
	}
	var tagger func(nonce, frame []byte) [8]byte
	if options.Auth != nil {
		if options.EncryptionMethod < 3 || options.EncryptionMethod > 5 {
			return nil, E.New("dnsauth: needs encryption_method 3-5 (AES-GCM)")
		}
		deviceKey, err := dnstt.ResolveDeviceKey(options.Auth.DeviceKey, options.Auth.DeviceKeyRef)
		if err != nil {
			return nil, err
		}
		authKey, err := dnstt.AuthKey(deviceKey, options.Auth.NodeID, options.Auth.ServiceID)
		if err != nil {
			return nil, err
		}
		version, err := dnstt.AuthVersion(options.Auth.Version)
		if err != nil {
			return nil, err
		}
		skew := time.Duration(options.Auth.ClockSkew) * time.Second
		tagger = func(nonce, frame []byte) (tag [8]byte) {
			// dnsauth-masterdns §2 with v1's tag or v2's hint || tag (the same 8 bytes, the same message)
			copy(tag[:], dnstt.AuthField(authKey, version, time.Now().Add(skew), nonce, frame))
			return tag
		}
	}
	if _, set := config["LOG_LEVEL"]; !set {
		config["LOG_LEVEL"] = "WARN"
	}
	workDir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	// The client's sockets are its own, not the core's dialer's: they get the dialer's binding (embed.Options.Control,
	// UDPListenerControl at Start) to the uplink, which keeps them off the core's own TUN as auto_detect_interface
	// does the dialer's, and bind_interface, routing_mark, the platform's protect. protect_path stays the client's own
	// (FD_CONTROL_UNIX_SOCKET, which checks the protect server's answer), not twice. Fragments as a resolver's
	// queries, as the direct outbound's and the DNS transports' (udp_fragment overrides).
	dialerOptions := options.DialerOptions
	dialerOptions.ProtectPath = ""
	dialerOptions.UDPFragmentDefault = true
	uplink, err := dialer.NewDefault(ctx, dialerOptions)
	if err != nil {
		return nil, err
	}
	conns := make(chan net.Conn)
	networkChanged := make(chan struct{}, 1)
	return &Outbound{
		Adapter:        outbound.NewAdapterWithDialerOptions(C.TypeMasterDNSVPN, tag, []string{N.NetworkTCP}, options.DialerOptions),
		ctx:            ctx,
		logger:         logger,
		dialer:         uplink,
		tcpMode:        mode == "TCP",
		conns:          conns,
		networkChanged: networkChanged,
		options: embed.Options{
			Config:         config,
			Resolvers:      options.Resolvers,
			WorkDir:        workDir,
			Conns:          conns,
			NetworkChanged: networkChanged,
			ProtectPath:    options.ProtectPath,
			Tagger:         tagger,
		},
	}, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	// at Start: tun.auto_redirect's output mark, which takes the binding's place, is known by now
	h.options.Control, _ = h.dialer.UDPListenerControl()
	ctx, cancel := context.WithCancel(h.ctx)
	done := make(chan struct{})
	h.access.Lock()
	h.cancel, h.done = cancel, done
	h.access.Unlock()
	scope.Add(h.Close)
	go func() {
		defer close(done)
		if err := embed.Run(ctx, h.options); err != nil && ctx.Err() == nil {
			h.logger.Error("masterdnsvpn: ", err)
		}
	}()
	return nil
}

// InterfaceUpdated: the session's sockets are bound to the interface of when they were opened, which may be gone
// (Wi-Fi off, the cable in): the client opens them anew, its session kept, and its pooled sockets to the resolvers too.
func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	select {
	case h.networkChanged <- struct{}{}:
	default:
	}
}

func (h *Outbound) Close() error {
	h.access.Lock()
	cancel, done := h.cancel, h.done
	h.access.Unlock()
	if cancel != nil {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, E.New("masterdnsvpn: ", network, " is not supported")
	}
	h.access.Lock()
	done := h.done
	h.access.Unlock()
	if done == nil {
		return nil, E.New("masterdnsvpn client not started")
	}
	select {
	case <-done:
		return nil, E.New("masterdnsvpn client stopped, see the log")
	default:
	}
	// the client accepts only once its session is up; a detour or the router dial
	// without a deadline, which would wait here for as long as that takes
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, C.TCPTimeout)
		defer cancel()
	}
	local, remote := net.Pipe()
	select {
	case h.conns <- remote:
	case <-done:
		local.Close()
		remote.Close()
		return nil, E.New("masterdnsvpn client stopped, see the log")
	case <-ctx.Done():
		local.Close()
		remote.Close()
		return nil, ctx.Err()
	}
	if h.tcpMode {
		h.logger.InfoContext(ctx, "outbound connection through the masterdnsvpn upstream (requested ", destination, ")")
		return local, nil
	}
	h.logger.InfoContext(ctx, "outbound connection to ", destination)
	if deadline, ok := ctx.Deadline(); ok {
		local.SetDeadline(deadline)
	}
	_, err := socks.ClientHandshake5(local, socks5.CommandConnect, destination, "", "")
	local.SetDeadline(time.Time{})
	if err != nil {
		local.Close()
		return nil, E.Cause(err, "masterdnsvpn SOCKS5 handshake")
	}
	return local, nil
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("masterdnsvpn: UDP is not supported")
}
