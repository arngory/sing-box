//go:build with_naive_outbound

package naive

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/cronet-go"
	_ "github.com/sagernet/cronet-go/all"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/certificate"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/nikoicmp"
	"github.com/sagernet/sing-box/common/udpdesync"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	mDNS "github.com/miekg/dns"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.NaiveOutboundOptions](registry, C.TypeNaive, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper  = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	ctx          context.Context
	logger       logger.ContextLogger
	client       *closingClient
	uotClient    *uot.Client
	streamAccess sync.Mutex
	streams      int
	closeIdle    bool
	// neko: the reference manager has said whether the outbound keeps its idle connections (it says so only once the
	// box has started): until then the attest timer counts the outbound as idle
	keepKnown bool
	// neko: when something of a flow last came from a relay's entry (EntryHeard), Unix ns
	heard atomic.Int64
	// neko: a relay's entry (exact_certificates): its connection outlives its last stream by entryLinger. linger is the
	// timer that ends it, nil while none runs
	entry   bool
	lingers bool
	linger  *time.Timer
	// neko: the entry's open connections (entrySent), nil for another outbound
	entryConns *entryConns
	// neko: icmp-v1, nil without the icmp option
	icmp *nikoicmp.Port
	// neko: a TCP dial waits for the proxy's answer (the await_dial option)
	awaitDial bool
	// neko: UDP as HTTP/3 datagrams (the udp_datagram option), nil without it
	datagram *datagramClient
	// neko: UDP at a relay's entry (udp_datagram with exact_certificates), nil without it
	entryUDP *entryUDP
	// neko: app-attest-v1 (the attest option), nil without it or for a profile that binds nothing
	attest *attester
}

var _ adapter.FlowOutbound = (*Outbound)(nil)

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.NaiveOutboundOptions) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	if options.TLS.DisableSNI {
		return nil, E.New("disable_sni is not supported on naive outbound")
	}
	if options.TLS.Insecure {
		return nil, E.New("insecure is not supported on naive outbound")
	}
	if len(options.TLS.ALPN) > 0 {
		return nil, E.New("alpn is not supported on naive outbound")
	}
	if options.TLS.MinVersion != "" {
		return nil, E.New("min_version is not supported on naive outbound")
	}
	if options.TLS.MaxVersion != "" {
		return nil, E.New("max_version is not supported on naive outbound")
	}
	if len(options.TLS.CipherSuites) > 0 {
		return nil, E.New("cipher_suites is not supported on naive outbound")
	}
	if len(options.TLS.CurvePreferences) > 0 {
		return nil, E.New("curve_preferences is not supported on naive outbound")
	}
	if len(options.TLS.ClientCertificate) > 0 || options.TLS.ClientCertificatePath != "" {
		return nil, E.New("client_certificate is not supported on naive outbound")
	}
	if len(options.TLS.ClientKey) > 0 || options.TLS.ClientKeyPath != "" {
		return nil, E.New("client_key is not supported on naive outbound")
	}
	if options.TLS.Fragment || options.TLS.RecordFragment {
		return nil, E.New("fragment is not supported on naive outbound")
	}
	if options.TLS.Desync != nil {
		return nil, E.New("desync is not supported on naive outbound")
	}
	if options.TLS.KernelTx || options.TLS.KernelRx {
		return nil, E.New("kernel TLS is not supported on naive outbound")
	}
	if options.TLS.UTLS != nil && options.TLS.UTLS.Enabled {
		return nil, E.New("uTLS is not supported on naive outbound")
	}
	if options.TLS.Reality != nil && options.TLS.Reality.Enabled {
		return nil, E.New("reality is not supported on naive outbound")
	}

	serverAddress := options.ServerOptions.Build()

	var serverName string
	if options.TLS.ServerName != "" {
		serverName = options.TLS.ServerName
	} else {
		serverName = serverAddress.AddrString()
	}

	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   true,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}

	// neko: the first datagrams of the outbound's QUIC connections (option.NaiveOutboundOptions.UDPDesync). The
	// resolver above keeps the dialer as it is: only what Chromium opens towards the server is shaped
	desyncOptions, err := udpdesync.OptionsFrom(options.UDPDesync)
	if err != nil {
		return nil, err
	}
	if desyncOptions.Enabled() && !options.QUIC && !options.UDPDatagram {
		// as Hysteria2 does for what cannot apply: said and left out, the profile still connects
		logger.Warn("udp_desync: no QUIC connection without quic or udp_datagram, ignored")
		desyncOptions = udpdesync.Options{}
	}
	// neko: names-v1, the node's name to the knock as it is (nodeDialer), not looked up before it
	socketDialer := newNodeDialer(ctx, outboundDialer, options.Detour, serverAddress)
	// neko: a relay's entry, whose sockets say whether an upload moves (entry_conn_neko.go)
	var conns *entryConns
	if len(options.ExactCertificates) > 0 {
		conns = &entryConns{Dialer: socketDialer}
		socketDialer = conns
	}
	cronetDialer := udpdesync.WrapSocketDialer(socketDialer, desyncOptions, logger)

	var trustedRootCertificates string
	if len(options.TLS.Certificate) > 0 {
		trustedRootCertificates = strings.Join(options.TLS.Certificate, "\n")
	} else if options.TLS.CertificatePath != "" {
		content, err := filemanager.ReadFile(ctx, options.TLS.CertificatePath)
		if err != nil {
			return nil, E.Cause(err, "read certificate")
		}
		trustedRootCertificates = string(content)
	}

	// neko: Chromium is held to the list of the core's certificate store besides its own verification
	// (certificate.StorePublicKeyHashes): it verifies as it does, and a key of that list has to be in the chain: of
	// a root, or of an intermediate Chromium ends a chain at (an anchor of the library's store under a root of the
	// list, libraryAnchors).
	// Under "chrome" that is Chrome's list as the rest of the core takes it (Chromium's own store has roots the
	// core's list leaves out), under "mozilla" what the two lists share; under the system's store, nothing.
	// Only where nothing of the profile's own decides already: its pins are stricter and stay alone (a root's key
	// beside them would let any root of the list pass for the pinned leaf), its own certificate takes the place of
	// every list and is in none, and Chromium pins a name, never an address
	publicKeyPins := [][]byte(options.TLS.CertificatePublicKeySHA256)
	if _, addressErr := netip.ParseAddr(serverName); len(options.ExactCertificates) == 0 && len(publicKeyPins) == 0 && trustedRootCertificates == "" && addressErr != nil {
		if store, isStore := service.FromContext[adapter.CertificateStore](ctx).(interface{ StoreKind() string }); isStore {
			publicKeyPins = certificate.StorePublicKeyHashes(store.StoreKind(), libraryAnchors())
			if len(publicKeyPins) > 0 {
				// said once per outbound: a server Chromium would take and this refuses is refused here
				logger.Info("the server's chain is held to the ", store.StoreKind(), " list besides Chromium's own (",
					len(publicKeyPins), " keys: its roots, and the intermediate anchors under them of the library's store ",
					cronet.ChromeRootStoreVersion, ")")
			}
		}
	}

	extraHeaders := make(map[string]string)
	for key, values := range options.ExtraHeaders.Build() {
		if len(values) > 0 {
			extraHeaders[key] = values[0]
		}
	}
	if options.AwaitDial {
		// asks the server to answer a CONNECT after its dial, not before (neko)
		extraHeaders[ackHeader] = "1"
	}

	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	// neko: names-v1, the node's name resolved as the knock outbound Chromium dials through resolves it (protocol/
	// knock/names.go): once per attempt, and only to the node's own addresses
	nodeAnswer := nodeResolverFor(ctx, options.Detour, serverAddress)
	var dnsResolver cronet.DNSResolverFunc
	if dnsRouter != nil {
		dnsResolver = func(dnsContext context.Context, request *mDNS.Msg) *mDNS.Msg {
			if response := nodeAnswer(dnsContext, request); response != nil {
				return response
			}
			response, err := dnsRouter.Exchange(dnsContext, request, outboundDialer.(dialer.ResolveDialer).QueryOptions())
			if err != nil {
				logger.Error("DNS exchange failed: ", err)
				return dns.FixedResponseStatus(request, mDNS.RcodeServerFailure)
			}
			return response
		}
	}

	var echEnabled bool
	var echConfigList []byte
	var echQueryServerName string
	if options.TLS.ECH != nil && options.TLS.ECH.Enabled {
		echEnabled = true
		echQueryServerName = options.TLS.ECH.QueryServerName
		var echConfig []byte
		if len(options.TLS.ECH.Config) > 0 {
			echConfig = []byte(strings.Join(options.TLS.ECH.Config, "\n"))
		} else if options.TLS.ECH.ConfigPath != "" {
			content, err := filemanager.ReadFile(ctx, options.TLS.ECH.ConfigPath)
			if err != nil {
				return nil, E.Cause(err, "read ECH config")
			}
			echConfig = content
		}
		if len(echConfig) > 0 {
			block, rest := pem.Decode(echConfig)
			if block == nil || block.Type != "ECH CONFIGS" || len(rest) > 0 {
				return nil, E.New("invalid ECH configs pem")
			}
			echConfigList = block.Bytes
		}
	}
	// neko: app-attest-v1, the proof's channel binding and the app that signs (attest_neko.go)
	var attest *attester
	var udpAttest *attester
	exactCertificates := [][]byte(options.ExactCertificates)
	if len(exactCertificates) > 0 && (trustedRootCertificates != "" || len(publicKeyPins) > 0) {
		return nil, E.New("exact_certificates replace the roots and the key pins: set one of them")
	}
	insecureConcurrency := options.InsecureConcurrency
	if options.Attest != nil {
		app := service.FromContext[adapter.NikoAttest](ctx)
		rootKeys := append(certificate.StorePublicKeyHashes(C.CertificateStoreChrome, libraryAnchors()),
			certificate.StorePublicKeyHashes(C.CertificateStoreMozilla, libraryAnchors())...)
		binding, exact, bound, err := attestChannel(options, trustedRootCertificates, rootKeys)
		switch {
		case errors.Is(err, errAttestRootPin):
			logger.Warn(err, ": the profile stays unattested")
		case err != nil:
			return nil, err
		case app == nil:
			logger.Warn("attest: no app to sign in this core, the connections stay unattested")
		case !bound:
			// §4.2: a profile without pins and without its own leaf binds nothing
			logger.Warn("attest: the profile has neither pins nor its own leaf certificate, it stays unattested")
		default:
			attest, err = newAttester(ctx, logger, tag, options.Attest, binding, len(options.ExactCertificates) > 0, app)
			if err != nil {
				return nil, err
			}
			if len(options.ExactCertificates) > 0 && options.UDPDatagram {
				// its QUIC connection has a proof of its own (entry_udp_neko.go)
				udpAttest, err = newAttester(ctx, logger, tag, options.Attest, binding, true, app)
				if err != nil {
					return nil, err
				}
			}
			if exact != nil {
				// the own leaves checked exactly, not taken as roots (§4.2)
				exactCertificates = exact
				trustedRootCertificates = ""
			}
			if insecureConcurrency > 1 {
				// a proof holds for the one pool it went over: Cronet's pools do not share connections
				logger.Info("attest: insecure_concurrency ", insecureConcurrency, " taken as 1")
				insecureConcurrency = 1
			}
		}
	}
	var quicCongestionControl cronet.QUICCongestionControl
	switch options.QUICCongestionControl {
	case "":
		quicCongestionControl = cronet.QUICCongestionControlDefault
	case "bbr":
		quicCongestionControl = cronet.QUICCongestionControlBBR
	case "bbr2":
		quicCongestionControl = cronet.QUICCongestionControlBBRv2
	case "cubic":
		quicCongestionControl = cronet.QUICCongestionControlCubic
	case "reno":
		quicCongestionControl = cronet.QUICCongestionControlReno
	default:
		return nil, E.New("unknown quic congestion control: ", options.QUICCongestionControl)
	}
	clientOptions := cronet.NaiveClientOptions{
		Context:                  ctx,
		Logger:                   logger,
		ServerAddress:            serverAddress,
		ServerName:               serverName,
		Username:                 options.Username,
		Password:                 options.Password,
		InsecureConcurrency:      insecureConcurrency,
		ExtraHeaders:             extraHeaders,
		ReceiveWindow:            options.ReceiveWindow.Value(),
		TrustedRootCertificates:  trustedRootCertificates,
		Dialer:                   cronetDialer,
		DNSResolver:              dnsResolver,
		ECHEnabled:               echEnabled,
		ECHConfigList:            echConfigList,
		ECHQueryServerName:       echQueryServerName,
		QUIC:                     options.QUIC,
		QUICCongestionControl:    quicCongestionControl,
		QUICSessionReceiveWindow: options.QUICSessionReceiveWindow.Value(),
		// neko: QUIC as HTTP/2 for a locally trusted root (option.NaiveOutboundOptions.QUICLocallyTrustedRoots)
		QUICAllowLocallyTrustedRoots: options.QUICLocallyTrustedRoots,
		// neko: the server's certificate pinned by its key (tls.certificate_public_key_sha256, as the other
		// outbounds take it; raycontrol's niko-pin). Chromium checks the pins besides the chain, where Go's TLS
		// takes them in place of it, and against every key of the chain: pin the leaf's. An address for a name
		// or a hash of another length fails here
		// Without pins of the profile's: the keys of the roots of the core's store, where it is a list (above)
		CertificatePublicKeySHA256: publicKeyPins,
		ExactServerCertificates:    exactCertificates,
	}
	client, err := cronet.NewNaiveClient(clientOptions)
	if err != nil {
		return nil, err
	}
	closing := &closingClient{NaiveClient: client}
	uotOptions := common.PtrValueOrDefault(options.UDPOverTCP)

	var networks []string
	if uotOptions.Enabled {
		networks = []string{N.NetworkTCP, N.NetworkUDP}
	} else {
		networks = []string{N.NetworkTCP}
	}
	isEntry := len(options.ExactCertificates) > 0
	if isEntry && options.UDPDatagram && !uotOptions.Enabled {
		networks = append(networks, N.NetworkUDP)
	}
	if options.ICMP {
		networks = append(networks, N.NetworkICMP)
	}
	naiveOutbound := &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeNaive, tag, networks, options.DialerOptions),
		ctx:       ctx,
		logger:    logger,
		client:    closing,
		awaitDial: options.AwaitDial,
		attest:    attest,
		entry:     isEntry,
		lingers:   isEntry,

		entryConns: conns,
	}
	if uotOptions.Enabled {
		naiveOutbound.uotClient = &uot.Client{
			Dialer:  (*naiveDialer)(naiveOutbound),
			Version: uotOptions.Version,
		}
	}
	var authorization string
	if options.Username != "" {
		authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(options.Username+":"+options.Password))
	}
	if options.UDPDatagram && isEntry {
		if naiveOutbound.uotClient != nil {
			return nil, E.New("udp_over_tcp: a relay's entry (exact_certificates) takes UDP by udp_datagram alone")
		}
		naiveOutbound.entryUDP = newEntryUDP(tag, logger, newDatagramClient(ctx, logger, clientOptions, serverName, authorization), udpAttest)
	} else if options.UDPDatagram && attest != nil {
		// datagrams go over an engine of their own, whose connections no proof reaches: UDP stays on UoT, over the
		// proven connections, under app-attest (app-attest-client.md §4.1)
		logger.Info("attest: udp_datagram off, UDP goes over UDP over TCP")
	} else if options.UDPDatagram {
		if naiveOutbound.uotClient == nil {
			return nil, E.New("udp_datagram needs udp_over_tcp: UDP goes that way until the probe and after a refusal")
		}
		naiveOutbound.datagram = newDatagramClient(ctx, logger, clientOptions, serverName, authorization)
		if options.UDPDatagramAllowed {
			naiveOutbound.datagram.allowedAlways = true
			naiveOutbound.datagram.allowed.Store(true)
		}
	}
	if options.ICMP {
		naiveOutbound.icmp = nikoicmp.NewPort(ctx, logger, func(ctx context.Context) (net.Conn, error) {
			return closing.DialEarly(ctx, M.Socksaddr{Fqdn: nikoicmp.Name})
		})
	}
	return naiveOutbound, nil
}

// neko: ICMP echo through the node (icmp-v1): a flow of the TUN's, while the node takes it; else the TUN answers
// itself, as without it

func (h *Outbound) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	// a name (FakeDNS) is no address to ping: the router would refuse the flow without one resolved here, so the
	// TUN answers it, as without icmp
	if network == N.NetworkICMP && destination.IsValid() && h.icmp != nil && h.icmp.Available() {
		return adapter.PreMatchFlow
	}
	return adapter.PreMatchContinue
}

func (h *Outbound) PortAddresses() (netip.Addr, netip.Addr) { return h.icmp.PortAddresses() }

func (h *Outbound) PortMTU() uint32 { return h.icmp.PortMTU() }

func (h *Outbound) AttachReturn(returnPath tun.Return) error { return h.icmp.AttachReturn(returnPath) }

func (h *Outbound) DetachReturn(returnPath tun.Return) error { return h.icmp.DetachReturn(returnPath) }

func (h *Outbound) WritePackets(packets [][]byte) error { return h.icmp.WritePackets(packets) }

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	err := h.client.Start()
	if err != nil {
		return err
	}
	scope.Add(h.client.Close)
	if h.entry {
		// before the client's own: the scope closes the last first
		scope.Add(h.stopLinger)
	}
	if h.datagram != nil {
		scope.Add(h.datagram.Close)
	}
	if h.entryUDP != nil {
		h.entryUDP.start()
		scope.Add(h.entryUDP.Close)
	}
	if h.icmp != nil {
		scope.Add(h.icmp.Close)
	}
	if h.attest != nil {
		h.attest.start(func(ctx context.Context) (net.Conn, error) {
			return h.dialStream(ctx, M.Socksaddr{Fqdn: attestName}, nil)
		}, func() bool {
			h.streamAccess.Lock()
			defer h.streamAccess.Unlock()
			// a relay's entry closes a session's connections 9 minutes after its last proof (relay-entry-v1 §9.3):
			// its open flows keep the proof going, though nothing names the outbound
			return !h.keepKnown || h.closeIdle && !(h.attest.exact && h.streams > 0)
		})
		scope.Add(h.attest.Close)
	}
	h.logger.Info("NaiveProxy started, version: ", h.client.Engine().Version())
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		if h.attest != nil {
			// the flow's set, only where this outbound reaches the flow's own destination: a hop of a chain (the
			// detour of another outbound, which dials its server) gets the flow's metadata too, and its node would
			// take the set for a flow of its own
			if set := flowSet(ctx, destination); set != "" {
				return h.dialTagged(ctx, destination, set)
			}
			h.attest.proveSoon(ctx)
		}
		conn, err := h.dialStream(ctx, destination, nil)
		if err != nil {
			return nil, err
		}
		// the stream comes before the proxy's answer: a refusal (429: the node's connection limit) is told on the
		// first read, where it would read as a stream that ends (neko)
		stream, isStream := upstreamOf[*cronet.BidirectionalConn](conn)
		if !isStream {
			// a cronet that wraps its stream another way: said aloud, the refusals read as before
			h.logger.WarnContext(ctx, "naive: no stream under the connection, a refused CONNECT will read as its end")
			return conn, nil
		}
		checked := &statusConn{Conn: conn, ctx: ctx, logger: h.logger, headers: stream.WaitForHeadersContext, ack: h.awaitDial, mustAnswer: adapter.AnswerRequiredFromContext(ctx)}
		if h.attest != nil {
			checked.onRefused = func(value string) {
				// the connection is not proven: prove it again, then tell the app (§7.3)
				h.attest.refused()
				h.attest.app.AttestRefused(h.Tag(), value, false)
			}
		}
		if h.awaitDial || checked.mustAnswer {
			// the dial's outcome at the destination before the connection is handed out (neko)
			err = checked.await(ctx)
			if h.entry && checked.checked.Load() {
				h.heard.Store(time.Now().UnixNano())
			}
			if err != nil {
				conn.Close()
				return nil, err
			}
		}
		return checked, nil
	case N.NetworkUDP:
		if h.entryUDP != nil {
			packetConn, err := h.ListenPacket(ctx, destination)
			if err != nil {
				return nil, err
			}
			return bufio.NewBindPacketConn(packetConn, destination), nil
		}
		if h.uotClient == nil {
			return nil, E.New("UDP is not supported unless UDP over TCP is enabled")
		}
		if packetConn := h.datagramPacketConn(ctx, destination); packetConn != nil {
			return bufio.NewBindPacketConn(packetConn, destination), nil
		}
		h.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
		conn, err := h.uotPacketConn(ctx, true, destination)
		if err != nil {
			return nil, err
		}
		if h.uotClient.Version == uot.LegacyVersion {
			return bufio.NewBindPacketConn(conn, destination), nil
		}
		return conn, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.entryUDP != nil {
		h.logger.InfoContext(ctx, "outbound datagram packet connection to ", destination)
		return h.entryUDP.listenPacket(ctx, flowSet(ctx, destination))
	}
	if h.uotClient == nil {
		return nil, E.New("UDP is not supported unless UDP over TCP is enabled")
	}
	if packetConn := h.datagramPacketConn(ctx, destination); packetConn != nil {
		return packetConn, nil
	}
	h.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
	return h.uotPacketConn(ctx, false, destination)
}

// uotPacketConn is uot.Client's socket over naive streams that it reopens after the node ended one (neko,
// uot_neko.go): each stream read through a buffer and written through a queue (naiveDialer).
func (h *Outbound) uotPacketConn(ctx context.Context, isConnect bool, destination M.Socksaddr) (*reopeningUoTConn, error) {
	return newReopeningUoTConn(ctx, h.logger, isConnect, destination, func() (*uot.Conn, error) {
		streamConn, err := h.uotClient.Dialer.DialContext(ctx, N.NetworkTCP, uot.RequestDestination(h.uotClient.Version))
		if err != nil {
			return nil, err
		}
		conn, err := h.uotClient.DialEarlyConn(streamConn, isConnect, destination)
		if err != nil {
			streamConn.Close()
			return nil, err
		}
		return conn, nil
	})
}

// datagramPacketConn opens the socket as HTTP/3 datagrams when this network allows them, nil for UoT: a socket that
// could not open goes over UoT as well (neko).
func (h *Outbound) datagramPacketConn(ctx context.Context, destination M.Socksaddr) net.PacketConn {
	if !h.datagram.usable() {
		return nil
	}
	packetConn, err := h.datagram.listenPacket(ctx)
	if err != nil {
		h.logger.WarnContext(ctx, "outbound datagram packet connection to ", destination, ", UoT instead: ", err)
		return nil
	}
	h.logger.InfoContext(ctx, "outbound datagram packet connection to ", destination)
	return packetConn
}

// SetDatagramAllowed lets new UDP sockets go as HTTP/3 datagrams on this network, or sends them over UoT: the app
// allows it once its probe through a request has passed (naive-udp-v1 §9.4). Without the udp_datagram option it
// does nothing. A refusal or a broken QUIC connection sends new sockets back over UoT until the network changes
// (neko). The allowance holds until the app takes it back or tells a new network (DatagramNetworkChanged).
func (h *Outbound) SetDatagramAllowed(allowed bool) {
	if h.datagram != nil {
		h.datagram.allowed.Store(allowed)
	}
}

// DatagramNetworkChanged forgets what the last network decided about datagrams, the app's allowance included: the
// app calls it on a network of its own reckoning, before it probes the network or allows datagrams there from a
// result it remembers. The core's own interface updates keep the app's allowance (neko).
func (h *Outbound) DatagramNetworkChanged() {
	h.datagram.networkChanged()
}

// DatagramProbe opens a UDP socket as HTTP/3 datagrams whether or not this network allows them yet: the app's probe
// of the path (naive-udp-v1 §9.4) sends its echo through it. A refusal it meets counts as any socket's would
// (neko).
func (h *Outbound) DatagramProbe(ctx context.Context) (net.PacketConn, error) {
	if h.datagram == nil {
		return nil, E.New("naive: no UDP datagrams (udp_datagram is off)")
	}
	return h.datagram.listenPacket(ctx)
}

// DatagramState tells how new UDP sockets go: "off" (no udp_datagram), "unsupported" (the library has no
// datagrams), "refused" (back over UoT on this network), "allowed" or "probing" (UoT until the app allows) (neko).
func (h *Outbound) DatagramState() string {
	d := h.datagram
	switch {
	case d == nil:
		return "off"
	case d.unsupported.Load():
		return "unsupported"
	case d.refused.Load():
		return "refused"
	case d.allowed.Load():
		return "allowed"
	default:
		return "probing"
	}
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.client.CloseAllConnections()
	h.datagram.interfaceChanged()
	if h.entryUDP != nil {
		h.entryUDP.networkChanged()
	}
	if h.attest != nil {
		h.attest.networkChanged()
	}
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.streamAccess.Lock()
	wasIdle := !h.keepKnown || h.closeIdle
	h.keepKnown = true
	h.closeIdle = !keep
	h.streamAccess.Unlock()
	if !keep {
		h.CloseIdleConnections()
	} else if wasIdle && h.attest != nil {
		// neko: a route or a group's choice names the outbound now: its timer proof goes at once, not up to
		// attestRepeat later
		h.attest.kept()
	}
}

func (h *Outbound) CloseIdleConnections() {
	h.streamAccess.Lock()
	defer h.streamAccess.Unlock()
	if h.streams == 0 {
		h.closeAllConnections()
	}
}

func (h *Outbound) dialStream(ctx context.Context, destination M.Socksaddr, header http.Header) (net.Conn, error) {
	h.streamAccess.Lock()
	h.streams++
	h.streamAccess.Unlock()
	keepSession := adapter.KeepSessionFromContext(ctx)
	var conn cronet.NaiveConn
	var err error
	if header != nil {
		conn, err = h.client.DialEarlyWithHeaders(ctx, destination, header)
	} else {
		conn, err = h.client.DialEarly(ctx, destination)
	}
	if err != nil {
		h.releaseStream(keepSession)
		return nil, err
	}
	// neko: the library's stream sits under its padding and its count of connections; one without the linger (an
	// older library) has none, as before
	if lingering, canLinger := upstreamOf[interface{ SetHalfCloseLinger(time.Duration) }](conn); canLinger {
		lingering.SetHalfCloseLinger(halfCloseLinger)
	}
	if h.entry && !keepSession {
		conn = &heardConn{NaiveConn: conn, heard: &h.heard}
	}
	return &streamConn{NaiveConn: conn, onClose: func() { h.releaseStream(keepSession) }}, nil
}

// closeAllConnections closes the outbound's connections by its own choice (idle): their proof goes with them.
func (h *Outbound) closeAllConnections() {
	h.client.CloseAllConnections()
	if h.attest != nil {
		h.attest.forget()
	}
}

func (h *Outbound) releaseStream(keepSession bool) {
	h.streamAccess.Lock()
	defer h.streamAccess.Unlock()
	h.streams--
	if h.closeIdle && h.streams == 0 {
		// whatever stream was the last, a proof's too: nothing else would end the connection
		if h.lingers {
			h.lingerLocked()
		} else if !keepSession {
			h.closeAllConnections()
		}
	}
}

// entryLinger: how long the connection to a relay's entry stays without a stream. Nothing names the entry, so it is not
// kept as the node's connection is; closed at once, it would cost an app that opens its connections one after another a
// new TLS handshake and a signature of the phone's key each time.
var entryLinger = 30 * time.Second

// lingerLocked ends the connections entryLinger from now unless a stream is open then
func (h *Outbound) lingerLocked() {
	if h.linger != nil {
		h.linger.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(entryLinger, func() {
		h.streamAccess.Lock()
		defer h.streamAccess.Unlock()
		// a later stream's timer, or the outbound's end, took this one's place
		if h.linger != timer {
			return
		}
		h.linger = nil
		if h.closeIdle && h.streams == 0 {
			h.closeAllConnections()
		}
	})
	h.linger = timer
}

func (h *Outbound) stopLinger() error {
	h.streamAccess.Lock()
	defer h.streamAccess.Unlock()
	h.lingers = false
	if h.linger != nil {
		h.linger.Stop()
		h.linger = nil
	}
	return nil
}

func (h *Outbound) Client() *cronet.NaiveClient {
	return h.client.NaiveClient
}

type naiveDialer Outbound

// DialContext opens the stream UoT goes over (uot.Client's Dialer), read through a buffer and written through a queue:
// a read of cronet's stream is a trip to Chromium's network thread, and uot.Conn reads a packet in several small ones;
// a write is one too, and the next waits for it (neko, uot_neko.go).
func (d *naiveDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if d.attest != nil {
		// UoT's streams are flows without a tag too (app-attest-v1 §3.1)
		d.attest.proveSoon(ctx)
	}
	conn, err := (*Outbound)(d).dialStream(ctx, destination, nil)
	if err != nil {
		return nil, err
	}
	return newBufferedStreamConn(conn), nil
}

func (d *naiveDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

type streamConn struct {
	cronet.NaiveConn
	closeOnce sync.Once
	onClose   func()
}

func (c *streamConn) Close() error {
	err := c.NaiveConn.Close()
	c.closeOnce.Do(c.onClose)
	return err
}

func (c *streamConn) Upstream() any {
	return c.NaiveConn
}

func (c *streamConn) ReaderReplaceable() bool {
	return true
}

func (c *streamConn) WriterReplaceable() bool {
	return true
}

// libraryAnchors are the intermediates the library's own store has as trust anchors, each with its root's key: the
// store the library verifies with, from the Chromium source it is built from (neko). An intermediate whose root the
// table does not hold is left out; the tests say so (anchors_neko_test.go).
var libraryAnchors = sync.OnceValue(func() []certificate.IntermediateAnchor {
	all := cronet.ChromeRootStoreAnchors()
	rootKeys := make(map[int][32]byte)
	for _, anchor := range all {
		if !anchor.Intermediate {
			rootKeys[anchor.RootID] = anchor.PublicKeySHA256
		}
	}
	var anchors []certificate.IntermediateAnchor
	for _, anchor := range all {
		rootKey, hasRoot := rootKeys[anchor.RootID]
		if anchor.Intermediate && hasRoot {
			anchors = append(anchors, certificate.IntermediateAnchor{Key: anchor.PublicKeySHA256, RootKey: rootKey})
		}
	}
	return anchors
})

// flowsOwn: destination is the flow's own, as the router dials it (its name or address, or one of the addresses a
// resolve action gave it), not the server of the next outbound of a chain (neko)
func flowsOwn(metadata *adapter.InboundContext, destination M.Socksaddr) bool {
	if destination == metadata.Destination {
		return true
	}
	return destination.IsIP() && destination.Port == metadata.Destination.Port &&
		slices.Contains(metadata.DestinationAddresses, destination.Addr)
}
