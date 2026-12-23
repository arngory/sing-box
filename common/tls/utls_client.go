//go:build with_utls

package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/rand"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tcpdesync"
	"github.com/sagernet/sing-box/common/tlsfragment"
	"github.com/sagernet/sing-box/common/tlsspoof"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service/filemanager"

	utls "github.com/metacubex/utls"
	"github.com/sagernet/sing-box/common/tls/browserhello"
	"github.com/sagernet/sing-box/common/tls/chromehello"
	"golang.org/x/net/http2"
)

type UTLSClientConfig struct {
	ctx                   context.Context
	config                *utls.Config
	serverName            string
	disableSNI            bool
	verifyServerName      bool
	handshakeTimeout      time.Duration
	id                    utls.ClientHelloID
	fragment              bool
	fragmentFallbackDelay time.Duration
	recordFragment        bool
	spoof                 string
	spoofMethod           tlsspoof.Method
	// neko: tls.desync
	desync *tcpdesync.Strategy
	logger logger.ContextLogger
	// neko: curve_preferences narrows the fingerprint's groups (uTLS ignored it before)
	curves []utls.CurveID
}

func (c *UTLSClientConfig) ServerName() string {
	return c.serverName
}

func (c *UTLSClientConfig) SetServerName(serverName string) {
	c.serverName = serverName
	if c.disableSNI {
		c.config.ServerName = ""
		if c.verifyServerName {
			c.config.InsecureServerNameToVerify = serverName
		} else {
			c.config.InsecureServerNameToVerify = ""
		}
		return
	}
	c.config.ServerName = serverName
}

func (c *UTLSClientConfig) NextProtos() []string {
	return c.config.NextProtos
}

func (c *UTLSClientConfig) SetNextProtos(nextProto []string) {
	if len(nextProto) == 1 && nextProto[0] == http2.NextProtoTLS {
		nextProto = append(nextProto, "http/1.1")
	}
	c.config.NextProtos = nextProto
}

func (c *UTLSClientConfig) HandshakeTimeout() time.Duration {
	return c.handshakeTimeout
}

func (c *UTLSClientConfig) SetHandshakeTimeout(timeout time.Duration) {
	c.handshakeTimeout = timeout
}

func (c *UTLSClientConfig) STDConfig() (*STDConfig, error) {
	return nil, E.New("unsupported usage for uTLS")
}

func (c *UTLSClientConfig) Client(conn net.Conn) (Conn, error) {
	if c.fragment || c.recordFragment {
		conn = tf.NewConn(conn, c.ctx, c.fragment, c.recordFragment, c.fragmentFallbackDelay)
	}
	conn = applyDesync(c.ctx, conn, c.desync, c.logger)
	conn, err := applyTLSSpoof(conn, c.spoof, c.spoofMethod)
	if err != nil {
		return nil, err
	}
	uConn, err := newUClient(conn, c.config.Clone(), c.id)
	if err != nil {
		return nil, err
	}
	return &utlsALPNWrapper{utlsConnWrapper{uConn}, c.config.NextProtos, c.curves}, nil
}

// helloChromeReference stands for the "chrome" fingerprint: the ClientHello captured from a real Chrome
// (common/tls/chromehello), not uTLS's hand-written HelloChrome preset, which lags the browser (neko).
var helloChromeReference = utls.ClientHelloID{Client: "Chrome", Version: "reference"}

// helloCaptured stands for a fingerprint the core has a capture of (browserhello): Client is its name.
const helloCaptured = "capture"

// capturedOr is the fingerprint name's capture if there is one, else uTLS's preset.
func capturedOr(name string, preset utls.ClientHelloID) utls.ClientHelloID {
	if _, ok := browserhello.Get(name); ok {
		return utls.ClientHelloID{Client: name, Version: helloCaptured}
	}
	return preset
}

// newUClient makes the uTLS connection for a fingerprint; the Chrome reference and the captures are applied as
// custom specs.
func newUClient(conn net.Conn, config *utls.Config, id utls.ClientHelloID) (*utls.UConn, error) {
	switch {
	case id == helloChromeReference:
		spec, err := chromehello.Spec()
		if err != nil {
			return nil, E.Cause(err, "Chrome reference ClientHello")
		}
		uConn := utls.UClient(conn, config, utls.HelloCustom)
		if err = uConn.ApplyPreset(spec); err != nil {
			return nil, E.Cause(err, "Chrome reference ClientHello")
		}
		return uConn, nil
	case id.Version == helloCaptured:
		capture, ok := browserhello.Get(id.Client)
		if !ok {
			return nil, E.New("no ClientHello captured for ", id.Client)
		}
		uConn := utls.UClient(conn, config, utls.HelloCustom)
		if err := capture.Apply(uConn); err != nil {
			return nil, E.Cause(err, id.Client, " ClientHello")
		}
		return uConn, nil
	default:
		return utls.UClient(conn, config, id), nil
	}
}

func (c *UTLSClientConfig) SetSessionIDGenerator(generator func(clientHello []byte, sessionID []byte) error) {
	c.config.SessionIDGenerator = generator
}

func (c *UTLSClientConfig) Clone() Config {
	cloned := &UTLSClientConfig{
		ctx:                   c.ctx,
		config:                c.config.Clone(),
		serverName:            c.serverName,
		disableSNI:            c.disableSNI,
		verifyServerName:      c.verifyServerName,
		handshakeTimeout:      c.handshakeTimeout,
		id:                    c.id,
		fragment:              c.fragment,
		fragmentFallbackDelay: c.fragmentFallbackDelay,
		recordFragment:        c.recordFragment,
		spoof:                 c.spoof,
		spoofMethod:           c.spoofMethod,
		desync:                c.desync,
		logger:                c.logger,
		curves:                c.curves,
	}
	cloned.SetServerName(cloned.serverName)
	return cloned
}

func (c *UTLSClientConfig) ECHConfigList() []byte {
	return c.config.EncryptedClientHelloConfigList
}

func (c *UTLSClientConfig) SetECHConfigList(EncryptedClientHelloConfigList []byte) {
	c.config.EncryptedClientHelloConfigList = EncryptedClientHelloConfigList
}

type utlsConnWrapper struct {
	*utls.UConn
}

func (c *utlsConnWrapper) ConnectionState() tls.ConnectionState {
	state := c.Conn.ConnectionState()
	//nolint:staticcheck
	return tls.ConnectionState{
		Version:                     state.Version,
		HandshakeComplete:           state.HandshakeComplete,
		DidResume:                   state.DidResume,
		CipherSuite:                 state.CipherSuite,
		NegotiatedProtocol:          state.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  state.NegotiatedProtocolIsMutual,
		ServerName:                  state.ServerName,
		PeerCertificates:            state.PeerCertificates,
		VerifiedChains:              state.VerifiedChains,
		SignedCertificateTimestamps: state.SignedCertificateTimestamps,
		OCSPResponse:                state.OCSPResponse,
		TLSUnique:                   state.TLSUnique,
	}
}

func (c *utlsConnWrapper) HandshakeContext(ctx context.Context) error {
	err := c.UConn.HandshakeContext(ctx)
	if echErr, ok := errors.AsType[*utls.ECHRejectionError](err); ok {
		return &tls.ECHRejectionError{RetryConfigList: echErr.RetryConfigList}
	}
	return err
}

func (c *utlsConnWrapper) Upstream() any {
	return c.UConn
}

func (c *utlsConnWrapper) ReaderReplaceable() bool {
	return true
}

func (c *utlsConnWrapper) WriterReplaceable() bool {
	return true
}

type utlsALPNWrapper struct {
	utlsConnWrapper
	nextProtocols []string
	curves        []utls.CurveID
}

// isGREASECurve matches the GREASE values a fingerprint adds (0x?a?a, both bytes equal).
func isGREASECurve(curve utls.CurveID) bool {
	return curve&0x0f0f == 0x0a0a && curve>>8 == curve&0xff
}

// restrictCurves keeps only the allowed groups (and GREASE) in the fingerprint's
// supported_groups and key_share, and fails when no key share is left.
func restrictCurves(uConn *utls.UConn, allowed []utls.CurveID) error {
	keep := func(curve utls.CurveID) bool {
		return isGREASECurve(curve) || common.Contains(allowed, curve)
	}
	shares := 0
	for _, extension := range uConn.Extensions {
		switch e := extension.(type) {
		case *utls.SupportedCurvesExtension:
			e.Curves = common.Filter(e.Curves, keep)
		case *utls.KeyShareExtension:
			e.KeyShares = common.Filter(e.KeyShares, func(share utls.KeyShare) bool { return keep(share.Group) })
			for _, share := range e.KeyShares {
				if !isGREASECurve(share.Group) {
					shares++
				}
			}
		}
	}
	if shares == 0 {
		return E.New("uTLS fingerprint ", uConn.ClientHelloID.Client, " ", uConn.ClientHelloID.Version, " has no key share among curve_preferences")
	}
	return uConn.BuildHandshakeState()
}

func (c *utlsALPNWrapper) HandshakeContext(ctx context.Context) error {
	if len(c.curves) > 0 {
		err := c.BuildHandshakeState()
		if err != nil {
			return err
		}
		err = restrictCurves(c.UConn, c.curves)
		if err != nil {
			return err
		}
	}
	if len(c.nextProtocols) > 0 {
		err := c.BuildHandshakeState()
		if err != nil {
			return err
		}
		c.Extensions = common.Filter(c.Extensions, func(extension utls.TLSExtension) bool {
			switch extension := extension.(type) {
			case *utls.ALPNExtension:
				extension.AlpnProtocols = c.nextProtocols
			case *utls.ApplicationSettingsExtension:
				extension.SupportedProtocols = common.Filter(extension.SupportedProtocols, func(protocol string) bool {
					return slices.Contains(c.nextProtocols, protocol)
				})
				return len(extension.SupportedProtocols) > 0
			case *utls.ApplicationSettingsExtensionNew:
				extension.SupportedProtocols = common.Filter(extension.SupportedProtocols, func(protocol string) bool {
					return slices.Contains(c.nextProtocols, protocol)
				})
				return len(extension.SupportedProtocols) > 0
			}
			return true
		})
		err = c.BuildHandshakeState()
		if err != nil {
			return err
		}
	}
	return c.utlsConnWrapper.HandshakeContext(ctx)
}

func NewUTLSClient(ctx context.Context, logger logger.ContextLogger, serverAddress string, options option.OutboundTLSOptions) (Config, error) {
	return newUTLSClient(ctx, logger, serverAddress, options, false, nil, false)
}

func newUTLSClient(ctx context.Context, logger logger.ContextLogger, serverAddress string, options option.OutboundTLSOptions, allowEmptyServerName bool, domainResolver *option.DomainResolveOptions, directResolver bool) (Config, error) {
	var serverName string
	if options.ServerName != "" {
		serverName = options.ServerName
	} else if serverAddress != "" {
		serverName = serverAddress
	}
	if serverName == "" && !options.Insecure && !allowEmptyServerName {
		return nil, errMissingServerName
	}

	var tlsConfig utls.Config
	tlsConfig.Time = ntp.TimeFuncFromContext(ctx)
	tlsConfig.RootCAs = adapter.RootPoolFromContext(ctx)
	if options.Insecure {
		tlsConfig.InsecureSkipVerify = options.Insecure
	} else if options.DisableSNI {
		if options.Reality != nil && options.Reality.Enabled {
			return nil, E.New("disable_sni is unsupported in reality")
		}
	}
	if len(options.CertificatePublicKeySHA256) > 0 {
		if len(options.Certificate) > 0 || options.CertificatePath != "" {
			return nil, E.New("certificate_public_key_sha256 is conflict with certificate or certificate_path")
		}
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			return VerifyPublicKeySHA256(options.CertificatePublicKeySHA256, rawCerts)
		}
	}
	if len(options.ALPN) > 0 {
		tlsConfig.NextProtos = options.ALPN
	}
	if options.MinVersion != "" {
		minVersion, err := ParseTLSVersion(options.MinVersion)
		if err != nil {
			return nil, E.Cause(err, "parse min_version")
		}
		tlsConfig.MinVersion = minVersion
	}
	if options.MaxVersion != "" {
		maxVersion, err := ParseTLSVersion(options.MaxVersion)
		if err != nil {
			return nil, E.Cause(err, "parse max_version")
		}
		tlsConfig.MaxVersion = maxVersion
	}
	if options.CipherSuites != nil {
	find:
		for _, cipherSuite := range options.CipherSuites {
			for _, tlsCipherSuite := range tls.CipherSuites() {
				if cipherSuite == tlsCipherSuite.Name {
					tlsConfig.CipherSuites = append(tlsConfig.CipherSuites, tlsCipherSuite.ID)
					continue find
				}
			}
			return nil, E.New("unknown cipher_suite: ", cipherSuite)
		}
	}
	var certificate []byte
	if len(options.Certificate) > 0 {
		certificate = []byte(strings.Join(options.Certificate, "\n"))
	} else if options.CertificatePath != "" {
		content, err := filemanager.ReadFile(ctx, options.CertificatePath)
		if err != nil {
			return nil, E.Cause(err, "read certificate")
		}
		certificate = content
	}
	if len(certificate) > 0 {
		certPool := x509.NewCertPool()
		if !certPool.AppendCertsFromPEM(certificate) {
			return nil, E.New("failed to parse certificate:\n\n", string(certificate))
		}
		tlsConfig.RootCAs = certPool
	}
	var clientCertificate []byte
	if len(options.ClientCertificate) > 0 {
		clientCertificate = []byte(strings.Join(options.ClientCertificate, "\n"))
	} else if options.ClientCertificatePath != "" {
		content, err := filemanager.ReadFile(ctx, options.ClientCertificatePath)
		if err != nil {
			return nil, E.Cause(err, "read client certificate")
		}
		clientCertificate = content
	}
	var clientKey []byte
	if len(options.ClientKey) > 0 {
		clientKey = []byte(strings.Join(options.ClientKey, "\n"))
	} else if options.ClientKeyPath != "" {
		content, err := filemanager.ReadFile(ctx, options.ClientKeyPath)
		if err != nil {
			return nil, E.Cause(err, "read client key")
		}
		clientKey = content
	}
	if len(clientCertificate) > 0 && len(clientKey) > 0 {
		keyPair, err := utls.X509KeyPair(clientCertificate, clientKey)
		if err != nil {
			return nil, E.Cause(err, "parse client x509 key pair")
		}
		tlsConfig.Certificates = []utls.Certificate{keyPair}
	} else if len(clientCertificate) > 0 || len(clientKey) > 0 {
		return nil, E.New("client certificate and client key must be provided together")
	}
	var handshakeTimeout time.Duration
	if options.HandshakeTimeout > 0 {
		handshakeTimeout = options.HandshakeTimeout.Build()
	} else {
		handshakeTimeout = C.TCPTimeout
	}
	spoof, spoofMethod, err := parseTLSSpoofOptions(serverName, options)
	if err != nil {
		return nil, err
	}
	id, err := uTLSClientHelloID(options.UTLS.Fingerprint)
	if err != nil {
		return nil, err
	}
	desync, err := parseDesync(options)
	if err != nil {
		return nil, err
	}
	var config Config = &UTLSClientConfig{
		ctx:                   ctx,
		config:                &tlsConfig,
		serverName:            serverName,
		disableSNI:            options.DisableSNI,
		verifyServerName:      options.DisableSNI && !options.Insecure,
		handshakeTimeout:      handshakeTimeout,
		id:                    id,
		fragment:              options.Fragment,
		fragmentFallbackDelay: time.Duration(options.FragmentFallbackDelay),
		recordFragment:        options.RecordFragment,
		spoof:                 spoof,
		spoofMethod:           spoofMethod,
		desync:                desync,
		logger:                logger,
	}
	for _, curve := range options.CurvePreferences {
		config.(*UTLSClientConfig).curves = append(config.(*UTLSClientConfig).curves, utls.CurveID(curve))
	}
	config.SetServerName(serverName)
	if options.ECH != nil && options.ECH.Enabled {
		if options.Reality != nil && options.Reality.Enabled {
			return nil, E.New("Reality is conflict with ECH")
		}
		config, err = parseECHClientConfig(ctx, config.(ECHCapableConfig), options, domainResolver, directResolver)
		if err != nil {
			return nil, err
		}
	}
	if (options.KernelRx || options.KernelTx) && !common.PtrValueOrDefault(options.Reality).Enabled {
		if !C.IsLinux {
			return nil, E.New("kTLS is only supported on Linux")
		}
		config = &KTLSClientConfig{
			Config:   config,
			logger:   logger,
			kernelTx: options.KernelTx,
			kernelRx: options.KernelRx,
		}
	}
	return config, nil
}

var (
	randomFingerprint     utls.ClientHelloID
	randomizedFingerprint utls.ClientHelloID
)

func init() {
	modernFingerprints := []utls.ClientHelloID{
		helloChromeReference,
		capturedOr("firefox", utls.HelloFirefox_Auto),
		capturedOr("edge", utls.HelloEdge_Auto),
		capturedOr("safari", utls.HelloSafari_Auto),
		capturedOr("ios", utls.HelloIOS_Auto),
	}
	randomFingerprint = modernFingerprints[rand.Intn(len(modernFingerprints))]

	weights := utls.DefaultWeights
	weights.TLSVersMax_Set_VersionTLS13 = 1
	weights.FirstKeyShare_Set_CurveP256 = 0
	weights.CurveIDs_Append_X25519 = 1
	weights.KeyShare_Append_RandomGroups = 1
	randomizedFingerprint = utls.HelloRandomized
	randomizedFingerprint.Seed, _ = utls.NewPRNGSeed()
	randomizedFingerprint.Weights = &weights
}

func uTLSClientHelloID(name string) (utls.ClientHelloID, error) {
	switch name {
	case "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk":
		fallthrough
	case "chrome", "":
		return helloChromeReference, nil
	case "firefox":
		return capturedOr(name, utls.HelloFirefox_Auto), nil
	case "edge":
		return capturedOr(name, utls.HelloEdge_Auto), nil
	case "safari":
		return capturedOr(name, utls.HelloSafari_Auto), nil
	case "360":
		return capturedOr(name, utls.Hello360_Auto), nil
	case "qq":
		return capturedOr(name, utls.HelloQQ_Auto), nil
	case "ios":
		return capturedOr(name, utls.HelloIOS_Auto), nil
	case "android":
		return capturedOr(name, utls.HelloAndroid_11_OkHttp), nil
	case "random":
		return randomFingerprint, nil
	case "randomized":
		return randomizedFingerprint, nil
	default:
		return utls.ClientHelloID{}, E.New("unknown uTLS fingerprint: ", name)
	}
}
