package option

import (
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/byteformats"
	"github.com/sagernet/sing/common/json/badoption"
)

type NaiveInboundOptions struct {
	ListenOptions
	Users                 []auth.User `json:"users,omitempty"`
	Network               NetworkList `json:"network,omitempty"`
	QUICCongestionControl string      `json:"quic_congestion_control,omitempty" enum:"bbr,cubic,reno"`
	InboundTLSOptionsContainer
}

type NaiveOutboundOptions struct {
	DialerOptions
	ServerOptions
	Username                 string                   `json:"username,omitempty"`
	Password                 string                   `json:"password,omitempty"`
	InsecureConcurrency      int                      `json:"insecure_concurrency,omitempty"`
	ExtraHeaders             badoption.HTTPHeader     `json:"extra_headers,omitempty"`
	ReceiveWindow            *byteformats.MemoryBytes `json:"stream_receive_window,omitempty"`
	UDPOverTCP               *UDPOverTCPOptions       `json:"udp_over_tcp,omitempty"`
	QUIC                     bool                     `json:"quic,omitempty"`
	QUICCongestionControl    string                   `json:"quic_congestion_control,omitempty" enum:"bbr,bbr2,cubic,reno"`
	QUICSessionReceiveWindow *byteformats.MemoryBytes `json:"quic_session_receive_window,omitempty"`
	OutboundTLSOptionsContainer
	// neko: ping and traceroute through the node (raycontrol icmp-v1, icmp=1 in its links): the TUN hands the app's
	// echo requests to the outbound, which carries them on a stream to icmp.niko.arpa:0
	ICMP bool `json:"icmp,omitempty"`
	// neko: a TCP dial returns only after the proxy's answer to its CONNECT, which a server that takes the request
	// header niko-ack: 1 sends once it has reached the destination (raycontrol naive-uot-v1 §4.1, niko-ack=1 in its
	// links): a refused or unreachable destination fails the dial with its reason. The header goes with every
	// CONNECT
	AwaitDial bool `json:"await_dial,omitempty"`
	// neko: over QUIC, take a server whose chain verifies against a locally trusted root, one of the file the
	// SSL_CERT_FILE environment variable names (Linux, Android). Without it Chromium wants a root of its own list
	// over QUIC, as Chrome does, while over HTTP/2 it takes such a root either way. The chain, the name and the
	// key pins are checked as before; with tls.certificate it changes nothing.
	QUICLocallyTrustedRoots bool `json:"quic_locally_trusted_roots,omitempty"`
	// neko: UDP as HTTP/3 datagrams on a second, QUIC connection to the server (raycontrol naive-udp-v1, udp=1 in its
	// links), on a network where the app has allowed it after its probe (the outbound's SetDatagramAllowed). UDP over
	// TCP stays the way before that and after a refusal, so it needs udp_over_tcp
	// With exact_certificates, a relay's own entry (relay-entry-v1 §7.5): the only way of UDP, without udp_over_tcp and
	// without a probe, on a connection with a proof of its own; a socket the entry does not take is an error
	UDPDatagram bool `json:"udp_datagram,omitempty"`
	// neko: with udp_datagram, datagrams are allowed from the start and on every network, without an app's probe:
	// for a client that does not probe (a plain sing-box, a test). A refusal still sends UDP over TCP until the
	// network changes
	UDPDatagramAllowed bool `json:"udp_datagram_allowed,omitempty"`
	// neko: the first datagrams of the QUIC connections this outbound opens (quic, and the second connection of
	// udp_datagram) shaped as Hysteria2's and TUIC's are (common/udpdesync). The prelude goes out before Chromium
	// has the socket, which is its own as without the option. reorder_initial needs every datagram to pass through
	// the core, so the socket Chromium gets is then a pipe to the core's: a copy a datagram each way
	UDPDesync *UDPDesyncOptions `json:"udp_desync,omitempty"`
	// neko: raycontrol app-attest-v1 (the node's subscription has attest): the outbound proves its connections with
	// the device key the app registered at the node (adapter.NikoAttest in the context) and sends the app set of a
	// flow's rule (route option niko_app_set) in an attested connection. The channel binding comes from the
	// profile's own pins (kind 1) or its one own certificate (kind 2, then checked exactly); a profile with neither
	// stays unattested. insecure_concurrency is taken as 1: a proof holds for one pool of connections
	Attest *NaiveAttestOptions `json:"attest,omitempty"`
	// neko: the only certificates the server may show, each a leaf's DER, compared byte for byte (raycontrol
	// relay-entry-v1 §4.2: a relay's own entry, reached by address, its current certificate and the next). Names,
	// chains, dates and the lists of roots do not count. Not together with tls.certificate or
	// tls.certificate_public_key_sha256. With attest the binding is of all of them (kind 2)
	ExactCertificates badoption.Listable[[]byte] `json:"exact_certificates,omitempty"`
}

type NaiveAttestOptions struct {
	// NodeID: the node's ID, 32 hex digits (the subscription's node_id), signed into every proof
	NodeID string `json:"node_id"`
	// ListsVersion: the version of the lists manifest the flows' sets come from (Niko-Lists-Version), 0 for none
	ListsVersion uint64 `json:"lists_version,omitempty"`
	// UnattestedDeny: the subscription's unattested is deny, so a flow without a tag in a connection not proven is
	// refused: such a flow proves first (app-attest-v1 §3.1)
	UnattestedDeny bool `json:"unattested_deny,omitempty"`
}
