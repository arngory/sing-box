package option

import (
	"context"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

type DirectInboundOptions struct {
	ListenOptions
	Network         NetworkList `json:"network,omitempty"`
	OverrideAddress string      `json:"override_address,omitempty"`
	OverridePort    uint16      `json:"override_port,omitempty"`
	// OwnerUserID (Niko): the local users whose TCP connections the inbound takes, by the socket a connection came
	// out of (process.TCPOwner); anyone else's, and one whose socket is not found, is closed before it is routed.
	// Only what the inbound's own listener accepted is taken: a connection another inbound's detour brings is
	// refused. Linux only; an inbound of TCP alone (network: tcp), since nothing tells whose a datagram is, and a
	// listener of this network namespace (no netns), since the sockets are looked up here: else it is not built.
	// Nor is it with the kernel's overflow user (65534) among the owners: every user that has no mapping in the
	// user namespace reads as that one
	OwnerUserID []uint32 `json:"owner_user_id,omitempty"`
}

type _DirectOutboundOptions struct {
	DialerOptions
	// Deprecated: Use Route Action instead
	OverrideAddress string `json:"override_address,omitempty" schema:"omit"`
	// Deprecated: Use Route Action instead
	OverridePort uint16 `json:"override_port,omitempty" schema:"omit"`
	// Deprecated: removed
	ProxyProtocol uint8 `json:"proxy_protocol,omitempty" schema:"omit"`
	// RefuseSelfInbounds, RefuseSelfRemoteInbounds (Niko): the inbounds whose connections this outbound does not
	// take to this machine itself. Of the first every connection; of the second the ones whose client is not on
	// loopback (a proxy port open to a network, whose own machine's programs go on reaching their local services
	// through it). This machine is loopback (127.0.0.0/8, ::1), the unspecified address (0.0.0.0, ::), their
	// IPv4-mapped forms, any address of its interfaces and any address the kernel reaches from itself; with them
	// a link-local address that names no interface. The check is the dialer's, on the address a socket is about
	// to be opened to: one the client gave, one a route's resolve handed over, one the outbound's own lookup of a
	// name returned, and for a packet socket the destination of every datagram. Of a name's addresses the ones
	// that are this machine are left out and the rest dialed; with none left the connection is refused. An
	// inbound counts by the tag a connection came in with, and by the one that handed it over with a detour
	// (LastInbound: the last hop's only, a chain A, B, C loses A, and the shadowsocks inbounds start a connection
	// afresh: list every inbound of such a chain); what another outbound dials through this one as its detour
	// for such a connection is checked the same, and an outbound with this option is not an empty direct one for
	// a detour. Multicast and broadcast addresses, the IPv6 subnet-router anycast address of a prefix this
	// machine is on, and a loopback interface's prefixes are this machine as well; the interface list gives the
	// last two (an Android app is given none, so there only the rest are). A UDP association's verdict for a
	// destination is kept until 64 others were asked. ICMP flows are not checked: they come from a TUN alone
	// The remote variant tells a client by the address its connection came from on the wire, as the TCP
	// listener accepted it for the first hop (InboundContext.Peer, kept through detours), never by the Source an
	// inbound takes from the client's headers (X-Forwarded-For). A connection of no such address (an inbound the
	// TCP listener did not accept it for: QUIC, a datagram, a TUN, naive) is a remote one; so is a datagram of a
	// direct inbound's UDP association unless its listener is bound to a loopback address (whose datagrams all
	// come from this machine): a source address can be forged, so a loopback client of a 0.0.0.0 listener is
	// a remote one too; and a loopback-bound listener is "this machine's" only where the kernel drops martians
	// (route_localnet=1 with rp_filter 0 or 2, as an OpenWrt DNAT to 127.0.0.1 sets up, lets another host's
	// datagram in). The broadcast addresses of the subnets are asked of the kernel on linux (a connect without
	// SO_BROADCAST is refused for them), and an interface's own addresses by the source the kernel names for them,
	// so neither needs the interface list; the network and anycast addresses of a prefix do, which Android does not
	// give. A DNS server's connection is made by the configuration, not for a client: the check leaves it.
	// What is not "this machine": the addresses of the host-only guests it serves (docker0, br-*, virbr0: a
	// container at 172.17.0.2 whose port is published on 127.0.0.1) are others' hosts. Keep a client of an
	// inbound away from them with a route rule, an ip_cidr of those subnets, after the resolve, to reject
	// An inbound or endpoint that is not in the configuration fails the start. Not with netns
	RefuseSelfInbounds       badoption.Listable[string] `json:"refuse_self_inbounds,omitempty"`
	RefuseSelfRemoteInbounds badoption.Listable[string] `json:"refuse_self_remote_inbounds,omitempty"`
}

type DirectOutboundOptions _DirectOutboundOptions

func (d *DirectOutboundOptions) UnmarshalJSONContext(ctx context.Context, content []byte) error {
	err := json.UnmarshalDisallowUnknownFields(content, (*_DirectOutboundOptions)(d))
	if err != nil {
		return err
	}
	//nolint:staticcheck
	if d.OverrideAddress != "" || d.OverridePort != 0 {
		return E.New("destination override fields in direct outbound are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use route options instead")
	}
	return nil
}
