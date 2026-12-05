package option

import (
	"context"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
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
