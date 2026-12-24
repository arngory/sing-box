package option

// NikoRelayOutboundOptions: flows go to a relay's own entry, and to the fallback where the entry does not take them
// (raycontrol relay-entry-v1 §14, rules-v1 §6.2). TCP only. Without a fallback such a flow is refused.
type NikoRelayOutboundOptions struct {
	Outbound string `json:"outbound" reference:"outbound"`
	Fallback string `json:"fallback,omitempty" reference:"outbound"`
}
