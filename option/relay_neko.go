package option

// NikoRelayOutboundOptions: flows go to a relay's own entry, and to the fallback where the entry does not take them
// (raycontrol relay-entry-v1 §14, rules-v1 §6.2). TCP only. Without a fallback such a flow is refused.
type NikoRelayOutboundOptions struct {
	Outbound string `json:"outbound" reference:"outbound"`
	Fallback string `json:"fallback,omitempty" reference:"outbound"`
	// Adaptive: a flow whose destination the entry's policy refuses goes to this outbound, whatever the fallback: the
	// administrator's adaptive mode (raycontrol relay-entry-v1 §14). Its name is remembered while the outbound lives
	Adaptive string `json:"adaptive,omitempty" reference:"outbound"`
}
