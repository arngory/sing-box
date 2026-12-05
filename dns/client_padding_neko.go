package dns

import (
	"slices"

	"github.com/miekg/dns"
)

// stripQueryPadding is the query to send on without the EDNS0 padding (RFC 7830) its sender put in (neko). Padding is
// for the encrypted path it was made for, the sender's own to its resolver; a hijacked query came in plain, and the
// transports pad nothing of their own. Sent on as it is, a padded query can be more than the next server takes:
// Cloudflare's DoH answers HTTP 413 to a body of 1200 bytes and more (an app's 1400-byte padded query), Quad9's 502.
// Stripped before the exchange begins, so that the cache and every transport see the query without it.
//
// A copy where there was padding, the query itself where there was none (the caller's message is never changed). The
// rest of the OPT record stays: the UDP size, the DO bit, a client subnet and any other option.
func stripQueryPadding(message *dns.Msg) *dns.Msg {
	if !slices.ContainsFunc(message.Extra, func(record dns.RR) bool {
		opt, isOPT := record.(*dns.OPT)
		return isOPT && slices.ContainsFunc(opt.Option, func(option dns.EDNS0) bool {
			return option.Option() == dns.EDNS0PADDING
		})
	}) {
		return message
	}
	message = message.Copy()
	stripDNSPadding(message)
	return message
}
