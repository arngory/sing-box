package dns

import (
	"context"
	"errors"

	"github.com/sagernet/sing-box/dns"
	R "github.com/sagernet/sing-box/route/rule"

	mDNS "github.com/miekg/dns"
)

// ServerFailure is the answer to a hijacked query whose exchange failed (neko): SERVFAIL, so that the app hears at
// once that no answer is coming and does not wait out its own timeout. Upstream answers nothing: the TUN's query is
// left without an answer, a stream is closed, a packet connection ends with every query of it under way. Here the
// stream and the packet connection stay open for the app's next queries.
//
// nil where the query is not to be answered: a rule rejected or dropped it (a DNS rule's drop is R.ErrDrop itself,
// not a RejectedError), or the query's connection is gone (ctx is done, or the exchange was canceled). A timeout, a
// server's EOF or reset are the servers' failures and answered as any other: E.IsClosedOrCanceled would take them for
// the connection's own end, and no server answering in time is a failure an app should hear of too.
func ServerFailure(ctx context.Context, message *mDNS.Msg, err error) *mDNS.Msg {
	if R.IsRejected(err) || errors.Is(err, R.ErrDrop) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return nil
	}
	return dns.FixedResponseStatus(message, mDNS.RcodeServerFailure)
}
