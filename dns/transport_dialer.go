package dns

import (
	"context"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

func NewLocalDialer(ctx context.Context, options option.LocalDNSServerOptions) (N.Dialer, error) {
	return withConfigDestination(dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		DirectResolver: true,
	}))
}

func NewRemoteDialer(ctx context.Context, options option.RemoteDNSServerOptions) (N.Dialer, error) {
	return withConfigDestination(dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
		DirectResolver: true,
	}))
}

// withConfigDestination (Niko): a DNS server's address is the configuration's, so a refuse_self direct outbound it
// detours to does not hold it against the client whose query happened to open the connection.
func withConfigDestination(d N.Dialer, err error) (N.Dialer, error) {
	if err != nil {
		return nil, err
	}
	return dialer.ConfigDestination(d), nil
}
