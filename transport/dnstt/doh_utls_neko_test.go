//go:build with_utls

package dnstt

import (
	"slices"
	"testing"

	"github.com/sagernet/sing-box/option"
)

// The same with a uTLS fingerprint in the resolver's TLS options: its ClientHello offers h2 and http/1.1, as the
// browser's own does, and the connection carries what the resolver picked; after a resolver that took no h2 the
// fingerprint's hello offers http/1.1 alone.
func TestNekoDNSTTDoHUTLS(t *testing.T) {
	for name, mode := range map[string]int{"HTTP/2 only": dohHTTP2Only, "HTTP/1.1 only": dohHTTP1Only} {
		t.Run(name, func(t *testing.T) {
			server := startDoHServer(t, mode)
			tlsOptions := server.tlsOptions()
			tlsOptions.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"}
			client, dialer := newDoHTestClient(t, server, tlsOptions, "")
			exchange := openDoHTransport(t, client)
			exchange.roundTrip(t, 0, 100)

			_, offered, _ := server.seen()
			if !slices.Equal(offered[0], []string{"h2", "http/1.1"}) {
				t.Fatalf("ALPN offered: %v", offered)
			}
			if mode == dohHTTP2Only {
				checkDoHRequests(t, server, "HTTP/2.0")
				if dials := dialer.dials.Load(); dials != 1 {
					t.Fatalf("%d connections for the senders, expected one", dials)
				}
				return
			}
			checkDoHRequests(t, server, "HTTP/1.1")
			for _, protocols := range offered[1:] {
				if !slices.Equal(protocols, []string{"http/1.1"}) {
					t.Fatalf("ALPN offered after the fallback: %v", offered)
				}
			}
		})
	}
}
