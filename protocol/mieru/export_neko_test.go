package mieru

import (
	"testing"

	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
)

// StartTestServer is startServer over TCP for the core-level tests of package mieru_test, which import include and so
// cannot be of this package.
func StartTestServer(t *testing.T) uint16 {
	return startServer(t, mierupb.TransportProtocol_TCP)
}
