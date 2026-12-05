//go:build !linux

package process

import (
	"net/netip"
	"os"
)

// TCPOwnerSupported: TCPOwner works here.
const TCPOwnerSupported = false

// TCPOwner is Linux's (owner_linux.go).
func TCPOwner(local netip.AddrPort, remote netip.AddrPort) (uint32, error) {
	return 0, os.ErrInvalid
}
