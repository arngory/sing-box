//go:build !linux

package process

import (
	"net/netip"
	"os"
)

// TCPOwnerSupported: TCPOwner works here.
const TCPOwnerSupported = false

// OverflowUID is Linux's (owner_linux.go).
func OverflowUID() uint32 { return 65534 }

// TCPOwner is Linux's (owner_linux.go).
func TCPOwner(local netip.AddrPort, remote netip.AddrPort) (uint32, error) {
	return 0, os.ErrInvalid
}
