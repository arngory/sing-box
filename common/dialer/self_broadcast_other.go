//go:build !linux

package dialer

import "net/netip"

// reachesBroadcast: the interface list gives the subnet broadcast where there is a list; no kernel question is
// asked on this platform.
func reachesBroadcast(address netip.Addr) bool {
	return false
}
