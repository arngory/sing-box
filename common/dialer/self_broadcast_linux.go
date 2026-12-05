//go:build linux

package dialer

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

// reachesBroadcast asks the kernel whether the IPv4 address is a broadcast one of this machine: a datagram socket
// without SO_BROADCAST (Go sets it on its UDP sockets, which is why reachesItself does not see it) is refused a
// connect to a route of the broadcast kind (255.255.255.255, a subnet's last address) with EACCES. No list of the
// interfaces is read, so it holds where the network manager gives none (Android); no packet leaves.
func reachesBroadcast(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	if !address.Is4() {
		return false
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return unix.Connect(fd, &unix.SockaddrInet4{Port: selfProbePort, Addr: address.As4()}) == unix.EACCES
}
