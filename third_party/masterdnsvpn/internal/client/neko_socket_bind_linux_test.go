//go:build linux

package client

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// neko: the embedding program's binding as the test has it where the kernel lets a user do it: a socket for a resolver
// that is not loopback or multicast is bound to a running interface other than lo (the uplink), as auto_detect_interface
// does; the name of it, "" where there is none or the binding is refused (the sockets are then looked at, not tried).
func nekoBindToUplink(remote string, rc syscall.RawConn) string {
	if addr, err := netip.ParseAddrPort(remote); err == nil && (addr.Addr().Unmap().IsLoopback() || addr.Addr().IsMulticast()) {
		return ""
	}
	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagRunning == 0 {
			continue
		}
		bound := ""
		_ = rc.Control(func(fd uintptr) {
			if unix.BindToDevice(int(fd), iface.Name) == nil {
				bound = iface.Name
			}
		})
		if bound != "" {
			return bound
		}
	}
	return ""
}
