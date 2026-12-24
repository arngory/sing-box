// Package tcpsent says whether what was written to a TCP connection arrives: a queue that moves is a slow link, one that
// stands still a dead one (neko).
package tcpsent

import (
	"net"

	"golang.org/x/sys/unix"
)

// Prompt keeps the queue of what is written and not sent short, so that what is written next does not wait behind
// megabytes on a slow link.
func Prompt(conn *net.TCPConn) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 128<<10)
	})
}

// Of is how many bytes the other side's system has acknowledged, and whether more wait for that; nothing where the
// system does not say it.
func Of(conn *net.TCPConn) (acked uint64, queued bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	_ = raw.Control(func(fd uintptr) {
		info, infoErr := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if infoErr == nil {
			acked, queued = info.Bytes_acked, info.Unacked > 0 || info.Notsent_bytes > 0
		}
	})
	return
}
