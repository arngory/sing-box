//go:build with_naive_outbound

package naive

import (
	"net"

	"golang.org/x/sys/unix"
)

func socketSent(conn *net.TCPConn) (acked uint64, queued bool) {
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
