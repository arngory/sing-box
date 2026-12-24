//go:build !linux

package tcpsent

import "net"

func Of(*net.TCPConn) (acked uint64, queued bool) { return 0, false }
