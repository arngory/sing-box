//go:build !linux

package tcpsent

import "net"

func Prompt(*net.TCPConn) {}

func Of(*net.TCPConn) (acked uint64, queued bool) { return 0, false }
