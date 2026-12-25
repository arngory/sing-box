//go:build !linux

package tcpsent

import "net"

func Prompt(*net.TCPConn) {}

func Apart(conn *net.TCPConn, b []byte) (n int, err error) { return conn.Write(b) }

func Of(*net.TCPConn) (acked uint64, queued bool) { return 0, false }
