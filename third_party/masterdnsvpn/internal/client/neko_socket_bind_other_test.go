//go:build !linux

package client

import "syscall"

// neko: no binding to an interface in the tests where the kernel's is not the Linux one (see
// neko_socket_bind_linux_test.go): the sockets are looked at by the remote Control had them with.
func nekoBindToUplink(remote string, rc syscall.RawConn) string { return "" }
