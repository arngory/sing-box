//go:build with_naive_outbound && !linux

package naive

import "net"

func socketSent(*net.TCPConn) (acked uint64, queued bool) { return 0, false }
