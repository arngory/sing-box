//go:build !windows

package boxdd

import E "github.com/sagernet/sing/common/exceptions"

// runUnixRelayWorker: the window reaches the daemon's own socket outside Windows (niko).
func runUnixRelayWorker(path string, parentProcessID uint32) error {
	return E.New("--daemon-relay-unix-socket is only supported on Windows")
}
