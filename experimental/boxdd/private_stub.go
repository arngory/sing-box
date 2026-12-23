//go:build !windows && !linux

package boxdd

import (
	"net"
	"os"

	E "github.com/sagernet/sing/common/exceptions"
)

// niko: the private daemon (private.go) is for Windows and Linux.

func preparePrivateIdentity() (peerIdentity, error) {
	return peerIdentity{}, E.New("the private daemon is not supported on this platform")
}

func lockPrivateDirectory(path string) (*os.File, error) {
	return nil, os.ErrInvalid
}

func listenPrivate(path string, parentProcessID uint32, secret []byte) (net.Listener, string, <-chan struct{}, error) {
	return nil, "", nil, os.ErrInvalid
}
