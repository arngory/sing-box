//go:build !windows

package boxdd

import (
	"net"
	"os"
	"path/filepath"

	E "github.com/sagernet/sing/common/exceptions"
)

func listenEndpoint() (net.Listener, error) {
	path := socketPath
	// niko: a program's socket (Names.Socket), outside the working directory, which is root's alone (0700)
	if path == "" && defaultSocketPath != "" {
		path = defaultSocketPath
		err := prepareSocketDirectory(filepath.Dir(path))
		if err != nil {
			return nil, E.Cause(err, "socket directory")
		}
	}
	if path == "" {
		path = filepath.Join(workingDirectory, serviceName+".sock")
	}
	err := os.Remove(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	err = os.Chmod(path, 0o666)
	if err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}
