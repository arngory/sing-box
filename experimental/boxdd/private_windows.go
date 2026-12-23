package boxdd

import (
	"net"
	"os"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

// niko: the private daemon's identity, lock and socket on Windows (private.go). The socket is the relay's
// (worker_unix_relay_windows.go): the directory's owner and DACL, the peer's process and the handshake; the parent's
// signature and place are not checked.

func preparePrivateIdentity() (peerIdentity, error) {
	return processIdentity(windows.CurrentProcess(), windows.GetCurrentProcessId())
}

func lockPrivateDirectory(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func listenPrivate(path string, parentProcessID uint32, secret []byte) (net.Listener, string, <-chan struct{}, error) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, parentProcessID)
	if err != nil {
		return nil, "", nil, E.Cause(err, "open the application process")
	}
	// the process's number may be another's by now: a parent is older than its child
	parentCreationTime, err := processCreationTime(process)
	if err != nil {
		windows.CloseHandle(process)
		return nil, "", nil, err
	}
	creationTime, err := processCreationTime(windows.CurrentProcess())
	if err != nil {
		windows.CloseHandle(process)
		return nil, "", nil, err
	}
	if parentCreationTime >= creationTime {
		windows.CloseHandle(process)
		return nil, "", nil, E.New("the application process was created after the private daemon")
	}
	// the handle stays open to the end of this process
	parent := &windowsWorkerParent{process: process, pid: parentProcessID, exited: make(chan struct{})}
	go func() {
		_, _ = windows.WaitForSingleObject(process, windows.INFINITE)
		close(parent.exited)
	}()
	listener, bindPath, err := listenUnixRelay(path, parent, secret)
	if err != nil {
		return nil, "", nil, err
	}
	return listener, bindPath, parent.exited, nil
}
