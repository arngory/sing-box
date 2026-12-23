package boxdd

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// niko: the private daemon's identity, lock and socket on Linux (private.go).

func preparePrivateIdentity() (peerIdentity, error) {
	// root's daemon is the service: a private one would keep root's files where the user's are
	if processEffectiveUserID() == 0 {
		return peerIdentity{}, E.New("the private daemon does not run as root")
	}
	startTime, err := linuxProcessStartTime(privateParentProcessID)
	if err != nil {
		return peerIdentity{}, E.Cause(err, "identify the application process")
	}
	return peerIdentity{
		UserID:           formatUserID(uint32(processEffectiveUserID())),
		ProcessID:        privateParentProcessID,
		ProcessStartTime: startTime,
	}, nil
}

func lockPrivateDirectory(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

type privateUnixListener struct {
	*net.UnixListener
	parentProcessID uint32
	secret          []byte
}

func listenPrivate(path string, parentProcessID uint32, secret []byte) (net.Listener, string, <-chan struct{}, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, "", nil, E.New("the socket path is not absolute and clean: ", path)
	}
	err := preparePrivateSocketDirectory(filepath.Dir(path))
	if err != nil {
		return nil, "", nil, E.Cause(err, "the socket's directory")
	}
	information, err := os.Lstat(path)
	if err == nil {
		if information.Mode()&os.ModeSocket == 0 {
			return nil, "", nil, E.New("not a socket, left as it is: ", path)
		}
		err = os.Remove(path)
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, "", nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, "", nil, err
	}
	err = os.Chmod(path, 0o600)
	if err != nil {
		listener.Close()
		return nil, "", nil, err
	}
	// stdin says it at once; this is for a pipe some other child of the window's holds open
	exited := make(chan struct{})
	go func() {
		for uint32(os.Getppid()) == parentProcessID {
			time.Sleep(2 * time.Second)
		}
		close(exited)
	}()
	return &privateUnixListener{UnixListener: listener, parentProcessID: parentProcessID, secret: secret}, path, exited, nil
}

// preparePrivateSocketDirectory: a real directory, the user's, that no one else enters.
func preparePrivateSocketDirectory(directory string) error {
	err := os.MkdirAll(directory, 0o700)
	if err != nil {
		return err
	}
	handle, err := os.OpenFile(directory, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer handle.Close()
	var status unix.Stat_t
	err = unix.Fstat(int(handle.Fd()), &status)
	if err != nil {
		return err
	}
	if int(status.Uid) != processEffectiveUserID() {
		return E.New(directory, " is another user's")
	}
	if status.Mode&0o077 != 0 {
		return handle.Chmod(0o700)
	}
	return nil
}

// Accept returns the next connection of the window's process that has passed the handshake; it closes the others.
func (l *privateUnixListener) Accept() (net.Conn, error) {
	for {
		connection, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		identity, err := linuxPeerIdentity(connection)
		if err == nil && (identity.UserID != privateIdentity.UserID || identity.ProcessID != l.parentProcessID) {
			err = E.New("process ", identity.ProcessID, " of user ", identity.UserID, " is not the application")
		}
		if err == nil {
			err = unixRelayServerHandshake(connection, l.secret)
		}
		if err != nil {
			log.Warn("refused a connection to the private daemon: ", err)
			connection.Close()
			continue
		}
		return connection, nil
	}
}
