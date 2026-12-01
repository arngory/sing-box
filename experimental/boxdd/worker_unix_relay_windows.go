//go:build windows

package boxdd

// niko: the window's link to the daemon in a release (Niko's docs/design/desktop-stage3.md, «Транспорт окна в
// релизе», the owner's decision 8). Dart has no named pipes, so the window starts the worker with
// --daemon-relay-unix-socket and reaches it over AF_UNIX. The worker:
//   - checks its parent as for the pipes (prepareWorkerParent: the installed application, signed as the worker);
//   - reads a secret of the parent's from stdin (never the command line or the environment, which others may read);
//   - listens in a directory of the user's alone: a real directory, the user's, its DACL protected and the user's
//     only; the socket's owner checked once it is there;
//   - takes a connection from its parent only (SIO_AF_UNIX_GETPEERPID), and only once both sides have shown they know
//     the secret (HMAC-SHA256 over both nonces, before any byte of HTTP/2): a process of another user's that put a
//     socket where the window looks learns nothing, and the window learns it did;
//   - relays it to the daemon's pipe as --daemon-relay-socket does (windowsWorkerDaemonRelay), so the daemon checks
//     the worker and its parent as before.
//
// It stops when its stdin closes or its parent exits.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

const (
	// sockaddr_un.sun_path is 108 bytes with its NUL
	maxUnixSocketPathBytes = 107
	// _WSAIOR(IOC_VENDOR, 256), <afunix.h>
	sioAFUnixGetPeerPID = 0x58000100
	ioReparseTagAFUnix  = 0x80000023
)

func runUnixRelayWorker(path string, parentProcessID uint32) error {
	parent, err := prepareWorkerParent(parentProcessID)
	if err != nil {
		return err
	}
	defer parent.Close()
	windowsParent := parent.(*windowsWorkerParent)
	secret := make([]byte, unixRelaySecretSize)
	_, err = io.ReadFull(os.Stdin, secret)
	if err != nil {
		return E.Cause(err, "read the relay's secret from stdin")
	}
	listener, bindPath, err := listenUnixRelay(path, windowsParent, secret)
	if err != nil {
		return err
	}
	relayErrorChannel := make(chan error, 1)
	relay := &windowsWorkerDaemonRelay{
		listener: listener,
		parent:   windowsParent,
		onFailure: func(relayError error) {
			select {
			case relayErrorChannel <- relayError:
			default:
			}
		},
		connections: make(map[net.Conn]struct{}),
	}
	go relay.serve()
	defer relay.Close()
	stdinClosed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(stdinClosed)
	}()
	fmt.Println("READY", bindPath)
	select {
	case <-stdinClosed:
	case <-windowsParent.exited:
	case relayError := <-relayErrorChannel:
		return relayError
	}
	return nil
}

type unixRelayListener struct {
	*net.UnixListener
	parent *windowsWorkerParent
	secret []byte
}

// listenUnixRelay listens at path, or at its short form when path is too long for AF_UNIX, and says where.
func listenUnixRelay(path string, parent *windowsWorkerParent, secret []byte) (net.Listener, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, "", E.New("the relay's socket path is not absolute and clean: ", path)
	}
	directory := filepath.Dir(path)
	err := os.MkdirAll(directory, 0o700)
	if err != nil {
		return nil, "", E.Cause(err, "make the relay's socket directory")
	}
	err = secureUserOnlyDirectory(directory)
	if err != nil {
		return nil, "", E.Cause(err, "secure the relay's socket directory")
	}
	bindPath, err := unixSocketBindPath(path)
	if err != nil {
		return nil, "", err
	}
	err = removeStaleUnixSocket(bindPath)
	if err != nil {
		return nil, "", err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: bindPath, Net: "unix"})
	if err != nil {
		return nil, "", E.Cause(err, "listen on the relay's socket")
	}
	err = checkUserOwnsFile(bindPath)
	if err != nil {
		listener.Close()
		return nil, "", E.Cause(err, "the relay's socket")
	}
	relayListener := &unixRelayListener{UnixListener: listener, parent: parent, secret: secret}
	go func() {
		<-parent.exited
		relayListener.Close()
	}()
	return relayListener, bindPath, nil
}

// Accept returns the next connection of the parent's that has passed the handshake; it closes the others.
func (l *unixRelayListener) Accept() (net.Conn, error) {
	for {
		waitResult, err := windows.WaitForSingleObject(l.parent.process, 0)
		if err != nil {
			return nil, err
		}
		if waitResult != uint32(windows.WAIT_TIMEOUT) {
			return nil, E.New("worker application parent exited")
		}
		connection, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		processID, err := unixPeerProcessID(connection)
		if err != nil || processID != l.parent.pid {
			log.Warn("worker: refused a connection to the relay's socket from process ", processID, ": ", err)
			connection.Close()
			continue
		}
		err = unixRelayServerHandshake(connection, l.secret)
		if err != nil {
			log.Warn("worker: refused a connection to the relay's socket: ", err)
			connection.Close()
			continue
		}
		return connection, nil
	}
}

// unixPeerProcessID: the process at the other end, as Windows says. The call is known to say 0 bytes returned with
// the right process ID written (WSL issue 4676): the ID is taken, the length is not believed.
func unixPeerProcessID(connection *net.UnixConn) (uint32, error) {
	rawConnection, err := connection.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		processID     uint32
		bytesReturned uint32
		ioctlError    error
	)
	err = rawConnection.Control(func(fd uintptr) {
		ioctlError = windows.WSAIoctl(
			windows.Handle(fd),
			sioAFUnixGetPeerPID,
			nil,
			0,
			(*byte)(unsafe.Pointer(&processID)),
			uint32(unsafe.Sizeof(processID)),
			&bytesReturned,
			nil,
			0,
		)
	})
	if err != nil {
		return 0, err
	}
	if ioctlError != nil {
		return 0, E.Cause(ioctlError, "SIO_AF_UNIX_GETPEERPID")
	}
	if processID == 0 {
		return 0, E.New("SIO_AF_UNIX_GETPEERPID gave no process")
	}
	return processID, nil
}

// currentTokenOwners: the user of this process's token and the owner its new files take, which an administrator's
// elevated token makes the Administrators group.
func currentTokenOwners() (*windows.SID, *windows.SID, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, nil, E.Cause(err, "query the worker's user")
	}
	userID, err := user.User.Sid.Copy()
	if err != nil {
		return nil, nil, err
	}
	var size uint32
	err = windows.GetTokenInformation(token, windows.TokenOwner, nil, 0, &size)
	if size == 0 {
		return nil, nil, E.Cause(err, "query the worker's token owner")
	}
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, nil, E.Cause(err, "query the worker's token owner")
	}
	buffer := make([]byte, size)
	err = windows.GetTokenInformation(token, windows.TokenOwner, &buffer[0], size, &size)
	if err != nil {
		return nil, nil, E.Cause(err, "query the worker's token owner")
	}
	// TOKEN_OWNER: a pointer to the SID, in the buffer
	ownerID, err := (*(**windows.SID)(unsafe.Pointer(&buffer[0]))).Copy()
	if err != nil {
		return nil, nil, err
	}
	return userID, ownerID, nil
}

// openWithoutFollowing opens path itself, a link or a socket as it is, never what it points to.
func openWithoutFollowing(path string, access uint32) (windows.Handle, error) {
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(
		pathPointer,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
}

func checkHandleOwner(handle windows.Handle, path string) error {
	userID, ownerID, err := currentTokenOwners()
	if err != nil {
		return err
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return E.Cause(err, "query the owner of ", path)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return E.Cause(err, "query the owner of ", path)
	}
	// the Administrators group owns what an elevated window of this user's made (the folder outlives that run); an
	// administrator could take the folder anyway, and its DACL is made the user's alone below
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	if owner == nil || !(owner.Equals(userID) || owner.Equals(ownerID) || owner.Equals(administrators)) {
		return E.New(path, " is not the user's: its owner is ", owner)
	}
	return nil
}

func checkUserOwnsFile(path string) error {
	handle, err := openWithoutFollowing(path, windows.READ_CONTROL)
	if err != nil {
		return E.Cause(err, "open ", path)
	}
	defer windows.CloseHandle(handle)
	return checkHandleOwner(handle, path)
}

// secureUserOnlyDirectory: the socket's directory is a real directory and the user's, and its DACL, protected, gives
// it to the user (and the owner of the user's new files, when another) alone. Checked and set on one handle.
func secureUserOnlyDirectory(directory string) error {
	handle, err := openWithoutFollowing(directory, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return E.Cause(err, "open ", directory)
	}
	defer windows.CloseHandle(handle)
	var information windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(handle, &information)
	if err != nil {
		return err
	}
	if information.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return E.New(directory, " is a link")
	}
	if information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return E.New(directory, " is not a directory")
	}
	err = checkHandleOwner(handle, directory)
	if err != nil {
		return err
	}
	userID, ownerID, err := currentTokenOwners()
	if err != nil {
		return err
	}
	descriptorString := fmt.Sprintf("D:P(A;OICI;FA;;;%s)", userID)
	if !ownerID.Equals(userID) {
		descriptorString += fmt.Sprintf("(A;OICI;FA;;;%s)", ownerID)
	}
	descriptor, err := windows.SecurityDescriptorFromString(descriptorString)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

// unixSocketBindPath: path, or its directory's short (8.3) form with its name when path is too long for AF_UNIX.
func unixSocketBindPath(path string) (string, error) {
	if len(path) <= maxUnixSocketPathBytes {
		return path, nil
	}
	directory, err := windows.UTF16PtrFromString(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	buffer := make([]uint16, windows.MAX_PATH)
	for {
		length, err := windows.GetShortPathName(directory, &buffer[0], uint32(len(buffer)))
		if err != nil {
			return "", E.Cause(err, "the relay's socket path is too long (", len(path), " bytes) and has no short form")
		}
		if int(length) < len(buffer) {
			shortPath := filepath.Join(windows.UTF16ToString(buffer[:length]), filepath.Base(path))
			if len(shortPath) > maxUnixSocketPathBytes {
				return "", E.New("the relay's socket path is too long even in short form: ", shortPath)
			}
			return shortPath, nil
		}
		buffer = make([]uint16, length)
	}
}

// removeStaleUnixSocket removes a socket left at path, and refuses anything else there.
func removeStaleUnixSocket(path string) error {
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	var data windows.Win32finddata
	handle, err := windows.FindFirstFile(pathPointer, &data)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return E.Cause(err, "inspect ", path)
	}
	windows.FindClose(handle)
	// a reparse point's tag is in Reserved0
	if data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 || data.Reserved0 != ioReparseTagAFUnix {
		return E.New("not a socket, left as it is: ", path)
	}
	err = os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOENT) {
		return E.Cause(err, "remove a stale socket")
	}
	return nil
}
