package boxdd

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// the test's own process as the worker's parent: alive, its PID the one the relay takes connections from
func testWorkerParent(t *testing.T) *windowsWorkerParent {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false,
		uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(process) })
	return &windowsWorkerParent{process: process, pid: uint32(os.Getpid()), exited: make(chan struct{})}
}

func dialRelay(t *testing.T, path string, secret []byte) (net.Conn, error) {
	connection, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	connection.SetDeadline(time.Now().Add(10 * time.Second))
	return connection, unixRelayClientHandshake(connection, secret)
}

// refused: the worker closes the connection, and sends nothing more
func expectClosed(t *testing.T, connection net.Conn, what string) {
	content, err := io.ReadAll(connection)
	if err != nil && !isClosedConnection(err) {
		t.Fatalf("%s: %v", what, err)
	}
	if len(content) > 0 {
		t.Fatalf("%s: %d bytes after the handshake", what, len(content))
	}
}

func isClosedConnection(err error) bool {
	return strings.Contains(err.Error(), "forcibly closed") || strings.Contains(err.Error(), "reset") ||
		strings.Contains(err.Error(), "aborted")
}

func TestUnixRelayListener(t *testing.T) {
	parent := testWorkerParent(t)
	secret := testRelaySecret(t)
	directory := filepath.Join(t.TempDir(), "run")
	path := filepath.Join(directory, "relay.sock")
	listener, bindPath, err := listenUnixRelay(path, parent, secret)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if bindPath != path {
		t.Fatalf("listens at %s, not %s", bindPath, path)
	}
	// the directory: the user's alone, its DACL protected
	descriptor, err := windows.GetNamedSecurityInfo(directory, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := descriptor.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("the directory's DACL is not protected: %s", descriptor)
	}
	userID, ownerID, err := currentTokenOwners()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatal(err)
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var entry *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &entry); err != nil {
			t.Fatal(err)
		}
		entryID := (*windows.SID)(unsafe.Pointer(&entry.SidStart))
		if !entryID.Equals(userID) && !entryID.Equals(ownerID) {
			t.Fatalf("the directory is given to another, %s: %s", entryID, descriptor)
		}
	}

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				close(accepted)
				return
			}
			accepted <- connection
		}
	}()

	// another process, with the secret: refused by its PID before the handshake
	command := exec.Command(os.Args[0], "-test.run=^TestUnixRelayHelperProcess$")
	command.Env = append(os.Environ(), "BOXDD_TEST_RELAY_SOCKET="+bindPath, "BOXDD_TEST_RELAY_SECRET="+hex.EncodeToString(secret))
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "RELAY REFUSED") {
		t.Fatalf("another process: %v\n%s", err, output)
	}

	// this process with another secret, its MAC sent all the same: refused by the worker's check of it
	connection, err := net.DialTimeout("unix", bindPath, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	connection.SetDeadline(time.Now().Add(10 * time.Second))
	clientNonce := make([]byte, unixRelayNonceSize)
	connection.Write(clientNonce)
	reply := make([]byte, unixRelayNonceSize+sha256.Size)
	if _, err = io.ReadFull(connection, reply); err != nil {
		t.Fatal(err)
	}
	connection.Write(unixRelayMAC(testRelaySecret(t), unixRelayDomainC2S, clientNonce, reply[:unixRelayNonceSize]))
	expectClosed(t, connection, "a wrong secret")
	connection.Close()

	// this process with the secret: taken, and the first the listener gives
	connection, err = dialRelay(t, bindPath, secret)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	select {
	case taken := <-accepted:
		defer taken.Close()
		taken.SetDeadline(time.Now().Add(5 * time.Second))
		connection.Write([]byte("ping"))
		buffer := make([]byte, 4)
		_, err = io.ReadFull(taken, buffer)
		if err != nil || string(buffer) != "ping" {
			t.Fatalf("the connection taken is not the client's: %q %v", buffer, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the parent's connection with the secret not taken")
	}

	// the parent gone: the listener closes
	close(parent.exited)
	select {
	case _, open := <-accepted:
		if open {
			t.Fatal("a connection taken after the parent exited")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the listener outlived its parent")
	}
}

// TestUnixRelayHelperProcess is the other process of TestUnixRelayListener.
func TestUnixRelayHelperProcess(t *testing.T) {
	path := os.Getenv("BOXDD_TEST_RELAY_SOCKET")
	if path == "" {
		t.Skip("a helper of TestUnixRelayListener")
	}
	secret, err := hex.DecodeString(os.Getenv("BOXDD_TEST_RELAY_SECRET"))
	if err != nil {
		t.Fatal(err)
	}
	connection, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(5 * time.Second))
	err = unixRelayClientHandshake(connection, secret)
	if err == nil {
		t.Fatal("RELAY TAKEN: another process passed")
	}
	os.Stdout.WriteString("RELAY REFUSED: " + err.Error() + "\n")
}

func TestUnixRelaySocketPaths(t *testing.T) {
	directory := t.TempDir()
	// a file that is not a socket stays, and the relay does not listen there
	file := filepath.Join(directory, "file.sock")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeStaleUnixSocket(file); err == nil {
		t.Fatal("a file not a socket removed")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
	// a socket left behind is removed
	stale := filepath.Join(directory, "stale.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	listener.Close()
	if err := removeStaleUnixSocket(stale); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatalf("the stale socket is there: %v", err)
	}
	if err := removeStaleUnixSocket(filepath.Join(directory, "none.sock")); err != nil {
		t.Fatal(err)
	}
	// a path too long for AF_UNIX: its short form, or a refusal, never a longer one
	long := filepath.Join(directory, strings.Repeat("a", 100))
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	bindPath, err := unixSocketBindPath(filepath.Join(long, "relay.sock"))
	if err == nil && len(bindPath) > maxUnixSocketPathBytes {
		t.Fatalf("%s is too long", bindPath)
	}
	// a relative path is refused
	if _, _, err := listenUnixRelay(`run\relay.sock`, testWorkerParent(t), testRelaySecret(t)); err == nil {
		t.Fatal("a relative socket path taken")
	}
}

func TestWorkerArguments(t *testing.T) {
	const parent = 4242
	pid := strconv.Itoa(parent)
	taken := [][]string{
		{`C:\niko\resources\daemon\niko-daemon.exe`, "worker", "--daemon-relay-unix-socket", `C:\Users\u\AppData\Local\Niko\run\1.sock`, "--parent-pid", pid},
		{`C:\niko\resources\daemon\niko-daemon.exe`, "worker", "--socket", workerPipePrefix + "a", "--parent-pid", pid, "--daemon-relay-socket", workerPipePrefix + "b"},
	}
	for _, arguments := range taken {
		if err := validateWorkerArguments(arguments, parent); err != nil {
			t.Errorf("%v refused: %v", arguments, err)
		}
	}
	refused := [][]string{
		{`C:\d.exe`, "worker", "--daemon-relay-unix-socket", `run\1.sock`, "--parent-pid", pid},
		{`C:\d.exe`, "worker", "--daemon-relay-unix-socket", `C:\run\1.sock`, "--parent-pid", "4243"},
		{`C:\d.exe`, "worker", "--daemon-relay-unix-socket=C:\\run\\1.sock", "--parent-pid", pid, "x"},
		{`C:\d.exe`, "run", "--daemon-relay-unix-socket", `C:\run\1.sock`, "--parent-pid", pid},
		{`C:\d.exe`, "worker", "--daemon-relay-unix-socket", `C:\run\1.sock`, "--parent-pid", pid, "--socket", workerPipePrefix + "a"},
		{`C:\d.exe`, "worker", "--socket", workerPipePrefix + "a", "--parent-pid", pid, "--daemon-relay-socket", workerPipePrefix + "a"},
		{`C:\d.exe`, "worker", "--socket", `\\.\pipe\other`, "--parent-pid", pid, "--daemon-relay-socket", workerPipePrefix + "b"},
	}
	for _, arguments := range refused {
		if err := validateWorkerArguments(arguments, parent); err == nil {
			t.Errorf("%v taken", arguments)
		}
	}
}

// a folder an elevated window of this user's made is owned by the Administrators group: a run without elevation
// takes it all the same, and makes its DACL the user's
func TestUnixRelayDirectoryOfElevatedRun(t *testing.T) {
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	err = windows.SetNamedSecurityInfo(directory, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION,
		administrators, nil, nil, nil)
	if err != nil {
		t.Skip("this test's process may not give a folder to the Administrators group: ", err)
	}
	if err := secureUserOnlyDirectory(directory); err != nil {
		t.Fatal(err)
	}
}
