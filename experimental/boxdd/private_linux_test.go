package boxdd

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// TestPrivateDaemonProcess is the private daemon of the tests below: this test binary, started again by them.
func TestPrivateDaemonProcess(t *testing.T) {
	arguments := os.Getenv("NIKO_TEST_PRIVATE")
	if arguments == "" {
		t.Skip("the other tests' process")
	}
	mainCommand.SetArgs(strings.Split(arguments, "\n"))
	Main(Options{})
	os.Exit(0)
}

type privateProcess struct {
	*exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr strings.Builder
}

func startPrivate(t *testing.T, directory string, socket string, secret []byte) *privateProcess {
	t.Helper()
	p := &privateProcess{Cmd: exec.Command(os.Args[0], "-test.run=^TestPrivateDaemonProcess$")}
	p.Env = append(os.Environ(), "NIKO_TEST_PRIVATE="+strings.Join([]string{"private", "-D", directory, "--socket", socket,
		"--parent-pid", strconv.Itoa(os.Getpid())}, "\n"))
	p.Stderr = &p.stderr
	stdout, err := p.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p.stdout = bufio.NewReader(stdout)
	p.stdin, err = p.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	err = p.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Process.Kill(); _ = p.Wait() })
	_, _ = p.stdin.Write(secret)
	return p
}

func (p *privateProcess) ready(t *testing.T, socket string) {
	t.Helper()
	line, _ := p.stdout.ReadString('\n')
	if line != "READY "+socket+"\n" {
		_ = p.Wait()
		t.Fatalf("%q\n%s", line, p.stderr.String())
	}
}

func dialPrivate(t *testing.T, socket string, secret []byte) DesktopServiceClient {
	t.Helper()
	connection, err := grpc.NewClient("passthrough:///private", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			connection, err := net.Dial("unix", socket)
			if err != nil {
				return nil, err
			}
			err = unixRelayClientHandshake(connection, secret)
			if err != nil {
				connection.Close()
				return nil, err
			}
			return connection, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	return NewDesktopServiceClient(connection)
}

// The private daemon: its window's alone by the secret, the user its owner, a proxy's core started; no update and no
// insecure mode; one at a time over a directory; it ends as its stdin closes, and starts no core by itself.
func TestPrivateDaemon(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("not as root")
	}
	root := t.TempDir()
	directory, socket := filepath.Join(root, "data"), filepath.Join(root, "run", "d.sock")
	secret := testRelaySecret(t)
	p := startPrivate(t, directory, socket, secret)
	p.ready(t, socket)
	for path, mode := range map[string]os.FileMode{directory: 0o700, filepath.Dir(socket): 0o700, socket: 0o600} {
		if information, err := os.Stat(path); err != nil || information.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", path, information, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := dialPrivate(t, socket, secret)
	info, err := client.GetDaemonInfo(ctx, &emptypb.Empty{})
	if err != nil || info.Ownership != DaemonOwnership_DAEMON_OWNERSHIP_CALLER {
		t.Fatalf("%v %v", info, err)
	}
	if owner, err := os.ReadFile(filepath.Join(directory, ownerFileName)); err != nil || !strings.Contains(string(owner), strconv.Itoa(os.Getuid())) {
		t.Fatalf("%s %v", owner, err)
	}
	if _, err = client.InstallUpdate(ctx, &InstallUpdateRequest{InstallerPath: "/x"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal(err)
	}
	if _, err = client.SetInsecureModeEnabled(ctx, &SetInsecureModeEnabledRequest{Enabled: true}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal(err)
	}
	if _, err = client.StartService(ctx, &StartServiceRequest{ConfigContent: `{"outbounds":[{"type":"direct"}]}`}); err != nil {
		t.Fatal(err)
	}
	// another secret: refused before HTTP/2
	other := testRelaySecret(t)
	short, cancelShort := context.WithTimeout(ctx, time.Second)
	defer cancelShort()
	if _, err = dialPrivate(t, socket, other).GetDaemonInfo(short, &emptypb.Empty{}); err == nil {
		t.Fatal("another secret taken")
	}
	second := startPrivate(t, directory, filepath.Join(root, "run", "e.sock"), secret)
	if err = second.Wait(); err == nil || !strings.Contains(second.stderr.String(), "in use by another daemon") {
		t.Fatalf("a second daemon: %v %s", err, second.stderr.String())
	}
	p.stdin.Close()
	if err = p.Wait(); err != nil {
		t.Fatalf("%v %s", err, p.stderr.String())
	}
	kept, err := filepath.Glob(filepath.Join(directory, "users", "*", startOptionsFileName))
	if err != nil || len(kept) != 1 {
		t.Fatal(kept, err)
	}
	if content, _ := os.ReadFile(kept[0]); !strings.Contains(string(content), `"was_running":false`) {
		t.Fatalf("%s", content)
	}
	// the next window's: the core of the last one stays stopped
	p = startPrivate(t, directory, socket, secret)
	p.ready(t, socket)
	client = dialPrivate(t, socket, secret)
	if _, err = client.GetDaemonInfo(ctx, &emptypb.Empty{}); err != nil {
		t.Fatal(err)
	}
	if _, err = client.StartService(ctx, &StartServiceRequest{ConfigContent: `{"outbounds":[{"type":"direct"}]}`}); err != nil {
		t.Fatal(err)
	}
	// its terminal closed: it ends as with its window
	if err = p.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if err = p.Wait(); err != nil {
		t.Fatalf("%v %s", err, p.stderr.String())
	}
	if content, _ := os.ReadFile(kept[0]); !strings.Contains(string(content), `"was_running":false`) {
		t.Fatalf("%s", content)
	}
}

func TestPrivateSocketDirectory(t *testing.T) {
	root := t.TempDir()
	open := filepath.Join(root, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := preparePrivateSocketDirectory(open); err != nil {
		t.Fatal(err)
	}
	if information, _ := os.Stat(open); information.Mode().Perm() != 0o700 {
		t.Fatal(information.Mode())
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(open, link); err != nil {
		t.Fatal(err)
	}
	if err := preparePrivateSocketDirectory(link); err == nil {
		t.Fatal("a link taken")
	}
	if os.Geteuid() != 0 {
		if err := preparePrivateSocketDirectory("/usr"); err == nil {
			t.Fatal("another user's directory taken")
		}
	}
}
