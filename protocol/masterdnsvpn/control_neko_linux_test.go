//go:build with_masterdnsvpn

package masterdnsvpn

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"golang.org/x/sys/unix"
)

// The client's sockets get the core dialer's binding to the uplink (here bind_interface, as auto_detect_interface's
// default interface and routing_mark come the same way), and protect_path as before: the protect server has each
// socket once (the dialer's own protect_path is not added to the client's), and each it has is bound by the time the
// client connects or binds it. The resolver is a documentation address: lo has no route to it, the sockets are
// looked at, not used.
func TestNekoMasterDNSVPNUplink(t *testing.T) {
	workDir := t.TempDir()
	oldDir, _ := os.Getwd()
	os.Chdir(workDir)
	defer os.Chdir(oldDir)
	// a short path, as a Unix socket's must be
	protectDir, err := os.MkdirTemp("", "mdp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(protectDir)
	protectPath := filepath.Join(protectDir, "p")
	protect := nekoProtectServer(t, protectPath)
	defer protect.close()

	outbound, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "mdv", option.MasterDNSVPNOutboundOptions{
		DialerOptions: option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{BindInterface: "lo", ProtectPath: protectPath},
		},
		Domains:          []string{"v.example.com"},
		Resolvers:        []string{"192.0.2.53"},
		EncryptionMethod: 2,
		EncryptionKey:    strings.Repeat("k", 32),
		Extra:            map[string]any{"mtu_test_timeout": 0.5},
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	if err = outbound.(*Outbound).Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(protect.sockets()) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	// the binding follows the protect within the same Control
	time.Sleep(300 * time.Millisecond)
	fds := protect.sockets()
	outbound.(*Outbound).Close()
	if len(fds) == 0 {
		t.Fatal("no socket came to the protect server")
	}
	inodes := map[uint64]bool{}
	for _, fd := range fds {
		var stat unix.Stat_t
		if err = unix.Fstat(fd, &stat); err != nil {
			t.Fatal(err)
		}
		if inodes[stat.Ino] {
			t.Fatal("a socket protected twice")
		}
		inodes[stat.Ino] = true
		device, err := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		if err != nil {
			t.Fatal(err)
		}
		if device != "lo" {
			t.Fatalf("a socket bound to %q, not to bind_interface's lo", device)
		}
	}
}

// The binding the client's sockets get follows the remote the client has Control with (the resolver the socket sends
// to; the session's unconnected sockets, the first one's of its resolvers, or a loopback one's where all are): a
// loopback remote is bound to no interface, a socket bound to the uplink does not reach a loopback resolver (a local
// stub, a relay on 127.0.0.1), and none is routed into the core's own TUN, a loopback address being in the local
// table, before the TUN's rules. Any other, and no remote at all (0.0.0.0:0), is bound as bind_interface says.
func TestNekoMasterDNSVPNControlLoopbackRemote(t *testing.T) {
	outbound, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "mdv", option.MasterDNSVPNOutboundOptions{
		DialerOptions: option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{BindInterface: "lo"},
		},
		Domains:          []string{"v.example.com"},
		Resolvers:        []string{"192.0.2.53"},
		EncryptionMethod: 2,
		EncryptionKey:    strings.Repeat("k", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	control, _ := outbound.(*Outbound).dialer.UDPListenerControl()
	if control == nil {
		t.Fatal("no control")
	}
	for _, tc := range []struct{ remote, want string }{
		{"192.0.2.53:53", "lo"},
		{"[2001:db8::53]:53", "lo"},
		{"0.0.0.0:0", "lo"},
		{"127.0.0.1:53", ""},
		{"127.0.0.53:53", ""},
		{"[::1]:53", ""},
		{"[::ffff:127.0.0.1]:53", ""},
	} {
		listenConfig := net.ListenConfig{Control: func(network, address string, rc syscall.RawConn) error {
			return control(network, tc.remote, rc)
		}}
		conn, err := listenConfig.ListenPacket(context.Background(), "udp", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("%s: %v", tc.remote, err)
		}
		raw, err := conn.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var device string
		var deviceErr error
		_ = raw.Control(func(fd uintptr) {
			device, deviceErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		})
		conn.Close()
		if deviceErr != nil {
			t.Fatal(deviceErr)
		}
		if device != tc.want {
			t.Errorf("remote %s: the socket bound to %q, want %q", tc.remote, device, tc.want)
		}
	}
}

// nekoProtect is a protect server as the app's (libcore serveProtect): an fd and one byte in, 0x01 out. It keeps the
// fds, its own copies of the client's sockets.
type nekoProtect struct {
	listener *net.UnixListener
	access   sync.Mutex
	fds      []int
}

func nekoProtectServer(t *testing.T, path string) *nekoProtect {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	p := &nekoProtect{listener: listener}
	go func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			buf, oob := make([]byte, 1), make([]byte, syscall.CmsgSpace(4))
			_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
			if err == nil {
				messages, _ := syscall.ParseSocketControlMessage(oob[:oobn])
				for _, m := range messages {
					fds, _ := syscall.ParseUnixRights(&m)
					p.access.Lock()
					p.fds = append(p.fds, fds...)
					p.access.Unlock()
				}
				conn.Write([]byte{1})
			}
			conn.Close()
		}
	}()
	return p
}

func (p *nekoProtect) sockets() []int {
	p.access.Lock()
	defer p.access.Unlock()
	return append([]int(nil), p.fds...)
}

func (p *nekoProtect) close() {
	p.listener.Close()
	for _, fd := range p.sockets() {
		syscall.Close(fd)
	}
}
