//go:build linux

package boxdd

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// niko: an added service's caller and its directory (services.go, Host.Caller and Host.UserDirectory): the identity
// the transport verified, never one the request claims.

// otherAuthInfo is transport credentials' account that is not the daemon's.
type otherAuthInfo struct{ credentials.CommonAuthInfo }

func (otherAuthInfo) AuthType() string { return "other" }

func TestNekoHostCaller(t *testing.T) {
	d, err := testDaemon(t)
	if err != nil {
		t.Fatal(err)
	}
	previousListen := listenAddress
	listenAddress = ""
	t.Cleanup(func() { listenAddress = previousListen })
	// metadata that claims another user is no one's identity
	claim := func(ctx context.Context) context.Context {
		return metadata.NewIncomingContext(ctx, metadata.Pairs("user_id", "0", "uid", "0", "user", "root"))
	}

	caller, err := d.Caller(claim(verified("1000")))
	if err != nil {
		t.Fatal(err)
	}
	digest := "40510175845988f13f6162ed8526f0b09f73384467fa855e1e79b44a56562a58" // sha256("1000")
	want := Caller{UserID: "1000", Directory: filepath.Join(workingDirectory, "users", digest)}
	if caller != want {
		t.Fatalf("verified 1000: %+v, want %+v", caller, want)
	}
	if dir := d.UserDirectory("1000"); dir != want.Directory {
		t.Fatalf("UserDirectory: %s", dir)
	}
	if d.UserDirectory("1001") == want.Directory || d.UserDirectory("local") == want.Directory {
		t.Fatal("two users, one directory")
	}

	// no transport credentials outside development mode: refused, whatever the metadata says
	for name, ctx := range map[string]context.Context{
		"no peer":            claim(context.Background()),
		"a peer without":     claim(peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}})),
		"another's AuthInfo": claim(peer.NewContext(context.Background(), &peer.Peer{AuthInfo: otherAuthInfo{}})),
		"an empty user":      verified(""),
	} {
		if _, err = d.Caller(ctx); status.Code(err) != codes.Unauthenticated {
			t.Errorf("%s: %v", name, err)
		}
	}

	// development mode: the caller without credentials is "local", said as development mode's; a verified one stays
	// itself
	listenAddress = "127.0.0.1:1"
	caller, err = d.Caller(claim(peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}})))
	if err != nil || caller.UserID != "local" || !caller.Development || caller.Directory != userWorkingDirectory("local") {
		t.Fatalf("development mode: %+v %v", caller, err)
	}
	if caller, err = d.Caller(verified("1000")); err != nil || caller.UserID != "1000" || caller.Development {
		t.Fatalf("development mode, verified: %+v %v", caller, err)
	}
}

// Through a real unix socket and the daemon's Linux credentials: the added service's method sees this process's uid
// as SO_PEERCRED gives it, not the one its metadata claims.
func TestNekoHostCallerSocket(t *testing.T) {
	previousListen := listenAddress
	listenAddress = ""
	t.Cleanup(func() { listenAddress = previousListen })
	callers := make(chan Caller, 1)
	desc := &grpc.ServiceDesc{
		ServiceName: "niko.test.Who",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{MethodName: "Who", Handler: func(srv any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			in := new(emptypb.Empty)
			if err := decode(in); err != nil {
				return nil, err
			}
			handler := func(ctx context.Context, _ any) (any, error) {
				caller, err := srv.(Host).Caller(ctx)
				if err != nil {
					return nil, err
				}
				callers <- caller
				return &emptypb.Empty{}, nil
			}
			if interceptor == nil {
				return handler(ctx, in)
			}
			return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: "/niko.test.Who/Who"}, handler)
		}}},
	}
	previous := workingDirectory
	workingDirectory = t.TempDir()
	t.Cleanup(func() { workingDirectory = previous })
	d := &Daemon{}
	authorizer := &daemonAuthorizer{daemon: d}
	d.server = grpc.NewServer(grpc.Creds(&linuxTransportCredentials{daemon: d}),
		grpc.ChainUnaryInterceptor(newUnaryAuthorizeInterceptor(authorizer)))
	err := d.registerServices([]Service{{
		Desc:   desc,
		New:    func(host Host) (any, error) { return host, nil },
		Policy: PolicyCaller,
	}}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	// a short path: a unix socket's is at most 108 bytes, a test's directory may be longer
	socketDirectory, err := os.MkdirTemp("", "boxdd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(socketDirectory) })
	socket := filepath.Join(socketDirectory, "d.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	go d.server.Serve(listener)
	t.Cleanup(d.server.Stop)
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "user_id", "0", "uid", "0", "user", "root")
	if err = conn.Invoke(ctx, "/niko.test.Who/Who", &emptypb.Empty{}, &emptypb.Empty{}); err != nil {
		t.Fatal(err)
	}
	caller := <-callers
	uid := strconv.Itoa(os.Getuid())
	if caller.UserID != uid || caller.Development || caller.Directory != userWorkingDirectory(uid) {
		t.Fatalf("caller %+v, want uid %s", caller, uid)
	}
}

// The working directory of a daemon as root: one another user may write in (here, a test's directory, not root's)
// refused, in development mode too; a daemon of another user's goes on.
func TestNekoWorkingDirectoryProtected(t *testing.T) {
	previousDirectory, previousListen, previousUser := workingDirectory, listenAddress, processEffectiveUserID
	t.Cleanup(func() {
		workingDirectory, listenAddress, processEffectiveUserID = previousDirectory, previousListen, previousUser
	})
	if os.Geteuid() == 0 {
		t.Skip("a directory not root's is needed")
	}
	workingDirectory = filepath.Join(t.TempDir(), "daemon")
	listenAddress = ""
	processEffectiveUserID = func() int { return 0 }
	if err := preparePlatformWorkingDirectory(); err == nil {
		t.Fatal("a working directory not root's taken by a daemon as root")
	}
	listenAddress = "127.0.0.1:1"
	if err := preparePlatformWorkingDirectory(); err == nil {
		t.Fatal("a working directory not root's taken by a daemon as root in development mode")
	}
	processEffectiveUserID = os.Geteuid
	if err := preparePlatformWorkingDirectory(); err != nil {
		t.Fatalf("development mode, a daemon of this user's: %v", err)
	}
	listenAddress = ""
	if err := preparePlatformWorkingDirectory(); err != nil {
		t.Fatalf("a daemon of this user's: %v", err)
	}
}
