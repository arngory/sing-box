package boxdd

// niko: the daemon without a service (Niko's docs/design/desktop-stage3.md, the owner's decision 9, slice 16): where Niko
// is not installed, or its user has no administrator's rights, the window starts `private` as itself, for itself. The
// whole daemon then runs with the user's own rights: the proxy and the user's system proxy, no TUN; no update is
// installed and the insecure mode is not set by it. There is no boundary of rights between the window and it, so no
// signature and no installed layout are checked; what is kept is that another user, or another process of this one's
// that does not know the secret, does not reach it:
//   - a secret of the window's from stdin (never the command line or the environment);
//   - a socket (AF_UNIX) in a directory of the user's alone, a connection taken from the window's process only, and
//     only after the handshake of worker_unix_relay.go;
//   - a lock on the working directory: one daemon at a time over one store.
//
// It ends with the window, or with the user's session: when its stdin closes or its parent is gone; the core stops and the system proxy is put
// back as at a service's stop. A core that ran then is not started again with the next window.

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	privateLockFileName = "private.lock"
	privateCloseTimeout = 10 * time.Second
)

var (
	privateMode            bool
	privateListener        net.Listener
	privateIdentity        peerIdentity
	privateSocketPath      string
	privateParentProcessID uint32
)

var commandPrivate = &cobra.Command{
	Use:   "private",
	Short: "Run the daemon for the application process alone, with the user's own rights and without a TUN",
	Args:  cobra.NoArgs,
	Run: func(command *cobra.Command, args []string) {
		err := runPrivate()
		if err != nil {
			log.Fatal(E.Cause(err, "run private daemon"))
		}
	},
}

func init() {
	commandPrivate.Flags().StringVarP(&workingDirectory, "working-directory", "D", "", "working directory")
	commandPrivate.Flags().StringVar(&privateSocketPath, "socket", "", "listen on the specified unix domain socket path, with a secret from stdin")
	commandPrivate.Flags().Uint32Var(&privateParentProcessID, "parent-pid", 0, "expected application parent process ID")
	mainCommand.AddCommand(commandPrivate)
}

// ownUserDaemon: the daemon runs as the one user it serves (private, or development mode's): what it does for its
// owner it does as itself, with no owner's session to take.
func ownUserDaemon() bool {
	return listenAddress != "" || privateMode
}

func runPrivate() error {
	if privateSocketPath == "" {
		return E.New("missing --socket")
	}
	if workingDirectory == "" {
		return E.New("missing --working-directory")
	}
	if privateParentProcessID == 0 {
		return E.New("missing --parent-pid")
	}
	if uint32(os.Getppid()) != privateParentProcessID {
		return E.New("the private daemon was not started by the expected application process")
	}
	secret := make([]byte, unixRelaySecretSize)
	_, err := io.ReadFull(os.Stdin, secret)
	if err != nil {
		return E.Cause(err, "read the secret from stdin")
	}
	privateMode = true
	privateIdentity, err = preparePrivateIdentity()
	if err != nil {
		return err
	}
	workingDirectory, err = filepath.Abs(workingDirectory)
	if err != nil {
		return err
	}
	err = os.MkdirAll(workingDirectory, 0o700)
	if err != nil {
		return err
	}
	// held until the process ends: the system lets go of it
	lock, err := lockPrivateDirectory(filepath.Join(workingDirectory, privateLockFileName))
	if err != nil {
		return E.Cause(err, "the working directory is in use by another daemon")
	}
	defer lock.Close()
	err = prepareWorkingDirectory()
	if err != nil {
		return err
	}
	var bindPath string
	var parentExited <-chan struct{}
	privateListener, bindPath, parentExited, err = listenPrivate(privateSocketPath, privateParentProcessID, secret)
	if err != nil {
		return err
	}
	defer privateListener.Close()
	d, err := newDaemon()
	if err != nil {
		return err
	}
	err = d.preparePrivate()
	if err != nil {
		return err
	}
	err = d.Start()
	if err != nil {
		return err
	}
	stdinClosed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(stdinClosed)
	}()
	signalChannel := make(chan os.Signal, 1)
	// SIGHUP: the terminal the window was started from is closed
	signal.Notify(signalChannel, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	// a window that is gone reads no stderr: a line written then must not end the process before the system proxy is
	// put back. Taken, not ignored: a child would inherit that
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	sessionEnded, closed, err := watchSessionEnd()
	if err != nil {
		// without it the next daemon puts back what this one leaves on (preparePrivate)
		d.logger.Warn("watch the session's end: ", err)
	}
	defer closed()
	fmt.Println("READY", bindPath)
	select {
	case <-stdinClosed:
	case <-parentExited:
	case <-signalChannel:
	case <-sessionEnded:
	}
	watchdog := time.AfterFunc(privateCloseTimeout, func() {
		log.Error("the private daemon did not close")
		os.Exit(1)
	})
	d.Close()
	d.forgetPrivateCore()
	watchdog.Stop()
	return nil
}

// forgetPrivateCore says that the core ended with its daemon, its system proxy taken away: the next daemon has nothing to
// put back, and leaves alone what the user set meanwhile. Where it could not be taken away, the next daemon does it.
func (d *Daemon) forgetPrivateCore() {
	d.lifecycleAccess.Lock()
	defer d.lifecycleAccess.Unlock()
	if d.closeResetError != nil {
		d.logger.Error("the system proxy was not taken away: ", d.closeResetError)
		return
	}
	options, err := loadStartOptions(privateIdentity.UserID)
	if err == nil && options.WasRunning {
		options.WasRunning = false
		err = saveStartOptions(privateIdentity.UserID, options)
	}
	if err != nil && !os.IsNotExist(err) {
		d.logger.Warn("store start options: ", err)
	}
}

// preparePrivate makes the user the daemon's owner, and puts back what a daemon that did not end by itself (a power
// loss) left on: its system proxy. Its core is not started again.
func (d *Daemon) preparePrivate() error {
	d.lifecycleAccess.Lock()
	defer d.lifecycleAccess.Unlock()
	userID := privateIdentity.UserID
	err := d.configureWorkingDirectoryLocked(userWorkingDirectory(userID))
	if err != nil {
		return err
	}
	err = saveOwner(userID, privateIdentity.SessionID)
	if err != nil {
		return err
	}
	err = d.preparePlatformOwnerLocked(privateIdentity)
	if err != nil {
		return err
	}
	options, err := loadStartOptions(userID)
	if err != nil {
		if !os.IsNotExist(err) {
			d.logger.Warn("load start options: ", err)
		}
		return nil
	}
	if !options.WasRunning {
		return nil
	}
	if d.platform != nil && options.SystemProxy != nil && options.systemProxyEnabled() {
		// set and taken away again: the platform takes away only what it set itself
		err = E.Errors(d.platform.ProcessPlatformOptions(options.SystemProxy.platformOptions()), d.platform.ResetPlatformOptions())
		if err != nil {
			d.logger.Warn("take away the system proxy left on: ", err)
		}
	}
	options.WasRunning = false
	return saveStartOptions(userID, options)
}

// privateTransportCredentials name the caller of the private daemon's: the user it runs as, whose window has passed
// the listener's handshake.
type privateTransportCredentials struct {
	daemon *Daemon
}

func privateServerOptions(daemon *Daemon) []grpc.ServerOption {
	return []grpc.ServerOption{grpc.Creds(&privateTransportCredentials{daemon: daemon})}
}

func (c *privateTransportCredentials) ClientHandshake(ctx context.Context, authority string, rawConnection net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, E.New("private daemon credentials do not support client handshakes")
}

func (c *privateTransportCredentials) ServerHandshake(rawConnection net.Conn) (net.Conn, credentials.AuthInfo, error) {
	connection := &privateConnection{Conn: rawConnection, daemon: c.daemon}
	c.daemon.registerPeerConnection(connection)
	return connection, &peerAuthInfo{
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
		identity:       privateIdentity,
	}, nil
}

func (c *privateTransportCredentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "private-local-process"}
}

func (c *privateTransportCredentials) Clone() credentials.TransportCredentials {
	return &privateTransportCredentials{daemon: c.daemon}
}

func (c *privateTransportCredentials) OverrideServerName(serverNameOverride string) error {
	return nil
}

type privateConnection struct {
	net.Conn
	daemon     *Daemon
	close      sync.Once
	closeError error
}

func (c *privateConnection) peerConnectionIdentity() peerIdentity {
	return privateIdentity
}

func (c *privateConnection) Close() error {
	c.close.Do(func() {
		c.daemon.unregisterPeerConnection(c)
		c.closeError = c.Conn.Close()
	})
	return c.closeError
}

var (
	_ credentials.TransportCredentials = (*privateTransportCredentials)(nil)
	_ peerConnection                   = (*privateConnection)(nil)
)
