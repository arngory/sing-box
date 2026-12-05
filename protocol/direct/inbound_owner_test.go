package direct

import (
	"context"
	"io"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func ownerInbound(network option.NetworkList, owners []uint32, edit func(*option.DirectInboundOptions), router adapter.Router) (*Inbound, error) {
	options := option.DirectInboundOptions{Network: network, OverrideAddress: "192.0.2.1", OverridePort: 53, OwnerUserID: owners}
	if edit != nil {
		edit(&options)
	}
	built, err := NewInbound(context.Background(), router, log.NewNOPFactory().NewLogger("direct"), "in", options)
	if err != nil {
		return nil, err
	}
	return built.(*Inbound), nil
}

// owner_user_id is a TCP inbound's alone: with UDP among the networks the inbound is refused, not built with a
// listener that only looks its owner's; so is a listener in another network namespace, whose sockets the lookup does
// not see. Elsewhere than on Linux it is refused whatever the network.
func TestInboundOwnerOptions(t *testing.T) {
	t.Parallel()
	for _, network := range []option.NetworkList{"", "udp", "tcp\nudp"} {
		_, err := ownerInbound(network, nil, nil, nil)
		require.NoError(t, err, network)
		_, err = ownerInbound(network, []uint32{1000}, nil, nil)
		require.Error(t, err, network)
		if runtime.GOOS == "linux" {
			require.ErrorContains(t, err, "owner_user_id is for a TCP inbound alone", network)
		}
	}
	_, err := ownerInbound("tcp", nil, nil, nil)
	require.NoError(t, err)
	_, err = ownerInbound("tcp", []uint32{1000}, nil, nil)
	if runtime.GOOS != "linux" {
		require.ErrorContains(t, err, "only supported on Linux")
		return
	}
	require.NoError(t, err)
	namespace := func(options *option.DirectInboundOptions) { options.NetNs = "other" }
	_, err = ownerInbound("tcp", []uint32{1000}, namespace, nil)
	require.ErrorContains(t, err, "owner_user_id is not for a listener in another network namespace")
	_, err = ownerInbound("tcp", nil, namespace, nil)
	require.NoError(t, err)
	// the kernel's overflow user is every user without a mapping here: no owner, alone or among others
	overflow := process.OverflowUID()
	_, err = ownerInbound("tcp", []uint32{overflow}, nil, nil)
	require.ErrorContains(t, err, "is the kernel's overflow user")
	_, err = ownerInbound("tcp", []uint32{1000, overflow}, nil, nil)
	require.ErrorContains(t, err, "is the kernel's overflow user")
	_, err = ownerInbound("tcp", []uint32{0}, nil, nil)
	require.NoError(t, err)
}

// ownerRouter is a router that takes what the inbound routes.
type ownerRouter struct {
	adapter.Router
	routed chan net.Conn
}

func (r *ownerRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.routed <- conn
}

// closed reports that the connection was closed by the inbound: its other end reads the end.
func ownerClosed(t *testing.T, peer net.Conn) {
	t.Helper()
	peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := peer.Read(make([]byte, 1))
	require.Error(t, err)
	require.False(t, os.IsTimeout(err), "the connection was left open")
}

// An inbound with owners takes only what its own listener accepted, a TCP socket whose client's end is one of the
// owners': a connection handed to it any other way (another inbound's detour, an injected one) is refused whatever
// its addresses say, and so is one the listener's handler is given that is no TCP socket.
func TestInboundOwnerAccept(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("owner_user_id is Linux's")
	}
	t.Parallel()
	me := uint32(os.Getuid())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	// a connection as a listener accepts it, and its client's end
	accept := func() (accepted net.Conn, client net.Conn) {
		t.Helper()
		client, err := net.Dial("tcp", listener.Addr().String())
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		accepted, err = listener.Accept()
		require.NoError(t, err)
		t.Cleanup(func() { accepted.Close() })
		return accepted, client
	}
	router := &ownerRouter{routed: make(chan net.Conn, 4)}
	refusedWith := func(run func(onClose N.CloseHandlerFunc)) error {
		t.Helper()
		said := make(chan error, 1)
		run(func(err error) { said <- err })
		select {
		case err := <-said:
			require.Error(t, err)
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("not refused")
			return nil
		}
	}

	mine, err := ownerInbound("tcp", []uint32{me}, nil, router)
	require.NoError(t, err)
	// the listener's own accept, the owner's socket: routed
	accepted, _ := accept()
	(*ownedAccept)(mine).NewConnection(context.Background(), accepted, adapter.InboundContext{}, nil)
	select {
	case conn := <-router.routed:
		require.Same(t, accepted, conn)
	case <-time.After(5 * time.Second):
		t.Fatal("the owner's connection was not routed")
	}
	// the same connection by the inbound's other door, as a detour brings it: refused, though the socket is the
	// owner's
	accepted, client := accept()
	err = refusedWith(func(onClose N.CloseHandlerFunc) {
		mine.NewConnection(context.Background(), accepted, adapter.InboundContext{LastInbound: "other-in"}, onClose)
	})
	require.ErrorContains(t, err, "takes only what its own listener accepts")
	ownerClosed(t, client)
	accepted, client = accept()
	err = refusedWith(func(onClose N.CloseHandlerFunc) {
		mine.NewConnection(context.Background(), accepted, adapter.InboundContext{}, onClose)
	})
	require.ErrorContains(t, err, "takes only what its own listener accepts")
	ownerClosed(t, client)
	// what is no TCP socket is not the listener's, whatever addresses it shows: a pipe, and a TCP connection
	// wrapped in something else
	near, far := net.Pipe()
	defer far.Close()
	err = refusedWith(func(onClose N.CloseHandlerFunc) {
		(*ownedAccept)(mine).NewConnection(context.Background(), near, adapter.InboundContext{}, onClose)
	})
	require.ErrorContains(t, err, "not a connection this inbound's listener accepted")
	_, err = far.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	accepted, client = accept()
	err = refusedWith(func(onClose N.CloseHandlerFunc) {
		(*ownedAccept)(mine).NewConnection(context.Background(), struct{ net.Conn }{accepted}, adapter.InboundContext{}, onClose)
	})
	require.ErrorContains(t, err, "not a connection this inbound's listener accepted")
	ownerClosed(t, client)
	// a connection marked as come from another inbound, by the listener's handler: refused too
	accepted, client = accept()
	err = refusedWith(func(onClose N.CloseHandlerFunc) {
		(*ownedAccept)(mine).NewConnection(context.Background(), accepted, adapter.InboundContext{LastInbound: "other-in"}, onClose)
	})
	require.ErrorContains(t, err, "not a connection this inbound's listener accepted")
	ownerClosed(t, client)

	// another user's inbound: this process's socket is not its owner's
	theirs, err := ownerInbound("tcp", []uint32{me + 1}, nil, router)
	require.NoError(t, err)
	accepted, client = accept()
	err = refusedWith(func(onClose N.CloseHandlerFunc) {
		(*ownedAccept)(theirs).NewConnection(context.Background(), accepted, adapter.InboundContext{}, onClose)
	})
	require.ErrorContains(t, err, "is not this inbound's")
	ownerClosed(t, client)
	// a client that is gone by the time it is looked up: nobody's
	accepted, client = accept()
	require.NoError(t, client.Close())
	time.Sleep(50 * time.Millisecond)
	err = refusedWith(func(onClose N.CloseHandlerFunc) {
		(*ownedAccept)(mine).NewConnection(context.Background(), accepted, adapter.InboundContext{}, onClose)
	})
	require.ErrorContains(t, err, "find the user of")
	require.Empty(t, router.routed)

	// an inbound with no owners takes what it is given, as ever
	open, err := ownerInbound("tcp", nil, nil, router)
	require.NoError(t, err)
	accepted, _ = accept()
	open.NewConnection(context.Background(), accepted, adapter.InboundContext{LastInbound: "other-in"}, nil)
	select {
	case conn := <-router.routed:
		require.Same(t, accepted, conn)
	case <-time.After(5 * time.Second):
		t.Fatal("an inbound with no owners did not route")
	}
}
