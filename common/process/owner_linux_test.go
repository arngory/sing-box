//go:build linux

package process

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func ownerAddr(t *testing.T, addr net.Addr) netip.AddrPort {
	t.Helper()
	addrPort, err := netip.ParseAddrPort(addr.String())
	require.NoError(t, err)
	return netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
}

// The socket the kernel names is held against the whole tuple: the tables a lookup must not be fooled by.
func TestTCPOwnerOf(t *testing.T) {
	t.Parallel()
	local := netip.MustParseAddrPort("127.0.0.1:40000")
	listener := netip.MustParseAddrPort("127.0.0.1:2222")
	entry := func(source, destination string, uid, inode uint32) socketDiagEntry {
		return socketDiagEntry{source: netip.MustParseAddrPort(source), destination: netip.MustParseAddrPort(destination), uid: uid, inode: inode}
	}
	for _, test := range []struct {
		name  string
		entry socketDiagEntry
		uid   uint32
		found bool
	}{
		{name: "the owner's connection", entry: entry("127.0.0.1:40000", "127.0.0.1:2222", 1000, 7), uid: 1000, found: true},
		{name: "another user's connection", entry: entry("127.0.0.1:40000", "127.0.0.1:2222", 1001, 7), uid: 1001, found: true},
		{name: "root's connection", entry: entry("127.0.0.1:40000", "127.0.0.1:2222", 0, 7), uid: 0, found: true},
		{name: "the same port on another address", entry: entry("127.0.0.2:40000", "127.0.0.1:2222", 1000, 7)},
		{name: "a listener of the port", entry: entry("127.0.0.1:40000", "0.0.0.0:0", 1000, 7)},
		{name: "a listener of the port on every address", entry: entry("0.0.0.0:40000", "0.0.0.0:0", 1000, 7)},
		{name: "a listener of the port on every address, IPv6", entry: entry("[::]:40000", "[::]:0", 1000, 7)},
		{name: "connected to another port", entry: entry("127.0.0.1:40000", "127.0.0.1:2223", 1000, 7)},
		{name: "connected to another address's listener", entry: entry("127.0.0.1:40000", "127.0.0.2:2222", 1000, 7)},
		{name: "another port", entry: entry("127.0.0.1:40001", "127.0.0.1:2222", 1000, 7)},
		{name: "the listener's end of the connection", entry: entry("127.0.0.1:2222", "127.0.0.1:40000", 1000, 7)},
		{name: "closed by its client: no process holds it", entry: entry("127.0.0.1:40000", "127.0.0.1:2222", 0, 0)},
		{name: "nothing", entry: socketDiagEntry{}},
	} {
		found, err := tcpOwnerOf(test.entry, local, listener)
		if !test.found {
			require.ErrorIs(t, err, ErrNotFound, test.name)
			continue
		}
		require.NoError(t, err, test.name)
		require.Equal(t, test.uid, found.uid, test.name)
	}
}

func TestTCPOwnerInvalid(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{
		{"127.0.0.1:0", "127.0.0.1:2222"},
		{"127.0.0.1:40000", "127.0.0.1:0"},
		{"127.0.0.1:40000", "0.0.0.0:2222"},
		{"0.0.0.0:40000", "127.0.0.1:2222"},
		{"127.0.0.1:40000", "[::1]:2222"},
	} {
		_, err := TCPOwner(netip.MustParseAddrPort(pair[0]), netip.MustParseAddrPort(pair[1]))
		require.ErrorIs(t, err, os.ErrInvalid, pair)
	}
	_, err := TCPOwner(netip.AddrPort{}, netip.MustParseAddrPort("127.0.0.1:2222"))
	require.ErrorIs(t, err, os.ErrInvalid)
}

// A TCP connection is its client's end, by the whole tuple: not a neighbour's of the same port on another address,
// not a listener's of that port, and nobody's once it is closed.
func TestTCPOwner(t *testing.T) {
	t.Parallel()
	uid := uint32(os.Getuid())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// kept open: a client that closes stays in the kernel's table, held by no process
			accepted <- conn
		}
	}()
	defer func() {
		for len(accepted) > 0 {
			(<-accepted).Close()
		}
	}()
	to := ownerAddr(t, listener.Addr())

	first, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer first.Close()
	from := ownerAddr(t, first.LocalAddr())
	entry, err := tcpOwnerEntry(from, to)
	require.NoError(t, err)
	require.Equal(t, uid, entry.uid)
	require.Equal(t, socketInode(t, first.(*net.TCPConn)), entry.inode)
	found, err := TCPOwner(from, to)
	require.NoError(t, err)
	require.Equal(t, uid, found)

	// the same port on 127.0.0.2, while the first holds it on 127.0.0.1: no connection from there, then one, which
	// is itself and not the first
	neighbour := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), from.Port())
	_, err = TCPOwner(neighbour, to)
	require.ErrorIs(t, err, ErrNotFound)
	second, err := (&net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(neighbour)}).Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	entry, err = tcpOwnerEntry(neighbour, to)
	require.NoError(t, err)
	require.Equal(t, socketInode(t, second.(*net.TCPConn)), entry.inode)
	entry, err = tcpOwnerEntry(from, to)
	require.NoError(t, err)
	require.Equal(t, socketInode(t, first.(*net.TCPConn)), entry.inode)
	// closed by its client, the listener's end still open: nobody's, though the first still holds the port on
	// 127.0.0.1 (the kernel lists it under the user 0, which is not root's connection)
	require.NoError(t, second.Close())
	_, err = TCPOwner(neighbour, to)
	require.ErrorIs(t, err, ErrNotFound)

	// a socket that listens on a port is not a connection from it: the kernel names it for want of a connection
	other, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer other.Close()
	_, err = TCPOwner(ownerAddr(t, other.Addr()), to)
	require.ErrorIs(t, err, ErrNotFound)
	// the tuple the other way round is the listener's end of the connection: another socket
	entry, err = tcpOwnerEntry(to, from)
	if err == nil {
		require.NotEqual(t, socketInode(t, first.(*net.TCPConn)), entry.inode)
	}
	// the mapped form of the same addresses is the same question
	entry, err = tcpOwnerEntry(netip.AddrPortFrom(netip.AddrFrom16(from.Addr().As16()), from.Port()),
		netip.AddrPortFrom(netip.AddrFrom16(to.Addr().As16()), to.Port()))
	require.NoError(t, err)
	require.Equal(t, socketInode(t, first.(*net.TCPConn)), entry.inode)

	// a dual-stack client: an IPv6 socket that carries IPv4
	mapped, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv6unspecified}}).Dial("tcp", listener.Addr().String())
	if err == nil {
		defer mapped.Close()
		entry, err = tcpOwnerEntry(ownerAddr(t, mapped.LocalAddr()), to)
		require.NoError(t, err)
		require.Equal(t, socketInode(t, mapped.(*net.TCPConn)), entry.inode)
	}
}

// IPv6 by itself.
func TestTCPOwner6(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 here: ", err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			conn.Read(make([]byte, 1))
		}
	}()
	stream, err := net.Dial("tcp6", listener.Addr().String())
	require.NoError(t, err)
	defer stream.Close()
	entry, err := tcpOwnerEntry(ownerAddr(t, stream.LocalAddr()), ownerAddr(t, listener.Addr()))
	require.NoError(t, err)
	require.Equal(t, socketInode(t, stream.(*net.TCPConn)), entry.inode)
	require.Equal(t, uint32(os.Getuid()), entry.uid)
}

// The overflow user is the kernel's own word: 65534 unless the system says otherwise.
func TestOverflowUID(t *testing.T) {
	t.Parallel()
	content, err := os.ReadFile("/proc/sys/kernel/overflowuid")
	if err != nil {
		require.Equal(t, uint32(65534), OverflowUID())
		return
	}
	want, err := strconv.ParseUint(strings.TrimSpace(string(content)), 10, 32)
	require.NoError(t, err)
	require.Equal(t, uint32(want), OverflowUID())
}
