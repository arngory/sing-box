//go:build linux

package process

import (
	"errors"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// TCPOwnerSupported: TCPOwner works here.
const TCPOwnerSupported = true

// TCPOwner is the user of the local socket a TCP connection came out of, for a listener that serves only its owner:
// local is the client's address and port, remote the listener's own, both as the accepted connection has them. A
// Searcher's FindProcessInfo asks the kernel for the socket that fits best and takes it; here the answer is the
// connection's own socket or none:
//
//   - the kernel is asked (sock_diag, an exact query) for the socket of the tuple, and the socket it names has to
//     hold the whole of it: bound to local's address and port, and connected to remote. That is the client's end of
//     the accepted connection, and there is one such socket at most: the kernel keeps no two connections of one
//     tuple. The query falls back on a socket that listens on local's port where no connection is found; that
//     socket, one of the same port on another address (127.0.0.2 beside 127.0.0.1) and one connected elsewhere are
//     not the tuple's and are never taken for it;
//   - a connection its client has closed is nobody's (ErrNotFound): the kernel lists the socket no process holds
//     with no inode and under the user 0, and it is not taken for root's;
//   - an answer of more than one socket, and an error of the query, are errors, never an owner.
//
// A socket of the IPv6 family that carries IPv4 (a v4-mapped address) is the IPv4 one it stands for.
//
// There is no such function for UDP, and there cannot be one: a datagram carries nothing of its sender but the
// source address and port, and any user who holds that port on another address of the machine can send one with
// this source (IP_PKTINFO chooses it), into a flow that a socket of the owner's began.
func TCPOwner(local netip.AddrPort, remote netip.AddrPort) (uint32, error) {
	entry, err := tcpOwnerEntry(local, remote)
	if err != nil {
		return 0, err
	}
	return entry.uid, nil
}

// OverflowUID is the user the kernel shows in place of every user that has no mapping in the user namespace this
// process is in (/proc/sys/kernel/overflowuid, 65534 where it is not read): a socket of any such user reads as this
// one's, so it is nobody an inbound can be kept to.
func OverflowUID() uint32 {
	content, err := os.ReadFile("/proc/sys/kernel/overflowuid")
	if err == nil {
		uid, err := strconv.ParseUint(strings.TrimSpace(string(content)), 10, 32)
		if err == nil {
			return uint32(uid)
		}
	}
	return 65534
}

// tcpOwnerConns are the netlink sockets of TCPOwner's queries, opened at the first one: IPv4's and IPv6's.
var tcpOwnerConns = [2]*socketDiagConn{
	{family: syscall.AF_INET, protocol: syscall.IPPROTO_TCP, fd: -1},
	{family: syscall.AF_INET6, protocol: syscall.IPPROTO_TCP, fd: -1},
}

func tcpOwnerEntry(local netip.AddrPort, remote netip.AddrPort) (socketDiagEntry, error) {
	local = netip.AddrPortFrom(local.Addr().Unmap().WithZone(""), local.Port())
	remote = netip.AddrPortFrom(remote.Addr().Unmap().WithZone(""), remote.Port())
	if !local.IsValid() || !remote.IsValid() || local.Port() == 0 || remote.Port() == 0 ||
		local.Addr().IsUnspecified() || remote.Addr().IsUnspecified() || local.Addr().BitLen() != remote.Addr().BitLen() {
		return socketDiagEntry{}, os.ErrInvalid
	}
	// the IPv4 query finds a dual-stack socket too: the kernel keeps a connection by its IPv4 addresses
	family, _, err := socketDiagSettings(N.NetworkTCP, local)
	if err != nil {
		return socketDiagEntry{}, err
	}
	conn := tcpOwnerConns[0]
	if family == syscall.AF_INET6 {
		conn = tcpOwnerConns[1]
	}
	entry, err := conn.entry(local, remote)
	if err != nil {
		return socketDiagEntry{}, err
	}
	return tcpOwnerOf(entry, local, remote)
}

// tcpOwnerOf holds the socket the kernel named against the tuple asked for: the kernel names a listening socket of
// the port where it finds no connection, and one no process holds for a connection that was closed.
func tcpOwnerOf(entry socketDiagEntry, local netip.AddrPort, remote netip.AddrPort) (socketDiagEntry, error) {
	if entry.inode == 0 || entry.source != local || entry.destination != remote {
		return socketDiagEntry{}, ErrNotFound
	}
	return entry, nil
}

// entry is the socket the kernel names for the exact tuple, as it is (query gives its inode and user alone): one
// socket, or an error.
func (c *socketDiagConn) entry(source netip.AddrPort, destination netip.AddrPort) (socketDiagEntry, error) {
	c.access.Lock()
	defer c.access.Unlock()
	request := packSocketDiagRequest(c.family, c.protocol, source, destination, false)
	var err error
	for range 2 {
		err = c.ensureOpenLocked()
		if err != nil {
			return socketDiagEntry{}, E.Cause(err, "dial netlink")
		}
		var entry socketDiagEntry
		entry, err = querySocketDiagEntry(c.fd, request)
		if err == nil || errors.Is(err, ErrNotFound) {
			return entry, err
		}
		// an answer may still be on its way: the next query must not read it as its own
		_ = c.closeLocked()
	}
	return socketDiagEntry{}, err
}

func querySocketDiagEntry(fd int, request []byte) (socketDiagEntry, error) {
	_, err := syscall.Write(fd, request)
	if err != nil {
		return socketDiagEntry{}, E.Cause(err, "write netlink request")
	}
	buffer := make([]byte, 4<<10)
	n, err := syscall.Read(fd, buffer)
	if err != nil {
		return socketDiagEntry{}, E.Cause(err, "read netlink response")
	}
	messages, err := syscall.ParseNetlinkMessage(buffer[:n])
	if err != nil {
		return socketDiagEntry{}, E.Cause(err, "parse netlink message")
	}
	var (
		found socketDiagEntry
		count int
	)
	for _, message := range messages {
		switch message.Header.Type {
		case syscall.NLMSG_ERROR:
			err = unpackSocketDiagError(&message)
			if err != nil {
				return socketDiagEntry{}, err
			}
		case socketDiagByFamily:
			entry, valid := unpackSocketDiagEntry(&message)
			if !valid {
				return socketDiagEntry{}, E.New("netlink message: a socket that is not read")
			}
			found = entry
			count++
		}
	}
	switch count {
	case 0:
		return socketDiagEntry{}, ErrNotFound
	case 1:
		return found, nil
	}
	return socketDiagEntry{}, E.New("netlink message: ", count, " sockets for one tuple")
}
