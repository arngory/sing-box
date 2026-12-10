// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================
// Package client provides the core logic for the MasterDnsVPN client.
// This file (protected_socket.go) creates the upstream UDP sockets and, when
// FD_CONTROL_UNIX_SOCKET is set, passes each new socket fd to an Android
// VpnService protect server before the socket is connected or bound; then to
// the embedding program's hook, if it set one (neko: SetSocketControl).
// ==============================================================================

package client

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"masterdnsvpn-go/internal/sockprotect"
)

// protectControl is the net.Dialer / net.ListenConfig Control hook for every
// upstream UDP socket. When FD_CONTROL_UNIX_SOCKET is set it hands the new
// socket fd to the protect server before connect/bind, so an Android
// VpnService host can keep it outside the tunnel. Then the embedding program's
// own hook (SetSocketControl, neko) has the socket. Otherwise it does nothing.
func (c *Client) protectControl(network, address string, rc syscall.RawConn) error {
	return c.upstreamControl(network, address, address, rc)
}

// upstreamControl protects the socket, then gives it to the embedding program's
// hook with remote, the resolver it is for.
func (c *Client) upstreamControl(network, address, remote string, rc syscall.RawConn) error {
	if err := c.protectFD(network, address, rc); err != nil {
		return err
	}
	if c.socketControl != nil {
		if err := c.socketControl(network, remote, rc); err != nil {
			return fmt.Errorf("upstream socket %s %s: %w", network, remote, err)
		}
	}
	return nil
}

// SetSocketControl gives every upstream socket of the client to control before
// it is connected or bound, after the protect server's protect (neko addition):
// the embedding program binds them to the uplink as its own sockets are. Its
// address is the resolver the socket sends to; the session's unconnected
// sockets, which send to all of its resolvers, get the first active one's
// (sessionResolvers). The app-facing local sockets do not get it. nil: none.
func (c *Client) SetSocketControl(control func(network, address string, rc syscall.RawConn) error) {
	c.socketControl = control
}

// sessionResolvers are the addresses the session's unconnected sockets are
// opened for (neko): remote for the sockets of the RX/TX workers, loopback for
// the one socket of the loopback resolvers, "" for none. They send to all of
// the session's resolvers, and an interface is picked by where a socket sends
// (a resolver on the LAN of another interface than the default one, on a
// bridge); a socket bound to an interface cannot send to a loopback address,
// and the embedding program binds none for a loopback remote.
//
// remote: all the configured resolvers are loopback (a local stub, a test
// relay): the first one's, so no interface is bound for the sockets. Otherwise
// pickSessionResolver's of the active ones: the first active resolver's but a
// loopback or multicast one; "" (the default interface) where none is left, or
// where the resolvers lie on different interfaces' networks, which no one
// binding reaches.
//
// loopback: where some configured resolver is loopback next to others, the
// first one's: the workers send what is for a loopback resolver from a socket
// of its own (asyncWriterWorker), as the bound ones cannot reach it.
//
// Once for all the sockets of a pass (StartAsyncRuntime, rebindTunnelSockets),
// which take remote as listenUDPProtected's.
func (c *Client) sessionResolvers() (remote, loopback string) {
	if c.balancer == nil {
		return "", ""
	}
	first, only := loopbackResolver(c.balancer.AllConnections())
	if only {
		return first, ""
	}
	return c.pickSessionResolver(c.balancer.ActiveConnections(), snapshotLinks), first
}

// loopbackResolver (neko) is the first loopback resolver's address of connections,
// "" where there is none, and whether the loopback ones are all of them. A
// resolver that is not an address, or has no address to send to, is no one's.
func loopbackResolver(connections []Connection) (first string, only bool) {
	others := false
	for _, conn := range connections {
		addr, err := netip.ParseAddr(conn.Resolver)
		if err != nil || conn.ResolverLabel == "" {
			continue
		}
		if !addr.Unmap().IsLoopback() {
			others = true
		} else if first == "" {
			first = conn.ResolverLabel
		}
	}
	return first, first != "" && !others
}

// pickSessionResolver is sessionResolvers' remote of connections: links lists the
// interfaces once, at the first resolver that needs them; each resolver
// address is looked up once, however many domains it serves.
func (c *Client) pickSessionResolver(connections []Connection, links func() func(netip.Addr) string) string {
	var (
		first  string
		onLink func(netip.Addr) string
	)
	seen := map[netip.Addr]bool{}
	on := map[string]bool{}
	for _, conn := range connections {
		addr, err := netip.ParseAddr(conn.Resolver)
		if err != nil || conn.ResolverLabel == "" {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() || seen[addr] {
			continue
		}
		seen[addr] = true
		if first == "" {
			first = conn.ResolverLabel
		}
		if onLink == nil {
			onLink = links()
		}
		on[onLink(addr)] = true
	}
	if len(on) > 1 {
		if c.log != nil {
			c.log.Warnf("<yellow>The resolvers lie on different interfaces' networks: the session's sockets bound to the default interface</yellow>")
		}
		return ""
	}
	return first
}

// snapshotLinks lists the running interfaces' networks once and gives the
// lookup of an address in them: the interface whose network holds it, as the
// core's interface finder picks one by address (its own address first); ""
// for none (the default interface's), or where the interfaces are not listed.
var snapshotLinks = func() func(netip.Addr) string {
	type link struct {
		name   string
		prefix netip.Prefix
	}
	var links []link
	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagRunning == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if prefix, err := netip.ParsePrefix(ipNet.String()); err == nil {
					links = append(links, link{iface.Name, netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits())})
				}
			}
		}
	}
	return func(addr netip.Addr) string {
		containing := ""
		for _, l := range links {
			if l.prefix.Addr() == addr {
				return l.name
			}
			if containing == "" && l.prefix.Masked().Contains(addr) {
				containing = l.name
			}
		}
		return containing
	}
}

// RequestSocketRebind tells the client the network changed (neko): the Run
// loop opens the session's sockets anew (rebindTunnelSockets), bound for the
// new uplink. A word while none is open is taken by the next ones.
func (c *Client) RequestSocketRebind() {
	select {
	case c.rebindSignal <- struct{}{}:
	default:
	}
}

// rebindTunnelSockets swaps each worker's socket for a new one, the session
// kept: the old ones stay bound to an interface that may be gone. The workers
// take the new ones from their slots; closing the old ones ends a read in
// progress. Where a new one cannot be had (no route yet), the old ones stay
// until the next change. The resolvers' pooled sockets are closed, the next
// queries dial anew. Run's goroutine only, as StartAsyncRuntime.
func (c *Client) rebindTunnelSockets() {
	c.closeResolverConnPools()
	if len(c.tunnelSlots) == 0 {
		return
	}
	fresh := make([]*net.UDPConn, 0, len(c.tunnelSlots))
	remote, _ := c.sessionResolvers()
	for range c.tunnelSlots {
		conn, err := c.listenUDPProtected(context.Background(), "0.0.0.0:0", remote)
		if err != nil {
			for _, opened := range fresh {
				_ = opened.Close()
			}
			c.log.Warnf("<yellow>The network changed, the session's sockets kept: %v</yellow>", err)
			return
		}
		fresh = append(fresh, conn)
	}
	for i, slot := range c.tunnelSlots {
		if old := slot.Swap(fresh[i]); old != nil {
			_ = old.Close()
		}
	}
	c.tunnelConns = fresh
	c.log.Infof("<cyan>The network changed: the session's %d sockets opened anew</cyan>", len(fresh))
}

// protectFD hands the socket to the FD_CONTROL_UNIX_SOCKET protect server, if set.
func (c *Client) protectFD(network, address string, rc syscall.RawConn) error {
	path := c.cfg.FDControlUnixSocket
	if path == "" {
		return nil
	}

	var protectErr error
	if err := rc.Control(func(fd uintptr) {
		protectErr = sockprotect.ProtectFD(path, fd)
	}); err != nil {
		return fmt.Errorf("socket control failed for %s %s: %w", network, address, err)
	}
	if protectErr != nil {
		return fmt.Errorf("protect upstream socket %s %s: %w", network, address, protectErr)
	}
	return nil
}

// dialUDPResolver opens a connected UDP socket to the resolver.
func (c *Client) dialUDPResolver(ctx context.Context, resolverLabel string) (*net.UDPConn, error) {
	dialer := net.Dialer{Control: c.protectControl}
	conn, err := dialer.DialContext(ctx, "udp", resolverLabel)
	if err != nil {
		return nil, err
	}
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected udp resolver connection type %T", conn)
	}
	return udpConn, nil
}

// listenUDPProtected opens an unconnected UDP socket used to exchange tunnel
// datagrams with upstream resolvers.
// remote is the address Control has it with (sessionResolvers, once for the
// pass), "" for address.
func (c *Client) listenUDPProtected(ctx context.Context, address, remote string) (*net.UDPConn, error) {
	if remote == "" {
		remote = address
	}
	lc := net.ListenConfig{Control: func(network, address string, rc syscall.RawConn) error {
		return c.upstreamControl(network, address, remote, rc)
	}}
	packetConn, err := lc.ListenPacket(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	udpConn, ok := packetConn.(*net.UDPConn)
	if !ok {
		_ = packetConn.Close()
		return nil, fmt.Errorf("unexpected udp listener connection type %T", packetConn)
	}
	return udpConn, nil
}
