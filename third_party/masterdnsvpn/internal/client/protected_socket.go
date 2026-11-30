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
// (sessionResolver). The app-facing local sockets do not get it. nil: none.
func (c *Client) SetSocketControl(control func(network, address string, rc syscall.RawConn) error) {
	c.socketControl = control
}

// sessionResolver is the address the session's unconnected sockets are bound
// for (neko): the first active resolver's, as an interface is picked by where
// a socket sends (a resolver reached by another interface than the default
// one, on the LAN or a bridge). One for all: resolvers reached by different
// interfaces are not. "" before any is active.
func (c *Client) sessionResolver() string {
	if c.balancer == nil {
		return ""
	}
	for _, conn := range c.balancer.ActiveConnections() {
		if conn.ResolverLabel != "" {
			return conn.ResolverLabel
		}
	}
	return ""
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
func (c *Client) listenUDPProtected(ctx context.Context, address string) (*net.UDPConn, error) {
	remote := c.sessionResolver()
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
