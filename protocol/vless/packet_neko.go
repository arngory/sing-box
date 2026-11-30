package vless

import (
	"net"
	"sync"

	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ N.NetPacketConn = (*plainPacketConn)(nil)

// plainPacketConn is VLESS's own UDP (packet_encoding ""): every packet is from the one destination of the request.
// sing-vmess's PacketConn has no ReadPacket, and the router's copy reads it through sing's ExtendedPacketConn, which
// turns the address ReadFrom gives into a *net.UDPAddr: a destination by name became an address without host or
// name, and the answer to the app failed with "unsupported address" (an app's UDP to a host name over REALITY). The
// packets read here carry the destination as it is, name included (neko).
//
// Writes are one at a time (writeAccess): sing-vmess writes a packet's length and its data in two writes without a
// lock, and the DNS transport writes from several goroutines; frames would interleave.
type plainPacketConn struct {
	*vless.PacketConn
	destination M.Socksaddr
	writeAccess sync.Mutex
}

func newPlainPacketConn(conn *vless.PacketConn, destination M.Socksaddr) *plainPacketConn {
	return &plainPacketConn{PacketConn: conn, destination: destination.Unwrap()}
}

func (c *plainPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, err := c.PacketConn.Read(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(buffer.Len() + n)
	return c.destination, nil
}

// WritePacket writes as WriteTo does: sing-vmess's own WritePacket puts the length in front of the first packet
// twice (its request adds one more), and the router never took it before.
func (c *plainPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	return common.Error(c.Write(buffer.Bytes()))
}

func (c *plainPacketConn) Write(p []byte) (int, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return c.PacketConn.Write(p)
}

func (c *plainPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Write(p)
}

func (c *plainPacketConn) FrontHeadroom() int {
	return 0
}

// RemoteAddr is the destination, name included: a socket of udp_connect is read through sing's UnbindPacketConn,
// which takes the source of every packet from it (the TCP address of the server, before).
func (c *plainPacketConn) RemoteAddr() net.Addr {
	return c.destination
}

func (c *plainPacketConn) Upstream() any {
	return c.PacketConn
}
