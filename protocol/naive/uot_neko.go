package naive

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

// UDP over TCP through the naive stream (neko).
//
// sing's uot.Conn reads a packet in two to five small reads (the address, the port, the length, the data), each
// straight from the stream. Under cronet every read is a trip from Go to Chromium's network thread and back, so a
// socket got some 900 packets a second whatever their size: about 9 Mbit/s down on a 30 Mbit/s path. The stream is
// read through a buffer instead (bufferedStreamConn): one trip brings what the stream has, up to uotReadBufferSize.
//
// The node ends a UoT stream that carried nothing for a while (two minutes on raycontrol's). The socket the app holds
// stays (reopeningUoTConn): the next write opens a new stream, and reads go on from it. A stream that ended before it
// carried anything and before uotReopenMinAge is a refusal or a node that is not there: its error is the socket's.

const (
	// uotReadBufferSize: what one read of the stream may take while the stream is busy, as the server's A/B took it
	// (64 KiB: 29.6 Mbit/s of a 30 Mbit/s path)
	uotReadBufferSize = 64 << 10
	// uotIdleBufferSize: what a read takes while the stream is quiet: hundreds of UDP sessions (DHT, games) wait in
	// a read each, and hold this much, not uotReadBufferSize
	uotIdleBufferSize = 4 << 10
	// uotReopenMinAge: a stream that brought no packet is taken for an idle one the node ended only after this long;
	// before, its end is the socket's error
	uotReopenMinAge = 30 * time.Second
)

// bufferedStreamConn reads its stream through a buffer; writes go to the stream as they are. Its reader is never
// replaced by the one under it (ReaderReplaceable): what the buffer holds would be lost.
//
// The buffer follows the stream: a read starts with uotIdleBufferSize; one that fills the buffer whole takes
// uotReadBufferSize the next time, and one that brings no more than uotIdleBufferSize goes back to the small one, so
// a socket that waits for its next packet holds 4 KiB. Buffers come from sing's pool and go back once empty or once
// the stream failed: only the goroutine that reads touches them, so a Close from another one cannot pull one from
// under a read, and a socket whose stream ended holds none.
type bufferedStreamConn struct {
	net.Conn
	buffer *buf.Buffer
	// size: what the next read of the stream takes
	size int
	// err: what the stream said along with the last bytes it brought, told once they are read
	err error
}

func newBufferedStreamConn(conn net.Conn) *bufferedStreamConn {
	return &bufferedStreamConn{Conn: conn, size: uotIdleBufferSize}
}

func (c *bufferedStreamConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.buffer == nil || c.buffer.IsEmpty() {
		if c.err != nil {
			return 0, c.release()
		}
		if c.buffer != nil && c.buffer.Cap() != c.size {
			c.buffer.Release()
			c.buffer = nil
		}
		if c.buffer == nil {
			c.buffer = buf.NewSize(c.size)
		}
		c.buffer.Reset()
		n, err := c.buffer.ReadOnceFrom(c.Conn)
		switch {
		case n == c.buffer.Cap():
			c.size = uotReadBufferSize
		case n <= uotIdleBufferSize:
			c.size = uotIdleBufferSize
		}
		if n == 0 {
			if err == nil {
				return 0, nil
			}
			c.err = err
			return 0, c.release()
		}
		c.err = err
	}
	n := copy(p, c.buffer.Bytes())
	c.buffer.Advance(n)
	return n, nil
}

// release gives the buffer back after the stream failed, and says how.
func (c *bufferedStreamConn) release() error {
	if c.buffer != nil {
		c.buffer.Release()
		c.buffer = nil
	}
	return c.err
}

func (c *bufferedStreamConn) Upstream() any {
	return c.Conn
}

func (c *bufferedStreamConn) ReaderReplaceable() bool {
	return false
}

func (c *bufferedStreamConn) WriterReplaceable() bool {
	return true
}

// uotStream is one stream of a reopeningUoTConn.
type uotStream struct {
	conn   *uot.Conn
	opened time.Time
	// delivered: a packet came through it
	delivered atomic.Bool
}

var (
	_ N.NetPacketConn    = (*reopeningUoTConn)(nil)
	_ N.PacketReadWaiter = (*reopeningUoTConn)(nil)
	_ net.Conn           = (*reopeningUoTConn)(nil)
)

// reopeningUoTConn is a UoT socket over streams that it opens one after another: a stream the node ended is replaced
// by a new one on the next write, and reads go on from that one. A stream that ended young without a packet, or a new
// one that does not open, ends the socket with its error: one attempt per write of the app, never a loop.
type reopeningUoTConn struct {
	ctx         context.Context
	logger      logger.ContextLogger
	dial        func() (*uot.Conn, error)
	destination M.Socksaddr
	// isConnect: the stream carries no address per packet (DialContext)
	isConnect  bool
	minAge     time.Duration
	now        func() time.Time
	localAddr  net.Addr
	remoteAddr net.Addr

	// dialAccess: one new stream at a time
	dialAccess sync.Mutex
	access     sync.Mutex
	// current: the stream reads and writes go to; nil once it ended, until the next write opens another
	current *uotStream
	// err: the socket ended with it
	err    error
	closed bool
	// changed is closed and replaced when current, err or closed change
	changed         chan struct{}
	readWaitOptions *N.ReadWaitOptions
}

// newReopeningUoTConn opens the first stream now, as uot.Client does.
func newReopeningUoTConn(ctx context.Context, logger logger.ContextLogger, isConnect bool, destination M.Socksaddr, dial func() (*uot.Conn, error)) (*reopeningUoTConn, error) {
	conn, err := dial()
	if err != nil {
		return nil, err
	}
	c := &reopeningUoTConn{
		ctx:         ctx,
		logger:      logger,
		dial:        dial,
		destination: destination,
		isConnect:   isConnect,
		minAge:      uotReopenMinAge,
		now:         time.Now,
		localAddr:   conn.LocalAddr(),
		// cronet's stream has no remote address: a socket of udp_connect is read through sing's UnbindPacketConn,
		// which takes the source of every packet from here
		remoteAddr: destination,
		changed:    make(chan struct{}),
	}
	c.current = &uotStream{conn: conn, opened: c.now()}
	return c, nil
}

func (c *reopeningUoTConn) signalLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *reopeningUoTConn) failLocked(err error) {
	if c.err == nil {
		c.err = err
	}
	if c.current != nil {
		c.current.conn.Close()
		c.current = nil
	}
	c.signalLocked()
}

// reopenable: the stream carried a packet, or lived long enough for its end to be the node's idle timeout.
func (c *reopeningUoTConn) reopenable(s *uotStream) bool {
	return s.delivered.Load() || c.now().Sub(s.opened) >= c.minAge
}

// readStream waits for a stream to read from: the current one, or the next write's.
func (c *reopeningUoTConn) readStream() (*uotStream, error) {
	for {
		c.access.Lock()
		switch {
		case c.closed:
			c.access.Unlock()
			return nil, net.ErrClosed
		case c.err != nil:
			err := c.err
			c.access.Unlock()
			return nil, err
		case c.current != nil:
			s := c.current
			c.access.Unlock()
			return s, nil
		}
		changed := c.changed
		c.access.Unlock()
		<-changed
	}
}

// readFailed tells whether the read goes on (from the next stream) after s failed with err.
func (c *reopeningUoTConn) readFailed(s *uotStream, err error) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed || c.err != nil || c.current != s {
		// readStream tells the end, or a write has replaced the stream already
		return true
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || !c.reopenable(s) {
		c.failLocked(err)
		return false
	}
	c.logger.DebugContext(c.ctx, "UoT stream to ", c.destination, " ended (", err, "), the next write opens another")
	s.conn.Close()
	c.current = nil
	c.signalLocked()
	return true
}

// writeStream is the stream to write to: the current one, or a new one where the last ended.
func (c *reopeningUoTConn) writeStream() (*uotStream, error) {
	if s, err, ok := c.currentForWrite(); ok {
		return s, err
	}
	c.dialAccess.Lock()
	defer c.dialAccess.Unlock()
	if s, err, ok := c.currentForWrite(); ok {
		return s, err
	}
	conn, err := c.dial()
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		if conn != nil {
			conn.Close()
		}
		return nil, net.ErrClosed
	}
	if err != nil {
		err = E.Cause(err, "reopen UoT stream")
		c.failLocked(err)
		return nil, err
	}
	if c.readWaitOptions != nil {
		conn.InitializeReadWaiter(*c.readWaitOptions)
	}
	s := &uotStream{conn: conn, opened: c.now()}
	c.current = s
	c.signalLocked()
	c.logger.DebugContext(c.ctx, "UoT stream to ", c.destination, " reopened")
	return s, nil
}

func (c *reopeningUoTConn) currentForWrite() (*uotStream, error, bool) {
	c.access.Lock()
	defer c.access.Unlock()
	switch {
	case c.closed:
		return nil, net.ErrClosed, true
	case c.err != nil:
		return nil, c.err, true
	case c.current != nil:
		return c.current, nil, true
	}
	return nil, nil, false
}

// writeFailed tells whether the write is tried once more (on a new stream) after s failed with err.
func (c *reopeningUoTConn) writeFailed(s *uotStream, err error) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed || c.err != nil {
		return false
	}
	if c.current != s {
		return true
	}
	if !c.reopenable(s) {
		c.failLocked(err)
		return false
	}
	s.conn.Close()
	c.current = nil
	c.signalLocked()
	return true
}

func (c *reopeningUoTConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	start, length := buffer.Start(), buffer.Len()
	for {
		s, err := c.readStream()
		if err != nil {
			return M.Socksaddr{}, err
		}
		destination, err := s.conn.ReadPacket(buffer)
		if err == nil {
			s.delivered.Store(true)
			return destination, nil
		}
		if !c.readFailed(s, err) {
			return M.Socksaddr{}, err
		}
		buffer.Resize(start, length)
	}
}

func (c *reopeningUoTConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.access.Lock()
	defer c.access.Unlock()
	c.readWaitOptions = &options
	if c.current != nil {
		c.current.conn.InitializeReadWaiter(options)
	}
	return false
}

func (c *reopeningUoTConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	for {
		s, err := c.readStream()
		if err != nil {
			return nil, M.Socksaddr{}, err
		}
		buffer, destination, err := s.conn.WaitReadPacket()
		if err == nil {
			s.delivered.Store(true)
			return buffer, destination, nil
		}
		if !c.readFailed(s, err) {
			return nil, M.Socksaddr{}, err
		}
	}
}

func (c *reopeningUoTConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		s, err := c.readStream()
		if err != nil {
			return 0, nil, err
		}
		n, addr, err := s.conn.ReadFrom(p)
		if err == nil {
			s.delivered.Store(true)
			return n, addr, nil
		}
		if !c.readFailed(s, err) {
			return 0, nil, err
		}
	}
}

func (c *reopeningUoTConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

// checkDestination refuses an address the stream cannot carry before it is written: such a write fails on any
// stream, and its error must not pass for the end of a stream (writeFailed).
func (c *reopeningUoTConn) checkDestination(destination M.Socksaddr) error {
	if c.isConnect {
		return nil
	}
	if !destination.IsValid() || len(destination.Fqdn) > 255 {
		return E.New("UoT: no address to write the packet to: ", destination)
	}
	return nil
}

func (c *reopeningUoTConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if err := c.checkDestination(destination); err != nil {
		buffer.Release()
		return err
	}
	// held across a failed write: uot.Conn releases the buffer either way, and a second try needs it
	buffer.IncRef()
	defer func() {
		buffer.DecRef()
		buffer.Release()
	}()
	for attempt := 0; ; attempt++ {
		s, err := c.writeStream()
		if err != nil {
			return err
		}
		err = s.conn.WritePacket(buffer, destination)
		if err == nil {
			return nil
		}
		if !c.writeFailed(s, err) || attempt > 0 {
			return err
		}
	}
}

func (c *reopeningUoTConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := c.checkDestination(M.SocksaddrFromNet(addr)); err != nil {
		return 0, err
	}
	for attempt := 0; ; attempt++ {
		s, err := c.writeStream()
		if err != nil {
			return 0, err
		}
		n, err := s.conn.WriteTo(p, addr)
		if err == nil {
			return n, nil
		}
		if !c.writeFailed(s, err) || attempt > 0 {
			return 0, err
		}
	}
}

func (c *reopeningUoTConn) Write(p []byte) (int, error) {
	return c.WriteTo(p, c.destination)
}

func (c *reopeningUoTConn) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	var err error
	if c.current != nil {
		err = c.current.conn.Close()
		c.current = nil
	}
	c.signalLocked()
	return err
}

func (c *reopeningUoTConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *reopeningUoTConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// The deadlines are the current stream's, as uot.Conn has them; a read past its deadline ends the socket, as it ended
// the one stream before (cronet cancels a stream at a read deadline). The router keeps its own read deadline over the
// socket (NeedAdditionalReadDeadline).

func (c *reopeningUoTConn) SetDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.current == nil {
		return nil
	}
	return c.current.conn.SetDeadline(t)
}

func (c *reopeningUoTConn) SetReadDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.current == nil {
		return nil
	}
	return c.current.conn.SetReadDeadline(t)
}

func (c *reopeningUoTConn) SetWriteDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.current == nil {
		return nil
	}
	return c.current.conn.SetWriteDeadline(t)
}

func (c *reopeningUoTConn) NeedAdditionalReadDeadline() bool {
	return true
}
