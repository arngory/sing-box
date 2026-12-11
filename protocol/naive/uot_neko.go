package naive

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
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
// Writes went the same way: cronet takes the next write of a stream only after the last one completed, a trip to the
// network thread and back (some 400 µs on a real path), so a socket sent at most 2–3 thousand packets a second up,
// whatever their size, and the packets behind waited in the app's queue until it overflowed. The stream is written
// through a queue instead (bufferedStreamConn): a packet waits there while a write is in flight, and the next write
// takes all that waits, up to uotWriteSize. UoT is a stream, so packets joined into one write reach the node as they
// were written. The queue holds no more than uotWriteQueueSize bytes and uotWriteQueueDelay: a packet beyond either
// is dropped, as a full socket drops one, not held for seconds. The delay counts from the end of the stream's first
// write at the earliest: that write waits for the stream to open (a cold session's TCP and TLS, a free stream of the
// connection), and what the app sends meanwhile (QUIC's next packets after its Initial, a game's first ones) is not
// late, only early. A Write returns once its packet is queued, so a write
// of the stream that failed is told by the next Write, which reopens the stream as before (reopeningUoTConn).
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
	// uotWriteSize: what one write of the stream takes from the queue at most (naive's chunk: a write past it is two)
	uotWriteSize = 65535
	// uotWriteQueueSize: the bytes waiting for a write of the stream; a packet beyond them is dropped
	uotWriteQueueSize = 256 << 10
	// uotWriteQueueDelay: how long a packet waits for a write of the stream, counted from the end of its first write at
	// the earliest; one that waited longer is dropped, and a Close waits as long for what the queue holds to go
	uotWriteQueueDelay = 100 * time.Millisecond
)

// bufferedStreamConn reads its stream through a buffer and writes it through a queue. Neither its reader nor its writer
// is ever replaced by the stream under it (ReaderReplaceable, WriterReplaceable): what the buffer holds would be lost,
// and writes would pass the queue.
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

	// The write queue. Each Write (WriteVectorised) is a whole write of uot.Conn: a packet, the first one with UoT's
	// request; one goroutine writes the stream while the queue holds something, and ends once it is empty.
	writeAccess sync.Mutex
	queue       []queuedWrite
	// queued: the bytes in queue
	queued int
	// writing: the goroutine that writes runs; writerDone is closed when it ends
	writing    bool
	writerDone chan struct{}
	// writeErr: the stream failed a write; every later write tells it
	writeErr    error
	writeClosed bool
	// opened: when the stream's first write ended (the stream was open); zero before, and nothing is dropped for its
	// age until then. The first write, with UoT's request, goes to an empty queue and is taken at once: no limit drops it
	opened time.Time
	// dropped: packets the queue dropped
	dropped    int
	queueSize  int
	queueDelay time.Duration
	now        func() time.Time
}

// queuedWrite is one write of uot.Conn waiting for the stream.
type queuedWrite struct {
	buffer *buf.Buffer
	queued time.Time
}

var _ N.VectorisedWriter = (*bufferedStreamConn)(nil)

var _ N.FrontHeadroom = (*reopeningUoTConn)(nil)

func newBufferedStreamConn(conn net.Conn) *bufferedStreamConn {
	return &bufferedStreamConn{
		Conn:       conn,
		size:       uotIdleBufferSize,
		queueSize:  uotWriteQueueSize,
		queueDelay: uotWriteQueueDelay,
		now:        time.Now,
	}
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

// Write queues p for the stream: it returns once p is in the queue (or dropped from a full one), with the error of a
// write of the stream that failed before.
func (c *bufferedStreamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	buffer := buf.NewSize(len(p))
	common.Must1(buffer.Write(p))
	if err := c.enqueue(buffer); err != nil {
		return 0, err
	}
	return len(p), nil
}

// WriteVectorised queues the buffers as one write, as Write does, and releases them.
func (c *bufferedStreamConn) WriteVectorised(buffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(buffers)
	length := buf.LenMulti(buffers)
	if length == 0 {
		return nil
	}
	buffer := buf.NewSize(length)
	buf.CopyMulti(buffer.Extend(length), buffers)
	return c.enqueue(buffer)
}

func (c *bufferedStreamConn) enqueue(buffer *buf.Buffer) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	switch {
	case c.writeErr != nil:
		buffer.Release()
		return c.writeErr
	case c.writeClosed:
		buffer.Release()
		return net.ErrClosed
	case c.queued > 0 && c.queued+buffer.Len() > c.queueSize:
		buffer.Release()
		c.dropped++
		return nil
	}
	c.queue = append(c.queue, queuedWrite{buffer: buffer, queued: c.now()})
	c.queued += buffer.Len()
	if !c.writing {
		c.writing = true
		c.writerDone = make(chan struct{})
		go c.writeQueue(c.writerDone)
	}
	return nil
}

// writeQueue writes the stream until the queue is empty or a write failed.
func (c *bufferedStreamConn) writeQueue(done chan struct{}) {
	defer close(done)
	wrote := false
	for {
		batch, length := c.nextWrite(wrote)
		if batch == nil {
			return
		}
		var err error
		if len(batch) == 1 {
			_, err = c.Conn.Write(batch[0].Bytes())
		} else {
			buffer := buf.NewSize(length)
			for _, part := range batch {
				common.Must1(buffer.Write(part.Bytes()))
			}
			_, err = c.Conn.Write(buffer.Bytes())
			buffer.Release()
		}
		buf.ReleaseMulti(batch)
		if err != nil {
			c.writeAccess.Lock()
			c.writeErr = err
			c.releaseQueueLocked()
			c.writing = false
			c.writeAccess.Unlock()
			return
		}
		wrote = true
	}
}

// nextWrite takes what the next write of the stream carries: the packets at the head of the queue, up to uotWriteSize
// (one at least), after it dropped those that waited longer than queueDelay since they were queued or since the
// stream opened, whichever came later. wrote: the last write of the stream went through. Nil: the goroutine ends.
func (c *bufferedStreamConn) nextWrite(wrote bool) ([]*buf.Buffer, int) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.writeErr == nil {
		now := c.now()
		if wrote && c.opened.IsZero() {
			c.opened = now
		}
		stale := now.Add(-c.queueDelay)
		skip := 0
		for !c.opened.IsZero() && c.opened.Before(stale) && skip < len(c.queue) && c.queue[skip].queued.Before(stale) {
			c.queued -= c.queue[skip].buffer.Len()
			c.queue[skip].buffer.Release()
			c.dropped++
			skip++
		}
		take, length := 0, 0
		for skip+take < len(c.queue) {
			next := c.queue[skip+take].buffer.Len()
			if take > 0 && length+next > uotWriteSize {
				break
			}
			take++
			length += next
		}
		if take > 0 {
			batch := make([]*buf.Buffer, take)
			for i := range batch {
				batch[i] = c.queue[skip+i].buffer
			}
			c.queued -= length
			c.shiftQueueLocked(skip + take)
			return batch, length
		}
		c.shiftQueueLocked(skip)
	}
	c.writing = false
	return nil, 0
}

func (c *bufferedStreamConn) shiftQueueLocked(n int) {
	left := copy(c.queue, c.queue[n:])
	clear(c.queue[left:])
	c.queue = c.queue[:left]
}

func (c *bufferedStreamConn) releaseQueueLocked() {
	for _, write := range c.queue {
		write.buffer.Release()
	}
	clear(c.queue)
	c.queue = c.queue[:0]
	c.queued = 0
}

// Close lets what the queue holds go to the stream for queueDelay at most, then closes the stream: a write in flight
// ends with it, and what is left in the queue is dropped.
func (c *bufferedStreamConn) Close() error {
	c.writeAccess.Lock()
	c.writeClosed = true
	var done chan struct{}
	if c.writing {
		done = c.writerDone
	}
	c.writeAccess.Unlock()
	if done != nil {
		timer := time.NewTimer(c.queueDelay)
		select {
		case <-done:
		case <-timer.C:
		}
		timer.Stop()
	}
	err := c.Conn.Close()
	c.writeAccess.Lock()
	c.releaseQueueLocked()
	c.writeAccess.Unlock()
	return err
}

func (c *bufferedStreamConn) Upstream() any {
	return c.Conn
}

func (c *bufferedStreamConn) ReaderReplaceable() bool {
	return false
}

func (c *bufferedStreamConn) WriterReplaceable() bool {
	return false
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

// uotHeadroom is the most uot.Conn writes in front of a packet (its FrontHeadroom): the length, and the address where
// the socket is not connected.
const uotHeadroom = 2 + M.MaxSocksaddrLength

// FrontHeadroom: since sing's uot.Conn of 2026-12-06 (sing-box v1.14.9) a packet's header is written into the
// buffer in front of it, so the core's copy leaves room there for it, as it does for uot.Conn itself.
func (c *reopeningUoTConn) FrontHeadroom() int {
	return uotHeadroom
}

func (c *reopeningUoTConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if err := c.checkDestination(destination); err != nil {
		buffer.Release()
		return err
	}
	// a buffer of a writer that did not ask (FrontHeadroom) is copied behind room for the header: uot.Conn would
	// panic writing it there
	if buffer.Start() < uotHeadroom {
		roomy := buf.NewSize(uotHeadroom + buffer.Len())
		roomy.Resize(uotHeadroom, 0)
		common.Must1(roomy.Write(buffer.Bytes()))
		buffer.Release()
		buffer = roomy
	}
	// held across a failed write: uot.Conn releases the buffer either way, and a second try needs it as it came,
	// without the header the first try put in front of it
	start, length := buffer.Start(), buffer.Len()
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
		buffer.Resize(start, length)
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
