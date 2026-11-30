package naive

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

// slowStream stands for cronet's stream: every Read is a trip to another thread and back (delay), whatever it brings.
type slowStream struct {
	net.Conn
	reader io.Reader
	delay  time.Duration
	reads  atomic.Int64
}

func (s *slowStream) Read(p []byte) (int, error) {
	s.reads.Add(1)
	time.Sleep(s.delay)
	return s.reader.Read(p)
}

func (s *slowStream) Close() error { return nil }

// encodeUoTPackets is what the node writes to a UoT stream of ListenPacket (not connected): address, port, length,
// data per packet.
func encodeUoTPackets(t *testing.T, count, size int) []byte {
	t.Helper()
	source := M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), 51820)
	var stream bytes.Buffer
	payload := bytes.Repeat([]byte{0x5a}, size)
	for range count {
		header := buf.New()
		if err := uot.AddrParser.WriteAddrPort(header, source); err != nil {
			t.Fatal(err)
		}
		binary.Write(header, binary.BigEndian, uint16(size))
		stream.Write(header.Bytes())
		header.Release()
		stream.Write(payload)
	}
	return stream.Bytes()
}

// readUoTPackets reads count packets of a UoT stream as the outbound does, and says how many a second and how many
// reads of the stream each took.
func readUoTPackets(t *testing.T, stream *slowStream, conn net.Conn, count int) (perSecond, readsPerPacket float64) {
	t.Helper()
	uConn := uot.NewConn(conn, uot.Request{})
	start := time.Now()
	for i := range count {
		buffer := buf.New()
		if _, err := uConn.ReadPacket(buffer); err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		buffer.Release()
	}
	elapsed := time.Since(start)
	return float64(count) / elapsed.Seconds(), float64(stream.reads.Load()) / float64(count)
}

// TestNekoUoTReadBuffer: through the buffer a packet of the UoT stream no longer costs a read of the stream per field.
// Each read of the slow stream sleeps 100 µs at least (about 1 ms with the timer's slack), as a trip through
// Chromium's network thread takes its time; without the buffer that is five reads a packet (the address's family,
// the address, the port, the length, the data).
func TestNekoUoTReadBuffer(t *testing.T) {
	const (
		count = 500
		size  = 1200
		delay = 100 * time.Microsecond
	)
	encoded := encodeUoTPackets(t, count, size)

	direct := &slowStream{reader: bytes.NewReader(encoded), delay: delay}
	directRate, directReads := readUoTPackets(t, direct, direct, count)

	buffered := &slowStream{reader: bytes.NewReader(encoded), delay: delay}
	bufferedRate, bufferedReads := readUoTPackets(t, buffered, newBufferedStreamConn(buffered), count)

	t.Logf("without the buffer: %.0f packets/s, %.2f reads of the stream a packet", directRate, directReads)
	t.Logf("with the buffer:    %.0f packets/s, %.3f reads of the stream a packet", bufferedRate, bufferedReads)
	if directReads < 4 {
		t.Errorf("without the buffer %.2f reads a packet: the test no longer shows what the buffer saves", directReads)
	}
	if bufferedReads > 0.05 {
		t.Errorf("with the buffer %.3f reads a packet, want one read per %d KiB", bufferedReads, uotReadBufferSize>>10)
	}
	if bufferedRate < 5*directRate {
		t.Errorf("with the buffer %.0f packets/s, without %.0f: want five times as many at least", bufferedRate, directRate)
	}
}

// TestNekoUoTBufferedWritesPassThrough: writes go to the stream as they are, the buffer only reads.
func TestNekoUoTBufferedWritesPassThrough(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	conn := newBufferedStreamConn(client)
	go conn.Write([]byte("ping"))
	got := make([]byte, 4)
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(server, got); err != nil || string(got) != "ping" {
		t.Fatalf("server read %q, %v", got, err)
	}
	if conn.ReaderReplaceable() {
		t.Error("the buffered reader must not be replaced by the stream under it")
	}
}

// fakeUoTNode is a node's UoT end on loopback: it echoes each packet back on its stream, and ends streams when told.
type fakeUoTNode struct {
	t        *testing.T
	listener net.Listener
	access   sync.Mutex
	streams  []net.Conn
	accepted chan net.Conn
	// endAtOnce: a new stream is ended at once, with nothing echoed (a refusal)
	endAtOnce atomic.Bool
}

func newFakeUoTNode(t *testing.T) *fakeUoTNode {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	node := &fakeUoTNode{t: t, listener: listener, accepted: make(chan net.Conn, 16)}
	go node.serve()
	t.Cleanup(node.close)
	return node
}

func (n *fakeUoTNode) serve() {
	for {
		conn, err := n.listener.Accept()
		if err != nil {
			return
		}
		n.access.Lock()
		n.streams = append(n.streams, conn)
		n.access.Unlock()
		n.accepted <- conn
		if n.endAtOnce.Load() {
			conn.Close()
			continue
		}
		go func() {
			request, err := uot.ReadRequest(conn)
			if err != nil {
				conn.Close()
				return
			}
			serverConn := uot.NewConn(conn, *request)
			for {
				buffer := buf.New()
				destination, err := serverConn.ReadPacket(buffer)
				if err != nil {
					buffer.Release()
					return
				}
				if err = serverConn.WritePacket(buffer, destination); err != nil {
					return
				}
			}
		}()
	}
}

func (n *fakeUoTNode) close() {
	n.listener.Close()
	n.access.Lock()
	defer n.access.Unlock()
	for _, conn := range n.streams {
		conn.Close()
	}
}

// endStream ends the stream the node took last, as its idle timeout does.
func (n *fakeUoTNode) endLast() {
	n.access.Lock()
	defer n.access.Unlock()
	n.streams[len(n.streams)-1].Close()
}

// uotDialer opens streams to the node as the outbound does (buffered, uot.Client's early request); dials counts them.
type uotDialer struct {
	address string
	dials   atomic.Int64
	fail    atomic.Bool
	// isConnect: the streams of DialContext (no address per packet)
	isConnect bool
}

var errNodeGone = errors.New("the node is gone")

func (d *uotDialer) dial(destination M.Socksaddr) func() (*uot.Conn, error) {
	return func() (*uot.Conn, error) {
		d.dials.Add(1)
		if d.fail.Load() {
			return nil, errNodeGone
		}
		conn, err := net.Dial("tcp", d.address)
		if err != nil {
			return nil, err
		}
		client := &uot.Client{Version: uot.Version}
		return client.DialEarlyConn(newBufferedStreamConn(conn), d.isConnect, destination)
	}
}

var uotTestDestination = M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 51820)

func writeUoT(t *testing.T, conn *reopeningUoTConn, payload string) error {
	t.Helper()
	buffer := buf.New()
	buffer.WriteString(payload)
	return conn.WritePacket(buffer, uotTestDestination)
}

type uotRead struct {
	payload     string
	destination M.Socksaddr
	err         error
}

// readUoTAsync reads one packet off the socket in the background, as the router's copy does.
func readUoTAsync(conn *reopeningUoTConn) <-chan uotRead {
	result := make(chan uotRead, 1)
	go func() {
		buffer := buf.New()
		defer buffer.Release()
		destination, err := conn.ReadPacket(buffer)
		result <- uotRead{payload: string(buffer.Bytes()), destination: destination, err: err}
	}()
	return result
}

func awaitRead(t *testing.T, result <-chan uotRead) uotRead {
	t.Helper()
	select {
	case read := <-result:
		return read
	case <-time.After(5 * time.Second):
		t.Fatal("no read in 5 s")
		return uotRead{}
	}
}

func awaitStream(t *testing.T, node *fakeUoTNode) {
	t.Helper()
	select {
	case <-node.accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("the node took no stream in 5 s")
	}
}

// TestNekoUoTReopenAfterIdle: the node ends the stream (its idle timeout); the app's next write opens a new stream
// without an error, and the read that waited gets the answer from the new one.
func TestNekoUoTReopenAfterIdle(t *testing.T) {
	node := newFakeUoTNode(t)
	dialer := &uotDialer{address: node.listener.Addr().String()}
	conn, err := newReopeningUoTConn(context.Background(), logger.NOP(), false, uotTestDestination, dialer.dial(uotTestDestination))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err = writeUoT(t, conn, "handshake"); err != nil {
		t.Fatal(err)
	}
	awaitStream(t, node)
	if read := awaitRead(t, readUoTAsync(conn)); read.err != nil || read.payload != "handshake" {
		t.Fatalf("first read %q, %v", read.payload, read.err)
	}

	// the read waits across the end of the stream, as the router's copy does
	pending := readUoTAsync(conn)
	node.endLast()
	time.Sleep(100 * time.Millisecond)
	select {
	case read := <-pending:
		t.Fatalf("the end of an idle stream reached the app: %q, %v", read.payload, read.err)
	default:
	}

	if err = writeUoT(t, conn, "after idle"); err != nil {
		t.Fatalf("the write after the node's idle timeout: %v", err)
	}
	awaitStream(t, node)
	read := awaitRead(t, pending)
	if read.err != nil || read.payload != "after idle" || read.destination != uotTestDestination {
		t.Fatalf("read after reopening %q from %s, %v", read.payload, read.destination, read.err)
	}
	if dials := dialer.dials.Load(); dials != 2 {
		t.Errorf("%d streams opened, want 2", dials)
	}
}

// TestNekoUoTReopenSilentStream: a stream that brought nothing is reopened too once it lived as long as the node's
// idle timeout takes (a destination that does not answer).
func TestNekoUoTReopenSilentStream(t *testing.T) {
	node := newFakeUoTNode(t)
	dialer := &uotDialer{address: node.listener.Addr().String()}
	var clock atomic.Int64
	base := time.Now()
	conn, err := newReopeningUoTConn(context.Background(), logger.NOP(), false, uotTestDestination, dialer.dial(uotTestDestination))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.access.Lock()
	conn.now = func() time.Time { return base.Add(time.Duration(clock.Load())) }
	conn.current.opened = base
	conn.access.Unlock()
	awaitStream(t, node)

	pending := readUoTAsync(conn)
	clock.Store(int64(2 * time.Minute))
	node.endLast()
	time.Sleep(100 * time.Millisecond)
	if err = writeUoT(t, conn, "later"); err != nil {
		t.Fatalf("the write after a silent stream ended: %v", err)
	}
	if read := awaitRead(t, pending); read.err != nil || read.payload != "later" {
		t.Fatalf("read after reopening %q, %v", read.payload, read.err)
	}
	if dials := dialer.dials.Load(); dials != 2 {
		t.Errorf("%d streams opened, want 2", dials)
	}
}

// TestNekoUoTNodeGone: after the node ended the stream, the new stream does not open: the write that tried tells
// the app, the read that waited too, and nothing is dialed again.
func TestNekoUoTNodeGone(t *testing.T) {
	node := newFakeUoTNode(t)
	dialer := &uotDialer{address: node.listener.Addr().String()}
	conn, err := newReopeningUoTConn(context.Background(), logger.NOP(), false, uotTestDestination, dialer.dial(uotTestDestination))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = writeUoT(t, conn, "handshake"); err != nil {
		t.Fatal(err)
	}
	awaitStream(t, node)
	if read := awaitRead(t, readUoTAsync(conn)); read.err != nil {
		t.Fatal(read.err)
	}
	pending := readUoTAsync(conn)
	dialer.fail.Store(true)
	node.endLast()
	time.Sleep(100 * time.Millisecond)

	if err = writeUoT(t, conn, "again"); !errors.Is(err, errNodeGone) {
		t.Fatalf("the write with the node gone: %v, want its dial's error", err)
	}
	if read := awaitRead(t, pending); !errors.Is(read.err, errNodeGone) {
		t.Fatalf("the read with the node gone: %v, want the dial's error", read.err)
	}
	if err = writeUoT(t, conn, "and again"); !errors.Is(err, errNodeGone) {
		t.Fatalf("a later write: %v", err)
	}
	if dials := dialer.dials.Load(); dials != 2 {
		t.Errorf("%d dials, want 2: the first stream and one attempt", dials)
	}
}

// TestNekoUoTRefusedStream: a new stream that ends before it carried anything (a refusal, a node that drops it) is
// the socket's error, not a reason to open another.
func TestNekoUoTRefusedStream(t *testing.T) {
	node := newFakeUoTNode(t)
	node.endAtOnce.Store(true)
	dialer := &uotDialer{address: node.listener.Addr().String()}
	conn, err := newReopeningUoTConn(context.Background(), logger.NOP(), false, uotTestDestination, dialer.dial(uotTestDestination))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pending := readUoTAsync(conn)
	writeUoT(t, conn, "refused")
	awaitStream(t, node)
	if read := awaitRead(t, pending); read.err == nil {
		t.Fatalf("a refused stream read %q without an error", read.payload)
	}
	for range 3 {
		if err = writeUoT(t, conn, "more"); err == nil {
			t.Fatal("a write after the refusal went through")
		}
	}
	if dials := dialer.dials.Load(); dials != 1 {
		t.Errorf("%d dials after a refusal, want 1", dials)
	}
}

// TestNekoUoTCloseWakesRead: closing the socket ends a read that waits for the next stream.
func TestNekoUoTCloseWakesRead(t *testing.T) {
	node := newFakeUoTNode(t)
	dialer := &uotDialer{address: node.listener.Addr().String()}
	conn, err := newReopeningUoTConn(context.Background(), logger.NOP(), false, uotTestDestination, dialer.dial(uotTestDestination))
	if err != nil {
		t.Fatal(err)
	}
	writeUoT(t, conn, "handshake")
	awaitStream(t, node)
	if read := awaitRead(t, readUoTAsync(conn)); read.err != nil {
		t.Fatal(read.err)
	}
	pending := readUoTAsync(conn)
	node.endLast()
	time.Sleep(100 * time.Millisecond)
	conn.Close()
	if read := awaitRead(t, pending); !errors.Is(read.err, net.ErrClosed) {
		t.Fatalf("read after Close: %v", read.err)
	}
	if err = writeUoT(t, conn, "closed"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after Close: %v", err)
	}
}

// failingStream brings data along with its error, then the error alone.
type failingStream struct {
	net.Conn
	data []byte
	err  error
}

func (s *failingStream) Read(p []byte) (int, error) {
	n := copy(p, s.data)
	s.data = s.data[n:]
	return n, s.err
}

// TestNekoUoTBufferAfterError: what the stream brought with its error is read first, then the error, and the
// buffer goes back to the pool: a socket whose stream ended holds none.
func TestNekoUoTBufferAfterError(t *testing.T) {
	stream := &failingStream{data: []byte("last bytes"), err: io.EOF}
	conn := newBufferedStreamConn(stream)
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "last bytes" {
		t.Fatalf("read %q, %v", got, err)
	}
	if conn.buffer != nil {
		t.Error("the buffer is kept after the stream ended")
	}
	if _, err = conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after the end: %v", err)
	}
}

// TestNekoUoTBadDestinationKeepsStream: a packet to an address the stream cannot carry fails alone; the stream and
// the socket go on.
func TestNekoUoTBadDestinationKeepsStream(t *testing.T) {
	node := newFakeUoTNode(t)
	dialer := &uotDialer{address: node.listener.Addr().String()}
	conn, err := newReopeningUoTConn(context.Background(), logger.NOP(), false, uotTestDestination, dialer.dial(uotTestDestination))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	awaitStream(t, node)
	for _, destination := range []M.Socksaddr{{}, {Fqdn: string(bytes.Repeat([]byte("a"), 256)), Port: 53}} {
		buffer := buf.New()
		buffer.WriteString("lost")
		if err = conn.WritePacket(buffer, destination); err == nil {
			t.Fatalf("a packet to %q went out", destination)
		}
	}
	if err = writeUoT(t, conn, "still here"); err != nil {
		t.Fatal(err)
	}
	if read := awaitRead(t, readUoTAsync(conn)); read.err != nil || read.payload != "still here" {
		t.Fatalf("read %q, %v", read.payload, read.err)
	}
	if dials := dialer.dials.Load(); dials != 1 {
		t.Errorf("%d streams opened, want 1", dials)
	}
}

// chunkStream hands out what it is sent, one chunk a Read, and notes how much each Read could take.
type chunkStream struct {
	net.Conn
	chunks chan []byte
	sizes  []int
	rest   []byte
}

func (s *chunkStream) Read(p []byte) (int, error) {
	s.sizes = append(s.sizes, len(p))
	if len(s.rest) == 0 {
		chunk, ok := <-s.chunks
		if !ok {
			return 0, io.EOF
		}
		s.rest = chunk
	}
	n := copy(p, s.rest)
	s.rest = s.rest[n:]
	return n, nil
}

// TestNekoUoTBufferFollowsStream: a quiet stream is read with the small buffer, a busy one (a read filled the buffer)
// with the large one, and after the busy stretch a small read brings the small buffer back for the wait.
func TestNekoUoTBufferFollowsStream(t *testing.T) {
	stream := &chunkStream{chunks: make(chan []byte, 16)}
	conn := newBufferedStreamConn(stream)
	for _, size := range []int{100, uotReadBufferSize * 2, 200} {
		stream.chunks <- make([]byte, size)
	}
	close(stream.chunks)
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatal(err)
	}
	// 100 B into 4 KiB; 128 KiB: 4 KiB filled whole, 64 KiB filled whole, the 60 KiB left; 200 B, still into 64 KiB
	// after a busy read; the wait for more (EOF here) in 4 KiB again
	want := []int{
		uotIdleBufferSize, uotIdleBufferSize, uotReadBufferSize, uotReadBufferSize, uotReadBufferSize,
		uotIdleBufferSize,
	}
	if !slices.Equal(stream.sizes, want) {
		t.Fatalf("reads of the stream took %v, want %v", stream.sizes, want)
	}
	if conn.buffer != nil {
		t.Error("the buffer is kept after the stream ended")
	}
}

// TestNekoUoTConnectedSource: a socket of DialContext gives its destination as its remote address (cronet's stream
// has none), so sing's UnbindPacketConn, which the router reads it through under udp_connect, gives each packet a
// source, a name included.
func TestNekoUoTConnectedSource(t *testing.T) {
	node := newFakeUoTNode(t)
	destination := M.ParseSocksaddrHostPort("echo.example", 53)
	dialer := &uotDialer{address: node.listener.Addr().String(), isConnect: true}
	conn, err := newReopeningUoTConn(context.Background(), logger.NOP(), true, destination, dialer.dial(destination))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.RemoteAddr() != destination {
		t.Fatalf("remote address %v, want %s", conn.RemoteAddr(), destination)
	}
	unbound := bufio.NewUnbindPacketConn(conn)
	if _, err = conn.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	result := make(chan uotRead, 1)
	go func() {
		buffer := buf.New()
		defer buffer.Release()
		source, err := unbound.ReadPacket(buffer)
		result <- uotRead{payload: string(buffer.Bytes()), destination: source, err: err}
	}()
	read := awaitRead(t, result)
	if read.err != nil || read.payload != "query" || read.destination != destination {
		t.Fatalf("read %q from %s, %v", read.payload, read.destination, read.err)
	}
}
