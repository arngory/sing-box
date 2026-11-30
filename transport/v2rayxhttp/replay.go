package v2rayxhttp

import (
	"io"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// neko: a stream-one stream refused before its UUID is asked again (xhttp-a-v1 §9, §16 p. 3, §17 p. 3).
//
// A node of form A answers 429 to a stream-one stream past its limits of streams before their UUID (128 a
// connection, a bucket a source address), and Go's server follows the response with RST_STREAM NO_ERROR: the
// answer is given, send no more of the body. The node asks for the stream again after a pause, on the same
// connection — not an error to the application, not a new connection. A stream is raised (DialContext returns) on
// the body's first Read, before the response, so by the time a 429 arrives the application has written its first
// bytes (the VLESS header, the hello of VLESS Encryption) into a body nobody will read again. uploadReplay keeps
// those bytes until the response is 200 and gives every new attempt a body that starts from the first byte.
//
// The same body serves http2's own retry (Request.GetBody): a stream the server's GOAWAY did not take (stream id
// above its last) fails with errClientConnGotGoAway, which x/net and net/http retry on another connection only with
// a GetBody — the race of xhttp-a-v1 §9 between a node's idle timeout and a stream just opened.
var (
	// streamOneRetryInitial and streamOneRetryCap bound the pause before each new attempt after a 429: doubled
	// each time, from the node's minimum (100 ms) up to the cap.
	streamOneRetryInitial = 100 * time.Millisecond
	streamOneRetryCap     = 2 * time.Second
	// streamOneRetryBudget is how long a raise may keep getting 429 before the application gets the error: no
	// attempt starts after it.
	streamOneRetryBudget = 10 * time.Second
	// streamOneReplayLimit is how much of the body is kept until the response: what an application writes in
	// the first round trip (a VLESS header, a hello of VLESS Encryption, a TLS ClientHello) is far less. A body
	// that outgrew it cannot be sent again, and a 429 after that fails the stream as any other status.
	streamOneReplayLimit = 64 << 10
)

var (
	errReplayStale     = E.New("v2ray-xhttp: request body replaced by a new attempt")
	errReplayExhausted = E.New("v2ray-xhttp: request body cannot be sent again")
)

// uploadReplay stands between the upload pipe of a stream-one conn and the request body of each attempt. One pump
// goroutine reads the pipe into buf; the bodies only wait on cond, so the HTTP layer's Close of a body wakes its
// writer at once. That matters twice: http2 waits for the body writer of a stream before it forgets the stream
// (after a 429 the refused stream would otherwise stay in the connection, taking a slot of
// SETTINGS_MAX_CONCURRENT_STREAMS and keeping the connection from going idle), and before RoundTrip returns a
// GOAWAY's error for GetBody to retry (it would otherwise wait for the application's next write, which a VLESS
// client before its ServerHello never makes). The pump reads the pipe only when the current attempt has read all
// of buf: the application's Write returns once a body took it, one chunk ahead at most, as through the pipe alone.
// Until commit (the 200) buf keeps the body from its first byte; after, only what the current attempt has not
// read yet.
type uploadReplay struct {
	source *io.PipeReader
	limit  int

	access sync.Cond
	buf    []byte // bytes base … base+len(buf) of the body
	base   int64
	// rewindable: buf starts at the body's first byte; lost once the body outgrows limit. committed: the
	// response was 200, nothing is sent again.
	rewindable bool
	committed  bool
	err        error // the pipe's error, after buf
	stopped    bool  // the conn is done: the pump returns, the bodies fail
	// want is how much the current attempt waits for, 0 when it does not: the pump reads the pipe for a waiting
	// body only, and no more than it asked, so the application's Write returns once a body took it, as through
	// the pipe alone (a write deadline still fires on a body nobody reads, SPEC 050).
	want    int
	current *replayBody

	adoptOnce sync.Once
	adopted   chan struct{} // closed on the first Read of any attempt (lx: SPEC 077)
}

// replayPumpChunk is the most the pump takes from the pipe at once.
const replayPumpChunk = 32 << 10

func newUploadReplay(source *io.PipeReader, limit int) *uploadReplay {
	r := &uploadReplay{
		source:     source,
		limit:      limit,
		rewindable: true,
		adopted:    make(chan struct{}),
	}
	r.access.L = new(sync.Mutex)
	r.current = &replayBody{replay: r}
	go r.pump()
	return r
}

func (r *uploadReplay) lock()   { r.access.L.Lock() }
func (r *uploadReplay) unlock() { r.access.L.Unlock() }

// pump moves the pipe into buf when the current attempt has read all of buf and waits for more. It returns with
// the pipe's error (the conn's Close, a write deadline, fail) or once the conn stopped the replay.
func (r *uploadReplay) pump() {
	chunk := make([]byte, replayPumpChunk)
	for {
		r.lock()
		for !r.stopped && (r.want == 0 || r.unreadLocked() > 0) {
			r.access.Wait()
		}
		stopped, want := r.stopped, min(r.want, len(chunk))
		r.want = 0
		r.unlock()
		if stopped {
			return
		}
		n, err := r.source.Read(chunk[:want])
		r.lock()
		if n > 0 {
			r.appendLocked(chunk[:n])
		}
		if err != nil {
			r.err = err
		}
		r.access.Broadcast()
		r.unlock()
		if err != nil {
			return
		}
	}
}

// unreadLocked is what the current attempt has yet to read of buf.
func (r *uploadReplay) unreadLocked() int64 {
	return r.base + int64(len(r.buf)) - r.current.offset
}

// stop ends the pump and fails the bodies; the conn calls it as it goes (Close, fail, a failed dial).
func (r *uploadReplay) stop() {
	r.lock()
	defer r.unlock()
	r.stopped = true
	r.access.Broadcast()
}

// first is the body of the first attempt.
func (r *uploadReplay) first() *replayBody {
	r.lock()
	defer r.unlock()
	return r.current
}

// next is the body of a new attempt, from the first byte; ok is false once the body cannot be sent again
// (committed, or past limit). The bodies of earlier attempts stop reading.
func (r *uploadReplay) next() (*replayBody, bool) {
	r.lock()
	defer r.unlock()
	if r.committed || !r.rewindable || r.stopped {
		return nil, false
	}
	r.current = &replayBody{replay: r}
	r.want = 0
	r.access.Broadcast()
	return r.current, true
}

// getBody is Request.GetBody.
func (r *uploadReplay) getBody() (io.ReadCloser, error) {
	body, ok := r.next()
	if !ok {
		return nil, errReplayExhausted
	}
	return body, nil
}

// commit marks the current attempt as the one: nothing is kept for another.
func (r *uploadReplay) commit() {
	r.lock()
	defer r.unlock()
	r.committed = true
	r.dropLocked()
}

func (r *uploadReplay) retainingLocked() bool {
	return r.rewindable && !r.committed
}

// dropLocked forgets what no attempt can read any more: while retaining, nothing; else what the current attempt
// has read.
func (r *uploadReplay) dropLocked() {
	if r.retainingLocked() {
		return
	}
	if n := r.current.offset - r.base; n > 0 {
		r.buf = r.buf[n:]
		r.base = r.current.offset
		if len(r.buf) == 0 {
			r.buf = r.buf[:0:0] // let a grown buffer go
		}
	}
}

func (r *uploadReplay) appendLocked(data []byte) {
	r.buf = append(r.buf, data...)
	if r.retainingLocked() && len(r.buf) > r.limit {
		r.rewindable = false
	}
	r.dropLocked()
}

// replayBody is the request body of one attempt.
type replayBody struct {
	replay *uploadReplay
	offset int64 // of the next byte this attempt reads
	closed bool  // under replay's lock
}

func (b *replayBody) Read(p []byte) (int, error) {
	r := b.replay
	r.adoptOnce.Do(func() { close(r.adopted) })
	if len(p) == 0 {
		return 0, nil
	}
	r.lock()
	defer r.unlock()
	for {
		if b != r.current || b.closed {
			return 0, errReplayStale
		}
		if end := r.base + int64(len(r.buf)); b.offset < end {
			n := copy(p, r.buf[b.offset-r.base:])
			b.offset += int64(n)
			r.dropLocked()
			r.access.Broadcast() // the pump may read on
			return n, nil
		}
		if r.err != nil {
			return 0, r.err
		}
		if r.stopped {
			return 0, io.ErrClosedPipe
		}
		r.want = len(p)
		r.access.Broadcast()
		r.access.Wait()
	}
}

// Close is called by the HTTP layer when it is done with the attempt's body, also while its body writer waits in
// Read: the writer returns at once.
func (b *replayBody) Close() error {
	r := b.replay
	r.lock()
	defer r.unlock()
	b.closed = true
	r.access.Broadcast()
	return nil
}
