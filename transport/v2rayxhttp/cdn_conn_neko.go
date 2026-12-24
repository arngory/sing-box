package v2rayxhttp

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	cdnPostTries = 3
	// the pieces of one session on their way at once
	cdnSessionPosts = 4
	// written and not answered for yet: what the node holds of a session (§6)
	cdnAhead = 2 << 20
	// a piece, at most; from cdnFull on it does not wait for the interval between two
	cdnPiece = 512 << 10
	cdnFull  = 128 << 10
	// §4.1: the length that ends a stream
	cdnEnd = 0xffff
)

// cdnConn is one session: the download in frames (GET <path>/<session>/f1), the upload in numbered pieces.
type cdnConn struct {
	pool   *cdnPool
	link   *cdnLink
	id     string
	ctx    context.Context
	cancel context.CancelFunc

	// the download. body and openErr are set before ready closes
	ready   chan struct{}
	openErr error
	body    io.ReadCloser
	frames  *bufio.Reader
	left    int
	ended   error
	// since when a Read waits for the CDN, or when something last came to it (Unix ns); 0 while none waits: an app that
	// does not read is no silence
	waits   atomic.Int64
	silence *time.Timer
	silent  atomic.Bool
	local   atomic.Bool // the end is ours
	read    *readDeadline

	// the upload
	access  sync.Mutex
	queue   []byte
	flying  int // bytes of the pieces without an answer
	posts   int
	number  uint64
	last    time.Time // when a piece last left
	answer  time.Time // when one was last answered
	later   *time.Timer
	upErr   error
	closed  bool
	changed chan struct{}
	until   time.Time // the write deadline

	once sync.Once
}

func (p *cdnPool) dial(ctx context.Context) (net.Conn, error) {
	link, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn := &cdnConn{pool: p, link: link, id: p.client.newSessionID(), ready: make(chan struct{}), changed: make(chan struct{})}
	conn.ctx, conn.cancel = context.WithCancel(p.client.transportContext())
	conn.read = newReadDeadline(func() {
		conn.local.Store(true)
		conn.cancel()
	})
	conn.access.Lock()
	conn.silence = time.AfterFunc(p.times.dead, conn.checkSilence)
	conn.access.Unlock()
	go conn.open()
	return conn, nil
}

func (c *cdnConn) open() {
	err := func() error {
		request, err := c.pool.client.newRequest(c.ctx, http.MethodGet, c.id, "", nil)
		if err != nil {
			return err
		}
		request.URL.Path = appendPathSegment(request.URL.Path, "f1")
		response, err := c.link.roundTrip(request)
		if err != nil {
			return E.Cause(hideTransportError(err), "open download")
		}
		if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
			response.Body.Close()
			return E.New("v2ray-xhttp: unexpected answer to the download: ", response.Status, " ", response.Header.Get("Content-Type"))
		}
		c.body = response.Body
		c.frames = bufio.NewReaderSize(response.Body, 32<<10)
		return nil
	}()
	c.openErr = err
	close(c.ready)
	if err != nil {
		c.fail(err)
	}
}

// checkSilence ends a download that a Read has waited on for c.pool.times.dead, with nothing come.
func (c *cdnConn) checkSilence() {
	var quiet time.Duration
	if since := c.waits.Load(); since != 0 {
		quiet = time.Since(time.Unix(0, since))
	}
	if quiet < c.pool.times.dead {
		c.access.Lock()
		if !c.closed {
			c.silence.Reset(c.pool.times.dead - quiet)
		}
		c.access.Unlock()
		return
	}
	c.silent.Store(true)
	c.fail(E.New("v2ray-xhttp: nothing came through the CDN for ", c.pool.times.dead))
	c.link.check()
}

// fail ends both ways; what comes of it to Read is readErr's.
func (c *cdnConn) fail(err error) {
	c.failUpload(err)
	c.cancel()
}

func (c *cdnConn) failUpload(err error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.upErr == nil {
		c.upErr = err
	}
	c.queue = nil
	c.signalLocked()
}

func (c *cdnConn) signalLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *cdnConn) Read(p []byte) (int, error) {
	if c.local.Load() {
		return 0, c.readErr(net.ErrClosed)
	}
	c.waits.Store(time.Now().UnixNano())
	select {
	case <-c.ready:
	case <-c.read.dead:
		return 0, os.ErrDeadlineExceeded
	}
	defer c.waits.Store(0)
	if c.openErr != nil {
		return 0, c.readErr(c.openErr)
	}
	if c.ended != nil {
		return 0, c.ended
	}
	if len(p) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		var head [2]byte
		if _, err := io.ReadFull(c.frames, head[:]); err != nil {
			c.ended = c.readErr(err)
			return 0, c.ended
		}
		c.waits.Store(time.Now().UnixNano())
		c.left = int(binary.BigEndian.Uint16(head[:]))
		if c.left == cdnEnd {
			c.left = 0
			c.ended = io.EOF
			return 0, io.EOF
		}
	}
	n, err := c.frames.Read(p[:min(len(p), c.left)])
	if n > 0 {
		c.left -= n
	}
	if err != nil {
		c.ended = c.readErr(err)
	}
	if n > 0 {
		return n, nil
	}
	return 0, c.ended
}

// readErr: a body that ends without the stream's own end was cut, by the CDN perhaps, whatever way it ended.
func (c *cdnConn) readErr(err error) error {
	switch {
	case c.read.isExpired():
		return os.ErrDeadlineExceeded
	case c.local.Load():
		return net.ErrClosed
	case c.silent.Load():
		return E.New("v2ray-xhttp: nothing came through the CDN for ", c.pool.times.dead)
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return E.New("v2ray-xhttp: the CDN cut the download")
	case errors.Is(err, context.Canceled):
		c.access.Lock()
		defer c.access.Unlock()
		if c.upErr != nil {
			return c.upErr
		}
	}
	return hideTransportError(err)
}

func (c *cdnConn) Write(b []byte) (int, error) {
	written := 0
	for {
		c.access.Lock()
		switch {
		case c.closed:
			c.access.Unlock()
			return written, net.ErrClosed
		case c.upErr != nil:
			err := c.upErr
			c.access.Unlock()
			return written, err
		}
		if n := min(cdnAhead-len(c.queue)-c.flying, len(b)-written); n > 0 {
			c.queue = append(c.queue, b[written:written+n]...)
			written += n
			c.sendLocked()
		}
		changed, until := c.changed, c.until
		c.access.Unlock()
		if written == len(b) {
			return written, nil
		}
		if until.IsZero() {
			<-changed
			continue
		}
		timer := time.NewTimer(time.Until(until))
		select {
		case <-changed:
			timer.Stop()
		case <-timer.C:
			return written, os.ErrDeadlineExceeded
		}
	}
}

// sendLocked sends what is queued: at once where the last piece left an interval ago or a full one waits, else when the
// interval is over. So small writes become few requests.
func (c *cdnConn) sendLocked() {
	for len(c.queue) > 0 && c.posts < cdnSessionPosts && c.upErr == nil {
		if len(c.queue) < cdnFull {
			interval := time.Duration(c.pool.client.meta.scMinPostsIntervalMs.rand()) * time.Millisecond
			if wait := interval - time.Since(c.last); wait > 0 {
				if c.later == nil {
					c.later = time.AfterFunc(wait, func() {
						c.access.Lock()
						defer c.access.Unlock()
						c.later = nil
						c.sendLocked()
					})
				}
				return
			}
		}
		n := min(len(c.queue), cdnPiece)
		piece := c.queue[:n:n]
		if c.queue = c.queue[n:]; len(c.queue) == 0 {
			c.queue = nil
		}
		number := c.number
		c.number++
		c.posts++
		c.flying += n
		c.last = time.Now()
		go c.post(number, piece)
	}
}

func (c *cdnConn) post(number uint64, piece []byte) {
	err := c.send(number, piece)
	if err != nil {
		c.fail(err)
	}
	c.access.Lock()
	defer c.access.Unlock()
	c.posts--
	c.flying -= len(piece)
	c.answer = time.Now()
	c.signalLocked()
	c.sendLocked()
}

// send delivers a piece. The node takes one with a number it has as it took the first (§4), so one that broke off, or
// whose answer did, is sent again.
func (c *cdnConn) send(number uint64, piece []byte) error {
	select {
	case c.pool.posts <- struct{}{}:
		defer func() { <-c.pool.posts }()
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
	for try := 1; ; try++ {
		again, err := c.sendOnce(number, piece)
		if err == nil || !again || try == cdnPostTries || c.link.gone() {
			return err
		}
		timer := time.NewTimer(c.pool.times.postAgain * time.Duration(try))
		select {
		case <-timer.C:
		case <-c.ctx.Done():
			timer.Stop()
			return err
		}
	}
}

func (c *cdnConn) sendOnce(number uint64, piece []byte) (again bool, err error) {
	ctx, cancel := context.WithTimeout(c.ctx, c.pool.times.postWait)
	defer cancel()
	request, err := c.pool.client.newRequest(ctx, http.MethodPost, c.id, strconv.FormatUint(number, 10), nil)
	if err != nil {
		return false, err
	}
	request.Body = readCloser{&byteReader{data: piece}}
	request.ContentLength = int64(len(piece))
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := c.link.roundTrip(request)
	if err != nil {
		return ctx.Err() == nil, E.Cause(hideTransportError(err), "upload")
	}
	drainAndClose(response.Body)
	switch code := response.StatusCode; {
	case code == http.StatusOK:
		return false, nil
	case code == http.StatusBadRequest, code == http.StatusBadGateway, code >= 520 && code <= 527:
		// cut on the way to the node, or the CDN did not get its answer
		again = true
	}
	return again, E.New("v2ray-xhttp: unexpected answer to the upload: ", response.Status)
}

// Close lets what was written go out first: a node that sees the download end drops the pieces it holds. So a Read that
// waits returns only then, after linger at the latest.
func (c *cdnConn) Close() error {
	c.once.Do(func() {
		c.local.Store(true)
		c.access.Lock()
		c.closed = true
		c.silence.Stop()
		c.signalLocked()
		c.access.Unlock()
		c.read.stop()
		go c.finish()
	})
	return nil
}

func (c *cdnConn) finish() {
	timer := time.NewTimer(c.pool.times.linger)
	defer timer.Stop()
	for waits := true; waits; {
		c.access.Lock()
		busy := c.upErr == nil && (len(c.queue) > 0 || c.posts > 0)
		wait := time.Duration(0)
		if !busy && c.upErr == nil && !c.answer.IsZero() {
			wait = c.pool.times.lastAnswer - time.Since(c.answer)
		}
		changed := c.changed
		c.access.Unlock()
		switch {
		case busy:
			select {
			case <-changed:
			case <-c.ctx.Done():
				waits = false
			case <-timer.C:
				waits = false
			}
		case wait > 0:
			select {
			case <-time.After(wait):
			case <-c.ctx.Done():
			}
			waits = false
		default:
			waits = false
		}
	}
	c.failUpload(net.ErrClosed)
	c.cancel()
	<-c.ready
	if c.body != nil {
		c.body.Close()
	}
	c.link.release()
}

func (c *cdnConn) LocalAddr() net.Addr  { return M.Socksaddr{} }
func (c *cdnConn) RemoteAddr() net.Addr { return c.pool.client.serverAddr }

func (c *cdnConn) SetDeadline(t time.Time) error {
	_ = c.SetWriteDeadline(t)
	return c.SetReadDeadline(t)
}

func (c *cdnConn) SetReadDeadline(t time.Time) error { return c.read.set(t) }

func (c *cdnConn) SetWriteDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	c.until = t
	c.signalLocked()
	return nil
}

// NeedAdditionalReadDeadline: the read deadline is one-shot, as in streamConn.
func (c *cdnConn) NeedAdditionalReadDeadline() bool { return true }
