package v2rayxhttp

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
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
	// a piece: the first ones, and between which it goes by how long they take. The node gives a piece 30 s to come (§6),
	// and all of them share the link
	cdnPieceFirst, cdnPieceLeast, cdnPieceMost = 64 << 10, 32 << 10, 512 << 10
	cdnPieceQuick, cdnPieceSlow                = 2 * time.Second, 5 * time.Second
	// from that much on a piece does not wait for the interval between two
	cdnFull = 128 << 10
	// a piece that takes no place of the large ones
	cdnSmall = 16 << 10
	// §4.1: the length that ends a stream
	cdnEnd = 0xffff
)

// cdnConn is one session: the download in frames (GET <path>/<session>/f1), the upload in numbered pieces.
type cdnConn struct {
	pool   *cdnPool
	id     string
	ctx    context.Context
	cancel context.CancelFunc

	// the connections: of the download, and of the pieces, which leave one that takes no more for another (§4). Each is
	// counted in once. They change under moving, too, which is held while a new one is searched
	moving   sync.Mutex
	down, up *cdnLink

	// the download. body and openErr are set before ready closes
	ready   chan struct{}
	openErr error
	body    io.ReadCloser
	frames  *bufio.Reader
	left    int
	ended   error
	// since when a Read waits for the CDN, or when something last came to it (cdnAwake: the frames of a phone's sleep come
	// after it); 0 while none waits: an app that does not read is no silence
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
	placing bool   // the next piece waits for its places
	started uint64 // the pieces whose requests have begun on a connection, or ended
	waiting int    // pieces that wait for places
	holding int    // pieces that have theirs
	size    int    // of the next full piece
	number  uint64
	last    time.Time // when a piece last left
	answer  time.Time // when one was last answered
	later   *time.Timer
	upErr   error
	noMore  bool         // the node has ended the stream: what is still written goes nowhere
	done    bool         // the download has come to its end
	moved   atomic.Int64 // bytes of pieces taken by a connection, and the answers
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
	conn := &cdnConn{pool: p, down: link, up: link, id: p.client.newSessionID(), size: cdnPieceFirst, ready: make(chan struct{}), changed: make(chan struct{})}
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
	ask := func(link *cdnLink) (*http.Response, error) {
		request, err := c.pool.client.newRequest(c.ctx, http.MethodGet, c.id, "", nil)
		if err != nil {
			return nil, err
		}
		request.URL.Path = appendPathSegment(request.URL.Path, "f1")
		return link.roundTrip(request)
	}
	err := func() error {
		link := c.down
		response, err := ask(link)
		if err != nil && c.ctx.Err() == nil && !link.able() {
			// the connection ended before the answer, or took nothing any more
			if link = c.moveDown(); link != nil {
				if again, againErr := ask(link); againErr == nil {
					response, err = again, nil
				}
			}
		}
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

// moveDown takes another connection for the download; nil: there is none.
func (c *cdnConn) moveDown() *cdnLink {
	c.moving.Lock()
	defer c.moving.Unlock()
	next, err := c.pool.acquire(c.ctx)
	if err != nil {
		return nil
	}
	c.access.Lock()
	old, up := c.down, c.up
	c.down = next
	if up == old {
		c.up = next
	}
	c.access.Unlock()
	old.release()
	if next == up && next != old {
		next.release()
	}
	return next
}

// upLink is the connection for a piece: the one of the last, or another where that takes no more.
func (c *cdnConn) upLink() (*cdnLink, error) {
	c.moving.Lock()
	defer c.moving.Unlock()
	// after finish has given the connections back none is taken
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	c.access.Lock()
	old, down := c.up, c.down
	c.access.Unlock()
	// the frames of the download say that its connection lives; one with pieces alone is asked after a while
	if old.able() && (old == down || old.awake(c.ctx)) {
		return old, nil
	}
	next, err := c.pool.acquire(c.ctx)
	if err != nil {
		return nil, err
	}
	c.access.Lock()
	c.up = next
	c.access.Unlock()
	if old != down {
		old.release()
	}
	if next == down {
		next.release()
	}
	return next, nil
}

// checkSilence ends a download that a Read has waited on for c.pool.times.dead, with nothing come.
func (c *cdnConn) checkSilence() {
	var quiet time.Duration
	if since := c.waits.Load(); since != 0 {
		quiet = time.Duration(cdnAwake() - since)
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
	c.access.Lock()
	down := c.down
	c.access.Unlock()
	down.check()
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
	c.waits.Store(cdnAwake())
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
		c.waits.Store(cdnAwake())
		c.left = int(binary.BigEndian.Uint16(head[:]))
		if c.left == cdnEnd {
			c.left = 0
			c.ended = io.EOF
			c.access.Lock()
			c.done = true
			c.signalLocked()
			c.access.Unlock()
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
		case c.noMore && c.done:
			c.access.Unlock()
			return written, io.ErrClosedPipe
		case c.noMore:
			// an error here would end the download too, whose rest is still on its way through the CDN
			c.access.Unlock()
			return len(b), nil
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
	for !c.placing && c.sendsLocked() {
		most := c.mostLocked()
		if len(c.queue) < min(most, cdnFull) {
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
		large := c.number != 0 && min(len(c.queue), most) > cdnSmall
		if places := c.pool.places(nil, large); places != nil {
			c.pieceLocked(most, places)
			continue
		}
		c.placing = true
		c.waiting++
		go c.place(large)
	}
}

func (c *cdnConn) sendsLocked() bool {
	posts := cdnSessionPosts
	if c.closed {
		// nobody waits for it: the flows that live go first
		posts = 1
	}
	// each after the earlier one: they wait for the connection in no order
	return len(c.queue) > 0 && c.posts < posts && c.started == c.number && c.upErr == nil
}

func (c *cdnConn) mostLocked() int {
	if limit := c.pool.client.meta.scMaxEachPostBytes.rand(); limit > 0 {
		return min(c.size, limit)
	}
	return c.size
}

// place waits for the places of the next piece. It gets its number only with them: a later piece that is at the node
// first waits there for the earlier one, and the node ends the session when that takes 30 s (§6).
func (c *cdnConn) place(large bool) {
	places := c.pool.places(c.ctx.Done(), large)
	c.access.Lock()
	defer c.access.Unlock()
	c.placing = false
	c.waiting--
	if places == nil {
		return
	}
	c.moved.Add(1)
	if c.sendsLocked() {
		c.pieceLocked(c.mostLocked(), places)
	} else {
		places.back()
	}
	c.sendLocked()
}

func (c *cdnConn) pieceLocked(most int, places *cdnPlaces) {
	if !places.large {
		most = min(most, cdnSmall)
	}
	n := min(len(c.queue), most)
	piece := c.queue[:n:n]
	if c.queue = c.queue[n:]; len(c.queue) == 0 {
		c.queue = nil
	}
	number := c.number
	c.number++
	c.posts++
	c.holding++
	c.flying += n
	c.last = time.Now()
	go c.post(number, piece, places)
}

// begun: the request of a piece is on its way, or over.
func (c *cdnConn) begun(number uint64) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.started == number {
		c.started++
		c.sendLocked()
	}
}

func (c *cdnConn) post(number uint64, piece []byte, places *cdnPlaces) {
	err := c.send(number, piece, places)
	if err != nil {
		c.fail(err)
	}
	c.begun(number)
	c.access.Lock()
	defer c.access.Unlock()
	c.posts--
	c.flying -= len(piece)
	c.answer = time.Now()
	c.moved.Add(1)
	c.signalLocked()
	c.sendLocked()
}

// send delivers a piece. The node takes one with a number it has as it took the first (§4), so one that broke off, or
// whose answer did, is sent again. It keeps its places for that, for the later ones wait for it at the node; but one
// that the node has let wait gives them to others first.
func (c *cdnConn) send(number uint64, piece []byte, places *cdnPlaces) error {
	defer func() { c.hold(places, nil) }()
	tries := 0
	var busy time.Time // since when it is not the piece's fault
	for wait := c.pool.times.postAgain; ; wait = min(2*wait, 5*time.Second) {
		link, err := c.upLink()
		code := cdnUnsent
		if err == nil {
			code, err = c.sendOnce(link, number, piece, places)
		}
		switch {
		case code == http.StatusOK:
			return nil
		case code == http.StatusGone:
			// the node has written the stream's end, and the CDN may still have much of the download to bring
			c.access.Lock()
			c.noMore = true
			c.queue = nil
			c.signalLocked()
			c.access.Unlock()
			return nil
		case code == http.StatusServiceUnavailable, code == cdnUnsent:
			// too many pieces of the user at the node, or its destination took nothing for 90 s; or no connection took
			// the piece, while the download may still come on the old one
			if c.ctx.Err() != nil {
				return err
			}
			if link != nil && code == cdnUnsent && !link.able() && busy.IsZero() {
				busy = time.Now()
				continue // another connection, now
			}
			if busy.IsZero() {
				busy = time.Now()
			}
			if time.Since(busy) >= c.pool.times.postBusy {
				return err
			}
		case code == cdnBroken, code == http.StatusBadRequest, code == http.StatusBadGateway, code >= 520 && code <= 527:
			// it broke off on the way to the node, or its answer did
			if tries++; tries == cdnPostTries || c.ctx.Err() != nil {
				return err
			}
			if !link.able() {
				continue // another connection, now
			}
		default:
			return err
		}
		if code == http.StatusServiceUnavailable {
			c.hold(places, nil)
			places = nil
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-c.ctx.Done():
			timer.Stop()
			return err
		}
		if places == nil {
			c.access.Lock()
			c.waiting++
			c.access.Unlock()
			places = c.pool.places(c.ctx.Done(), number != 0 && len(piece) > cdnSmall)
			c.access.Lock()
			c.waiting--
			c.access.Unlock()
			if places == nil {
				return err
			}
			c.hold(nil, places)
		}
	}
}

// hold counts the pieces that have places: given go back, taken are new.
func (c *cdnConn) hold(given, taken *cdnPlaces) {
	c.access.Lock()
	defer c.access.Unlock()
	c.moved.Add(1)
	if given != nil {
		given.back()
		c.holding--
	}
	if taken != nil {
		c.holding++
	}
}

// cdnPlaces are a piece's: among all requests, and, of one with much in it, among those and among the ones on their way
// into the network.
type cdnPlaces struct {
	large      bool
	back, left func()
}

// places waits until done for the places of a piece, or not at all where done is nil; nil: there are none.
func (p *cdnPool) places(done <-chan struct{}, large bool) *cdnPlaces {
	var taken []chan struct{}
	back := func() {
		for _, place := range taken {
			<-place
		}
	}
	take := func(place chan struct{}) bool {
		select {
		case place <- struct{}{}:
			taken = append(taken, place)
			return true
		default:
		}
		if done == nil {
			return false
		}
		select {
		case place <- struct{}{}:
			taken = append(taken, place)
			return true
		case <-done:
			return false
		}
	}
	if large && !take(p.large) || !take(p.posts) || large && !take(p.sending) {
		back()
		return nil
	}
	if !large {
		return &cdnPlaces{back: back, left: func() {}}
	}
	taken = taken[:2]
	left := sync.OnceFunc(func() { <-p.sending })
	return &cdnPlaces{large: true, left: left, back: func() { left(); back() }}
}

// Where there is no answer: the connection took nothing of the piece; the way broke off; the time ran out.
const cdnUnsent, cdnBroken, cdnSilent = -1, -2, -3

// cdnBody is a piece as a connection takes it.
type cdnBody struct {
	byteReader
	moved *atomic.Int64
	taken atomic.Bool
	read  atomic.Int64
}

func (b *cdnBody) Read(p []byte) (int, error) {
	n, err := b.byteReader.Read(p)
	b.taken.Store(true)
	b.moved.Add(int64(n))
	b.read.Add(int64(n))
	return n, err
}

// keep gives the place on the way into the network back once the piece moves too slowly to be at the node in the 30 s
// that it has: the node does not read it, as its destination takes nothing, and it does not hold up the others. One of
// which nothing was read yet waits for the connection, behind the others.
func (b *cdnBody) keep(left func()) (stop func()) {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(cdnPieceSlow)
		defer ticker.Stop()
		for last := int64(-1); ; {
			select {
			case <-ticker.C:
			case <-done:
				return
			}
			read := b.read.Load()
			if read == 0 {
				continue
			}
			if last >= 0 && read-last < int64(len(b.data)/6) {
				left()
				return
			}
			last = read
		}
	}()
	return func() { close(done) }
}

// sendOnce is the node's answer or the CDN's, or why there is none; an error with any but 200.
func (c *cdnConn) sendOnce(link *cdnLink, number uint64, piece []byte, places *cdnPlaces) (code int, err error) {
	started := time.Now()
	defer func() { c.pace(len(piece), code, time.Since(started)) }()
	ctx, cancel := context.WithTimeout(c.ctx, c.pool.times.postWait)
	defer cancel()
	// not once the body is read: its last frame still waits for the others' then
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteHeaders: func() { c.begun(number) },
		WroteRequest: func(httptrace.WroteRequestInfo) { places.left() },
	})
	request, err := c.pool.client.newRequest(ctx, http.MethodPost, c.id, strconv.FormatUint(number, 10), nil)
	if err != nil {
		return cdnSilent, err
	}
	body := &cdnBody{byteReader: byteReader{data: piece}, moved: &c.moved}
	if places.large {
		defer body.keep(places.left)()
	}
	request.Body = readCloser{body}
	request.ContentLength = int64(len(piece))
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := link.roundTrip(request)
	if err != nil {
		switch {
		case ctx.Err() != nil:
			code = cdnSilent // not on this connection, and not on another: it is the node that says nothing
		case body.taken.Load():
			code = cdnBroken
		default:
			code = cdnUnsent
		}
		return code, E.Cause(hideTransportError(err), "upload")
	}
	drainAndClose(response.Body)
	if response.StatusCode != http.StatusOK {
		err = E.New("v2ray-xhttp: unexpected answer to the upload: ", response.Status)
	}
	return response.StatusCode, err
}

// pace sets the size of the next pieces by how long one of n bytes took.
func (c *cdnConn) pace(n, code int, took time.Duration) {
	c.access.Lock()
	defer c.access.Unlock()
	switch {
	case took > cdnPieceSlow:
		c.size = max(c.size/2, cdnPieceLeast)
	case code == http.StatusOK && n >= c.size && took < cdnPieceQuick:
		c.size = min(2*c.size, cdnPieceMost)
	}
}

// Close lets what was written go out first: a node that sees the download end drops the pieces it holds. So a Read that
// waits returns only then, after lingerMost at the latest.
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
	started, moved := time.Now(), c.moved.Load()
	for waits := true; waits; {
		c.access.Lock()
		busy := c.upErr == nil && !c.noMore && (len(c.queue) > 0 || c.posts > 0)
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
				now := c.moved.Load() // of this session alone: another's bytes do not keep it
				c.access.Lock()
				inLine := c.waiting > 0 && c.holding == 0 // behind the others' pieces
				c.access.Unlock()
				waits = (now != moved || inLine) && time.Since(started) < c.pool.times.lingerMost
				moved = now
				timer.Reset(c.pool.times.linger)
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
	c.moving.Lock()
	defer c.moving.Unlock()
	c.down.release()
	if c.up != c.down {
		c.up.release()
	}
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
