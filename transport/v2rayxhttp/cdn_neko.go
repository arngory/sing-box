package v2rayxhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/tcpsent"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2"
)

// raycontrol's entry for a CDN (xhttp-b-v1): VLESS in packet-up, as a CDN passes it on. It differs from XHTTP to an Xray
// server in what a CDN and the networks in front of it do. A network may freeze a connection after its first 16-25 KB,
// without a reset, so a new one carries sessions only after it has brought an answer of 48-64 KB whole. A CDN cuts an
// answer that is silent for two minutes, so the download comes in frames, some of them empty (cdn_conn_neko.go).
//
// cdnPool keeps the connections that passed; cdnLink is one of them.

// cdnTimes are the waits of the transport; the tests have shorter ones.
type cdnTimes struct {
	// §4.2: a new connection silent for this long is bad, and the next is tried, of cdnTries in all
	silence time.Duration
	// one connection's TCP and TLS
	dialWait time.Duration
	// none passed: the profile does not work in this network, and the next flows are told so at once
	failedFor time.Duration
	// a request without an answer on a connection silent for as long: is it dead?
	suspect time.Duration
	// the answer to that question
	pingWait time.Duration
	// a connection silent for this long is asked before a new session goes on it
	quiet time.Duration
	// a connection without a session
	idle time.Duration
	// a download without a frame for this long is cut: the node sends an empty one after 90 s at most (§4.1)
	dead time.Duration
	// a piece's answer: the node holds it for 90 s at most, a CDN waits a little longer (§6)
	postWait time.Duration
	// a piece that broke off on the way is sent again, with the same number, this much later, then twice that
	postAgain time.Duration
	// after Close: what was written goes out for this long, and the node hands on what it has answered for
	linger     time.Duration
	lastAnswer time.Duration
}

var cdnDefaultTimes = cdnTimes{
	silence: 3 * time.Second, dialWait: 15 * time.Second, failedFor: 10 * time.Second,
	suspect: 5 * time.Second, pingWait: 10 * time.Second, quiet: 30 * time.Second, idle: 5 * time.Minute,
	dead: 120 * time.Second, postWait: 130 * time.Second, postAgain: 200 * time.Millisecond,
	linger: 10 * time.Second, lastAnswer: 300 * time.Millisecond,
}

const (
	cdnTries = 4
	// the sessions of a connection, each with a request of its own all the time; the pieces of the uploads are in
	// cdnPosts. Together under the 100 streams a CDN gives a connection
	cdnSessions = 32
	// the requests with a piece at once: the node takes 128 of a user, on all of its devices (§6)
	cdnPosts = 60
	// how long a connection takes new sessions, from and to, as Xray's client has it
	cdnAgeMin, cdnAgeMax = 30 * time.Minute, 50 * time.Minute
)

// cdnUserAgent: the CDN's edge reads it, and may treat a library's own name as a robot's.
const cdnUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

type cdnPool struct {
	client    *Client
	times     cdnTimes
	logger    log.ContextLogger
	transport *http2.Transport
	// TCP and TLS to the edge: the connection, and the socket under it. The tests go without TLS
	connect func(ctx context.Context) (conn, raw net.Conn, err error)
	// taken for each request with a piece
	posts chan struct{}

	access  sync.Mutex
	links   []*cdnLink
	opening *cdnOpening
	// none of the connections passed: until when, and why
	failedUntil time.Time
	failed      error
}

// cdnOpening is the search for a connection that passes, one for all the sessions that wait for it.
type cdnOpening struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func newCDNPool(client *Client, tlsConfig tls.Config, logger log.ContextLogger) (*cdnPool, error) {
	switch {
	case client.mode != modePacketUp && client.mode != modeAuto:
		return nil, E.New("v2ray-xhttp: niko_cdn: only packet-up, not ", client.mode)
	case tlsConfig == nil || client.realityEnabled || client.httpVersion != httpVersion2:
		return nil, E.New("v2ray-xhttp: niko_cdn: only HTTP/2 over TLS")
	case client.meta.sessionPlacement != placementPath || client.meta.seqPlacement != placementPath:
		return nil, E.New("v2ray-xhttp: niko_cdn: the session and the number of a piece go in the path")
	}
	if len(client.headers["User-Agent"]) == 0 {
		client.headers.Set("User-Agent", cdnUserAgent)
	}
	return &cdnPool{
		client: client, times: cdnDefaultTimes, logger: logger,
		connect: func(ctx context.Context) (net.Conn, net.Conn, error) {
			raw := &cdnRaw{Dialer: client.dialer}
			conn, err := tls.NewDialer(raw, tlsConfig).DialTLSContext(ctx, client.serverAddr)
			if err != nil {
				return nil, nil, err
			}
			return conn, raw.conn, nil
		},
		// no pings of its own: the frames say that a connection lives, and each ping wakes a phone (cdnLink.check asks)
		transport: &http2.Transport{DisableCompression: true},
		posts:     make(chan struct{}, cdnPosts),
	}, nil
}

func (p *cdnPool) debug(args ...any) {
	if p.logger != nil {
		p.logger.Debug(args...)
	}
}

// reset: a new network, or the end. Connections with sessions end with the last of them; the rest at once.
func (p *cdnPool) reset() {
	p.access.Lock()
	links, opening := p.links, p.opening
	p.links, p.opening, p.failed, p.failedUntil = nil, nil, nil, time.Time{}
	p.access.Unlock()
	if opening != nil {
		opening.cancel()
	}
	for _, link := range links {
		link.retire()
	}
}

// acquire gives a session its connection, one that passed the probe. The caller releases it once.
func (p *cdnPool) acquire(ctx context.Context) (*cdnLink, error) {
	for {
		p.access.Lock()
		if link := p.takeLocked(); link != nil {
			p.access.Unlock()
			if link.silent() < p.times.quiet || link.answers(ctx, p.times.silence) {
				return link, nil
			}
			if ctx.Err() == nil {
				p.debug("cdn: a connection quiet for ", link.silent().Round(time.Second), " does not answer")
				link.kill()
			}
			link.release()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if time.Now().Before(p.failedUntil) {
			err := p.failed
			p.access.Unlock()
			return nil, err
		}
		opening := p.opening
		if opening == nil {
			openCtx, cancel := context.WithCancel(p.client.transportContext())
			opening = &cdnOpening{cancel: cancel, done: make(chan struct{})}
			p.opening = opening
			go p.open(openCtx, opening)
		}
		p.access.Unlock()
		select {
		case <-opening.done:
			if opening.err != nil {
				return nil, opening.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// takeLocked counts a session in on the connection with the fewest, and drops those that take no more.
func (p *cdnPool) takeLocked() *cdnLink {
	var best *cdnLink
	least := cdnSessions
	kept := p.links[:0]
	for _, link := range p.links {
		if link.over() {
			go link.retire()
			continue
		}
		kept = append(kept, link)
		if sessions := link.count(); sessions < least && !link.suspect() {
			best, least = link, sessions
		}
	}
	clear(p.links[len(kept):])
	p.links = kept
	if best != nil && !best.take() {
		return nil
	}
	return best
}

func (p *cdnPool) open(ctx context.Context, opening *cdnOpening) {
	defer opening.cancel()
	link, err := p.search(ctx)
	p.access.Lock()
	switch {
	case p.opening != opening:
		// a new network meanwhile: the sessions that waited ask again
		if err == nil {
			go link.kill()
		}
		err = nil
	case err == nil:
		p.links = append(p.links, link)
		p.opening = nil
	default:
		p.opening = nil
		p.failed, p.failedUntil = err, time.Now().Add(p.times.failedFor)
	}
	opening.err = err
	p.access.Unlock()
	close(opening.done)
}

type cdnTried struct {
	number int
	link   *cdnLink
	err    error
	// the server's own answer, which another connection would bring too
	final bool
}

// search opens connections until one passes, cdnTries at most. The next begins when the one before fails or shows no
// sign of life for p.times.silence; that one may still win.
func (p *cdnPool) search(ctx context.Context) (*cdnLink, error) {
	ctx, cancel := context.WithCancel(ctx)
	results := make(chan cdnTried, cdnTries)
	tries, pending := 0, 0
	var moved *atomic.Int64
	next := func() {
		tries++
		pending++
		moved = new(atomic.Int64)
		moved.Store(time.Now().UnixNano())
		go func(number int, moved *atomic.Int64) {
			result := p.try(ctx, moved)
			result.number = number
			results <- result
		}(tries, moved)
	}
	defer func() {
		cancel()
		if pending > 0 {
			go func(pending int) {
				for range pending {
					if late := <-results; late.link != nil {
						late.link.kill()
					}
				}
			}(pending)
		}
	}()
	next()
	timer := time.NewTimer(p.times.silence)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-results:
			pending--
			if result.err == nil {
				return result.link, nil
			}
			p.debug("cdn: connection ", result.number, " of ", cdnTries, ": ", result.err)
			if result.final {
				return nil, result.err
			}
			switch {
			case result.number < tries && pending > 0:
				// the one after it is under way already
			case tries < cdnTries:
				next()
				timer.Reset(p.times.silence)
			case pending == 0:
				return nil, E.Cause(result.err, "no connection to the CDN passes in this network")
			}
		case <-timer.C:
			if tries == cdnTries {
				continue
			}
			if quiet := time.Since(time.Unix(0, moved.Load())); quiet < p.times.silence {
				timer.Reset(p.times.silence - quiet)
				continue
			}
			next()
			timer.Reset(p.times.silence)
		}
	}
}

// cdnRaw notes the socket under a connection's TLS.
type cdnRaw struct {
	N.Dialer
	conn net.Conn
}

func (d *cdnRaw) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err == nil {
		d.conn = conn
	}
	return conn, err
}

// try opens a connection and asks it for the probe's answer.
func (p *cdnPool) try(ctx context.Context, moved *atomic.Int64) cdnTried {
	dialCtx, cancel := context.WithTimeout(ctx, p.times.dialWait)
	defer cancel()
	conn, raw, err := p.connect(dialCtx)
	if err != nil {
		return cdnTried{err: err}
	}
	moved.Store(time.Now().UnixNano())
	link := &cdnLink{
		pool: p, waiting: make(map[*http.Request]time.Time), moved: moved,
		expires: time.Now().Add(cdnAgeMin + time.Duration(randIntn(int((cdnAgeMax-cdnAgeMin)/time.Second)))*time.Second),
	}
	link.conn = &cdnSocket{Conn: conn, link: link}
	link.tcp, _ = common.Cast[*net.TCPConn](raw)
	link.heard.Store(time.Now().UnixNano())
	if link.h2, err = p.transport.NewClientConn(link.conn); err != nil {
		conn.Close()
		return cdnTried{err: err}
	}
	final, err := link.probe(ctx)
	if err != nil {
		link.kill()
		return cdnTried{err: err, final: final}
	}
	return cdnTried{link: link}
}

// cdnLink is a connection to the CDN's edge.
type cdnLink struct {
	pool    *cdnPool
	conn    net.Conn
	tcp     *net.TCPConn // nil where the way there hides it: another outbound
	h2      *http2.ClientConn
	expires time.Time
	// Unix ns: when anything last came; moved is the search's own note of it
	heard atomic.Int64
	moved *atomic.Int64

	access   sync.Mutex
	sessions int
	retired  bool
	dead     bool
	idle     *time.Timer
	// the requests without an answer, and since when
	waiting  map[*http.Request]time.Time
	checking bool
}

type cdnSocket struct {
	net.Conn
	link *cdnLink
}

func (s *cdnSocket) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	if n > 0 {
		now := time.Now().UnixNano()
		s.link.heard.Store(now)
		s.link.moved.Store(now)
	}
	return n, err
}

func (l *cdnLink) silent() time.Duration { return time.Since(time.Unix(0, l.heard.Load())) }

func (l *cdnLink) count() int {
	l.access.Lock()
	defer l.access.Unlock()
	return l.sessions
}

// over: it takes no new session, for good
func (l *cdnLink) over() bool {
	l.access.Lock()
	retired := l.retired
	l.access.Unlock()
	return retired || time.Now().After(l.expires) || l.gone() || l.h2.State().Closing
}

// gone: its sessions are over
func (l *cdnLink) gone() bool {
	l.access.Lock()
	defer l.access.Unlock()
	return l.dead || l.h2.State().Closed
}

// suspect: a request has had no answer for l.pool.times.suspect, and nothing else has come either. It gets no new session until
// check has asked it.
func (l *cdnLink) suspect() bool {
	if l.silent() < l.pool.times.suspect {
		return false
	}
	l.access.Lock()
	defer l.access.Unlock()
	for _, since := range l.waiting {
		if time.Since(since) >= l.pool.times.suspect {
			return true
		}
	}
	return false
}

func (l *cdnLink) take() bool {
	l.access.Lock()
	defer l.access.Unlock()
	if l.dead || l.retired {
		return false
	}
	l.sessions++
	if l.idle != nil {
		l.idle.Stop()
		l.idle = nil
	}
	return true
}

func (l *cdnLink) release() {
	l.access.Lock()
	l.sessions--
	last := l.sessions == 0
	if last && !l.retired && !l.dead {
		l.idle = time.AfterFunc(l.pool.times.idle, l.retire)
	}
	end := last && l.retired
	l.access.Unlock()
	if end {
		l.kill()
	}
}

// retire: no new sessions; the connection ends with the last one it has.
func (l *cdnLink) retire() {
	l.access.Lock()
	l.retired = true
	end := l.sessions == 0
	l.access.Unlock()
	if end {
		l.kill()
	}
}

// kill ends the connection, and so its sessions.
func (l *cdnLink) kill() {
	l.access.Lock()
	dead := l.dead
	l.dead = true
	if l.idle != nil {
		l.idle.Stop()
		l.idle = nil
	}
	l.access.Unlock()
	if dead {
		return
	}
	// the socket first: a goodbye would wait behind what a dead connection never takes
	l.conn.Close()
	l.h2.Close()
}

// roundTrip sends a request; one that waits for its answer has the connection checked.
func (l *cdnLink) roundTrip(request *http.Request) (*http.Response, error) {
	l.access.Lock()
	l.waiting[request] = time.Now()
	l.access.Unlock()
	watch := time.AfterFunc(l.pool.times.suspect, func() { l.watch(request) })
	response, err := l.h2.RoundTrip(request)
	watch.Stop()
	l.access.Lock()
	delete(l.waiting, request)
	l.access.Unlock()
	return response, err
}

// watch asks a connection that is silent while request waits, and again as long as it waits: the node holds the answer
// to a piece back while its destination takes nothing, up to 90 s (§6).
func (l *cdnLink) watch(request *http.Request) {
	for {
		l.access.Lock()
		_, waits := l.waiting[request]
		l.access.Unlock()
		if !waits || request.Context().Err() != nil {
			return
		}
		l.check()
		timer := time.NewTimer(3 * l.pool.times.suspect)
		select {
		case <-timer.C:
		case <-request.Context().Done():
			timer.Stop()
			return
		}
	}
}

// check ends a connection that is silent for l.pool.times.suspect and does not answer now.
func (l *cdnLink) check() {
	l.access.Lock()
	if l.checking || l.dead || l.silent() < l.pool.times.suspect {
		l.access.Unlock()
		return
	}
	l.checking = true
	l.access.Unlock()
	alive := l.answers(l.pool.client.transportContext(), l.pool.times.pingWait)
	l.access.Lock()
	l.checking = false
	l.access.Unlock()
	if !alive {
		l.pool.debug("cdn: a connection silent for ", l.silent().Round(time.Second), " is closed")
		l.kill()
	}
}

// answers: something comes within wait, or what was sent goes out: an upload that fills a slow link holds the question
// back in the socket's queue.
func (l *cdnLink) answers(ctx context.Context, wait time.Duration) bool {
	since := l.heard.Load()
	var before uint64
	if l.tcp != nil {
		before, _ = tcpsent.Of(l.tcp)
	}
	pingCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if l.h2.Ping(pingCtx) == nil || l.heard.Load() > since {
		return true
	}
	if l.tcp == nil {
		return false
	}
	acked, queued := tcpsent.Of(l.tcp)
	if queued && acked > before {
		l.heard.Store(time.Now().UnixNano())
		return true
	}
	return false
}

// probe is GET <path>/probe (§4.2). final: the server's own answer, no matter of the connection.
func (l *cdnLink) probe(ctx context.Context) (final bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// the socket's silence, not the body's: a slow link takes long for a frame, and the body comes in whole ones
	silence := l.pool.times.silence
	l.heard.Store(time.Now().UnixNano())
	var silent atomic.Bool
	go func() {
		for {
			timer := time.NewTimer(silence - l.silent())
			select {
			case <-timer.C:
				if l.silent() >= silence {
					silent.Store(true)
					cancel()
					return
				}
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}
	}()
	cause := func(err error, got int64) error {
		if silent.Load() {
			return E.New("silent for ", silence, " after ", got, " bytes of the probe")
		}
		return E.Cause(hideTransportError(err), "probe")
	}
	request, err := l.pool.client.newRequest(ctx, http.MethodGet, "probe", "", nil)
	if err != nil {
		return true, err
	}
	response, err := l.h2.RoundTrip(request)
	if err != nil {
		return false, cause(err, 0)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		// not checked, which says nothing against it
		return false, nil
	default:
		return true, E.New("the CDN answers ", response.Status, " to the probe")
	}
	buffer := make([]byte, 16<<10)
	var got int64
	for {
		n, readErr := response.Body.Read(buffer)
		got += int64(n)
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return false, cause(readErr, got)
		}
	}
	if response.ContentLength >= 0 && got != response.ContentLength || got == 0 {
		return false, E.New("the probe broke off after ", got, " bytes")
	}
	return false, nil
}
