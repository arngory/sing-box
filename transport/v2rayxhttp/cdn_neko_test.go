package v2rayxhttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2"
)

// raycontrol's entry for a CDN: a node that echoes a session's upload, behind a network that may freeze a connection.

type cdnNode struct {
	http.Handler
	server   *h2cServer
	probes   atomic.Int32
	pieces   atomic.Int32
	probe    func(w http.ResponseWriter, n int32) bool
	piece    func(w http.ResponseWriter, r *http.Request, n int32) bool
	download func(w http.ResponseWriter, r *http.Request) bool
	tick     time.Duration
	access   sync.Mutex
	sessions map[string]*cdnEcho
}

type cdnEcho struct {
	access sync.Mutex
	next   uint64
	bytes  int
	held   map[uint64][]byte
	came   chan []byte
	twice  int
}

func newCDNNode(t *testing.T) *cdnNode {
	node := &cdnNode{sessions: make(map[string]*cdnEcho), tick: time.Hour}
	node.server = newH2CServer(t, func(w http.ResponseWriter, r *http.Request, _ int) { node.serve(t, w, r) })
	t.Cleanup(node.server.shutdown)
	return node
}

func (c *cdnNode) session(id string) *cdnEcho {
	c.access.Lock()
	defer c.access.Unlock()
	if c.sessions[id] == nil {
		c.sessions[id] = &cdnEcho{held: make(map[uint64][]byte), came: make(chan []byte, 1<<16)}
	}
	return c.sessions[id]
}

// cdnReady orders what a test sets on its node before the requests of its client for the race detector, which does not
// see through the writes of tcpsent.Apart.
var cdnReady atomic.Int32

func (c *cdnNode) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	cdnReady.Load()
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	switch {
	case parts[0] != "token" || len(parts) < 2:
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodGet && parts[1] == "probe":
		n := c.probes.Add(1)
		if c.probe != nil && c.probe(w, n) {
			return
		}
		body := make([]byte, 50<<10)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	case r.Method == http.MethodGet && len(parts) == 3 && parts[2] == "f1":
		w.Header().Set("Content-Type", "text/event-stream")
		if c.download != nil && c.download(w, r) {
			return
		}
		flush := w.(http.Flusher).Flush
		flush()
		echo := c.session(parts[1])
		ticker := time.NewTicker(c.tick)
		defer ticker.Stop()
		for {
			select {
			case data := <-echo.came:
				if string(data) == "bye" {
					_, _ = w.Write([]byte{0xff, 0xff})
					return
				}
				for len(data) > 0 {
					n := min(len(data), 32<<10)
					_, _ = w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(n)), data[:n]...))
					data = data[n:]
				}
			case <-ticker.C:
				_, _ = w.Write([]byte{0, 0})
			case <-r.Context().Done():
				return
			}
			flush()
		}
	case r.Method == http.MethodPost && len(parts) == 3:
		n := c.pieces.Add(1)
		if c.piece != nil && c.piece(w, r, n) {
			return
		}
		number, _ := strconv.ParseUint(parts[2], 10, 63)
		c.take(parts[1], number, r.Body)
	default:
		t.Error("an unexpected request: ", r.Method, " ", r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (c *cdnNode) take(id string, number uint64, body io.Reader) {
	data, _ := io.ReadAll(body)
	echo := c.session(id)
	echo.access.Lock()
	defer echo.access.Unlock()
	if _, held := echo.held[number]; held || number < echo.next {
		echo.twice++
		return
	}
	echo.held[number] = data
	echo.bytes += len(data)
	for {
		next, held := echo.held[echo.next]
		if !held {
			return
		}
		delete(echo.held, echo.next)
		echo.next++
		echo.came <- next
	}
}

// cdnNetwork passes connections on to the node; pipe, when set, does it for the n-th (from 1).
type cdnNetwork struct {
	addr string
	n    atomic.Int32
	open atomic.Int32
}

func newCDNNetwork(t *testing.T, to string, pipe func(dst, src net.Conn, n int32, down bool)) *cdnNetwork {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	network := &cdnNetwork{addr: listener.Addr().String()}
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			server, dialErr := net.Dial("tcp", to)
			if dialErr != nil {
				conn.Close()
				continue
			}
			n := network.n.Add(1)
			network.open.Add(1)
			go func() {
				defer server.Close()
				defer network.open.Add(-1)
				pipe(server, conn, n, false)
			}()
			go func() {
				defer conn.Close()
				pipe(conn, server, n, true)
			}()
		}
	}()
	return network
}

func cdnPlain(dst, src net.Conn, _ int32, _ bool) { _, _ = io.Copy(dst, src) }

func newCDNClient(t *testing.T, addr string, shorter ...func(*cdnTimes)) *Client {
	t.Helper()
	cdnReady.Add(1)
	meta, err := normalizeMeta(metaOptions{}, modePacketUp)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	client := &Client{
		ctx: ctx, dialer: N.SystemDialer, serverAddr: M.ParseSocksaddr(addr), scheme: "https", host: "cdn.example",
		path: "/token", mode: modePacketUp, headers: make(http.Header), paddingRange: intRange{100, 1000}, meta: meta,
		xmux: newXmuxManager(xmuxConfig{}, nil),
	}
	client.cdn = &cdnPool{
		client: client, times: cdnDefaultTimes, transport: &http2.Transport{DisableCompression: true}, posts: make(chan struct{}, cdnPosts), large: make(chan struct{}, cdnLargePosts),
		sending: make(chan struct{}, cdnLargeSending),
		connect: func(ctx context.Context, heard *atomic.Int64) (net.Conn, net.Conn, error) {
			raw := &cdnRaw{Dialer: N.SystemDialer, heard: heard}
			conn, dialErr := raw.DialContext(ctx, "tcp", client.serverAddr)
			return conn, raw.conn, dialErr
		},
	}
	for _, set := range shorter {
		set(&client.cdn.times)
	}
	t.Cleanup(func() {
		client.Close()
		cancel()
	})
	return client
}

func cdnDial(t *testing.T, client *Client) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func cdnEchoes(conn net.Conn, size int) error {
	sent := make([]byte, size)
	_, _ = rand.Read(sent)
	failed := make(chan error, 1)
	go func() {
		_, err := conn.Write(sent)
		failed <- err
	}()
	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, sent) {
		return errors.New("other bytes came back")
	}
	return <-failed
}

// Sessions share a proven connection; what is written comes back in its order, of any size.
func TestNekoCDNEcho(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr)
	var group sync.WaitGroup
	for _, size := range []int{1, 100, 70 << 10, 1 << 20, 5 << 20} {
		conn := cdnDial(t, client)
		group.Add(1)
		go func() {
			defer group.Done()
			for range 3 {
				if err := cdnEchoes(conn, size); err != nil {
					t.Error(size, " bytes: ", err)
				}
			}
		}()
	}
	group.Wait()
	if probes, opened := node.probes.Load(), node.server.opened.Load(); probes != 1 || opened != 1 {
		t.Fatalf("%d probes, %d connections", probes, opened)
	}
}

// Many small writes go in few requests.
func TestNekoCDNSmallWrites(t *testing.T) {
	node := newCDNNode(t)
	conn := cdnDial(t, newCDNClient(t, node.server.addr))
	const writes = 500
	go func() {
		for range writes {
			_, _ = conn.Write([]byte("0123456789"))
			time.Sleep(time.Millisecond)
		}
	}()
	if _, err := io.ReadFull(conn, make([]byte, 10*writes)); err != nil {
		t.Fatal(err)
	}
	if pieces := node.pieces.Load(); pieces > 60 {
		t.Fatal("requests: ", pieces)
	}
}

// A connection frozen after its first bytes gets no session: the next one does. With all of them frozen the profile
// does not work here, and the next flow hears it at once.
func TestNekoCDNFrozen(t *testing.T) {
	shorter := func(times *cdnTimes) { times.silence, times.frozenFor = 400*time.Millisecond, 200*time.Millisecond }
	for _, frozen := range []int32{1, 3, 100} {
		t.Run(strconv.Itoa(int(frozen)), func(t *testing.T) {
			node := newCDNNode(t)
			network := newCDNNetwork(t, node.server.addr, func(dst, src net.Conn, n int32, down bool) {
				if down && n <= frozen {
					_, _ = io.CopyN(dst, src, 19<<10)
					_, _ = io.Copy(io.Discard, src)
					return
				}
				cdnPlain(dst, src, n, down)
			})
			client := newCDNClient(t, network.addr, shorter)
			started := time.Now()
			conn, err := client.DialContext(context.Background())
			if frozen > cdnTries {
				if err == nil || network.n.Load() != cdnTries || time.Since(started) > 4*time.Second {
					t.Fatalf("%d connections, %s: %v", network.n.Load(), time.Since(started), err)
				}
				started = time.Now()
				if _, err = client.DialContext(context.Background()); err == nil || time.Since(started) > 100*time.Millisecond {
					t.Fatalf("the next after %s: %v", time.Since(started), err)
				}
				time.Sleep(200 * time.Millisecond) // it answered at first: soon asked again
				if _, err = client.DialContext(context.Background()); err == nil || network.n.Load() != 2*cdnTries {
					t.Fatalf("after the pause: %d connections, %v", network.n.Load(), err)
				}
				for client.cdn.failures < 3 { // and later each time
					_, _ = client.DialContext(context.Background())
				}
				if pause := time.Until(client.cdn.failedUntil); pause < 500*time.Millisecond || pause > 800*time.Millisecond {
					t.Error("the pause after three: ", pause)
				}
				tried := network.n.Load()
				client.Close() // a new network: asked again
				if _, err = client.DialContext(context.Background()); err == nil || network.n.Load() != tried+cdnTries {
					t.Fatalf("another network: %d connections, %v", network.n.Load(), err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err = cdnEchoes(conn, 100<<10); err != nil || network.n.Load() <= frozen || network.n.Load() > frozen+cdnAtOnce {
				t.Fatalf("%d connections: %v", network.n.Load(), err)
			}
		})
	}
}

// A network that freezes a connection after some of the client's packets: the pings find it before the probe is asked
// for, others are tried beside the silent one soon, and what passed goes on.
func TestNekoCDNFrozenByPackets(t *testing.T) {
	for _, packets := range []int{9, 22} {
		t.Run(strconv.Itoa(packets), func(t *testing.T) {
			node := newCDNNode(t)
			var frozen [3]atomic.Bool
			network := newCDNNetwork(t, node.server.addr, func(dst, src net.Conn, n int32, down bool) {
				if n > int32(len(frozen)) {
					cdnPlain(dst, src, n, down)
					return
				}
				if down {
					buffer := make([]byte, 32<<10)
					for {
						read, err := src.Read(buffer)
						if frozen[n-1].Load() {
							read = 0
						}
						if _, writeErr := dst.Write(buffer[:read]); err != nil || writeErr != nil {
							return
						}
					}
				}
				// a frame of HTTP/2 is a packet here
				_, _ = io.CopyN(dst, src, int64(len(http2.ClientPreface)))
				header := make([]byte, 9)
				for range packets {
					if _, err := io.ReadFull(src, header); err != nil {
						return
					}
					_, _ = dst.Write(header)
					_, _ = io.CopyN(dst, src, int64(header[0])<<16|int64(header[1])<<8|int64(header[2]))
				}
				frozen[n-1].Store(true)
				_, _ = io.Copy(io.Discard, src)
			})
			client := newCDNClient(t, network.addr, func(times *cdnTimes) { times.doubt = 200 * time.Millisecond })
			started := time.Now()
			conn := cdnDial(t, client)
			if took := time.Since(started); took > 1500*time.Millisecond {
				t.Error("it took ", took)
			}
			if err := cdnEchoes(conn, 100<<10); err != nil {
				t.Fatal(err)
			}
			if probes := node.probes.Load(); probes > cdnAtOnce {
				t.Errorf("%d probes", probes)
			}
		})
	}
}

// 429 and 503 say nothing of the connection: it is taken. The site's answer is the server's: no other is tried.
func TestNekoCDNProbeStatus(t *testing.T) {
	for status, passes := range map[int]bool{429: true, 503: true, 404: false, 400: false} {
		node := newCDNNode(t)
		node.probe = func(w http.ResponseWriter, _ int32) bool {
			w.WriteHeader(status)
			return true
		}
		client := newCDNClient(t, node.server.addr)
		conn, err := client.DialContext(context.Background())
		if (err == nil) != passes || node.probes.Load() != 1 {
			t.Fatalf("%d: %d probes, %v", status, node.probes.Load(), err)
		}
		if err == nil {
			if err = cdnEchoes(conn, 1000); err != nil {
				t.Fatalf("%d: %v", status, err)
			}
			conn.Close()
		}
	}
}

// A slow link whose probe takes long, but moves, is a good one.
func TestNekoCDNSlow(t *testing.T) {
	shorter := func(times *cdnTimes) { times.silence = 400 * time.Millisecond }
	node := newCDNNode(t)
	network := newCDNNetwork(t, node.server.addr, func(dst, src net.Conn, _ int32, down bool) {
		buffer := make([]byte, 2<<10)
		for {
			n, err := src.Read(buffer)
			if _, writeErr := dst.Write(buffer[:n]); err != nil || writeErr != nil {
				return
			}
			if down {
				time.Sleep(50 * time.Millisecond)
			}
		}
	})
	conn := cdnDial(t, newCDNClient(t, network.addr, shorter))
	if network.n.Load() != 1 {
		t.Fatal("connections: ", network.n.Load())
	}
	if err := cdnEchoes(conn, 1000); err != nil {
		t.Fatal(err)
	}
}

// A piece cut on its way, or whose answer was lost, is sent again with its number and counts once. The node's limits
// end the session.
func TestNekoCDNPieceAgain(t *testing.T) {
	for _, test := range []struct {
		name string
		fail func(node *cdnNode, w http.ResponseWriter, r *http.Request)
		ends bool
	}{
		{"cut", func(_ *cdnNode, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(400) }, false},
		{"the CDN's own", func(_ *cdnNode, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(520) }, false},
		{"answer lost", func(node *cdnNode, _ http.ResponseWriter, r *http.Request) {
			parts := strings.Split(r.URL.Path, "/")
			number, _ := strconv.ParseUint(parts[3], 10, 63)
			node.take(parts[2], number, r.Body)
			panic(http.ErrAbortHandler)
		}, false},
		{"limit", func(_ *cdnNode, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) }, true},
		{"busy", func(_ *cdnNode, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			node := newCDNNode(t)
			node.piece = func(w http.ResponseWriter, r *http.Request, n int32) bool {
				if n == 2 {
					test.fail(node, w, r)
					return true
				}
				return false
			}
			conn := cdnDial(t, newCDNClient(t, node.server.addr))
			if err := cdnEchoes(conn, 10); err != nil {
				t.Fatal(err)
			}
			if err := cdnEchoes(conn, 300<<10); (err != nil) != test.ends {
				t.Fatal(err)
			}
		})
	}
}

// The stream's own end is an EOF; any other end of the body is an error.
func TestNekoCDNEnd(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr)
	conn := cdnDial(t, client)
	if _, err := conn.Write([]byte("bye")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 10)); err != io.EOF {
		t.Fatal("the stream's end: ", err)
	}
	for name, body := range map[string][]byte{"no frame": nil, "after a frame": {0, 1, 'x'}, "within a frame": {0, 9, 'x'}, "within a length": {0, 1, 'x', 0}} {
		node.download = func(w http.ResponseWriter, _ *http.Request) bool {
			_, _ = w.Write(body)
			return true
		}
		if data, err := io.ReadAll(cdnDial(t, client)); err == nil {
			t.Fatalf("%s: a cut body read as an end, %q", name, data)
		}
	}
	// a page of the CDN's in place of the stream
	node.download = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>"))
		return true
	}
	if _, err := cdnDial(t, client).Read(make([]byte, 10)); err == nil {
		t.Fatal("a page read as the stream")
	}
}

// Empty frames keep a silent stream; without them it is cut. An app that does not read is no silence.
func TestNekoCDNSilence(t *testing.T) {
	shorter := func(times *cdnTimes) { times.dead = 600 * time.Millisecond }
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr, shorter)
	read := func(conn net.Conn) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 10))
			done <- err
		}()
		return done
	}
	started := time.Now()
	if err := <-read(cdnDial(t, client)); err == nil || time.Since(started) > 2*time.Second {
		t.Fatalf("silent for %s: %v", time.Since(started), err)
	}
	idle := cdnDial(t, client)
	time.Sleep(1500 * time.Millisecond)
	if err := cdnEchoes(idle, 10); err != nil {
		t.Fatal("not read for a while: ", err)
	}
	framed := newCDNNode(t)
	framed.tick = 200 * time.Millisecond
	conn := cdnDial(t, newCDNClient(t, framed.server.addr, shorter))
	done := read(conn)
	time.Sleep(1500 * time.Millisecond)
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal("with empty frames: ", err)
	}
}

// A connection that freezes later: a request without an answer has it asked, and it is closed. New sessions go on
// another one before that.
func TestNekoCDNFreezesLater(t *testing.T) {
	shorter := func(times *cdnTimes) { times.suspect = 300 * time.Millisecond; times.pingWait = time.Second }
	node := newCDNNode(t)
	var frozen atomic.Bool
	network := newCDNNetwork(t, node.server.addr, func(dst, src net.Conn, n int32, _ bool) {
		buffer := make([]byte, 32<<10)
		for {
			read, err := src.Read(buffer)
			if err != nil {
				return
			}
			if n == 1 && frozen.Load() {
				continue
			}
			if _, err = dst.Write(buffer[:read]); err != nil {
				return
			}
		}
	})
	client := newCDNClient(t, network.addr, shorter)
	conn := cdnDial(t, client)
	if err := cdnEchoes(conn, 1000); err != nil {
		t.Fatal(err)
	}
	frozen.Store(true)
	started := time.Now()
	failed := make(chan error, 1)
	go func() { failed <- cdnEchoes(conn, 1000) }()
	time.Sleep(500 * time.Millisecond)
	if err := cdnEchoes(cdnDial(t, client), 1000); err != nil || network.n.Load() != 2 {
		t.Fatalf("another session: %d connections, %v", network.n.Load(), err)
	}
	if err := <-failed; err == nil || time.Since(started) > 3*time.Second {
		t.Fatalf("the frozen one after %s: %v", time.Since(started), err)
	}
}

// The node holds a piece's answer back while the destination takes nothing: that is no dead connection.
func TestNekoCDNHeldPiece(t *testing.T) {
	shorter := func(times *cdnTimes) { times.suspect = 200 * time.Millisecond; times.pingWait = 500 * time.Millisecond }
	node := newCDNNode(t)
	node.piece = func(_ http.ResponseWriter, _ *http.Request, n int32) bool {
		if n == 1 {
			time.Sleep(2 * time.Second)
		}
		return false
	}
	conn := cdnDial(t, newCDNClient(t, node.server.addr, shorter))
	if err := cdnEchoes(conn, 1000); err != nil {
		t.Fatal(err)
	}
	if node.server.opened.Load() != 1 {
		t.Fatal("connections: ", node.server.opened.Load())
	}
}

// An upload that fills a slow link holds the question back too, and is no dead connection.
func TestNekoCDNSlowUpload(t *testing.T) {
	shorter := func(times *cdnTimes) { times.suspect = 300 * time.Millisecond; times.pingWait = 700 * time.Millisecond }
	node := newCDNNode(t)
	network := newCDNNetwork(t, node.server.addr, func(dst, src net.Conn, _ int32, down bool) {
		if !down {
			_ = src.(*net.TCPConn).SetReadBuffer(8 << 10)
		}
		buffer := make([]byte, 4<<10)
		for {
			n, err := src.Read(buffer)
			if _, writeErr := dst.Write(buffer[:n]); err != nil || writeErr != nil {
				return
			}
			if !down {
				time.Sleep(20 * time.Millisecond)
			}
		}
	})
	conn := cdnDial(t, newCDNClient(t, network.addr, shorter))
	if err := cdnEchoes(conn, 800<<10); err != nil || network.n.Load() != 1 {
		t.Fatalf("%d connections: %v", network.n.Load(), err)
	}
}

// What was written before Close arrives; the session's place and the connection are given back.
func TestNekoCDNClose(t *testing.T) {
	shorter := func(times *cdnTimes) { times.idle = 300 * time.Millisecond }
	node := newCDNNode(t)
	network := newCDNNetwork(t, node.server.addr, cdnPlain)
	client := newCDNClient(t, network.addr, shorter)
	conn := cdnDial(t, client)
	if _, err := conn.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("written after Close")
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("read after Close: ", err)
	}
	for started := time.Now(); network.open.Load() != 0; time.Sleep(20 * time.Millisecond) {
		if time.Since(started) > 5*time.Second {
			t.Fatal("the connection stays")
		}
	}
	echo := node.session(conn.(*cdnConn).id)
	echo.access.Lock()
	defer echo.access.Unlock()
	if len(echo.held) != 0 || echo.next == 0 {
		t.Fatal("pieces missing: ", echo.next, " in order, held ", len(echo.held))
	}
}

// Deadlines on both ways, the write's when nothing is taken.
func TestNekoCDNDeadlines(t *testing.T) {
	node := newCDNNode(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	node.piece = func(http.ResponseWriter, *http.Request, int32) bool {
		<-release
		return true
	}
	client := newCDNClient(t, node.server.addr)
	conn := cdnDial(t, client)
	_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	n, err := conn.Write(make([]byte, 2*cdnAhead))
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || n != cdnAhead {
		t.Fatalf("written %d: %v", n, err)
	}
	conn = cdnDial(t, client)
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err = conn.Read(make([]byte, 1)); !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatal("read: ", err)
	}
}

// More sessions than one connection takes open another, each once proven.
func TestNekoCDNManySessions(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr)
	var group sync.WaitGroup
	for range cdnSessions + 10 {
		conn := cdnDial(t, client)
		group.Add(1)
		go func() {
			defer group.Done()
			if err := cdnEchoes(conn, 200<<10); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if opened, probes := node.server.opened.Load(), node.probes.Load(); opened != 2 || probes != 2 {
		t.Fatalf("%d connections, %d probes", opened, probes)
	}
}

// The edge says goodbye (GOAWAY) after some requests: the sessions there are go on, their pieces and the new sessions on
// another connection.
func TestNekoCDNGoodbye(t *testing.T) {
	node := newCDNNode(t)
	node.piece = func(w http.ResponseWriter, _ *http.Request, n int32) bool {
		if n == 2 {
			w.Header().Set("Connection", "close") // Go's server sends GOAWAY for it
		}
		return false
	}
	client := newCDNClient(t, node.server.addr)
	old := cdnDial(t, client)
	for i := range 6 {
		if err := cdnEchoes(old, 100<<10); err != nil {
			t.Fatal("the old session: ", err)
		}
		if err := cdnEchoes(cdnDial(t, client), 100<<10); err != nil {
			t.Fatal("new session ", i, ": ", err)
		}
	}
	if opened := node.server.opened.Load(); opened != 2 {
		t.Fatal("connections: ", opened)
	}
}

// The node has written the stream's end and takes no more (410), while the CDN still brings the rest of the download.
func TestNekoCDNTail(t *testing.T) {
	const size = 3 << 20
	node := newCDNNode(t)
	gone := make(chan struct{})
	var once sync.Once
	node.download = func(w http.ResponseWriter, _ *http.Request) bool {
		frame := append([]byte{0x40, 0}, make([]byte, 0x4000)...)
		for sent := 0; sent < size; sent += 0x4000 {
			if sent == size/2 {
				<-gone
				time.Sleep(200 * time.Millisecond)
			}
			_, _ = w.Write(frame)
			w.(http.Flusher).Flush()
		}
		_, _ = w.Write([]byte{0xff, 0xff})
		return true
	}
	node.piece = func(w http.ResponseWriter, _ *http.Request, _ int32) bool {
		w.WriteHeader(http.StatusGone)
		once.Do(func() { close(gone) })
		return true
	}
	conn := cdnDial(t, newCDNClient(t, node.server.addr))
	stop := make(chan error, 1)
	go func() {
		for {
			if _, err := conn.Write(make([]byte, 100)); err != nil {
				stop <- err
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	got, err := io.Copy(io.Discard, conn)
	if err != nil || got != size {
		t.Fatalf("%d of %d bytes: %v", got, size, err)
	}
	select {
	case err = <-stop:
	case <-time.After(2 * time.Second):
		t.Fatal("written on after the end")
	}
}

// What was written goes out after Close for longer than linger, as long as it moves; what does not move ends.
func TestNekoCDNSlowClose(t *testing.T) {
	shorter := func(times *cdnTimes) { times.linger = 800 * time.Millisecond }
	node := newCDNNode(t)
	network := newCDNNetwork(t, node.server.addr, func(dst, src net.Conn, _ int32, down bool) {
		if !down {
			_ = src.(*net.TCPConn).SetReadBuffer(64 << 10)
		}
		buffer := make([]byte, 16<<10)
		for {
			n, err := src.Read(buffer)
			if _, writeErr := dst.Write(buffer[:n]); err != nil || writeErr != nil {
				return
			}
			if !down {
				time.Sleep(20 * time.Millisecond)
			}
		}
	})
	const size = 3 << 19
	conn := cdnDial(t, newCDNClient(t, network.addr, shorter))
	if _, err := conn.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	echo := node.session(conn.(*cdnConn).id)
	for started := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		echo.access.Lock()
		got, held := echo.bytes, len(echo.held)
		echo.access.Unlock()
		if got == size && held == 0 {
			break
		}
		if time.Since(started) > 10*time.Second {
			t.Fatalf("%d of %d bytes after %s", got, size, time.Since(started))
		}
	}

	held := newCDNNode(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	held.piece = func(http.ResponseWriter, *http.Request, int32) bool {
		<-release
		return true
	}
	client := newCDNClient(t, held.server.addr, shorter)
	stuck := cdnDial(t, client)
	_, _ = stuck.Write([]byte("x"))
	time.Sleep(100 * time.Millisecond)
	stuck.Close()
	for started := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		client.cdn.access.Lock()
		sessions := client.cdn.links[0].count()
		client.cdn.access.Unlock()
		if sessions == 0 {
			return
		}
		if time.Since(started) > 3*time.Second {
			t.Fatal("a session that does not move stays")
		}
	}
}

// A quiet connection that answers late loses a new session, not the ones it has.
func TestNekoCDNStall(t *testing.T) {
	shorter := func(times *cdnTimes) {
		times.quiet = 300 * time.Millisecond
		times.silence = 500 * time.Millisecond
		times.suspect = 200 * time.Millisecond
	}
	node := newCDNNode(t)
	var stalled atomic.Bool
	network := newCDNNetwork(t, node.server.addr, func(dst, src net.Conn, n int32, _ bool) {
		buffer := make([]byte, 32<<10)
		for {
			read, err := src.Read(buffer)
			for n == 1 && stalled.Load() {
				time.Sleep(10 * time.Millisecond)
			}
			if _, writeErr := dst.Write(buffer[:read]); err != nil || writeErr != nil {
				return
			}
		}
	})
	client := newCDNClient(t, network.addr, shorter)
	old := cdnDial(t, client)
	if err := cdnEchoes(old, 1000); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	stalled.Store(true)
	time.AfterFunc(1500*time.Millisecond, func() { stalled.Store(false) })
	if err := cdnEchoes(cdnDial(t, client), 1000); err != nil || network.n.Load() != 2 {
		t.Fatalf("the new session: %d connections, %v", network.n.Load(), err)
	}
	if err := cdnEchoes(old, 1000); err != nil {
		t.Fatal("the old session: ", err)
	}
}

// No network for a moment: the tries wait for it, and what failed does not hold for the next flows.
func TestNekoCDNBlip(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr, func(times *cdnTimes) { times.tryAgain = 100 * time.Millisecond })
	connect, tries := client.cdn.connect, atomic.Int32{}
	var down atomic.Bool
	client.cdn.connect = func(ctx context.Context, heard *atomic.Int64) (net.Conn, net.Conn, error) {
		tries.Add(1)
		if down.Load() {
			return nil, nil, errors.New("network is unreachable")
		}
		return connect(ctx, heard)
	}
	down.Store(true)
	time.AfterFunc(200*time.Millisecond, func() { down.Store(false) })
	if err := cdnEchoes(cdnDial(t, client), 1000); err != nil || tries.Load() > 3 {
		t.Fatalf("%d tries: %v", tries.Load(), err)
	}
	client.Close()
	down.Store(true)
	tries.Store(0)
	if _, err := client.DialContext(context.Background()); err == nil || tries.Load() != cdnShut {
		t.Fatalf("%d tries: %v", tries.Load(), err)
	}
	down.Store(false)
	time.Sleep(client.cdn.times.closedFor)
	if err := cdnEchoes(cdnDial(t, client), 1000); err != nil {
		t.Fatal("after it: ", err)
	}
}

// Packets that are lost on the way to the edge: the profile says so after four connections, not after twelve.
func TestNekoCDNBlackhole(t *testing.T) {
	client := newCDNClient(t, "127.0.0.1:1", func(times *cdnTimes) {
		// the real ones, ten times shorter
		times.silence, times.doubt = 300*time.Millisecond, 100*time.Millisecond
		times.dialWait, times.tryAgain = 1500*time.Millisecond, 50*time.Millisecond
	})
	var tries atomic.Int32
	client.cdn.connect = func(ctx context.Context, _ *atomic.Int64) (net.Conn, net.Conn, error) {
		tries.Add(1)
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	started := time.Now()
	_, err := client.DialContext(context.Background())
	if took := time.Since(started); err == nil || tries.Load() != cdnShut || took > 3*time.Second {
		t.Fatalf("%d connections, %s: %v", tries.Load(), took, err)
	}
}

// The network goes away while several are tried at once: that is one trouble, not three, and it is waited for.
func TestNekoCDNBlipAmongFrozen(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr, func(times *cdnTimes) {
		times.silence, times.tryAgain = 300*time.Millisecond, 200*time.Millisecond
	})
	connect, tries := client.cdn.connect, atomic.Int32{}
	started := time.Now()
	client.cdn.connect = func(ctx context.Context, heard *atomic.Int64) (net.Conn, net.Conn, error) {
		if tries.Add(1) == 1 {
			// opens and says nothing
			here, there := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, there) }()
			return here, here, nil
		}
		if time.Since(started) < 1200*time.Millisecond {
			time.Sleep(10 * time.Millisecond)
			return nil, nil, errors.New("network is unreachable")
		}
		return connect(ctx, heard)
	}
	if err := cdnEchoes(cdnDial(t, client), 1000); err != nil || tries.Load() > 8 {
		t.Fatalf("%d tries: %v", tries.Load(), err)
	}
}

// A connection that nobody waited for in the end is closed too.
func TestNekoCDNUnused(t *testing.T) {
	node := newCDNNode(t)
	node.probe = func(http.ResponseWriter, int32) bool {
		time.Sleep(300 * time.Millisecond)
		return false
	}
	network := newCDNNetwork(t, node.server.addr, cdnPlain)
	client := newCDNClient(t, network.addr, func(times *cdnTimes) { times.idle = 300 * time.Millisecond })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := client.DialContext(ctx); err == nil {
		t.Fatal("too soon")
	}
	time.Sleep(300 * time.Millisecond)
	for started := time.Now(); network.open.Load() != 0; time.Sleep(20 * time.Millisecond) {
		if time.Since(started) > 3*time.Second {
			t.Fatal("the connection stays")
		}
	}
}

// cdnSlowNet lets through rate bytes a second upwards.
func cdnSlowNet(t *testing.T, to string, rate int) *cdnNetwork {
	return newCDNNetwork(t, to, func(dst, src net.Conn, _ int32, down bool) {
		if down {
			_, _ = io.Copy(dst, src)
			return
		}
		_ = src.(*net.TCPConn).SetReadBuffer(64 << 10)
		buffer := make([]byte, 16<<10)
		for {
			n, err := src.Read(buffer)
			if _, writeErr := dst.Write(buffer[:n]); err != nil || writeErr != nil {
				return
			}
			time.Sleep(time.Duration(n) * time.Second / time.Duration(rate))
		}
	})
}

// Uploads whose app has gone do not hold up a new flow.
func TestNekoCDNClosedUploads(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, cdnSlowNet(t, node.server.addr, 250<<10).addr)
	for range 16 {
		conn := cdnDial(t, client)
		if _, err := conn.Write(make([]byte, 2<<20)); err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	started := time.Now()
	if err := cdnEchoes(cdnDial(t, client), 100); err != nil || time.Since(started) > 20*time.Second {
		t.Fatalf("after %s: %v", time.Since(started), err)
	}
	t.Log("the new flow: ", time.Since(started))
}

// The node takes a piece for a limited time: on a slow link the pieces are small enough for it.
func TestNekoCDNSlowPieces(t *testing.T) {
	node := newCDNNode(t)
	node.piece = func(w http.ResponseWriter, r *http.Request, _ int32) bool {
		started := time.Now()
		data, _ := io.ReadAll(r.Body)
		if time.Since(started) > 3*time.Second {
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
		return false
	}
	client := newCDNClient(t, cdnSlowNet(t, node.server.addr, 300<<10).addr)
	if err := cdnEchoes(cdnDial(t, client), 3<<20); err != nil {
		t.Fatal(err)
	}
}

// Neither the age of a connection nor a new network takes the pieces off the one that brings their download.
func TestNekoCDNOldLink(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr)
	conn := cdnDial(t, client)
	if err := cdnEchoes(conn, 1000); err != nil {
		t.Fatal(err)
	}
	conn.(*cdnConn).down.expires = time.Now().Add(-time.Minute)
	for range 3 {
		if err := cdnEchoes(conn, 100<<10); err != nil {
			t.Fatal(err)
		}
	}
	if opened := node.server.opened.Load(); opened != 1 {
		t.Fatal("connections: ", opened)
	}
	if err := cdnEchoes(cdnDial(t, client), 1000); err != nil || node.server.opened.Load() != 2 {
		t.Fatalf("a new session: %d connections, %v", node.server.opened.Load(), err)
	}
}

// After a goodbye with no other connection to be had, the piece waits for one, and the download goes on.
func TestNekoCDNGoodbyeAlone(t *testing.T) {
	node := newCDNNode(t)
	node.piece = func(w http.ResponseWriter, _ *http.Request, n int32) bool {
		if n == 1 {
			w.Header().Set("Connection", "close")
		}
		return false
	}
	client := newCDNClient(t, node.server.addr, func(times *cdnTimes) {
		times.tryAgain = 50 * time.Millisecond
		times.closedFor = 100 * time.Millisecond
	})
	conn := cdnDial(t, client)
	if err := cdnEchoes(conn, 10); err != nil {
		t.Fatal(err)
	}
	connect := client.cdn.connect
	var down atomic.Bool
	down.Store(true)
	client.cdn.connect = func(ctx context.Context, heard *atomic.Int64) (net.Conn, net.Conn, error) {
		if down.Load() {
			return nil, nil, errors.New("network is unreachable")
		}
		return connect(ctx, heard)
	}
	time.AfterFunc(2*time.Second, func() { down.Store(false) })
	time.Sleep(100 * time.Millisecond)
	if err := cdnEchoes(conn, 1000); err != nil {
		t.Fatal(err)
	}
}

// cdnFill takes all of the places, as the uploads of others do.
func cdnFill(places chan struct{}) (empty func()) {
	for range cap(places) {
		places <- struct{}{}
	}
	return func() {
		for range cap(places) {
			<-places
		}
	}
}

// A piece that waits for its place holds up the later ones of its session: the node would wait for it with them, and end
// the session after a while.
func TestNekoCDNInOrder(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr)
	conn := cdnDial(t, client)
	if err := cdnEchoes(conn, 100); err != nil {
		t.Fatal(err)
	}
	empty := cdnFill(client.cdn.sending)
	pieces := node.pieces.Load()
	for _, size := range []int{60 << 10, 100, 100} {
		if _, err := conn.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if came := node.pieces.Load() - pieces; came != 0 {
		t.Fatal("pieces that came before the first: ", came)
	}
	other := cdnDial(t, client)
	if err := cdnEchoes(other, 100); err != nil {
		t.Fatal("the first piece of another: ", err)
	}
	empty()
	if _, err := io.ReadFull(conn, make([]byte, 60<<10+200)); err != nil {
		t.Fatal(err)
	}
	other.Close()
	conn.Close()
	for started := time.Now(); len(client.cdn.sending)+len(client.cdn.large)+len(client.cdn.posts) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Since(started) > 3*time.Second {
			t.Fatal("places not given back")
		}
	}
}

// Behind the uploads of others a closed session stays in line with what was written.
func TestNekoCDNCloseInLine(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr, func(times *cdnTimes) { times.linger = 200 * time.Millisecond })
	conn := cdnDial(t, client)
	if err := cdnEchoes(conn, 100); err != nil {
		t.Fatal(err)
	}
	empty := cdnFill(client.cdn.sending)
	const size = 600 << 10
	if _, err := conn.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	time.Sleep(time.Second)
	empty()
	<-conn.(*cdnConn).ctx.Done()
	echo := node.session(conn.(*cdnConn).id)
	echo.access.Lock()
	defer echo.access.Unlock()
	if echo.bytes != size+100 {
		t.Fatalf("%d of %d bytes", echo.bytes, size+100)
	}
}

// A large piece keeps its place on the way into the network until it stops there.
func TestNekoCDNKeepsPlace(t *testing.T) {
	var moved atomic.Int64
	var left [3]atomic.Bool
	var bodies [3]*cdnBody
	for i := range left {
		bodies[i] = &cdnBody{byteReader: byteReader{data: make([]byte, 96<<10)}, moved: &moved}
		defer bodies[i].keep(func() { left[i].Store(true) })()
	}
	// the first one moves, the second stops, the third waits for the connection
	for step := range 3 {
		for i := range 2 - min(step, 1) {
			if _, err := bodies[i].Read(make([]byte, 16<<10)); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(cdnPieceSlow * 4 / 5)
	}
	if left[0].Load() || !left[1].Load() || left[2].Load() {
		t.Fatal("given back: ", left[0].Load(), left[1].Load(), left[2].Load())
	}
}

// A closed session whose request waits for the connection behind the frames of others is not one that stands still.
func TestNekoCDNCloseBehind(t *testing.T) {
	node := newCDNNode(t)
	gate := make(chan struct{})
	var shut atomic.Bool
	network := newCDNNetwork(t, node.server.addr, func(dst, src net.Conn, _ int32, down bool) {
		if !down {
			_ = src.(*net.TCPConn).SetReadBuffer(64 << 10)
		}
		buffer := make([]byte, 4<<10)
		for {
			n, err := src.Read(buffer)
			if !down && shut.Load() {
				<-gate
			}
			if _, writeErr := dst.Write(buffer[:n]); err != nil || writeErr != nil {
				return
			}
		}
	})
	client := newCDNClient(t, network.addr, func(times *cdnTimes) { times.linger = 500 * time.Millisecond })
	client.cdn.connect = func(ctx context.Context, _ *atomic.Int64) (net.Conn, net.Conn, error) {
		conn, err := N.SystemDialer.DialContext(ctx, "tcp", client.serverAddr)
		if err == nil {
			_ = conn.(*net.TCPConn).SetWriteBuffer(64 << 10)
		}
		return conn, conn, err
	}
	conn, other := cdnDial(t, client).(*cdnConn), cdnDial(t, client)
	for _, c := range []net.Conn{conn, other} {
		if err := cdnEchoes(c, 100); err != nil {
			t.Fatal(err)
		}
	}
	shut.Store(true)
	if _, err := other.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	const size = 200 << 10
	if _, err := conn.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	time.Sleep(1200 * time.Millisecond)
	conn.access.Lock()
	holding, begun := conn.holding, conn.started == conn.number
	conn.access.Unlock()
	close(gate)
	if holding != 1 || begun {
		t.Error("not behind the others: ", holding, begun)
	}
	<-conn.ctx.Done()
	echo := node.session(conn.id)
	echo.access.Lock()
	defer echo.access.Unlock()
	if echo.bytes != size+100 {
		t.Fatalf("%d of %d bytes", echo.bytes, size+100)
	}
}

// A Write that waits for room ends with the session, whose next piece waits for a place.
func TestNekoCDNWriteEnds(t *testing.T) {
	node := newCDNNode(t)
	client := newCDNClient(t, node.server.addr)
	conn := cdnDial(t, client)
	if err := cdnEchoes(conn, 100); err != nil {
		t.Fatal(err)
	}
	defer cdnFill(client.cdn.sending)()
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 2*cdnAhead))
		written <- err
	}()
	time.Sleep(200 * time.Millisecond)
	_ = conn.SetReadDeadline(time.Now().Add(-time.Second))
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("all written")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the Write waits on")
	}
}
