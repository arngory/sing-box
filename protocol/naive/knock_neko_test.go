//go:build with_naive_outbound && with_purego && with_gvisor

package naive_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/waiter"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/naive"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A port knock and `nc -z` through naive under a TUN (neko). An app's stack and the TUN's gVisor stack are joined by a
// link in memory, the TUN's connections go to the box's router as the tun inbound hands them over, and the box's
// naive outbound carries them to a node on loopback. The node is the test's own: it answers a CONNECT after its dial
// where the client asks for that (niko-ack: 1, raycontrol naive-uot-v1 §4.1), as rayd naive does, which the core's
// naive inbound does not.

const (
	knockMTU = 1500
	// the app's address on the link and the address its connections go to: the TUN's stack takes any, the router
	// sends it to loopback (override_address), where the destinations listen
	knockAppAddress  = "172.19.0.2"
	knockDestination = "198.51.100.7"
)

// knockLink is the TUN's device for its gVisor stack: packets in memory instead of a file descriptor.
type knockLink struct {
	endpoint *channel.Endpoint
}

func (l *knockLink) Read(p []byte) (int, error)                       { return 0, os.ErrInvalid }
func (l *knockLink) Write(p []byte) (int, error)                      { return len(p), nil }
func (l *knockLink) Name() (string, error)                            { return "knock0", nil }
func (l *knockLink) Start() error                                     { return nil }
func (l *knockLink) Close() error                                     { return nil }
func (l *knockLink) UpdateRouteOptions(tun.Options) error             { return nil }
func (l *knockLink) WritePacket(pkt *stack.PacketBuffer) (int, error) { return pkt.Size(), nil }
func (l *knockLink) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return l.endpoint, stack.NICOptions{}, nil
}

// knockHandler hands the TUN's connections to the router as protocol/tun's inbound does.
type knockHandler struct {
	ctx    context.Context
	router adapter.Router
	// the connections the router has not finished with
	open atomic.Int32
}

func (h *knockHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return adapter.JudgeFlow(h.router, adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun}, network, source, destination, firstPacket)
}

func (h *knockHandler) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
}

func (h *knockHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = "tun-in"
	metadata.InboundType = C.TypeTun
	metadata.Source = source
	metadata.Destination = destination
	h.open.Add(1)
	finished := sync.OnceFunc(func() { h.open.Add(-1) })
	h.router.RouteConnectionEx(log.ContextWithNewID(h.ctx), conn, metadata, func(err error) {
		finished()
		if onClose != nil {
			onClose(err)
		}
	})
}

// settle waits for the router to finish with every connection.
func (h *knockHandler) settle(wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for h.open.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return h.open.Load() == 0
}

func (h *knockHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	conn.Close()
}

// knockPump carries packets one way between the two stacks.
func knockPump(ctx context.Context, from, to *channel.Endpoint) {
	for {
		pkt := from.ReadContext(ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		protocol := pkt.NetworkProtocolNumber
		pkt.DecRef()
		arrived := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithView(view)})
		to.InjectInbound(protocol, arrived)
		arrived.DecRef()
	}
}

// knockApp is the app's side: a stack of its own whose every connection goes into the TUN.
type knockApp struct {
	stack *stack.Stack
}

func knockStartApp(t *testing.T, router adapter.Router) *knockApp {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	appEnd := channel.New(512, knockMTU, "")
	tunEnd := channel.New(512, knockMTU, "")
	go knockPump(ctx, appEnd, tunEnd)
	go knockPump(ctx, tunEnd, appEnd)

	handler := &knockHandler{ctx: ctx, router: router}
	tunStack, err := tun.NewGVisor(tun.StackOptions{
		Context: ctx,
		Tun:     &knockLink{endpoint: tunEnd},
		TunOptions: tun.Options{
			Name:         "knock0",
			MTU:          knockMTU,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		},
		UDPTimeout: time.Minute,
		Handler:    handler,
		Logger:     logger.NOP(),
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err = tunStack.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}

	appStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	if tcpipErr := appStack.CreateNIC(1, appEnd); tcpipErr != nil {
		cancel()
		t.Fatal(tcpipErr)
	}
	if tcpipErr := appStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(netip.MustParseAddr(knockAppAddress).As4()).WithPrefix(),
	}, stack.AddressProperties{}); tcpipErr != nil {
		cancel()
		t.Fatal(tcpipErr)
	}
	appStack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	t.Cleanup(func() {
		// the box closes after this, and the naive client must not close with a dial or a stream's close still on
		// its way: the library then crashes now and then (a segmentation fault on one of its threads, also before
		// CloseWrite was there: cronet-go 3cd2371). NEKO_KNOCK_NO_SETTLE=1 leaves the wait out, to see it
		if os.Getenv("NEKO_KNOCK_NO_SETTLE") == "" && !handler.settle(knockReachTimeout) {
			t.Logf("%d connections still with the router at the end", handler.open.Load())
		}
		cancel()
		tunStack.Close()
		appStack.Close()
	})
	return &knockApp{stack: appStack}
}

func (a *knockApp) address(port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(netip.MustParseAddr(knockDestination).As4()), Port: port}
}

// connect is an app's connect(): the connection, or the error its stack gives it (a refusal is "connection refused")
func (a *knockApp) connect(port uint16, timeout time.Duration) (*gonet.TCPConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return gonet.DialContextTCP(ctx, a.stack, a.address(port), ipv4.ProtocolNumber)
}

// knock is the knock tool's: a non-blocking connect() and a close() at once, so only the SYN leaves
func (a *knockApp) knock(t *testing.T, port uint16) {
	t.Helper()
	var wq waiter.Queue
	endpoint, tcpipErr := a.stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if tcpipErr != nil {
		t.Fatal(tcpipErr)
	}
	tcpipErr = endpoint.Connect(a.address(port))
	if _, started := tcpipErr.(*tcpip.ErrConnectStarted); tcpipErr != nil && !started {
		t.Fatal(tcpipErr)
	}
	endpoint.Close()
}

// knockTarget is a destination: a listener on loopback that counts what reaches it, and when
type knockTarget struct {
	port     uint16
	accepted atomic.Int32
	first    atomic.Int64
	serve    func(conn net.Conn)
}

func knockStartTarget(t *testing.T, serve func(conn net.Conn)) *knockTarget {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	target := &knockTarget{port: uint16(listener.Addr().(*net.TCPAddr).Port), serve: serve}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			target.first.CompareAndSwap(0, time.Now().UnixNano())
			target.accepted.Add(1)
			go func() {
				defer conn.Close()
				if target.serve != nil {
					target.serve(conn)
				} else {
					_, _ = io.Copy(io.Discard, conn)
				}
			}()
		}
	}()
	return target
}

// reached waits for a connection at the target
func (k *knockTarget) reached(wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if k.accepted.Load() > 0 {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return k.accepted.Load() > 0
}

// naive's padding of the first frames each way (kVariant1): two bytes of length, one of padding's
const knockPaddedFrames = 8

type knockPaddedReader struct {
	reader    io.Reader
	frames    int
	remaining int
	padding   int
}

func (r *knockPaddedReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		if r.padding > 0 {
			if _, err := io.CopyN(io.Discard, r.reader, int64(r.padding)); err != nil {
				return 0, err
			}
			r.padding = 0
		}
		if r.frames == knockPaddedFrames {
			return r.reader.Read(p)
		}
		var head [3]byte
		if _, err := io.ReadFull(r.reader, head[:]); err != nil {
			return 0, err
		}
		r.frames++
		r.remaining = int(binary.BigEndian.Uint16(head[:2]))
		r.padding = int(head[2])
		if r.remaining == 0 {
			return r.Read(p)
		}
	}
	if len(p) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.reader.Read(p)
	r.remaining -= n
	return n, err
}

type knockPaddedWriter struct {
	writer  io.Writer
	flusher http.Flusher
	frames  int
}

func (w *knockPaddedWriter) Write(p []byte) (int, error) {
	defer w.flusher.Flush()
	if w.frames == knockPaddedFrames {
		return w.writer.Write(p)
	}
	written := 0
	for len(p) > 0 && w.frames < knockPaddedFrames {
		chunk := p
		if len(chunk) > 65535 {
			chunk = chunk[:65535]
		}
		frame := make([]byte, 3, 3+len(chunk)+1)
		binary.BigEndian.PutUint16(frame, uint16(len(chunk)))
		frame[2] = 1
		frame = append(append(frame, chunk...), 0)
		if _, err := w.writer.Write(frame); err != nil {
			return written, err
		}
		w.frames++
		written += len(chunk)
		p = p[len(chunk):]
	}
	if len(p) > 0 {
		n, err := w.writer.Write(p)
		return written + n, err
	}
	return written, nil
}

// knockNode is a naive server as rayd's: HTTP/2 over TLS, a CONNECT answered 200 before the dial, or after it for a
// client that sent niko-ack: 1 (a refused destination is then a 502 with niko-ack: refused). The client's end of the
// upload half-closes the destination, and the tunnel lasts until the destination is done.
type knockNode struct {
	port uint16
	// the tunnels it has open: a user's connections at a node
	open atomic.Int32
}

// drained waits for the node to have no tunnel open.
func (n *knockNode) drained(wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for n.open.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return n.open.Load() == 0
}

func knockStartNode(t *testing.T, pki nekoPKI) *knockNode {
	t.Helper()
	certificate, err := tls.X509KeyPair([]byte(pki.certPEM), []byte(pki.keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	node := &knockNode{port: uint16(listener.Addr().(*net.TCPAddr).Port)}
	server := &http.Server{Handler: http.HandlerFunc(node.serve), ErrorLog: nil}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Close() })
	return node
}

func (n *knockNode) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.NotFound(w, r)
		return
	}
	flusher := w.(http.Flusher)
	ack := r.Header.Get("niko-ack") == "1"
	accept := func() {
		w.Header().Set("Padding", strings.Repeat("~", 32))
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
	}
	if !ack {
		accept()
	}
	var dialer net.Dialer
	dialCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	out, err := dialer.DialContext(dialCtx, "tcp", r.Host)
	cancel()
	if err != nil {
		if ack && r.Context().Err() == nil {
			w.Header().Set("niko-ack", "refused")
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		panic(http.ErrAbortHandler)
	}
	defer out.Close()
	n.open.Add(1)
	defer n.open.Add(-1)
	if ack {
		accept()
	}
	go func() {
		// the client's end of the upload half-closes the destination; a stream that broke off closes it (below)
		if _, upErr := io.Copy(out, &knockPaddedReader{reader: r.Body}); upErr == nil {
			_ = out.(*net.TCPConn).CloseWrite()
		}
	}()
	down := make(chan struct{})
	go func() {
		_, _ = io.Copy(&knockPaddedWriter{writer: w, flusher: flusher}, out)
		close(down)
	}()
	select {
	case <-down:
	case <-r.Context().Done():
	}
}

// what the router sniffs of the TUN's connections
const (
	// nothing
	knockSniffNone = iota
	// every connection, as Niko's config does without honest connect: {"inbound": ..., "action": "sniff"}
	knockSniffAll
	// UDP, and TCP to ports 80 and 443 alone, as Niko's config does with honest connect
	knockSniffWeb
)

type knockOptions struct {
	sniff int
	// await_dial: the dial returns after the node's answer to the CONNECT (honest connect)
	await bool
}

func (o knockOptions) String() string {
	return fmt.Sprintf("sniff %s, await_dial %t", [...]string{"nothing", "everything", "80 and 443"}[o.sniff], o.await)
}

func knockSniffRule(network string, ports ...uint16) option.Rule {
	rule := option.RawDefaultRule{Inbound: badoption.Listable[string]{"tun-in"}, Port: ports}
	if network != "" {
		rule.Network = badoption.Listable[string]{network}
	}
	return option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
		RawDefaultRule: rule,
		RuleAction:     option.RuleAction{Action: C.RuleActionTypeSniff},
	}}
}

// knockClient: a box with the naive outbound to the node, and an app whose connections go through its router
func knockClient(t *testing.T, pki nekoPKI, node uint16, options knockOptions) *knockApp {
	t.Helper()
	var rules []option.Rule
	switch options.sniff {
	case knockSniffAll:
		rules = append(rules, knockSniffRule(""))
	case knockSniffWeb:
		rules = append(rules, knockSniffRule(N.NetworkUDP), knockSniffRule(N.NetworkTCP, 80, 443))
	}
	rules = append(rules, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{Inbound: badoption.Listable[string]{"tun-in"}},
		RuleAction: option.RuleAction{
			Action: C.RuleActionTypeRoute,
			RouteOptions: option.RouteActionOptions{
				Outbound:                     "naive-out",
				RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{OverrideAddress: "127.0.0.1"},
			},
		},
	}})
	instance := nekoStartBox(t, option.Options{
		Outbounds: []option.Outbound{
			{Type: C.TypeDirect, Tag: "direct"},
			{
				Type: C.TypeNaive,
				Tag:  "naive-out",
				Options: &option.NaiveOutboundOptions{
					ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: node},
					Username:      "niko",
					Password:      "naive-test",
					AwaitDial:     options.await,
					OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
						Enabled: true, ServerName: nekoNaiveName, Certificate: badoption.Listable[string]{pki.caPEM},
					}},
				},
			},
		},
		Route: &option.RouteOptions{Rules: rules, Final: "direct"},
	})
	return knockStartApp(t, instance.Router())
}

const (
	knockConnectTimeout = 15 * time.Second
	knockReachTimeout   = 10 * time.Second
)

func knockRefused(err error) bool {
	return err != nil && strings.Contains(err.Error(), "connection refused")
}

// TestNekoKnockConnectAndClose: an app that connects and closes at once (nc -z, a port knock by a full connect)
// reaches the port through the node, whatever the router sniffs and whether the dial waits for the node. The copy
// used to close the stream when the app's side ended, which cancels it: with sniffing the CONNECT was cancelled
// before it left, and the node never dialed. The app's end is the stream's half-close now (the library's CloseWrite: the
// copy unwraps the outbound's connection to the library's own, whose writer the wrappers leave replaceable), so
// the CONNECT leaves first, also on a session that is still being opened.
func TestNekoKnockConnectAndClose(t *testing.T) {
	pki := nekoMakePKI(t)
	node := knockStartNode(t, pki)
	for _, options := range []knockOptions{
		{knockSniffAll, false}, {knockSniffNone, false}, {knockSniffWeb, false},
		{knockSniffAll, true}, {knockSniffNone, true}, {knockSniffWeb, true},
	} {
		t.Run(options.String(), func(t *testing.T) {
			app := knockClient(t, pki, node.port, options)
			// twice: over a session that is not there yet, and over one that is
			for _, session := range []string{"a new session", "the session there"} {
				target := knockStartTarget(t, nil)
				conn, err := app.connect(target.port, knockConnectTimeout)
				if err != nil {
					t.Fatalf("%s: connect to an open port: %v", session, err)
				}
				conn.Close()
				if !target.reached(knockReachTimeout) {
					t.Fatalf("%s: the app connected and closed, and nothing reached the port", session)
				}
			}
		})
	}
}

// TestNekoKnockHalfClose: an app that sends its request, ends its side and reads the answer gets the answer. The
// destination here answers only once it has read the request to its end, so the answer says the app's FIN went all
// the way: to the node as the stream's end, and from the node to the destination as a FIN. Before, the stream was
// cancelled at the app's FIN and the answer was lost.
func TestNekoKnockHalfClose(t *testing.T) {
	pki := nekoMakePKI(t)
	node := knockStartNode(t, pki)
	for _, options := range []knockOptions{
		{knockSniffAll, false}, {knockSniffNone, false}, {knockSniffAll, true}, {knockSniffWeb, true},
	} {
		t.Run(options.String(), func(t *testing.T) {
			app := knockClient(t, pki, node.port, options)
			target := knockStartTarget(t, func(conn net.Conn) {
				request, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("answer to "), request...))
			})
			// more frames than naive pads, so the end goes both through the padding and past it
			for _, frames := range []int{1, knockPaddedFrames + 2} {
				conn, err := app.connect(target.port, knockConnectTimeout)
				if err != nil {
					t.Fatal(err)
				}
				var request []byte
				for frame := range frames {
					part := []byte(fmt.Sprintf("part %d;", frame))
					request = append(request, part...)
					if _, err = conn.Write(part); err != nil {
						t.Fatal(err)
					}
					// each its own segment, so its own frame of the tunnel
					time.Sleep(20 * time.Millisecond)
				}
				if err = conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				_ = conn.SetReadDeadline(time.Now().Add(knockReachTimeout))
				answer, err := io.ReadAll(conn)
				conn.Close()
				if err != nil || string(answer) != "answer to "+string(request) {
					t.Fatalf("%d frames: the answer after the app's FIN: %q, %v", frames, answer, err)
				}
			}
		})
	}
}

// TestNekoKnockHalfCloseLinger: a stream the app half-closed lasts only HalfCloseLinger with nothing from the node
// (here a short one). A destination that takes the FIN and stays silent has the stream reset: the app's connection
// ends and the node has no tunnel left, the user's slot free. One that answers a byte every half a linger is read to
// its end, and so is a long answer the app leaves unread for several lingers; and a connection the app never
// half-closed stays through a silence of several lingers.
func TestNekoKnockHalfCloseLinger(t *testing.T) {
	const linger = 600 * time.Millisecond
	t.Cleanup(naive.SetHalfCloseLinger(linger))
	pki := nekoMakePKI(t)
	node := knockStartNode(t, pki)
	app := knockClient(t, pki, node.port, knockOptions{knockSniffNone, false})
	open := func(t *testing.T, target *knockTarget) *gonet.TCPConn {
		t.Helper()
		conn, err := app.connect(target.port, knockConnectTimeout)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if _, err = conn.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		return conn
	}

	t.Run("a destination that takes the FIN and stays silent", func(t *testing.T) {
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		target := knockStartTarget(t, func(conn net.Conn) {
			_, _ = io.ReadAll(conn)
			<-release
		})
		conn := open(t, target)
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		ended := time.Now()
		if !target.reached(knockReachTimeout) || node.open.Load() != 1 {
			t.Fatalf("the node's tunnels after the app's FIN: %d", node.open.Load())
		}
		_ = conn.SetReadDeadline(time.Now().Add(knockReachTimeout))
		n, err := conn.Read(make([]byte, 16))
		if n != 0 || errors.Is(err, os.ErrDeadlineExceeded) || isTimeout(err) {
			t.Fatalf("the app's connection after the linger: %d bytes, %v", n, err)
		}
		if lasted := time.Since(ended); lasted < linger {
			t.Fatalf("the stream was given up after %v, before the linger's %v", lasted, linger)
		}
		if !node.drained(knockReachTimeout) {
			t.Fatalf("the node still has %d tunnels: the stream was not reset", node.open.Load())
		}
	})

	t.Run("an answer that trickles", func(t *testing.T) {
		const trickles = 6
		target := knockStartTarget(t, func(conn net.Conn) {
			_, _ = io.ReadAll(conn)
			for range trickles {
				time.Sleep(linger / 2)
				if _, err := conn.Write([]byte{'.'}); err != nil {
					return
				}
			}
		})
		conn := open(t, target)
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		_ = conn.SetReadDeadline(time.Now().Add(knockReachTimeout))
		answer, err := io.ReadAll(conn)
		if err != nil || len(answer) != trickles {
			t.Fatalf("the trickled answer: %q, %v", answer, err)
		}
		if lasted := time.Since(started); lasted < 2*linger {
			t.Fatalf("the answer took %v: not past the linger's %v", lasted, linger)
		}
	})

	t.Run("an app slow to read a long answer", func(t *testing.T) {
		// an answer longer than what the TUN's stack and the app hold: the copy waits on the app, not on the node,
		// and the app comes for the rest three lingers later (frozen in the background, a player with its buffer
		// full). The node was never silent while the copy read, so the answer is read whole
		const size = 16 << 20
		target := knockStartTarget(t, func(conn net.Conn) {
			_, _ = io.ReadAll(conn)
			_, _ = conn.Write(make([]byte, size))
		})
		conn := open(t, target)
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * linger)
		_ = conn.SetReadDeadline(time.Now().Add(knockReachTimeout))
		if n, err := io.Copy(io.Discard, conn); err != nil || n != size {
			t.Fatalf("the answer read after %v: %d of its %d bytes, %v", 3*linger, n, size, err)
		}
	})

	t.Run("a connection never half-closed", func(t *testing.T) {
		target := knockStartTarget(t, func(conn net.Conn) { _, _ = io.Copy(conn, conn) })
		conn := open(t, target)
		echo := make([]byte, len("request"))
		_ = conn.SetReadDeadline(time.Now().Add(knockReachTimeout))
		if _, err := io.ReadFull(conn, echo); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * linger)
		if _, err := conn.Write([]byte("again!!")); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(knockReachTimeout))
		if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != "again!!" {
			t.Fatalf("after %v of silence: %q, %v", 3*linger, echo, err)
		}
	})
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// TestNekoKnockHonestConnect: with await_dial and no sniffing of the port, the app's connect is the node's own: a
// port nothing listens on refuses it (the TUN's stack has not answered the SYN yet, and resets it), an open one
// takes it, and the knock tool's SYN alone, its socket closed at once, still gets its dial at the node. That is what
// Niko's config relies on when honest connect narrows sniffing to TCP 80 and 443 (ConfigBuilder, nikoconf): a sniff
// action reads the app's first bytes, for which the TUN's stack must finish the handshake itself before any dial.
func TestNekoKnockHonestConnect(t *testing.T) {
	pki := nekoMakePKI(t)
	node := knockStartNode(t, pki)
	for _, sniff := range []int{knockSniffNone, knockSniffWeb} {
		options := knockOptions{sniff, true}
		t.Run(options.String(), func(t *testing.T) {
			app := knockClient(t, pki, node.port, options)

			open := knockStartTarget(t, nil)
			conn, err := app.connect(open.port, knockConnectTimeout)
			if err != nil {
				t.Fatalf("an open port: %v", err)
			}
			// the node's dial came before the app's connect returned
			if open.accepted.Load() == 0 && !open.reached(time.Second) {
				t.Fatal("an open port: connected before the node reached it")
			}
			conn.Close()

			closed := nekoFreePort(t, N.NetworkTCP)
			conn, err = app.connect(closed, knockConnectTimeout)
			if err == nil {
				conn.Close()
				t.Fatal("a port nothing listens on: the app's connect succeeded")
			}
			if !knockRefused(err) {
				t.Fatalf("a port nothing listens on: %v, want a refusal", err)
			}

			knocked := knockStartTarget(t, nil)
			app.knock(t, knocked.port)
			if !knocked.reached(knockReachTimeout) {
				t.Fatal("a knock's SYN did not get its dial at the node")
			}
		})
	}
	// what sniffing every connection costs, for the record: the same refused port reads as open
	app := knockClient(t, pki, node.port, knockOptions{knockSniffAll, true})
	conn, err := app.connect(nekoFreePort(t, N.NetworkTCP), knockConnectTimeout)
	if err == nil {
		conn.Close()
	}
	t.Logf("with every connection sniffed, a port nothing listens on: connect gave %v", err)
}
