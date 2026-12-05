package include_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A hijacked query's answer, or SERVFAIL, comes before this: the fallback server gives its first server 4 s.
const hijackAnswerWithin = 3 * time.Second

// fakeDoH is a DoH server as Cloudflare's and Quad9's are to an app's padded query: a body over 512 bytes gets
// refusal (Cloudflare answers 413 from 1200 bytes, Quad9 502), a smaller one an address. Broken, it refuses every
// query; silent, it answers none and holds the request until the client gives it up.
type fakeDoH struct {
	*httptest.Server
	refusal int
	broken  atomic.Bool
	silent  atomic.Bool
	release chan struct{}

	access  sync.Mutex
	queries []*mDNS.Msg
	sizes   []int
}

func startFakeDoH(t *testing.T, refusal int) *fakeDoH {
	s := &fakeDoH{refusal: refusal, release: make(chan struct{})}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.access.Lock()
		s.sizes = append(s.sizes, len(body))
		s.access.Unlock()
		if s.silent.Load() {
			select {
			case <-r.Context().Done():
			case <-s.release:
			}
			return
		}
		if s.broken.Load() || len(body) > 512 {
			w.WriteHeader(s.refusal)
			return
		}
		var query mDNS.Msg
		if query.Unpack(body) != nil || len(query.Question) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.access.Lock()
		s.queries = append(s.queries, query.Copy())
		s.access.Unlock()
		response := new(mDNS.Msg)
		response.SetReply(&query)
		response.Answer = []mDNS.RR{&mDNS.A{
			Hdr: mDNS.RR_Header{Name: query.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 300},
			A:   net.IPv4(192, 0, 2, 7),
		}}
		packed, _ := response.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(packed)
	}))
	s.EnableHTTP2 = true
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(func() {
		close(s.release)
		s.Close()
	})
	return s
}

func (s *fakeDoH) seen() ([]*mDNS.Msg, []int) {
	s.access.Lock()
	defer s.access.Unlock()
	return append([]*mDNS.Msg(nil), s.queries...), append([]int(nil), s.sizes...)
}

// serverOptions is the server as a DNS server of the config, by its address, the name its certificate has
// (httptest's, example.com) and that certificate.
func (s *fakeDoH) serverOptions(tag string) map[string]any {
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	portNumber, _ := strconv.Atoi(port)
	return map[string]any{
		"type": "https", "tag": tag, "server": "127.0.0.1", "server_port": portNumber,
		"tls": map[string]any{
			"enabled": true, "server_name": "example.com",
			"certificate": []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))},
		},
	}
}

// startHijackBox is a core as Niko's: a fallback of two DoH servers for every query, a query a DNS rule drops, and
// every connection to port 53 hijacked.
func startHijackBox(t *testing.T, first, second *fakeDoH, timeout string) (context.Context, adapter.Router) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = include.Context(ctx)
	dnsOptions := map[string]any{
		"servers": []any{
			map[string]any{"type": "fallback", "tag": "dns-remote", "servers": []string{"dns-remote-1", "dns-remote-2"}},
			first.serverOptions("dns-remote-1"),
			second.serverOptions("dns-remote-2"),
		},
		"rules":         []any{map[string]any{"domain": []string{"dropped.example"}, "action": "reject", "method": "drop"}},
		"final":         "dns-remote",
		"disable_cache": true,
	}
	if timeout != "" {
		dnsOptions["timeout"] = timeout
	}
	content, err := json.Marshal(map[string]any{
		"log":   map[string]any{"disabled": true},
		"dns":   dnsOptions,
		"route": map[string]any{"rules": []any{map[string]any{"port": []int{53}, "action": "hijack-dns"}}},
	})
	require.NoError(t, err)
	var options option.Options
	require.NoError(t, options.UnmarshalJSONContext(ctx, content))
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { instance.Close() })
	return ctx, service.FromContext[adapter.Router](ctx)
}

func queryFor(t *testing.T, name string, id uint16) []byte {
	t.Helper()
	query := new(mDNS.Msg)
	query.SetQuestion(name, mDNS.TypeA)
	query.Id = id
	packed, err := query.Pack()
	require.NoError(t, err)
	return packed
}

// paddedQuery is an app's query of 1400 bytes: a UDP size, the DO bit, a client subnet, and EDNS0 padding.
func paddedQuery(t *testing.T, name string, id uint16) []byte {
	t.Helper()
	query := new(mDNS.Msg)
	query.SetQuestion(name, mDNS.TypeA)
	query.Id = id
	query.SetEdns0(1232, true)
	opt := query.IsEdns0()
	opt.Option = append(opt.Option, &mDNS.EDNS0_SUBNET{
		Code: mDNS.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0).To4(),
	})
	opt.Option = append(opt.Option, &mDNS.EDNS0_PADDING{Padding: make([]byte, 1400-query.Len()-4)})
	packed, err := query.Pack()
	require.NoError(t, err)
	require.Len(t, packed, 1400)
	return packed
}

func answerOf(t *testing.T, packet []byte, id uint16) *mDNS.Msg {
	t.Helper()
	var response mDNS.Msg
	require.NoError(t, response.Unpack(packet))
	require.True(t, response.Response)
	require.Equal(t, id, response.Id)
	return &response
}

// packetCatcher is the TUN's writer of HijackDNSPacket's answers.
type packetCatcher chan []byte

func (c packetCatcher) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	c <- bytes.Clone(buffer.Bytes())
	buffer.Release()
	return nil
}

func (c packetCatcher) next(t *testing.T, within time.Duration) []byte {
	t.Helper()
	select {
	case packet := <-c:
		return packet
	case <-time.After(within):
		t.Fatalf("no answer within %s", within)
		return nil
	}
}

func tunMetadata() adapter.InboundContext {
	return adapter.InboundContext{
		Inbound: "tun-in", InboundType: C.TypeTun, Network: N.NetworkUDP,
		Source:      M.ParseSocksaddr("172.19.0.1:40000"),
		Destination: M.ParseSocksaddr("172.19.0.2:53"),
	}
}

func mixedMetadata(network string) adapter.InboundContext {
	return adapter.InboundContext{
		Inbound: "mixed-in", InboundType: C.TypeMixed, Network: network,
		Source:      M.ParseSocksaddr("127.0.0.1:40000"),
		Destination: M.ParseSocksaddr("1.1.1.1:53"),
	}
}

// chanPacketConn is an inbound's packet connection to port 53: the app's queries come in by in, the answers go out
// by out. It has no read waiter of its own, so the DNS handler reads it with ReadPacket.
type chanPacketConn struct {
	in, out chan []byte
	done    chan struct{}
	once    sync.Once
}

func newChanPacketConn() *chanPacketConn {
	return &chanPacketConn{in: make(chan []byte, 4), out: make(chan []byte, 4), done: make(chan struct{})}
}

func (c *chanPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case packet := <-c.in:
		_, err := buffer.Write(packet)
		return M.ParseSocksaddr("1.1.1.1:53"), err
	case <-c.done:
		return M.Socksaddr{}, net.ErrClosed
	}
}

func (c *chanPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	select {
	case c.out <- bytes.Clone(buffer.Bytes()):
		return nil
	case <-c.done:
		return net.ErrClosed
	}
}

func (c *chanPacketConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

func (c *chanPacketConn) closed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *chanPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}
func (c *chanPacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *chanPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *chanPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func (c *chanPacketConn) next(t *testing.T, within time.Duration) []byte {
	t.Helper()
	select {
	case packet := <-c.out:
		return packet
	case <-c.done:
		t.Fatal("the connection was closed without an answer")
		return nil
	case <-time.After(within):
		t.Fatalf("no answer within %s", within)
		return nil
	}
}

// waiterPacketConn is chanPacketConn with a read waiter, which the DNS handler takes when there is one.
type waiterPacketConn struct {
	*chanPacketConn
	options N.ReadWaitOptions
}

func (c *waiterPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.options = options
	return false
}

func (c *waiterPacketConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	select {
	case packet := <-c.in:
		buffer := c.options.NewPacketBuffer()
		buffer.Write(packet)
		c.options.PostReturn(buffer)
		return buffer, M.ParseSocksaddr("1.1.1.1:53"), nil
	case <-c.done:
		return nil, M.Socksaddr{}, net.ErrClosed
	}
}

func writeStreamQuery(t *testing.T, conn net.Conn, query []byte) {
	t.Helper()
	conn.SetWriteDeadline(time.Now().Add(hijackAnswerWithin))
	_, err := conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(query))))
	require.NoError(t, err)
	_, err = conn.Write(query)
	require.NoError(t, err)
}

func readStreamAnswer(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(hijackAnswerWithin))
	var length uint16
	require.NoError(t, binary.Read(conn, binary.BigEndian, &length), "the connection gave no answer")
	answer := make([]byte, length)
	_, err := io.ReadFull(conn, answer)
	require.NoError(t, err)
	return answer
}

// An app's padded query of 1400 bytes, hijacked, is answered: it goes to the first DoH server without its padding
// (Cloudflare would answer it 413, and Quad9 after it 502), with its UDP size, DO bit and client subnet.
func TestNekoDNSHijackPaddedQuery(t *testing.T) {
	first := startFakeDoH(t, http.StatusRequestEntityTooLarge)
	second := startFakeDoH(t, http.StatusBadGateway)
	ctx, router := startHijackBox(t, first, second, "")

	answers := make(packetCatcher, 1)
	router.HijackDNSPacket(ctx, paddedQuery(t, "example.com.", 0x4e4b), answers, tunMetadata())
	response := answerOf(t, answers.next(t, hijackAnswerWithin), 0x4e4b)
	require.Equal(t, mDNS.RcodeSuccess, response.Rcode)
	require.Len(t, response.Answer, 1)
	require.Equal(t, "192.0.2.7", response.Answer[0].(*mDNS.A).A.String())

	queries, sizes := first.seen()
	require.Len(t, queries, 1)
	require.Less(t, sizes[0], 100)
	opt := queries[0].IsEdns0()
	require.NotNil(t, opt)
	require.True(t, opt.Do())
	require.Equal(t, uint16(1232), opt.UDPSize())
	require.Len(t, opt.Option, 1)
	subnet := opt.Option[0].(*mDNS.EDNS0_SUBNET)
	require.Equal(t, uint8(24), subnet.SourceNetmask)
	require.Equal(t, "192.0.2.0", subnet.Address.String())
	_, secondSizes := second.seen()
	require.Empty(t, secondSizes)
}

// With every DoH server failing, a hijacked query is answered SERVFAIL at once on each way a query is hijacked: the
// TUN's packet, a packet connection (read by ReadPacket, or by its read waiter) and a stream; the connections stay
// open for the next query. A query a DNS rule drops is still not answered.
func TestNekoDNSHijackServerFailure(t *testing.T) {
	first := startFakeDoH(t, http.StatusRequestEntityTooLarge)
	second := startFakeDoH(t, http.StatusBadGateway)
	first.broken.Store(true)
	second.broken.Store(true)
	ctx, router := startHijackBox(t, first, second, "")

	t.Run("tun", func(t *testing.T) {
		answers := make(packetCatcher, 1)
		router.HijackDNSPacket(ctx, queryFor(t, "example.com.", 0x0101), answers, tunMetadata())
		require.Equal(t, mDNS.RcodeServerFailure, answerOf(t, answers.next(t, hijackAnswerWithin), 0x0101).Rcode)
	})

	t.Run("tun dropped", func(t *testing.T) {
		answers := make(packetCatcher, 1)
		router.HijackDNSPacket(ctx, queryFor(t, "dropped.example.", 0x0102), answers, tunMetadata())
		select {
		case packet := <-answers:
			t.Fatalf("a dropped query answered: %x", packet)
		case <-time.After(500 * time.Millisecond):
		}
	})

	for _, withWaiter := range []bool{false, true} {
		name := "packet connection"
		if withWaiter {
			name += " with a read waiter"
		}
		t.Run(name, func(t *testing.T) {
			plain := newChanPacketConn()
			var conn N.PacketConn = plain
			if withWaiter {
				conn = &waiterPacketConn{chanPacketConn: plain}
			}
			_, created := bufio.CreatePacketReadWaiter(conn)
			require.Equal(t, withWaiter, created)
			defer plain.Close()
			go router.RoutePacketConnectionEx(ctx, conn, mixedMetadata(N.NetworkUDP), func(error) { plain.Close() })
			for _, id := range []uint16{0x0201, 0x0202} {
				plain.in <- queryFor(t, "example.com.", id)
				require.Equal(t, mDNS.RcodeServerFailure, answerOf(t, plain.next(t, hijackAnswerWithin), id).Rcode)
			}
			require.False(t, plain.closed())
		})
	}

	t.Run("stream", func(t *testing.T) {
		app, inbound := net.Pipe()
		defer app.Close()
		go router.RouteConnectionEx(ctx, inbound, mixedMetadata(N.NetworkTCP), func(error) { inbound.Close() })
		for _, id := range []uint16{0x0301, 0x0302} {
			writeStreamQuery(t, app, queryFor(t, "example.com.", id))
			require.Equal(t, mDNS.RcodeServerFailure, answerOf(t, readStreamAnswer(t, app), id).Rcode)
		}
	})
}

// DoH servers that answer nothing fail the query at its deadline (the DNS client's timeout, 1 s here): that is a
// failure too, and the app hears SERVFAIL then.
func TestNekoDNSHijackServerFailureOnTimeout(t *testing.T) {
	first := startFakeDoH(t, http.StatusRequestEntityTooLarge)
	second := startFakeDoH(t, http.StatusBadGateway)
	first.silent.Store(true)
	second.silent.Store(true)
	ctx, router := startHijackBox(t, first, second, "1s")

	startAt := time.Now()
	answers := make(packetCatcher, 1)
	router.HijackDNSPacket(ctx, queryFor(t, "example.com.", 0x0401), answers, tunMetadata())
	require.Equal(t, mDNS.RcodeServerFailure, answerOf(t, answers.next(t, hijackAnswerWithin), 0x0401).Rcode)
	require.GreaterOrEqual(t, time.Since(startAt), 900*time.Millisecond)
	_, firstSizes := first.seen()
	_, secondSizes := second.seen()
	require.Len(t, firstSizes, 1)
	require.Len(t, secondSizes, 1)
}
