//go:build with_naive_outbound && with_purego && with_gvisor

package naive_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/naive"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// app-attest-v1 through the outbound and its library, against a node of this test's (neko): the proof stream of §4,
// the tag of §5 and the refusals of §7.3.

const attestTestNode = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"

// attestApp is the app's side: a device key of the test's, and what it heard.
type attestApp struct {
	key      *ecdsa.PrivateKey
	keyID    []byte
	access   sync.Mutex
	refused  []string
	register int
	// previous: the key before this one, nil for none
	previous   *ecdsa.PrivateKey
	previousID []byte
	// delay: how long a signature takes
	delay time.Duration
	hang  atomic.Bool
}

func newAttestApp(t *testing.T) *attestApp {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyID := sha256.Sum256(spki)
	return &attestApp{key: key, keyID: keyID[:]}
}

func (a *attestApp) AttestSign(nodeID string, message []byte, previous bool) ([]byte, []byte, error) {
	if nodeID != attestTestNode {
		return nil, nil, errors.New("no key for this node")
	}
	time.Sleep(a.delay)
	for a.hang.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	a.access.Lock()
	key, keyID := a.key, a.keyID
	if previous && a.previous != nil {
		key, keyID = a.previous, a.previousID
	}
	a.access.Unlock()
	sum := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	return keyID, signature, err
}

func (a *attestApp) AttestRefused(outbound string, refused string, udp bool) {
	a.access.Lock()
	a.refused = append(a.refused, refused)
	a.access.Unlock()
}

func (a *attestApp) AttestRegister(nodeID string) {
	a.access.Lock()
	a.register++
	a.access.Unlock()
}

func (a *attestApp) heard() []string {
	a.access.Lock()
	defer a.access.Unlock()
	return append([]string(nil), a.refused...)
}

// attestNode is a naive node with app-attest: a proof makes its connection attested, a CONNECT with a tag in a
// connection that is not is 403 attest-required, and strict refuses an untagged one there with 403 attest.
type attestNode struct {
	port    uint16
	key     *ecdsa.PublicKey
	keyID   []byte
	binding []byte
	strict  bool
	// open: a relay's entry whose exit has app-attest off, the proof stream refused as any name it does not serve
	open bool
	// stranger: the site's answer to everything, the password being none of the entry's
	stranger bool
	// asked: the proof streams it refused
	asked atomic.Int32
	// never: every proof answered 0x01, the key unknown
	unknown bool
	// learning: the same while it is set
	learning atomic.Bool
	proofs   atomic.Int32
	tags     sync.Map // tag -> count
	// epoch: a proof holds for the epoch it was made in; a new one stands for the node's restart
	epoch atomic.Int32
	// flows: the CONNECTs but the proof's; answer, where set, answers them in the node's place
	flows  atomic.Int32
	answer func(w http.ResponseWriter, r *http.Request)
	// the same of connect-udp requests, over QUIC (startAttestUDP), and its connections
	udpFlows  atomic.Int32
	udpAnswer func(w http.ResponseWriter, r *http.Request)
	udpConns  atomic.Int32
	udpProofs atomic.Int32
}

type attestConnKey struct{}

type attestConnState struct {
	access   sync.Mutex
	nonce    []byte
	attested bool
	epoch    int32
}

func startAttestNode(t *testing.T, pki nekoPKI, node *attestNode) {
	t.Helper()
	certificate, err := tls.X509KeyPair([]byte(pki.certPEM), []byte(pki.keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	node.port = uint16(listener.Addr().(*net.TCPAddr).Port)
	server := &http.Server{
		Handler: http.HandlerFunc(node.serve),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, attestConnKey{}, &attestConnState{})
		},
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Close() })
}

func (n *attestNode) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.NotFound(w, r)
		return
	}
	state := r.Context().Value(attestConnKey{}).(*attestConnState)
	refuse := func(why string) {
		w.Header().Set("Padding", strings.Repeat("~", 16))
		w.Header().Set("Niko-Refused", why)
		w.WriteHeader(http.StatusForbidden)
	}
	if n.stranger {
		n.asked.Add(1)
		http.NotFound(w, r)
		return
	}
	if r.Host == "attest.niko.arpa:0" {
		if r.ProtoMajor == 3 {
			n.udpProofs.Add(1)
		}
		if n.open {
			n.asked.Add(1)
			refuse("policy")
			return
		}
		n.prove(w, r, state)
		return
	}
	flows, answer, serve := &n.flows, n.answer, n.relay
	if r.ProtoMajor == 3 {
		flows, answer, serve = &n.udpFlows, n.udpAnswer, n.carryUDP
	}
	flows.Add(1)
	if answer != nil {
		answer(w, r)
		return
	}
	state.access.Lock()
	attested := state.attested && state.epoch == n.epoch.Load()
	state.access.Unlock()
	if tag := r.Header.Get("Niko-App-Set"); tag != "" {
		if !attested {
			refuse("attest-required")
			return
		}
		count, _ := n.tags.LoadOrStore(tag, new(atomic.Int32))
		count.(*atomic.Int32).Add(1)
	} else if n.strict && !attested {
		refuse("attest")
		return
	}
	serve(w, r)
}

// relay dials the CONNECT's destination and copies
func (n *attestNode) relay(w http.ResponseWriter, r *http.Request) {
	flusher := w.(http.Flusher)
	var dialer net.Dialer
	out, err := dialer.DialContext(r.Context(), "tcp", r.Host)
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	defer out.Close()
	w.Header().Set("Padding", strings.Repeat("~", 32))
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	go func() {
		if _, upErr := io.Copy(out, &knockPaddedReader{reader: r.Body}); upErr == nil {
			_ = out.(*net.TCPConn).CloseWrite()
		}
	}()
	_, _ = io.Copy(&knockPaddedWriter{writer: w, flusher: flusher}, out)
}

// prove: §4.1, a nonce in the answer, the client's frame, one status byte
func (n *attestNode) prove(w http.ResponseWriter, r *http.Request, state *attestConnState) {
	flusher := w.(http.Flusher)
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	w.Header().Set("Padding", strings.Repeat("~", 32))
	w.Header().Set("Niko-Attest-Nonce", base64.RawURLEncoding.EncodeToString(nonce))
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	reader := &knockPaddedReader{reader: r.Body}
	head := make([]byte, 1+32+2)
	writer := &knockPaddedWriter{writer: w, flusher: flusher}
	status := func(b byte) { _, _ = writer.Write([]byte{b}) }
	if _, err := io.ReadFull(reader, head); err != nil || head[0] != 1 {
		status(0x04)
		return
	}
	signature := make([]byte, binary.BigEndian.Uint16(head[33:]))
	if _, err := io.ReadFull(reader, signature); err != nil {
		status(0x04)
		return
	}
	n.proofs.Add(1)
	if n.unknown || n.learning.Load() || string(head[1:33]) != string(n.keyID) {
		status(0x01)
		return
	}
	nodeID, _ := hex.DecodeString(attestTestNode)
	message := append(append(append([]byte("app-attest-v1\x00"), nonce...), nodeID...), n.binding...)
	sum := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(n.key, sum[:], signature) {
		status(0x02)
		return
	}
	state.access.Lock()
	state.attested = true
	state.epoch = n.epoch.Load()
	state.access.Unlock()
	status(0x00)
}

// attestBindingOf: binding(1, {pin}) as §4.2 has it
func attestBindingOf(pin []byte) []byte {
	hash := sha256.New()
	hash.Write([]byte("app-attest-v1 binding\x00"))
	hash.Write([]byte{1, 1})
	hash.Write(pin)
	return hash.Sum(nil)
}

func attestClient(t *testing.T, pki nekoPKI, port uint16, app *attestApp) adapter.Outbound {
	t.Helper()
	outbound := attestUnreferenced(t, pki, port, app)
	// as an outbound the routes use: it keeps its idle connections (one no route names closes them, and proves on
	// each flow's demand)
	outbound.(interface{ SetKeepIdleConnections(bool) }).SetKeepIdleConnections(true)
	return outbound
}

// attestUnreferenced: the outbound as the box leaves it, named by no route (the default is direct)
func attestUnreferenced(t *testing.T, pki nekoPKI, port uint16, app *attestApp) adapter.Outbound {
	t.Helper()
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	ctx = service.ContextWith[adapter.NikoAttest](ctx, app)
	instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
		Log: &option.LogOptions{Level: "warn"},
		Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct"}, {
			Type: C.TypeNaive,
			Tag:  "naive-out",
			Options: &option.NaiveOutboundOptions{
				ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: port},
				Username:      "niko",
				Password:      "naive-test",
				// taken as 1 under attest
				InsecureConcurrency: 2,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
					Enabled:                    true,
					ServerName:                 nekoNaiveName,
					Certificate:                badoption.Listable[string]{pki.caPEM},
					CertificatePublicKeySHA256: badoption.Listable[[]byte]{pki.leafPin},
				}},
				// unattested deny: flows without a tag prove first
				Attest: &option.NaiveAttestOptions{NodeID: attestTestNode, ListsVersion: 7, UnattestedDeny: true},
			},
		}},
	}})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err = instance.Start(); err != nil {
		instance.Close()
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		instance.Close()
		cancel()
	})
	outbound, loaded := instance.Outbound().Outbound("naive-out")
	if !loaded {
		t.Fatal("no naive-out")
	}
	return outbound
}

func attestEcho(t *testing.T, outbound adapter.Outbound, set string) error {
	t.Helper()
	return attestEchoHop(t, outbound, set, false)
}

// attestEchoHop: hop, the outbound dials as a chain's hop does, for a flow whose own destination is elsewhere
func attestEchoHop(t *testing.T, outbound adapter.Outbound, set string, hop bool) error {
	t.Helper()
	return attestEchoAs(t, outbound, set, func(echo M.Socksaddr) adapter.InboundContext {
		if hop {
			return adapter.InboundContext{Destination: M.ParseSocksaddrHostPort("bank.example", 443)}
		}
		return adapter.InboundContext{Destination: echo}
	})
}

// attestEchoAs: the flow's metadata of the echo's address
func attestEchoAs(t *testing.T, outbound adapter.Outbound, set string, flow func(echo M.Socksaddr) adapter.InboundContext) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	echo := nekoStartEcho(t)
	if set != "" {
		metadata := flow(echo)
		metadata.NikoAppSet = set
		ctx = adapter.WithContext(ctx, &metadata)
	}
	conn, err := outbound.DialContext(ctx, "tcp", echo)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err = conn.Write([]byte("ping")); err != nil {
		return err
	}
	answer := make([]byte, 4)
	if _, err = io.ReadFull(conn, answer); err != nil {
		return err
	}
	if string(answer) != "ping" {
		return errors.New("echo answered " + string(answer))
	}
	return nil
}

func TestNekoAttestTaggedFlow(t *testing.T) {
	pki := nekoMakePKI(t)
	app := newAttestApp(t)
	node := &attestNode{key: &app.key.PublicKey, keyID: app.keyID, binding: attestBindingOf(pki.leafPin)}
	startAttestNode(t, pki, node)
	outbound := attestClient(t, pki, node.port, app)
	if err := attestEcho(t, outbound, "bank-inside"); err != nil {
		t.Fatal("a flow with a tag: ", err)
	}
	if count, loaded := node.tags.Load("bank-inside"); !loaded || count.(*atomic.Int32).Load() != 1 {
		t.Fatal("the node saw no tag")
	}
	if node.proofs.Load() < 1 {
		t.Fatal("no proof")
	}
	if err := attestEcho(t, outbound, ""); err != nil {
		t.Fatal("a flow without a tag: ", err)
	}
	// a chain's hop: the flow's set stays with the flow's own outbound, this node sees none
	if err := attestEchoHop(t, outbound, "bank-inside", true); err != nil {
		t.Fatal("a hop: ", err)
	}
	if count, _ := node.tags.Load("bank-inside"); count.(*atomic.Int32).Load() != 1 {
		t.Fatal("a hop's dial carried the flow's set")
	}
	// a flow of a name a resolve action gave addresses: the router dials one of them, the flow's own
	if err := attestEchoAs(t, outbound, "bank-inside", func(echo M.Socksaddr) adapter.InboundContext {
		return adapter.InboundContext{
			Destination:          M.ParseSocksaddrHostPort("bank.example", echo.Port),
			DestinationAddresses: []netip.Addr{echo.Addr},
		}
	}); err != nil {
		t.Fatal("a resolved flow: ", err)
	}
	if count, _ := node.tags.Load("bank-inside"); count.(*atomic.Int32).Load() != 2 {
		t.Fatal("a resolved flow went without its set")
	}
	if heard := app.heard(); len(heard) > 0 {
		t.Fatal("the app heard of refusals: ", heard)
	}
}

// The key unknown to the node: the flow with a tag is proven, repeated once and refused, the app hears of
// attest-required and registers again.
func TestNekoAttestUnknownKey(t *testing.T) {
	pki := nekoMakePKI(t)
	app := newAttestApp(t)
	node := &attestNode{key: &app.key.PublicKey, keyID: app.keyID, binding: attestBindingOf(pki.leafPin), unknown: true}
	startAttestNode(t, pki, node)
	outbound := attestClient(t, pki, node.port, app)
	err := attestEcho(t, outbound, "bank-inside")
	if err == nil || !strings.Contains(err.Error(), "attest-required") {
		t.Fatal("a flow with a tag at a node that does not know the key: ", err)
	}
	if heard := app.heard(); len(heard) != 1 || heard[0] != "attest-required" {
		t.Fatal("heard ", heard)
	}
	app.access.Lock()
	registered := app.register
	app.access.Unlock()
	if registered == 0 {
		t.Fatal("no registration asked for after 0x01")
	}
}

// strict: a flow without a tag in a connection not proven is refused with attest, and the app hears of it.
func TestNekoAttestStrictUntagged(t *testing.T) {
	pki := nekoMakePKI(t)
	app := newAttestApp(t)
	node := &attestNode{key: &app.key.PublicKey, keyID: app.keyID, binding: attestBindingOf(pki.leafPin), strict: true, unknown: true}
	startAttestNode(t, pki, node)
	outbound := attestClient(t, pki, node.port, app)
	if err := attestEcho(t, outbound, ""); err == nil || !strings.Contains(err.Error(), "refused by the node: attest") {
		t.Fatal("an untagged flow under strict: ", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(app.heard()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if heard := app.heard(); len(heard) != 1 || heard[0] != "attest" {
		t.Fatal("heard ", heard)
	}
}

// A proof that no longer holds, with nothing to tell the client (the node restarted, Cronet changed connections
// quietly): the untagged flow refused with attest makes the outbound prove again, and the next flow passes.
func TestNekoAttestRefusedProvesAgain(t *testing.T) {
	for _, gap := range []time.Duration{0, 500 * time.Millisecond} {
		// 0: the refusal proves at once; 500 ms: it comes inside the gap, and the proof is set for its end
		t.Run(gap.String(), func(t *testing.T) { testAttestRefusedProvesAgain(t, gap) })
	}
}

func testAttestRefusedProvesAgain(t *testing.T, gap time.Duration) {
	defer naive.NekoSetAttestRefusedGap(gap)()
	pki := nekoMakePKI(t)
	app := newAttestApp(t)
	node := &attestNode{key: &app.key.PublicKey, keyID: app.keyID, binding: attestBindingOf(pki.leafPin), strict: true}
	startAttestNode(t, pki, node)
	outbound := attestClient(t, pki, node.port, app)
	waitFor := func(what string, done func() bool) {
		deadline := time.Now().Add(10 * time.Second)
		for !done() {
			if time.Now().After(deadline) {
				t.Fatal("no ", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFor("first proof", func() bool { return node.proofs.Load() >= 1 })
	if err := attestEcho(t, outbound, ""); err != nil {
		t.Fatal("an untagged flow, proven: ", err)
	}
	node.epoch.Add(1)
	proofs := node.proofs.Load()
	if err := attestEcho(t, outbound, ""); err == nil || !strings.Contains(err.Error(), "refused by the node: attest") {
		t.Fatal("an untagged flow after the node forgot: ", err)
	}
	waitFor("proof after the refusal", func() bool { return node.proofs.Load() > proofs })
	waitFor("passing flow", func() bool { return attestEcho(t, outbound, "") == nil })
	if heard := app.heard(); len(heard) != 1 || heard[0] != "attest" {
		t.Fatal("heard ", heard)
	}
}

// An outbound no route names proves on no timer, at start neither (the box says which outbounds keep their idle
// connections only once it has started); once a route names it, the proof goes at once, not attestRepeat later.
func TestNekoAttestUnreferencedStart(t *testing.T) {
	pki := nekoMakePKI(t)
	app := newAttestApp(t)
	node := &attestNode{key: &app.key.PublicKey, keyID: app.keyID, binding: attestBindingOf(pki.leafPin)}
	startAttestNode(t, pki, node)
	outbound := attestUnreferenced(t, pki, node.port, app)
	time.Sleep(2 * time.Second)
	if proofs := node.proofs.Load(); proofs != 0 {
		t.Fatal("an outbound no route names proved at start: ", proofs)
	}
	outbound.(interface{ SetKeepIdleConnections(bool) }).SetKeepIdleConnections(true)
	deadline := time.Now().Add(15 * time.Second)
	for node.proofs.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no proof once a route names the outbound")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The outbound closes its idle connections itself: the proof goes with them, and the next flow without a tag proves
// before it goes, so that strict does not refuse it.
func TestNekoAttestIdleClose(t *testing.T) {
	pki := nekoMakePKI(t)
	app := newAttestApp(t)
	node := &attestNode{key: &app.key.PublicKey, keyID: app.keyID, binding: attestBindingOf(pki.leafPin), strict: true}
	startAttestNode(t, pki, node)
	outbound := attestClient(t, pki, node.port, app)
	if err := attestEcho(t, outbound, ""); err != nil {
		t.Fatal("an untagged flow: ", err)
	}
	proofs := node.proofs.Load()
	outbound.(interface{ CloseIdleConnections() }).CloseIdleConnections()
	if err := attestEcho(t, outbound, ""); err != nil {
		t.Fatal("an untagged flow after the outbound closed its connections: ", err)
	}
	if node.proofs.Load() <= proofs {
		t.Fatal("no proof before the flow")
	}
	if heard := app.heard(); len(heard) > 0 {
		t.Fatal("heard ", heard)
	}
}
