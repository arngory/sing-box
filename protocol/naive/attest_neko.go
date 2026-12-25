//go:build with_naive_outbound

package naive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/cronet-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

// raycontrol app-attest-v1 on the naive outbound (neko): §4 the proof of a connection, §5 the tag of a flow, §7.3 the
// node's refusals.

const (
	// attestName: the service name of the proof stream, as icmp.niko.arpa is icmp-v1's (§4.1)
	attestName         = "attest.niko.arpa"
	attestNonceHeader  = "niko-attest-nonce"
	appSetHeader       = "Niko-App-Set"
	listsVersionHeader = "Niko-Lists-Version"

	attestFrameVersion = 1
	attestNonceSize    = 32
	attestKeyIDSize    = 32
	attestMinSignature = 8
	attestMaxSignature = 72
	attestMaxSet       = 8
)

var (
	// attestHold: a proof holds 9 minutes from its success, at an exit and at a relay alike (§4.1)
	attestHold = 9 * time.Minute
	// attestRepeat: the proof again at half of that, within the same connection
	attestRepeat = 4 * time.Minute
	// attestRetry: after a failed proof, the next try
	attestRetry = 30 * time.Second
	// attestWait bounds one proof: the node drops a stream without its frame in 10 s
	attestWait = 15 * time.Second
	// attestRefusedGap: refused flows without a tag start a proof at most this often, and a failed proof is not
	// tried again for a flow without a tag before it is over
	attestRefusedGap = 10 * time.Second
	// attestUntaggedWait: how long a flow without a tag waits for a proof before it goes as it is
	attestUntaggedWait = 3 * time.Second
)

var (
	attestMessagePrefix = []byte("app-attest-v1\x00")
	attestBindingPrefix = []byte("app-attest-v1 binding\x00")
)

// attestBinding is binding(kind, S) of §4.2: SHA-256 over the prefix, kind, n and the n values of S, each 32 bytes,
// in ascending byte order without repeats, 1 ≤ n ≤ 8.
func attestBinding(kind byte, set [][]byte) ([sha256.Size]byte, error) {
	values := make([][]byte, 0, len(set))
	for _, value := range set {
		if len(value) != sha256.Size {
			return [sha256.Size]byte{}, E.New("attest: a value of the binding is not 32 bytes")
		}
		values = append(values, value)
	}
	slices.SortFunc(values, bytes.Compare)
	values = slices.CompactFunc(values, bytes.Equal)
	if len(values) == 0 || len(values) > attestMaxSet {
		return [sha256.Size]byte{}, E.New("attest: ", len(values), " values for the binding, 1 to 8 are taken")
	}
	hash := sha256.New()
	hash.Write(attestBindingPrefix)
	hash.Write([]byte{kind, byte(len(values))})
	for _, value := range values {
		hash.Write(value)
	}
	return [sha256.Size]byte(hash.Sum(nil)), nil
}

// attestMessage is what the device key signs (§4.2): the prefix, the nonce, the ID of the node that gave it and the
// binding.
func attestMessage(nonce []byte, nodeID [16]byte, binding [sha256.Size]byte) []byte {
	message := make([]byte, 0, len(attestMessagePrefix)+len(nonce)+len(nodeID)+len(binding))
	message = append(message, attestMessagePrefix...)
	message = append(message, nonce...)
	message = append(message, nodeID[:]...)
	return append(message, binding[:]...)
}

// attestFrame is the client's frame (§4.2): version, the key's ID, the signature's length (u16, big endian) and the
// signature.
func attestFrame(keyID []byte, signature []byte) ([]byte, error) {
	if len(keyID) != attestKeyIDSize {
		return nil, E.New("attest: a key ID of ", len(keyID), " bytes")
	}
	if len(signature) < attestMinSignature || len(signature) > attestMaxSignature {
		return nil, E.New("attest: a signature of ", len(signature), " bytes")
	}
	frame := make([]byte, 0, 1+attestKeyIDSize+2+len(signature))
	frame = append(frame, attestFrameVersion)
	frame = append(frame, keyID...)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(signature)))
	return append(frame, signature...), nil
}

// attestStatusError is a status byte of the node other than 0x00 (§4.2).
type attestStatusError byte

// EntryRefused: of the phone, not of a destination (adapter.EntryRefusal)
func (e attestStatusError) EntryRefused() bool { return true }

// EntryPassing: a relay learns a new key from its node some seconds after the registration (adapter.EntryPassing)
func (e attestStatusError) EntryPassing() bool { return e == 0x01 }

func (e attestStatusError) Error() string {
	switch e {
	case 0x01:
		return "attest: the node does not know the key"
	case 0x02:
		return "attest: the signature does not hold"
	case 0x03:
		return "attest: the key's verdict no longer fits the node's settings"
	case 0x04:
		return "attest: the node could not read the frame"
	default:
		return "attest: an unknown status " + strconv.Itoa(int(e))
	}
}

// errAttestRootPin: a pin of the profile is the key of a root of the core's lists. Chromium takes a pin that
// matches any key of the chain, so a fake node with that CA's certificate passes the pins; leaving the pin out of the
// binding would give it the real node's binding. The profile is refused for app-attest instead (§4.2).
var errAttestRootPin = E.New("attest: a pin of the profile is a root's key, it binds nothing")

// attestChannel works out the binding of a profile (§4.2): its own pins (kind 1); else its one own certificate, a
// leaf (kind 2), which the client must then check exactly. exact is that certificate's DER, nil for kind 1. ok is
// false for a profile with neither, or with a pin that is a root's key (errAttestRootPin): app-attest is off for it.
func attestChannel(options option.NaiveOutboundOptions, roots string, rootKeys [][]byte) (binding [sha256.Size]byte, exact [][]byte, ok bool, err error) {
	if len(options.ExactCertificates) > 0 {
		sums := make([][]byte, 0, len(options.ExactCertificates))
		for _, certificate := range options.ExactCertificates {
			sum := sha256.Sum256(certificate)
			sums = append(sums, sum[:])
		}
		binding, err = attestBinding(2, sums)
		return binding, options.ExactCertificates, err == nil, err
	}
	pins := [][]byte(options.TLS.CertificatePublicKeySHA256)
	for _, pin := range pins {
		if slices.ContainsFunc(rootKeys, func(key []byte) bool { return bytes.Equal(key, pin) }) {
			return binding, nil, false, errAttestRootPin
		}
	}
	if len(pins) > 0 {
		binding, err = attestBinding(1, pins)
		return binding, nil, err == nil, err
	}
	if roots == "" {
		return binding, nil, false, nil
	}
	block, rest := pem.Decode([]byte(roots))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) > 0 {
		// not one certificate: a list of roots, which binds nothing
		return binding, nil, false, nil
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return binding, nil, false, E.Cause(err, "attest: the profile's certificate")
	}
	if certificate.IsCA {
		return binding, nil, false, nil
	}
	sum := sha256.Sum256(block.Bytes)
	binding, err = attestBinding(2, [][]byte{sum[:]})
	return binding, [][]byte{block.Bytes}, err == nil, err
}

// attester proves the outbound's connections. Cronet shows no connection's bounds (§4.1), so the proof is the
// outbound's state "for now": a flow with a tag that lands in a connection not proven gets attest-required, and the
// outbound proves again and repeats the flow once.
type attester struct {
	ctx      context.Context
	cancel   context.CancelFunc
	logger   logger.ContextLogger
	outbound string
	// dial opens the proof stream as one of the outbound's streams: counted, so that closing idle connections
	// does not cut it, and keeping its session, so that its end does not close the connection it proved
	dial         func(ctx context.Context) (net.Conn, error)
	app          adapter.NikoAttest
	nodeID       [16]byte
	nodeIDHex    string
	binding      [sha256.Size]byte
	listsVersion uint64
	// exact: the server's certificates are the subscription's own list (a relay's entry)
	exact bool
	wake  chan struct{}
	// attestHold and attestRepeat
	hold, repeat time.Duration

	access sync.Mutex
	// until is on the wall clock: the monotonic one stands still while the device sleeps (§4.1)
	until time.Time
	// generation goes up with forget: a proof that began before it says nothing of the connections after
	generation uint64
	flight     *attestFlight
	// last is the proof that ended last
	last *attestFlight
	// started: when the last proof began, so that refusals of flows do not start one proof each; failed: when the
	// last one failed. deferred: a proof is set for the end of the gap
	started  time.Time
	failed   time.Time
	deferred bool
	// untagged: flows without a tag need a proof (the subscription's unattested deny, or a refusal of the node)
	untagged bool
	// signing: a proof is in the app's signature; a hung one is let go, and no other starts until it is back
	signing bool
	// idle: the outbound closes its connections when no stream is open (one that no route or group names), or the box
	// has not yet said whether it does: then no proof on the timer, which would keep a connection that nothing uses,
	// only on a flow's demand
	idle   func() bool
	pause  pause.Manager
	paused *list.Element[pause.Callback]
}

type attestFlight struct {
	generation uint64
	// answered: the server has given its nonce, or refused the stream (refusal, set before), so its connection is alive
	answered chan struct{}
	refusal  error
	// unasked: the server was not asked, the app has not come back from the last signature
	unasked bool
	done    chan struct{}
	err     error
}

func newAttester(ctx context.Context, logger logger.ContextLogger, outbound string, options *option.NaiveAttestOptions, binding [sha256.Size]byte, exact bool, app adapter.NikoAttest) (*attester, error) {
	nodeID, err := hex.DecodeString(options.NodeID)
	if err != nil || len(nodeID) != 16 {
		return nil, E.New("attest: node_id is not 32 hex digits")
	}
	ctx, cancel := context.WithCancel(ctx)
	return &attester{
		ctx:          ctx,
		cancel:       cancel,
		logger:       logger,
		outbound:     outbound,
		app:          app,
		nodeID:       [16]byte(nodeID),
		nodeIDHex:    strings.ToLower(options.NodeID),
		binding:      binding,
		listsVersion: options.ListsVersion,
		untagged:     options.UnattestedDeny,
		exact:        exact,
		wake:         make(chan struct{}, 1),
		hold:         attestHold,
		repeat:       attestRepeat,
	}, nil
}

func (a *attester) start(dial func(ctx context.Context) (net.Conn, error), idle func() bool) {
	a.dial = dial
	a.idle = idle
	a.pause = service.FromContext[pause.Manager](a.ctx)
	if a.pause != nil {
		// the device or its network wakes: the connections may be new, and the timer stood still
		a.paused = a.pause.RegisterCallback(func(event int) {
			if event == pause.EventDeviceWake || event == pause.EventNetworkWake {
				a.networkChanged()
			}
		})
	}
	go a.loop()
}

func (a *attester) Close() error {
	a.cancel()
	if a.paused != nil {
		a.pause.UnregisterCallback(a.paused)
	}
	return nil
}

// attested: a proof that holds now
func (a *attester) attested() bool {
	a.access.Lock()
	defer a.access.Unlock()
	return time.Now().Round(0).Before(a.until)
}

// forget drops the proof: a new network, or attest-required from the node
func (a *attester) forget() {
	a.access.Lock()
	a.until = time.Time{}
	a.generation++
	a.access.Unlock()
}

// proven waits for a proof that holds
func (a *attester) proven(ctx context.Context) error {
	if a.attested() {
		return nil
	}
	return a.prove(ctx)
}

// unanswered: the server was asked for the proof under way, or for the last one, and has not said a word to it
func (a *attester) unanswered() bool {
	a.access.Lock()
	defer a.access.Unlock()
	flight := a.flight
	if flight == nil {
		flight = a.last
	}
	if flight == nil {
		return false
	}
	select {
	case <-flight.answered:
		return false
	default:
		return !flight.unasked
	}
}

// current is the generation a proof would be of now
func (a *attester) current() uint64 {
	a.access.Lock()
	defer a.access.Unlock()
	return a.generation
}

// forgetOf drops the proof of generation, not one that has taken its place
func (a *attester) forgetOf(generation uint64) {
	if a.current() == generation {
		a.forget()
	}
}

// refused: the node refused a flow without a tag for want of a proof (attest or attest-required, §7.3). The
// connection is not proven, so the outbound proves again, at most once in attestRefusedGap: a refusal inside the gap
// sets the proof for its end rather than being dropped.
func (a *attester) refused() {
	a.access.Lock()
	a.untagged = true
	refusedAt := time.Now()
	left := attestRefusedGap - time.Since(a.started)
	if left <= 0 {
		a.access.Unlock()
		a.networkChanged()
		return
	}
	if a.deferred {
		a.access.Unlock()
		return
	}
	a.deferred = true
	a.access.Unlock()
	time.AfterFunc(left, func() {
		a.access.Lock()
		a.deferred = false
		// a proof that began after the refusal has answered it already
		answered := a.started.After(refusedAt)
		a.access.Unlock()
		if !answered && a.ctx.Err() == nil {
			a.networkChanged()
		}
	})
}

// proveSoon: a flow without a tag in a connection not proven (the outbound closed its connections, or the proof is
// over) proves first, waiting attestUntaggedWait at most, so that a node with unattested deny does not refuse it.
// After a failed proof the flow goes as it is until the gap is over.
func (a *attester) proveSoon(ctx context.Context) {
	a.access.Lock()
	// not needed, proven, failed of late, or a proof under way longer than a flow without a tag waits for one
	skip := !a.untagged || time.Now().Round(0).Before(a.until) || time.Since(a.failed) < attestRefusedGap ||
		a.flight != nil && time.Since(a.started) > attestUntaggedWait
	a.access.Unlock()
	if skip {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, attestUntaggedWait)
	defer cancel()
	if err := a.prove(ctx); err != nil {
		a.logger.DebugContext(ctx, err)
	}
}

// networkChanged: the connections are new, the proof goes again at once (§4.1)
func (a *attester) networkChanged() {
	a.forget()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// kept: the outbound left idle (§4.1): the proof goes at once unless one still holds or is under way
func (a *attester) kept() {
	a.access.Lock()
	proven := time.Now().Round(0).Before(a.until) || a.flight != nil && a.flight.generation == a.generation
	a.access.Unlock()
	if proven {
		return
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *attester) loop() {
	next := time.Duration(0)
	for {
		timer := time.NewTimer(next)
		select {
		case <-a.ctx.Done():
			timer.Stop()
			return
		case <-a.wake:
			timer.Stop()
		case <-timer.C:
		}
		if a.idle != nil && a.idle() {
			next = a.repeat
			continue
		}
		if err := a.prove(a.ctx); err != nil {
			a.logger.Debug("attest: ", err)
			next = attestRetry
		} else {
			next = a.repeat
		}
	}
}

// prove runs one proof, or waits for the one already running: one proof stream at a time (§4.1). A proof that
// began before the last forget is waited out, not joined: it may end well over a connection that is gone. The wait
// is bounded: the app's signature has no time limit of its own.
func (a *attester) prove(ctx context.Context) error {
	wait := time.NewTimer(attestWait)
	defer wait.Stop()
	for {
		flight, stale := a.join()
		select {
		case <-flight.done:
			if stale {
				continue
			}
			if flight.err == nil {
				a.access.Lock()
				current := a.generation == flight.generation
				a.access.Unlock()
				if !current {
					// the connections went (forget) while it ran: it proved none of the new ones
					continue
				}
			}
			return flight.err
		case <-ctx.Done():
			return ctx.Err()
		case <-wait.C:
			return E.New("attest: no proof in ", attestWait)
		}
	}
}

// join is the proof under way, or a new one; stale: it began before the last forget.
func (a *attester) join() (flight *attestFlight, stale bool) {
	a.access.Lock()
	defer a.access.Unlock()
	if a.flight != nil {
		return a.flight, a.flight.generation != a.generation
	}
	flight = &attestFlight{generation: a.generation, answered: make(chan struct{}), done: make(chan struct{})}
	// the app has not come back from the last signature: this one does not ask
	flight.unasked = a.signing
	a.signing = true
	a.flight = flight
	a.started = time.Now()
	go a.fly(flight)
	return flight, false
}

func (a *attester) fly(flight *attestFlight) {
	proveCtx, cancel := context.WithTimeout(a.ctx, attestWait)
	defer cancel()
	result := make(chan error, 1)
	if flight.unasked {
		result <- E.New("attest: the last proof's signature has not come back")
	} else {
		go func() {
			keyID, err := a.proveOnce(proveCtx, flight, nil)
			if a.exact && err == attestStatusError(0x01) {
				// a relay may not know the phone's new key yet: once more with the one before it (app-attest-v1 §3.3,
				// §4.2)
				_, err = a.proveOnce(proveCtx, flight, keyID)
			}
			a.access.Lock()
			a.signing = false
			a.access.Unlock()
			result <- err
		}()
	}
	select {
	case flight.err = <-result:
	case <-proveCtx.Done():
		// the app's signature has no time limit of its own: a proof that hangs there is let go, and its late end
		// proves nothing (proveOnce checks its context)
		flight.err = E.Cause(proveCtx.Err(), "attest: the proof")
	}
	a.access.Lock()
	a.flight, a.last = nil, flight
	if flight.err != nil {
		a.failed = time.Now()
	}
	a.access.Unlock()
	close(flight.done)
}

// alive asks the server for a proof's nonce, or waits for the one asked for: nil once one comes, its refusal of the
// stream where it has none to give (adapter.EntryOutbound). A phone that has not come back from its last signature cannot ask, which says nothing of the
// server.
func (a *attester) alive(ctx context.Context, heard func(since time.Time) bool) error {
	since := time.Now()
	flight, _ := a.join()
	var err error
	select {
	case <-flight.answered:
		return flight.refusal
	case <-flight.done:
		if flight.unasked {
			return nil
		}
		err = flight.err
	case <-ctx.Done():
		err = ctx.Err()
	}
	if heard(since) {
		return nil
	}
	return err
}

// proveOnce opens a proof stream and proves the phone in it. refused: the key the server has just not known, which is
// not sent again. Returns the key the phone signed with.
func (a *attester) proveOnce(ctx context.Context, flight *attestFlight, refused []byte) ([]byte, error) {
	conn, err := a.dial(adapter.ContextWithKeepSession(ctx))
	if err != nil {
		return nil, E.Cause(err, "attest: open the proof stream")
	}
	defer conn.Close()
	// the stream goes with the proof's time, though the app's signature may hang
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	stream, isStream := upstreamOf[*cronet.BidirectionalConn](conn)
	if !isStream {
		return nil, E.New("attest: no stream under the connection")
	}
	headers, err := stream.WaitForHeadersContext(ctx)
	if err != nil {
		return nil, E.Cause(err, "attest: no answer to the proof stream")
	}
	var refusal error
	if status := headers[":status"]; status != "200" {
		refusal = &refusedError{error: E.New("attest: the node answered ", status, " to the proof stream"), passing: status == "503"}
	}
	if refused == nil {
		flight.refusal = refusal
		close(flight.answered)
	}
	if refusal != nil {
		return nil, refusal
	}
	nonce, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(headerValue(headers, attestNonceHeader)), "="))
	if err != nil || len(nonce) != attestNonceSize {
		return nil, &refusedError{error: E.New("attest: no nonce of 32 bytes in the answer")}
	}
	keyID, signature, err := a.app.AttestSign(a.nodeIDHex, attestMessage(nonce, a.nodeID, a.binding), refused != nil)
	if err != nil {
		return nil, &refusedError{error: E.Cause(err, "attest: sign")}
	}
	if refused != nil && bytes.Equal(keyID, refused) {
		// no key before this one
		return keyID, attestStatusError(0x01)
	}
	frame, err := attestFrame(keyID, signature)
	if err != nil {
		return nil, &refusedError{error: err}
	}
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		conn.SetDeadline(deadline)
	}
	if _, err = conn.Write(frame); err != nil {
		return nil, E.Cause(err, "attest: write the frame")
	}
	var status [1]byte
	if _, err = io.ReadFull(conn, status[:]); err != nil {
		return nil, E.Cause(err, "attest: read the status")
	}
	if status[0] != 0x00 {
		if status[0] == 0x03 || status[0] == 0x01 && refused == nil {
			// the key is unknown to the exit, or its verdict no longer fits: the app registers again (§4.2)
			a.app.AttestRegister(a.nodeIDHex)
		}
		if status[0] == 0x02 && a.exact {
			// a relay's entry holds another set of certificates than the profile: the subscription is old
			// (relay-entry-v1 §13), and the app fetches it on this word, at most once an hour
			a.app.AttestRefused(a.outbound, refusedAttest, false)
		}
		return keyID, attestStatusError(status[0])
	}
	a.access.Lock()
	if a.generation == flight.generation && ctx.Err() == nil {
		a.until = time.Now().Round(0).Add(a.hold)
	}
	a.access.Unlock()
	return keyID, nil
}

// streamHeader is what a flow of the set carries (§5)
func (a *attester) streamHeader(set string) http.Header {
	header := http.Header{}
	header.Set(appSetHeader, set)
	if a.listsVersion > 0 {
		header.Set(listsVersionHeader, strconv.FormatUint(a.listsVersion, 10))
	}
	return header
}

// EntryReady: the server answers and holds the phone for proven (adapter.EntryOutbound)
func (h *Outbound) EntryReady(ctx context.Context) error {
	if h.attest == nil {
		return nil
	}
	return h.attest.proven(ctx)
}

func (h *Outbound) EntryProves() bool { return h.attest != nil }

func (h *Outbound) EntryProven() bool {
	return h.attest == nil || h.attest.attested()
}

func (h *Outbound) EntryUDPProven() bool {
	return h.entryUDP == nil || h.entryUDP.attest == nil || h.entryUDP.attest.attested()
}

func (h *Outbound) EntryHeard(since time.Time) bool {
	return time.Unix(0, h.heard.Load()).After(since)
}

func (h *Outbound) EntryAlive(ctx context.Context) error {
	before, _ := h.entrySent()
	var err error
	if h.attest != nil {
		err = h.attest.alive(ctx, h.EntryHeard)
	} else {
		err = h.askAlive(ctx)
	}
	if err == nil {
		return nil
	}
	// an upload that fills a slow link holds the question back in the socket's queue: the queue moves, so the
	// connection is no dead one
	if acked, waiting := h.entrySent(); waiting && acked > before {
		h.heard.Store(time.Now().UnixNano())
		return nil
	}
	return err
}

// askAlive asks for the proof stream without a proof to make: whatever the server says of it, it is there. Its refusal of
// the device, the site's 404 to a password it does not know, is the error (adapter.EntryOutbound)
func (h *Outbound) askAlive(ctx context.Context) error {
	since := time.Now()
	conn, err := h.dialStream(adapter.ContextWithKeepSession(ctx), M.Socksaddr{Fqdn: attestName}, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	stream, isStream := upstreamOf[*cronet.BidirectionalConn](conn)
	if !isStream {
		return E.New("naive: no stream under the connection")
	}
	asked := &statusConn{Conn: conn, ctx: ctx, logger: h.logger, headers: stream.WaitForHeadersContext, mustAnswer: true}
	if err = asked.await(ctx); adapter.IsEntryRefused(err) {
		return err
	}
	if asked.checked.Load() || h.EntryHeard(since) {
		return nil
	}
	return err
}

// heardConn notes when the server's bytes come, for EntryHeard: a download that fills a slow link holds the answers of
// the connection's other streams back, and is no dead connection.
type heardConn struct {
	cronet.NaiveConn
	heard *atomic.Int64
}

func (c *heardConn) Read(p []byte) (int, error) {
	n, err := c.NaiveConn.Read(p)
	if n > 0 {
		c.heard.Store(time.Now().UnixNano())
	}
	return n, err
}

func (c *heardConn) Upstream() any { return c.NaiveConn }

// ReaderReplaceable: no copy reads past it
func (c *heardConn) ReaderReplaceable() bool { return false }

func (c *heardConn) WriterReplaceable() bool { return true }

func (h *Outbound) EntryReset() {
	h.closeAllConnections()
}

// dialTagged opens a flow of an app set (§5): with its tag in an attested connection, handed over only after the
// node's answer, so that a refusal comes before the app writes. attest-required: the connection is not proven (a new
// one of Cronet's, or the proof's 9 minutes are over), so the outbound proves and repeats the flow once; a second
// one is the flow's refusal, and the rule's fallback decides (§7.3).
func (h *Outbound) dialTagged(ctx context.Context, destination M.Socksaddr, set string) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		if !h.attest.attested() {
			// a failed proof says so in the log; the node then answers attest-required
			if err := h.attest.prove(ctx); err != nil {
				h.logger.DebugContext(ctx, err)
			}
		}
		conn, err := h.dialStream(ctx, destination, h.attest.streamHeader(set))
		if err != nil {
			return nil, err
		}
		stream, isStream := upstreamOf[*cronet.BidirectionalConn](conn)
		if !isStream {
			conn.Close()
			return nil, E.New("naive: no stream under the connection, a flow with a tag needs its answer")
		}
		checked := &statusConn{Conn: conn, ctx: ctx, logger: h.logger, headers: stream.WaitForHeadersContext, ack: h.awaitDial, mustAnswer: true}
		err = checked.await(ctx)
		if checked.checked.Load() {
			h.heard.Store(time.Now().UnixNano())
		}
		if err == nil {
			return checked, nil
		}
		conn.Close()
		var refusal *attestRefusal
		if errors.As(err, &refusal) {
			if refusal.value == refusedAttestRequired && attempt == 0 {
				h.attest.forget()
				continue
			}
			if attestReported(refusal.value) {
				h.attest.app.AttestRefused(h.Tag(), refusal.value, false)
			}
		}
		return nil, err
	}
}
