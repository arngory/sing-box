package vless

// lx: parsing for the VLESS `encryption` spec string (SPEC 032). Kept in its own
// file so the upstream-owned outbound.go carries only the two-line wiring, and a
// future upstream implementation of this feature conflicts there rather than in
// the parser.

import (
	"context"
	"encoding/base64"
	"net"
	"strings"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// wrapEncryption performs the post-quantum handshake over an already-dialed
// conn, returning it unchanged when the layer is not configured. It sits above
// the transport/TLS and below the vless client, which stays unaware of it.
// A failed handshake closes the conn: the caller only propagates the error.
//
// lx: 050 — Handshake takes a bare net.Conn (the wire format is fixed by SPEC
// 032 and upstream Xray, so it grows no context parameter) and internally writes
// fragmented padding with sleeps in between. On a half-alive node those writes
// block forever, which is how URL tests turned into goroutines that outlived the
// box. The dial deadline is therefore applied to the conn for the duration of
// the handshake and cleared afterwards, so the caller's context governs it.
//
// WRITE side only, deliberately. A read deadline would cost correctness: an XHTTP
// read deadline is one-shot (it closes the late-bound download body, and clearing
// it cannot reopen that), so a handshake that overran the dial deadline but still
// succeeded would hand back a conn whose download side is already dead. SetDeadline
// covers both directions, hence the narrower call. The read side is bounded by
// guardHandshake instead, which closes the conn only on the failure path.
func (h *vlessDialer) wrapEncryption(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if h.encryption == nil {
		return conn, nil
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetWriteDeadline(deadline); err == nil {
			defer conn.SetWriteDeadline(time.Time{})
		}
	}
	finish := guardHandshake(ctx, conn)
	encryptedConn, err := h.encryption.HandshakeRedial(conn, h.redialFunc(ctx), h.replayPolicy())
	if !finish() {
		// The guard won the race and owns the conn: it closed it, which is what
		// unblocked the handshake. Whatever Handshake returned rides on a dead
		// conn, so drop it without closing — closing here would race the guard.
		return nil, E.Cause(ctx.Err(), "encryption handshake")
	}
	if err != nil {
		common.Close(conn)
		return nil, E.Cause(err, "encryption handshake")
	}
	return encryptedConn, nil
}

// redialFunc is the redial of a 0-RTT conn whose ticket the server refused (neko: encryption/lx_redial.go): a new
// connection to the server the way the first was dialled, under the dial's context values but not its
// cancellation — the redial happens on the conn's first Read, after DialContext returned and its context may be
// gone (the DNS pool cancels it at once, SPEC 077) — bounded by C.TCPTimeout.
func (h *vlessDialer) redialFunc(ctx context.Context) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		redialCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), C.TCPTimeout)
		defer cancel()
		h.logger.DebugContext(redialCtx, "encryption: the server refused the 0-RTT ticket, 1-RTT on a new connection")
		return h.dialServer(redialCtx)
	}
}

// replayPolicy is what a 0-RTT conn may send again after a refused ticket (encryption/lx_redial.go): nil, all of
// it, when the stream beneath authenticates the refusal; else only a first flight a replay cannot harm.
func (h *vlessDialer) replayPolicy() func([]byte) bool {
	if h.encryptionUnderAuthenticatedTLS {
		return nil
	}
	return vlessFirstFlightIsTLSHandshake
}

// tlsAuthenticatesStream reports whether nothing on the path can write into the stream beneath the
// encryption layer (neko: a refused 0-RTT ticket is replayed in full only then, encryption/lx_redial.go):
// REALITY, which ends at the node; or, without a v2ray transport (transport ""), TLS that verifies the server.
// TLS with insecure verifies nothing: a man in the middle could forge the refusal. TLS under a v2ray transport
// (XHTTP, WebSocket, gRPC, HTTPUpgrade) often ends at a CDN or a reverse proxy, which could write the noise itself.
func tlsAuthenticatesStream(options *option.OutboundTLSOptions, transport string) bool {
	if options == nil || !options.Enabled {
		return false
	}
	if options.Reality != nil && options.Reality.Enabled {
		return true
	}
	return transport == "" && !options.Insecure
}

// vlessFirstFlightIsTLSHandshake reports whether what a VLESS client wrote before a refusal may go again on a new
// connection over a transport that does not authenticate the refusal: a TCP request with no payload yet, or whose
// payload is exactly one TLS ClientHello and nothing else. A ClientHello sent again is a new handshake; anything after it is not
// (TLS 1.3 early data, a ChangeCipherSpec, application data), and neither is a ClientHello offering early data
// (extension early_data, 42): its 0-RTT data would come with it. The header: version, UUID, addons, command,
// port, address (sing-vmess vless protocol.go: port then address, 0x01 IPv4, 0x02 domain, 0x03 IPv6). UDP, mux
// and Vision's framing are not a ClientHello. Anything cut short or not parsed fails closed.
func vlessFirstFlightIsTLSHandshake(b []byte) bool {
	const versionUUID = 1 + 16
	if len(b) < versionUUID+1 || b[0] != 0 {
		return false
	}
	i := versionUUID
	i += 1 + int(b[i])             // addons
	if len(b) < i+4 || b[i] != 1 { // command TCP, port, family
		return false
	}
	i += 1 + 2
	switch b[i] {
	case 0x01:
		i += 1 + 4
	case 0x03:
		i += 1 + 16
	case 0x02:
		if len(b) < i+2 {
			return false
		}
		i += 2 + int(b[i+1])
	default:
		return false
	}
	if len(b) < i {
		return false
	}
	if len(b) == i {
		// the header alone (the server speaks first: SMTP, SSH, MySQL): sent again, it opens one more TCP
		// connection to the destination, nothing else
		return true
	}
	return isOnlyClientHello(b[i:])
}

// isOnlyClientHello reports whether records is one or more TLS handshake records, nothing after them, whose
// fragments together are exactly one ClientHello without the early_data extension.
func isOnlyClientHello(records []byte) bool {
	var handshake []byte
	for len(records) > 0 {
		if len(records) < 5 || records[0] != 0x16 || records[1] != 0x03 || records[2] < 0x01 || records[2] > 0x03 {
			return false
		}
		length := int(records[3])<<8 | int(records[4])
		if length == 0 || length > 1<<14 || len(records) < 5+length {
			return false
		}
		handshake = append(handshake, records[5:5+length]...)
		records = records[5+length:]
	}
	if len(handshake) < 4 || handshake[0] != 0x01 { // client_hello
		return false
	}
	body := handshake[4:]
	if int(handshake[1])<<16|int(handshake[2])<<8|int(handshake[3]) != len(body) {
		return false
	}
	// legacy_version, random, then the length-prefixed session id, cipher suites, compression methods
	if len(body) < 2+32 {
		return false
	}
	body = body[2+32:]
	for _, prefix := range []int{1, 2, 1} {
		if len(body) < prefix {
			return false
		}
		n := int(body[0])
		if prefix == 2 {
			n = n<<8 | int(body[1])
		}
		if len(body) < prefix+n {
			return false
		}
		body = body[prefix+n:]
	}
	if len(body) == 0 { // no extensions
		return true
	}
	if len(body) < 2 || int(body[0])<<8|int(body[1]) != len(body)-2 {
		return false
	}
	for extensions := body[2:]; len(extensions) > 0; {
		if len(extensions) < 4 {
			return false
		}
		kind, length := int(extensions[0])<<8|int(extensions[1]), int(extensions[2])<<8|int(extensions[3])
		if len(extensions) < 4+length {
			return false
		}
		if kind == 42 { // early_data
			return false
		}
		extensions = extensions[4+length:]
	}
	return true
}

// guardHandshake bounds the READ side of the handshake by the dial context and
// returns a finish func reporting whether the handshake, not the guard, won.
//
// lx: 050 — Handshake ends in a blocking io.ReadFull for the server's reply. On a
// node that accepts the connection and then says nothing that read never returns:
// a bare TCP conn has no read deadline of its own, and on XHTTP the response body
// is late-bound, so Read parks before there is even anything to time out. Nothing
// above can intervene, because the conn has not been handed up yet — the caller is
// still inside DialContext. That is how a URL test against a half-alive node turned
// into a goroutine holding its outbound forever, outliving the box it belonged to.
//
// Closing the conn is the only lever that reaches a parked read, so the guard owns
// the conn until the handshake returns. The claim is atomic in both directions: a
// handshake that completes at the instant the context dies still wins and keeps its
// conn, and a guard that fires first reports a dead conn rather than a result that
// merely looks healthy.
//
// This is NOT the dial-context watchdog SPEC 077 removed. That one lived inside the
// transport and kept listening after DialContext returned, which broke every pooled
// consumer (the DNS pool cancels the dial context the moment dial returns, by the
// net.Dialer contract). This guard is stopped before wrapEncryption returns, so it
// cannot observe a cancellation that arrives after the dial — the contract of SPEC
// 077 §2 holds unchanged.
func guardHandshake(ctx context.Context, conn net.Conn) func() bool {
	done := ctx.Done()
	if done == nil {
		return func() bool { return true }
	}
	var claimed atomic.Bool
	finished := make(chan struct{})
	go func() {
		select {
		case <-done:
			if claimed.CompareAndSwap(false, true) {
				common.Close(conn)
			}
		case <-finished:
		}
	}()
	return func() bool {
		won := claimed.CompareAndSwap(false, true)
		close(finished)
		return won
	}
}

// encryptionPrefix is the only handshake method that exists today.
const encryptionPrefix = "mlkem768x25519plus"

// xorMode selects how the layer looks on the wire: AEAD headers shaped like
// TLSv1.3 (native), XOR-ed by public key (xorpub), or fully random.
const (
	xorModeNative uint32 = 0
	xorModeXorPub uint32 = 1
	xorModeRandom uint32 = 2
)

// keyLenX25519 and keyLenMLKEM768 are the two accepted public-key sizes; a
// segment decoding to anything else is a malformed key rather than padding.
const (
	keyLenX25519   = 32
	keyLenMLKEM768 = 1184
)

// paddingSegmentMaxLen bounds how long a segment may be and still be read as a
// padding block. Keys are base64 of 32 or 1184 bytes, so they are always longer;
// padding blocks look like "100-111-1111".
const paddingSegmentMaxLen = 20

type clientEncryptionConfig struct {
	keys    [][]byte
	xorMode uint32
	seconds uint32
	padding string
}

// parseClientEncryption reads the spec string:
//
//	mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>[.<padding>…].<key>[.<key>…]
//
// Errors name the offending segment so a bad config fails at check/start time
// with something actionable, rather than silently failing to connect later.
func parseClientEncryption(raw string) (clientEncryptionConfig, error) {
	var cfg clientEncryptionConfig
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return cfg, E.New("empty encryption string")
	}
	parts := strings.Split(raw, ".")
	if len(parts) < 4 {
		return cfg, E.New("invalid encryption string: expected at least method.appearance.rtt.key, got ", len(parts), " segments")
	}
	if parts[0] != encryptionPrefix {
		return cfg, E.New("unsupported encryption method: ", parts[0], " (only ", encryptionPrefix, " exists)")
	}
	switch parts[1] {
	case "native":
		cfg.xorMode = xorModeNative
	case "xorpub":
		cfg.xorMode = xorModeXorPub
	case "random":
		cfg.xorMode = xorModeRandom
	default:
		return cfg, E.New("unknown encryption appearance: ", parts[1], " (expected native|xorpub|random)")
	}
	switch parts[2] {
	case "0rtt":
		cfg.seconds = 1
	case "1rtt":
		cfg.seconds = 0
	default:
		return cfg, E.New("unknown encryption RTT mode: ", parts[2], " (expected 0rtt|1rtt)")
	}

	// Remaining segments are padding blocks first, then keys. Once a key is seen
	// the padding phase is over — that is how the reference implementation tells
	// the two apart, since both are dot-separated and otherwise unlabelled.
	paddingPhase := true
	var paddingParts []string
	for _, segment := range parts[3:] {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			return cfg, E.New("empty segment in encryption string")
		}
		if paddingPhase && len(segment) < paddingSegmentMaxLen {
			paddingParts = append(paddingParts, segment)
			continue
		}
		data, err := base64.RawURLEncoding.DecodeString(segment)
		if err != nil {
			return cfg, E.New("invalid encryption key (not base64url): ", segment)
		}
		if len(data) != keyLenX25519 && len(data) != keyLenMLKEM768 {
			return cfg, E.New("invalid encryption key length: ", len(data), " (expected ", keyLenX25519, " or ", keyLenMLKEM768, ")")
		}
		cfg.keys = append(cfg.keys, data)
		paddingPhase = false
	}
	if len(cfg.keys) == 0 {
		return cfg, E.New("no encryption keys in encryption string")
	}
	if len(paddingParts) > 0 {
		cfg.padding = strings.Join(paddingParts, ".")
	}
	return cfg, nil
}
