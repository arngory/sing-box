//go:build with_naive_outbound

package naive

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// UDP at a relay's own entry (raycontrol relay-entry-v1 §7.5, §14; neko): the HTTP/3 datagrams of naive-udp-v1 and
// nothing else, the entry takes no UDP over TCP. They go over a QUIC connection of their own, which has a proof of its
// own (app-attest-v1 §4.1). A socket is handed over once the entry has taken it: a refusal is the dial's error, and
// what to do then is the rule's (protocol/group.Relay).

var (
	// entryUDPReady bounds a socket's wait for the proof, QUIC's handshake among it; the proof goes on after it
	entryUDPReady = 6 * time.Second
	// entryUDPAnswer bounds the wait for the entry's answer to a request, which it gives before any datagram
	entryUDPAnswer = 4 * time.Second
	// entryUDPSilence: how long nothing has come to a connection's sockets where it is held for dead at an error
	entryUDPSilence = 3 * time.Second
)

type entryUDP struct {
	outbound string
	logger   logger.ContextLogger
	client   *datagramClient
	// nil without app-attest
	attest *attester
	// heard: when a datagram last came from the entry, Unix ns
	heard atomic.Int64

	access sync.Mutex
	// open: the sockets and the proofs under way; linger ends the connection entryLinger after the last
	open   int
	linger *time.Timer
	// used: the entry has taken a socket on this connection
	used bool
}

func newEntryUDP(outbound string, logger logger.ContextLogger, client *datagramClient, attest *attester) *entryUDP {
	return &entryUDP{outbound: outbound, logger: logger, client: client, attest: attest}
}

func (u *entryUDP) start() {
	if u.attest == nil {
		return
	}
	u.attest.start(u.dialProof, func() bool {
		// the entry ends a session's sockets 9 minutes after its last proof (relay-entry-v1 §9.3): open ones keep it
		// going, and with none there is nothing to prove for
		u.access.Lock()
		defer u.access.Unlock()
		return u.open == 0
	})
}

func (u *entryUDP) Close() error {
	if u.attest != nil {
		u.attest.Close()
	}
	u.access.Lock()
	if u.linger != nil {
		u.linger.Stop()
		u.linger = nil
	}
	u.access.Unlock()
	return u.client.Close()
}

// networkChanged: the connection is of the last network
func (u *entryUDP) networkChanged() {
	u.access.Lock()
	u.used = false
	u.access.Unlock()
	u.client.interfaceChanged()
	if u.attest != nil {
		u.attest.networkChanged()
	}
}

func (u *entryUDP) dialProof(ctx context.Context) (net.Conn, error) {
	client, err := u.client.start()
	if err != nil {
		return nil, err
	}
	u.hold()
	conn, err := client.DialEarly(ctx, M.Socksaddr{Fqdn: attestName})
	if err != nil {
		u.release()
		return nil, err
	}
	return &streamConn{NaiveConn: conn, onClose: u.release}, nil
}

func (u *entryUDP) hold() {
	u.access.Lock()
	defer u.access.Unlock()
	u.open++
	if u.linger != nil {
		u.linger.Stop()
		u.linger = nil
	}
}

func (u *entryUDP) release() {
	u.access.Lock()
	defer u.access.Unlock()
	u.open--
	if u.open > 0 {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(entryLinger, func() {
		u.access.Lock()
		defer u.access.Unlock()
		// a later socket, or the outbound's end, took this one's place
		if u.linger != timer {
			return
		}
		u.linger = nil
		u.disconnectLocked()
	})
	u.linger = timer
}

// disconnect closes the connection of generation for one that went silent, unless that is done already
func (u *entryUDP) disconnect(ctx context.Context, generation uint64, why error) {
	u.access.Lock()
	defer u.access.Unlock()
	if u.attest != nil && u.attest.current() != generation {
		return
	}
	u.logger.DebugContext(ctx, "the relay's entry is silent to UDP, a new connection: ", why)
	u.disconnectLocked()
}

// disconnectLocked closes the connection, and its proof goes with it
func (u *entryUDP) disconnectLocked() {
	u.used = false
	u.client.interfaceChanged()
	if u.attest != nil {
		u.attest.forget()
	}
}

// listenPacket opens a socket of an app of the set, empty for a flow without one. attest-required, or a connection that
// died without a word: once more on a proven one (relay-entry-v1 §14).
func (u *entryUDP) listenPacket(ctx context.Context, set string) (net.PacketConn, error) {
	for again := true; ; again = false {
		asked := time.Now()
		// nothing came while this one waited. An error that comes at once says little of the connection by itself, the
		// other sockets may live on it: then nothing for a while before it either
		silent := func(err error) bool {
			since := asked
			if !errors.Is(err, context.DeadlineExceeded) {
				since = asked.Add(-entryUDPSilence)
			}
			return !time.Unix(0, u.heard.Load()).After(since)
		}
		var generation uint64
		if u.attest != nil {
			generation = u.attest.current()
			readyCtx, cancel := context.WithTimeout(ctx, entryUDPReady)
			err := u.attest.proven(readyCtx)
			cancel()
			if err != nil {
				var refusal adapter.EntryRefusal
				if again && ctx.Err() == nil && !errors.As(err, &refusal) && u.wasUsed() && u.attest.unanswered() {
					if silent(err) {
						u.disconnect(ctx, generation, err)
						continue
					}
					if !errors.Is(err, context.DeadlineExceeded) {
						continue
					}
				}
				return nil, E.Cause(err, "the relay's entry, UDP")
			}
			generation = u.attest.current()
			asked = time.Now()
		}
		conn, err := u.openSocket(ctx, set)
		if err == nil || ctx.Err() != nil {
			return conn, err
		}
		var refusal *attestRefusal
		var refused *refusedError
		var answered *answeredError
		switch {
		case errors.As(err, &refusal):
			if again && refusal.value == refusedAttestRequired && u.attest != nil {
				u.attest.forgetOf(generation)
				continue
			}
			if u.attest != nil && attestReported(refusal.value) {
				u.attest.app.AttestRefused(u.outbound, refusal.value, true)
			}
		case errors.As(err, &refused) || errors.As(err, &answered):
		case again && silent(err):
			// no answer, and nothing for the other sockets either
			u.disconnect(ctx, generation, err)
			continue
		case again && !errors.Is(err, context.DeadlineExceeded):
			// it broke at once, a moment after the others were served: the next request goes over whatever connection
			// there is now, on a proof made there
			if u.attest != nil {
				u.attest.forgetOf(generation)
			}
			continue
		}
		return nil, err
	}
}

func (u *entryUDP) wasUsed() bool {
	u.access.Lock()
	defer u.access.Unlock()
	return u.used
}

func (u *entryUDP) openSocket(ctx context.Context, set string) (net.PacketConn, error) {
	client, err := u.client.start()
	if err != nil {
		return nil, err
	}
	headers := u.client.headers()
	if u.attest != nil && set != "" {
		for name, values := range u.attest.streamHeader(set) {
			headers[strings.ToLower(name)] = values[0]
		}
	}
	u.hold()
	answerCtx, cancel := context.WithTimeout(ctx, entryUDPAnswer)
	defer cancel()
	conn, err := client.openDatagram(answerCtx, u.client.url, headers)
	if err != nil {
		u.release()
		return nil, err
	}
	status, answer, err := conn.WaitReady(answerCtx)
	if err == nil {
		err = entryUDPRefusal(status, answer)
	} else if datagramNever(err) {
		err = &refusedError{error: err}
	} else {
		err = E.Cause(err, "no answer to the UDP request")
	}
	if err != nil {
		conn.Close()
		u.release()
		return nil, err
	}
	u.access.Lock()
	u.used = true
	u.access.Unlock()
	packetConn := newDatagramPacketConn(&heardDatagramConn{datagramConn: conn, heard: &u.heard})
	packetConn.onClose = func(counts string) {
		u.logger.DebugContext(ctx, "naive: UDP socket at the relay's entry closed: ", counts)
		u.release()
	}
	return packetConn, nil
}

// entryUDPRefusal sorts the entry's answer to a request, nil for one that takes it
func entryUDPRefusal(status int, headers map[string]string) error {
	refused := strings.ToLower(strings.TrimSpace(headerValue(headers, refusedHeader)))
	switch {
	case datagramAccepted(status, headers):
		return nil
	case status == 403 && refused != "":
		return &attestRefusal{value: refused}
	case status == 429:
		return &answeredError{E.New("unexpected response status: ", status)}
	default:
		return &refusedError{error: E.New("unexpected response status: ", status), passing: status == 503}
	}
}

// heardDatagramConn notes when the entry's datagrams come
type heardDatagramConn struct {
	datagramConn
	heard *atomic.Int64
}

func (c *heardDatagramConn) ReadDatagram(ctx context.Context, b []byte) (int, error) {
	n, err := c.datagramConn.ReadDatagram(ctx, b)
	if n > 0 {
		c.heard.Store(time.Now().UnixNano())
	}
	return n, err
}

// flowSet is the app set of the flow that ctx carries to destination, empty for another's (flowsOwn)
func flowSet(ctx context.Context, destination M.Socksaddr) string {
	if metadata := adapter.ContextFrom(ctx); metadata != nil && flowsOwn(metadata, destination) {
		return metadata.NikoAppSet
	}
	return ""
}
