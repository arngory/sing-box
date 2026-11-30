package encryption

// neko: a 0-RTT ticket the server no longer takes costs the application nothing (xhttp-a-v1 §9, §17 p. 8).
//
// A server answers a ticket it does not know with noise (Xray proxy/vless/encryption server.go: an expired ticket;
// the fork of form A answers so too past 1024 keys of a session and for a session evicted from its budget of
// 65,536 entries). Upstream's client marks the ticket expired and fails the conn with "new handshake needed": the
// application's connection is lost, the next one makes a 1-RTT handshake. HandshakeRedial instead keeps what the
// application wrote until the server's first record and, on the noise, dials a new connection, makes the 1-RTT
// handshake on it and sends that again: the same CommonConn goes on, on the new connection. The server took nothing
// of the refused attempt (it answered before reading past the ticket), so nothing is sent twice.
//
// The refusal itself is not authenticated: it is noise. Whoever can write into the stream beneath this layer can
// forge one after the server took the 0-RTT data, and the replay would then run a request twice (an HTTP POST in
// the clear). Beneath REALITY or a verified TLS no one can; over bare TCP, HTTP without TLS or TLS that verifies
// nothing anyone on the path can. So the caller says what may be sent again (replaySafe): everything when the
// transport beneath is authenticated, else only a first flight a replay cannot harm — a TLS ClientHello, which a
// TLS server takes as a new handshake on the new connection. Anything else fails closed, as upstream: the conn
// fails with "new handshake needed" and the application decides.

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

var (
	// ZeroRTTReplayLimit bounds what a 0-RTT conn keeps until the server's first record: a VLESS header with its
	// first payload, a TLS ClientHello. A conn that wrote more cannot take a refused ticket over; it fails as
	// before.
	ZeroRTTReplayLimit = 64 << 10
	// RedialTimeout bounds the 1-RTT handshake on the new connection (its dial is bounded by the caller's redial).
	RedialTimeout = 15 * time.Second
)

// HandshakeRedial is Handshake that, for a 0-RTT handshake, can take the conn over to a new connection from
// redial with a 1-RTT handshake should the server refuse the ticket. redial is called at most once, from the conn's
// Read; it must bound itself. replaySafe, unless nil (a transport beneath that is authenticated), is asked
// whether what the conn wrote before the refusal may be sent again; when it says no, the refusal fails the conn.
func (i *ClientInstance) HandshakeRedial(conn net.Conn, redial func() (net.Conn, error), replaySafe func(sent []byte) bool) (*CommonConn, error) {
	if redial == nil || i.Seconds == 0 {
		return i.handshake(conn, true)
	}
	rebind := &rebindConn{conn: conn}
	c, err := i.handshake(rebind, true)
	if err != nil {
		return nil, err
	}
	if c.Client != nil { // 0-RTT
		c.zeroRTT = &zeroRTTRedial{redial: redial, replaySafe: replaySafe, conn: rebind}
		c.zeroRTT.pending.Store(true)
	}
	return c, nil
}

// zeroRTTRedial is the state of a 0-RTT conn until the server's first record.
type zeroRTTRedial struct {
	redial     func() (net.Conn, error)
	replaySafe func(sent []byte) bool
	conn       *rebindConn

	pending atomic.Bool // no record from the server yet
	access  sync.Mutex  // the writes while pending, the redial
	sent    [][]byte
	size    int
	over    bool  // wrote past ZeroRTTReplayLimit: no redial
	failed  error // a write on the refused connection failed: the next ones are only kept
	used    bool
}

// write is the conn's Write while pending: it keeps b to send again, and a failure of the old connection (the
// server closed it after its noise) is the redial's to mend, not the application's error.
func (z *zeroRTTRedial) write(c *CommonConn, b []byte) (int, error) {
	z.access.Lock()
	defer func() {
		// confirmed meanwhile (confirm could not take the lock): the kept bytes go now
		if !z.pending.Load() {
			z.sent = nil
		}
		z.access.Unlock()
	}()
	if !z.pending.Load() {
		return c.write(b)
	}
	if !z.over {
		if z.size+len(b) > ZeroRTTReplayLimit {
			z.over, z.sent = true, nil
		} else {
			z.sent = append(z.sent, append([]byte(nil), b...))
			z.size += len(b)
		}
	}
	if z.over {
		if z.failed != nil {
			return 0, z.failed
		}
		return c.write(b)
	}
	if z.failed != nil {
		return len(b), nil
	}
	if _, err := c.write(b); err != nil {
		z.failed = err
	}
	return len(b), nil
}

// confirm ends the pending state: the server took the ticket. It does not wait for a Write in progress (one
// parked on a full window must not hold up Read); the kept bytes go with that Write's lock or with the conn.
func (z *zeroRTTRedial) confirm() {
	z.pending.Store(false)
	if z.access.TryLock() {
		z.sent = nil
		z.access.Unlock()
	}
}

var (
	errRedialUnavailable = errors.New("0-RTT refused, nothing to redial with")
	errReplayUnsafe      = errors.New("0-RTT refused over a transport that does not authenticate the refusal, and the data is not a TLS ClientHello: not sent again")
)

// testHookBeforeReplay runs in redial1RTT between the handshake and the replay (tests).
var testHookBeforeReplay func()

// redial1RTT takes c over to a new connection with a 1-RTT handshake and sends again what it wrote. Called from
// Read once the server refused the ticket.
func (c *CommonConn) redial1RTT() error {
	z := c.zeroRTT
	z.access.Lock()
	defer z.access.Unlock()
	if !z.pending.Load() || z.over || z.used || c.Client == nil {
		return errRedialUnavailable
	}
	z.used = true
	if z.replaySafe != nil {
		var first []byte
		for _, b := range z.sent {
			first = append(first, b...)
		}
		if !z.replaySafe(first) {
			return errReplayUnsafe
		}
	}
	client := c.Client
	newConn, err := z.redial()
	if err != nil {
		return E.Cause(err, "redial")
	}
	if err := z.conn.rebind(newConn); err != nil {
		newConn.Close()
		return err
	}
	timer := time.AfterFunc(RedialTimeout, func() { z.conn.Close() })
	fresh, err := client.handshake(z.conn, false)
	if !timer.Stop() && err == nil {
		err = E.New("1-RTT handshake timed out")
	}
	if err != nil {
		return E.Cause(err, "1-RTT handshake")
	}
	c.UseAES = fresh.UseAES
	c.UnitedKey = fresh.UnitedKey
	c.AEAD = fresh.AEAD
	c.PeerAEAD = fresh.PeerAEAD
	c.PeerPadding = fresh.PeerPadding
	c.PreWrite = nil
	c.Client = nil
	c.input.Reset(nil)
	c.rawInput.Reset()
	// the same XorConn object: Vision holds the conn beneath this layer (lx_vision.go)
	if xorConn, ok := c.Conn.(*XorConn); ok {
		if freshXor, ok := fresh.Conn.(*XorConn); ok {
			*xorConn = *freshXor
		}
	}
	if testHookBeforeReplay != nil {
		testHookBeforeReplay()
	}
	// pending stays set, and the lock held, until the replay is out: a Write meanwhile waits in z.write, so it
	// neither seals beside the replay (one AEAD, one nonce counter, one XOR mask) nor overtakes it
	sent := z.sent
	z.sent = nil
	for _, b := range sent {
		if _, err := c.write(b); err != nil {
			z.pending.Store(false)
			return err
		}
	}
	z.pending.Store(false)
	return nil
}

// rebindConn is the connection beneath a 0-RTT conn of HandshakeRedial, which the redial replaces. Its deadlines
// carry over to the new connection.
type rebindConn struct {
	access        sync.Mutex
	conn          net.Conn
	closed        bool
	readDeadline  time.Time
	writeDeadline time.Time
}

func (r *rebindConn) current() net.Conn {
	r.access.Lock()
	defer r.access.Unlock()
	return r.conn
}

// closeCurrent closes the connection beneath now, which a refusal left dead, but not the rebindConn: a redial
// may still put a new one in its place.
func (r *rebindConn) closeCurrent() {
	r.current().Close()
}

// rebind closes the old connection and puts conn in its place.
func (r *rebindConn) rebind(conn net.Conn) error {
	r.access.Lock()
	if r.closed {
		r.access.Unlock()
		return net.ErrClosed
	}
	old := r.conn
	r.conn = conn
	readDeadline, writeDeadline := r.readDeadline, r.writeDeadline
	r.access.Unlock()
	old.Close()
	if !readDeadline.IsZero() {
		conn.SetReadDeadline(readDeadline)
	}
	if !writeDeadline.IsZero() {
		conn.SetWriteDeadline(writeDeadline)
	}
	return nil
}

func (r *rebindConn) Read(b []byte) (int, error)  { return r.current().Read(b) }
func (r *rebindConn) Write(b []byte) (int, error) { return r.current().Write(b) }
func (r *rebindConn) LocalAddr() net.Addr         { return r.current().LocalAddr() }
func (r *rebindConn) RemoteAddr() net.Addr        { return r.current().RemoteAddr() }

func (r *rebindConn) Close() error {
	r.access.Lock()
	r.closed = true
	conn := r.conn
	r.access.Unlock()
	return conn.Close()
}

func (r *rebindConn) SetDeadline(t time.Time) error {
	r.access.Lock()
	r.readDeadline, r.writeDeadline = t, t
	conn := r.conn
	r.access.Unlock()
	return conn.SetDeadline(t)
}

func (r *rebindConn) SetReadDeadline(t time.Time) error {
	r.access.Lock()
	r.readDeadline = t
	conn := r.conn
	r.access.Unlock()
	return conn.SetReadDeadline(t)
}

func (r *rebindConn) SetWriteDeadline(t time.Time) error {
	r.access.Lock()
	r.writeDeadline = t
	conn := r.conn
	r.access.Unlock()
	return conn.SetWriteDeadline(t)
}

// Upstream is the connection now beneath, for the layers that look through a conn (sing's N.UnwrapReader, the
// deadline helpers): looked up at each call, never kept.
func (r *rebindConn) Upstream() any {
	return r.current()
}
