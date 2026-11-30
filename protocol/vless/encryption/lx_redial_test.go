package encryption

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testServer is the server half of mlkem768x25519plus for one X25519 key, after Xray's
// proxy/vless/encryption/server.go (the fork's at 7732d3c8): 1-RTT handshakes issue tickets, a 0-RTT handshake on
// a ticket it does not know is answered with noise, as an expired ticket, a session past its 1024 keys or one
// evicted from the budget are. Each conn then echoes.
type testServer struct {
	key      *ecdh.PrivateKey
	xorMode  uint32
	listener net.Listener

	access   sync.Mutex
	sessions map[[16]byte][]byte // ticket → pfsKey

	oneRTT, zeroRTT, refused atomic.Int32
}

func newTestServer(t *testing.T, xorMode uint32) *testServer {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{key: key, xorMode: xorMode, listener: listener, sessions: map[[16]byte][]byte{}}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

// forget drops every ticket: the next 0-RTT is refused.
func (s *testServer) forget() {
	s.access.Lock()
	defer s.access.Unlock()
	s.sessions = map[[16]byte][]byte{}
}

func (s *testServer) serve(conn net.Conn) {
	defer conn.Close()
	c, err := s.handshake(conn)
	if err != nil {
		return
	}
	buffer := make([]byte, 8192)
	for {
		n, err := c.Read(buffer)
		if err != nil {
			return
		}
		if _, err := c.Write(buffer[:n]); err != nil {
			return
		}
	}
}

func (s *testServer) handshake(conn net.Conn) (*CommonConn, error) {
	c := NewCommonConn(conn, true)
	publicKey := s.key.PublicKey().Bytes()
	ivAndRelays := make([]byte, 16+32)
	if _, err := io.ReadFull(conn, ivAndRelays); err != nil {
		return nil, err
	}
	iv, relays := ivAndRelays[:16], ivAndRelays[16:]
	if s.xorMode > 0 {
		NewCTR(publicKey, iv).XORKeyStream(relays, relays[:32])
	}
	peer, err := ecdh.X25519().NewPublicKey(relays[:32])
	if err != nil {
		return nil, err
	}
	nfsKey, err := s.key.ECDH(peer)
	if err != nil {
		return nil, err
	}
	nfsAEAD := NewAEAD(iv, nfsKey, c.UseAES)
	encryptedLength := make([]byte, 18)
	if _, err := io.ReadFull(conn, encryptedLength); err != nil {
		return nil, err
	}
	decryptedLength := make([]byte, 2)
	if _, err := nfsAEAD.Open(decryptedLength[:0], nil, encryptedLength, nil); err != nil {
		c.UseAES = !c.UseAES
		nfsAEAD = NewAEAD(iv, nfsKey, c.UseAES)
		if _, err := nfsAEAD.Open(decryptedLength[:0], nil, encryptedLength, nil); err != nil {
			return nil, err
		}
	}
	length := DecodeLength(decryptedLength)

	if length == 32 { // 0-RTT
		encryptedTicket := make([]byte, 32)
		if _, err := io.ReadFull(conn, encryptedTicket); err != nil {
			return nil, err
		}
		ticket, err := nfsAEAD.Open(nil, nil, encryptedTicket, nil)
		if err != nil {
			return nil, err
		}
		s.access.Lock()
		pfsKey := s.sessions[[16]byte(ticket)]
		s.access.Unlock()
		if pfsKey == nil {
			s.refused.Add(1)
			noises := make([]byte, randBetween(1279, 2279))
			for err == nil {
				rand.Read(noises)
				_, err = DecodeHeader(noises)
			}
			conn.Write(noises)
			return nil, errors.New("expired ticket")
		}
		s.zeroRTT.Add(1)
		c.UnitedKey = append(append([]byte(nil), pfsKey...), nfsKey...)
		c.PreWrite = make([]byte, 16)
		rand.Read(c.PreWrite)
		c.AEAD = NewAEAD(c.PreWrite, c.UnitedKey, c.UseAES)
		c.PeerAEAD = NewAEAD(encryptedTicket, c.UnitedKey, c.UseAES)
		if s.xorMode == 2 {
			c.Conn = NewXorConn(conn, NewCTR(c.UnitedKey, c.PreWrite), NewCTR(c.UnitedKey, iv), 16, 0)
		}
		return c, nil
	}

	encryptedPfsPublicKey := make([]byte, length)
	if _, err := io.ReadFull(conn, encryptedPfsPublicKey); err != nil {
		return nil, err
	}
	if _, err := nfsAEAD.Open(encryptedPfsPublicKey[:0], nil, encryptedPfsPublicKey, nil); err != nil {
		return nil, err
	}
	mlkem768EKey, err := mlkem.NewEncapsulationKey768(encryptedPfsPublicKey[:1184])
	if err != nil {
		return nil, err
	}
	mlkem768Key, encapsulatedPfsKey := mlkem768EKey.Encapsulate()
	peerX25519PKey, err := ecdh.X25519().NewPublicKey(encryptedPfsPublicKey[1184 : 1184+32])
	if err != nil {
		return nil, err
	}
	x25519SKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	x25519Key, err := x25519SKey.ECDH(peerX25519PKey)
	if err != nil {
		return nil, err
	}
	pfsKey := make([]byte, 64)
	copy(pfsKey, mlkem768Key)
	copy(pfsKey[32:], x25519Key)
	pfsPublicKey := append(encapsulatedPfsKey, x25519SKey.PublicKey().Bytes()...)
	c.UnitedKey = append(append([]byte(nil), pfsKey...), nfsKey...)
	c.AEAD = NewAEAD(pfsPublicKey, c.UnitedKey, c.UseAES)
	c.PeerAEAD = NewAEAD(encryptedPfsPublicKey[:1184+32], c.UnitedKey, c.UseAES)
	ticket := [16]byte{}
	rand.Read(ticket[:])
	copy(ticket[:], EncodeLength(600))
	s.access.Lock()
	s.sessions[ticket] = pfsKey
	s.access.Unlock()
	s.oneRTT.Add(1)

	paddingLength := 18 + 16 + 10
	serverHello := make([]byte, 1088+32+16+32+paddingLength)
	nfsAEAD.Seal(serverHello[:0], MaxNonce, pfsPublicKey, nil)
	c.AEAD.Seal(serverHello[:1088+32+16], nil, ticket[:], nil)
	padding := serverHello[1088+32+16+32:]
	c.AEAD.Seal(padding[:0], nil, EncodeLength(paddingLength-18), nil)
	c.AEAD.Seal(padding[:18], nil, padding[18:paddingLength-16], nil)
	if _, err := conn.Write(serverHello); err != nil {
		return nil, err
	}
	// the client's padding
	if _, err := io.ReadFull(conn, encryptedLength); err != nil {
		return nil, err
	}
	if _, err := nfsAEAD.Open(encryptedLength[:0], nil, encryptedLength, nil); err != nil {
		return nil, err
	}
	encryptedPadding := make([]byte, DecodeLength(encryptedLength[:2]))
	if _, err := io.ReadFull(conn, encryptedPadding); err != nil {
		return nil, err
	}
	if _, err := nfsAEAD.Open(encryptedPadding[:0], nil, encryptedPadding, nil); err != nil {
		return nil, err
	}
	if s.xorMode == 2 {
		c.Conn = NewXorConn(conn, NewCTR(c.UnitedKey, ticket[:]), NewCTR(c.UnitedKey, iv), 0, 0)
	}
	return c, nil
}

func (s *testServer) client(t *testing.T) *ClientInstance {
	t.Helper()
	client := &ClientInstance{}
	if err := client.Init([][]byte{s.key.PublicKey().Bytes()}, s.xorMode, 1, ""); err != nil {
		t.Fatal(err)
	}
	return client
}

func (s *testServer) dial() (net.Conn, error) {
	return net.Dial("tcp", s.listener.Addr().String())
}

func echo(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("read %q, want %q", got, payload)
	}
}

// TestZeroRTTRefusedTicketRedials1RTT: the server forgot the ticket (expired; on a node of form A also past 1024
// keys of its session or evicted from its budget). The application's conn, on 0-RTT, writes once and reads: the core
// redials, makes the 1-RTT handshake, sends the write again, and the application reads its answer — no error, no
// second write. The new ticket then carries 0-RTT again.
func TestZeroRTTRefusedTicketRedials1RTT(t *testing.T) {
	for _, mode := range []struct {
		name    string
		xorMode uint32
	}{{"native", 0}, {"xorpub", 1}, {"random", 2}} {
		t.Run(mode.name, func(t *testing.T) {
			server := newTestServer(t, mode.xorMode)
			client := server.client(t)
			var redials atomic.Int32
			redial := func() (net.Conn, error) {
				redials.Add(1)
				return server.dial()
			}
			handshake := func() *CommonConn {
				conn, err := server.dial()
				if err != nil {
					t.Fatal(err)
				}
				c, err := client.HandshakeRedial(conn, redial, nil)
				if err != nil {
					t.Fatalf("handshake: %v", err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}

			echo(t, handshake(), "first, 1-RTT: a ticket")
			server.forget()
			c := handshake()
			if c.Client == nil {
				t.Fatal("the second conn did not go 0-RTT")
			}
			echo(t, c, "vless header and first payload")
			echo(t, c, "and the conn goes on")
			if got := redials.Load(); got != 1 {
				t.Fatalf("%d redials, want 1", got)
			}
			if server.refused.Load() != 1 || server.oneRTT.Load() != 2 {
				t.Fatalf("server: %d refused, %d 1-RTT; want 1 and 2", server.refused.Load(), server.oneRTT.Load())
			}
			echo(t, handshake(), "the new ticket")
			if server.zeroRTT.Load() != 1 || redials.Load() != 1 {
				t.Fatalf("the new ticket did not carry 0-RTT (%d 0-RTT, %d redials)", server.zeroRTT.Load(), redials.Load())
			}
		})
	}
}

// TestZeroRTTRefusedWithoutRedialFails: without a redial (Handshake, upstream's way) a refused ticket still fails
// the conn, and marks the ticket expired so that the next handshake is 1-RTT.
func TestZeroRTTRefusedWithoutRedialFails(t *testing.T) {
	server := newTestServer(t, 0)
	client := server.client(t)
	conn, _ := server.dial()
	c, err := client.Handshake(conn)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c, "ticket")
	server.forget()
	conn, _ = server.dial()
	c, err = client.Handshake(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte("hello"))
	_, err = c.Read(make([]byte, 5))
	if err == nil || !strings.Contains(err.Error(), "new handshake needed") {
		t.Fatalf("want new handshake needed, got %v", err)
	}
}

// TestZeroRTTPastReplayLimitFails: a 0-RTT conn that wrote more than ZeroRTTReplayLimit before the server's first
// record cannot be taken over: the refusal fails it, without a redial.
func TestZeroRTTPastReplayLimitFails(t *testing.T) {
	old := ZeroRTTReplayLimit
	ZeroRTTReplayLimit = 16
	t.Cleanup(func() { ZeroRTTReplayLimit = old })
	server := newTestServer(t, 0)
	client := server.client(t)
	var redials atomic.Int32
	redial := func() (net.Conn, error) { redials.Add(1); return server.dial() }
	conn, _ := server.dial()
	c, _ := client.HandshakeRedial(conn, redial, nil)
	echo(t, c, "ticket")
	server.forget()
	conn, _ = server.dial()
	c, _ = client.HandshakeRedial(conn, redial, nil)
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte("more than sixteen bytes before the answer"))
	if _, err := c.Read(make([]byte, 5)); err == nil {
		t.Fatal("a conn past the replay limit was taken over")
	}
	if redials.Load() != 0 {
		t.Fatalf("%d redials, want 0", redials.Load())
	}
}

// TestZeroRTTRedialOrdersConcurrentWrite: a Write from another goroutine while the redial replays waits for the
// replay — it neither seals beside it (one AEAD and nonce counter, one XOR mask) nor overtakes the VLESS header —
// and the bytes kept for the replay are let go once the conn is confirmed.
func TestZeroRTTRedialOrdersConcurrentWrite(t *testing.T) {
	for _, xorMode := range []uint32{0, 2} {
		server := newTestServer(t, xorMode)
		client := server.client(t)
		conn, _ := server.dial()
		c, err := client.HandshakeRedial(conn, server.dial, nil)
		if err != nil {
			t.Fatal(err)
		}
		echo(t, c, "ticket")
		server.forget()
		conn, _ = server.dial()
		c, err = client.HandshakeRedial(conn, server.dial, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))

		first, second := "the vless header first", "then what came during the redial"
		written := make(chan error, 1)
		testHookBeforeReplay = func() {
			go func() {
				_, err := c.Write([]byte(second))
				written <- err
			}()
			time.Sleep(50 * time.Millisecond) // a Write that does not wait gets ahead here
		}
		if _, err := c.Write([]byte(first)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(first)+len(second))
		_, err = io.ReadFull(c, got)
		testHookBeforeReplay = nil
		if err != nil {
			t.Fatalf("xor %d: read: %v", xorMode, err)
		}
		if err := <-written; err != nil {
			t.Fatalf("xor %d: concurrent write: %v", xorMode, err)
		}
		if string(got) != first+second {
			t.Fatalf("xor %d: the server got %q, want the replay first", xorMode, got)
		}
		echo(t, c, "and on")
		c.zeroRTT.access.Lock()
		kept := len(c.zeroRTT.sent)
		c.zeroRTT.access.Unlock()
		if kept != 0 || c.zeroRTT.pending.Load() {
			t.Fatalf("xor %d: %d chunks kept after the confirmation", xorMode, kept)
		}
	}
}

// TestZeroRTTConfirmLetsKeptBytesGo: confirmed while a Write held the lock, the kept bytes go with that Write.
func TestZeroRTTConfirmLetsKeptBytesGo(t *testing.T) {
	z := &zeroRTTRedial{sent: [][]byte{[]byte("header")}}
	z.pending.Store(true)
	z.access.Lock()
	z.confirm() // TryLock fails: a Write holds the lock
	if z.sent == nil {
		t.Fatal("confirm took a held lock")
	}
	z.access.Unlock()
	server := newTestServer(t, 0)
	client := server.client(t)
	conn, _ := server.dial()
	c, err := client.Handshake(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	z.pending.Store(true)
	z.access.Lock()
	done := make(chan struct{})
	go func() {
		z.write(c, []byte("payload"))
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	z.pending.Store(false) // confirmed while the Write waits
	z.access.Unlock()
	<-done
	if z.sent != nil {
		t.Fatalf("%d chunks kept after the confirmation", len(z.sent))
	}
}

// TestZeroRTTRefusalReplayPolicy: the refusal is noise, not authenticated. Over a transport that does not
// authenticate it, what the conn wrote goes again only when the caller's replaySafe says so (a TLS ClientHello);
// anything else fails closed, as upstream, without a redial. Beneath REALITY or verified TLS (replaySafe nil) all of
// it goes again.
func TestZeroRTTRefusalReplayPolicy(t *testing.T) {
	clientHello := func(sent []byte) bool { return len(sent) >= 3 && sent[0] == 0x16 && sent[1] == 0x03 }
	for _, c := range []struct {
		name       string
		replaySafe func([]byte) bool
		first      string
		redialed   bool
	}{
		{"bare TCP, a POST", clientHello, "POST /pay HTTP/1.1\r\n\r\n", false},
		{"bare TCP, a ClientHello", clientHello, "\x16\x03\x01\x00\x05hello", true},
		{"REALITY or verified TLS, a POST", nil, "POST /pay HTTP/1.1\r\n\r\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			server := newTestServer(t, 0)
			client := server.client(t)
			var redials atomic.Int32
			redial := func() (net.Conn, error) { redials.Add(1); return server.dial() }
			conn, _ := server.dial()
			first, err := client.HandshakeRedial(conn, redial, c.replaySafe)
			if err != nil {
				t.Fatal(err)
			}
			echo(t, first, "ticket")
			server.forget()
			conn, _ = server.dial()
			zero, err := client.HandshakeRedial(conn, redial, c.replaySafe)
			if err != nil {
				t.Fatal(err)
			}
			defer zero.Close()
			zero.SetDeadline(time.Now().Add(10 * time.Second))
			zero.Write([]byte(c.first))
			got := make([]byte, len(c.first))
			_, err = io.ReadFull(zero, got)
			if c.redialed {
				if err != nil || string(got) != c.first || redials.Load() != 1 {
					t.Fatalf("want the replay: read %q, %v, %d redials", got, err, redials.Load())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "new handshake needed") || redials.Load() != 0 {
				t.Fatalf("want the conn to fail closed without a redial: %v, %d redials", err, redials.Load())
			}
		})
	}
}

// stallingConn is a connection beneath a 0-RTT conn whose writes after the first park until it is closed: an
// XHTTP stream-one stream the server ended after its noise (END_STREAM, RST_STREAM NO_ERROR), whose upload pipe
// nobody reads any more.
type stallingConn struct {
	net.Conn
	writes atomic.Int32
	once   sync.Once
	closed chan struct{}
}

func newStallingConn(conn net.Conn) *stallingConn {
	return &stallingConn{Conn: conn, closed: make(chan struct{})}
}

func (c *stallingConn) Write(b []byte) (int, error) {
	if c.writes.Add(1) > 1 {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c *stallingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestZeroRTTRefusalWithParkedWrite: the application keeps writing after the 0-RTT flight (an upload, UDP or QUIC
// through VLESS) and its next Write parks on the refused stream, holding the replay's lock, when Read meets the
// noise. Read must not wait for that Write forever: it closes the refused connection first, the Write returns,
// and the conn either goes on over 1-RTT with both writes in order or fails with an error — never hangs.
func TestZeroRTTRefusalWithParkedWrite(t *testing.T) {
	for _, c := range []struct {
		name       string
		replaySafe func([]byte) bool
		limit      int
		redialed   bool
	}{
		{"replayed", nil, 64 << 10, true},
		{"not replay-safe", func([]byte) bool { return false }, 64 << 10, false},
		{"past the replay limit", nil, 8, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			old := ZeroRTTReplayLimit
			ZeroRTTReplayLimit = c.limit
			t.Cleanup(func() { ZeroRTTReplayLimit = old })
			server := newTestServer(t, 0)
			client := server.client(t)
			conn, _ := server.dial()
			first, err := client.HandshakeRedial(conn, server.dial, c.replaySafe)
			if err != nil {
				t.Fatal(err)
			}
			ZeroRTTReplayLimit = 64 << 10
			echo(t, first, "ticket")
			ZeroRTTReplayLimit = c.limit
			first.Close()
			server.forget()
			conn, _ = server.dial()
			stalling := newStallingConn(conn)
			zero, err := client.HandshakeRedial(stalling, server.dial, c.replaySafe)
			if err != nil {
				t.Fatal(err)
			}
			defer zero.Close()
			if _, err := zero.Write([]byte("first")); err != nil && c.redialed {
				t.Fatal(err)
			}
			parked := make(chan error, 1)
			go func() {
				_, err := zero.Write([]byte("second"))
				parked <- err
			}()
			for stalling.writes.Load() < 2 {
				time.Sleep(time.Millisecond)
			}
			read := make(chan error, 1)
			got := make([]byte, len("firstsecond"))
			go func() {
				_, err := io.ReadFull(zero, got)
				read <- err
			}()
			select {
			case err := <-read:
				if c.redialed && (err != nil || string(got) != "firstsecond") {
					t.Fatalf("want the replay of both writes: %q, %v", got, err)
				}
				if !c.redialed && err == nil {
					t.Fatal("want an error, the conn cannot be taken over")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Read waits for the Write parked on the refused connection: the conn hangs")
			}
			select {
			case <-parked:
			case <-time.After(5 * time.Second):
				t.Fatal("the parked Write never returned")
			}
		})
	}
}
