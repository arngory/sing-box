package vless

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// TestNekoVLESSPlainUDPName: a packet of VLESS's own UDP to a host name is read with that name as its source, as
// the router hands it back to the app; through sing's ExtendedPacketConn (what the router took before) the name was
// lost, and SOCKS5 refused to write the answer ("unsupported address").
func TestNekoVLESSPlainUDPName(t *testing.T) {
	destination := M.ParseSocksaddrHostPort("echo.example", 5353)
	for _, test := range []struct {
		name     string
		wrap     func(*vless.PacketConn) N.PacketReader
		wantName bool
	}{
		{"plainPacketConn", func(conn *vless.PacketConn) N.PacketReader {
			return newPlainPacketConn(conn, destination)
		}, true},
		{"udp_connect: sing's UnbindPacketConn", func(conn *vless.PacketConn) N.PacketReader {
			return bufio.NewUnbindPacketConn(newPlainPacketConn(conn, destination))
		}, true},
		{"sing's ExtendedPacketConn", func(conn *vless.PacketConn) N.PacketReader {
			return bufio.NewPacketConn(conn)
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go func() {
				// the response header (version, no addons), then one packet
				answer := []byte{0, 0}
				answer = binary.BigEndian.AppendUint16(answer, 4)
				answer = append(answer, "pong"...)
				server.Write(answer)
				io.Copy(io.Discard, server)
			}()
			vlessClient, err := vless.NewClient("11111111-2222-3333-4444-555555555555", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			packetConn, err := vlessClient.DialEarlyPacketConn(client, destination)
			if err != nil {
				t.Fatal(err)
			}
			client.SetReadDeadline(time.Now().Add(5 * time.Second))
			buffer := buf.New()
			defer buffer.Release()
			source, err := test.wrap(packetConn).ReadPacket(buffer)
			if err != nil {
				t.Fatal(err)
			}
			if string(buffer.Bytes()) != "pong" {
				t.Fatalf("read %q", buffer.Bytes())
			}
			if test.wantName && source != destination {
				t.Fatalf("source %s, want %s", source, destination)
			}
			if !test.wantName && source.IsValid() {
				t.Logf("sing keeps the name now (%s): plainPacketConn may go", source)
			}
		})
	}
}

// TestNekoVLESSPlainUDPAddress: an address stays an address (4in6 unwrapped, as the router had it).
func TestNekoVLESSPlainUDPAddress(t *testing.T) {
	conn := newPlainPacketConn(nil, M.ParseSocksaddr("[::ffff:192.0.2.1]:53"))
	if conn.destination != M.ParseSocksaddr("192.0.2.1:53") {
		t.Fatalf("destination %s", conn.destination)
	}
}

// TestNekoVLESSPlainUDPWrite: the packets written go out as VLESS's UDP has them, the first one behind the request:
// one length each (sing-vmess's own WritePacket put two in front of the first).
func TestNekoVLESSPlainUDPWrite(t *testing.T) {
	destination := M.ParseSocksaddrHostPort("echo.example", 5353)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	vlessClient, err := vless.NewClient("11111111-2222-3333-4444-555555555555", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	packetConn, err := vlessClient.DialEarlyPacketConn(client, destination)
	if err != nil {
		t.Fatal(err)
	}
	conn := newPlainPacketConn(packetConn, destination)
	go func() {
		for _, payload := range []string{"first", "second"} {
			buffer := buf.New()
			buffer.WriteString(payload)
			if conn.WritePacket(buffer, destination) != nil {
				return
			}
		}
	}()
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	request, err := vless.ReadRequest(server)
	if err != nil {
		t.Fatal(err)
	}
	if request.Destination != destination {
		t.Fatalf("request to %s", request.Destination)
	}
	for _, want := range []string{"first", "second"} {
		var length uint16
		if err = binary.Read(server, binary.BigEndian, &length); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, length)
		if _, err = io.ReadFull(server, payload); err != nil {
			t.Fatal(err)
		}
		if string(payload) != want {
			t.Fatalf("packet %q, want %q", payload, want)
		}
	}
}

// TestNekoVLESSPlainUDPConcurrentWrites: packets written from several goroutines at once (the DNS transport does)
// arrive whole, each behind its own length.
func TestNekoVLESSPlainUDPConcurrentWrites(t *testing.T) {
	const writers, perWriter, size = 8, 200, 300
	destination := M.ParseSocksaddrHostPort("dns.example", 53)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	vlessClient, err := vless.NewClient("11111111-2222-3333-4444-555555555555", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	packetConn, err := vlessClient.DialEarlyPacketConn(client, destination)
	if err != nil {
		t.Fatal(err)
	}
	conn := newPlainPacketConn(packetConn, destination)
	var wait sync.WaitGroup
	for writer := range writers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			payload := bytes.Repeat([]byte{byte('a' + writer)}, size)
			for i := range perWriter {
				if i%2 == 0 {
					buffer := buf.New()
					buffer.Write(payload)
					if conn.WritePacket(buffer, destination) != nil {
						return
					}
				} else if _, err := conn.WriteTo(payload, destination); err != nil {
					return
				}
			}
		}()
	}
	server.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err = vless.ReadRequest(server); err != nil {
		t.Fatal(err)
	}
	seen := make(map[byte]int)
	for range writers * perWriter {
		var length uint16
		if err = binary.Read(server, binary.BigEndian, &length); err != nil {
			t.Fatal(err)
		}
		if length != size {
			t.Fatalf("a packet of %d bytes, want %d: frames interleaved", length, size)
		}
		payload := make([]byte, length)
		if _, err = io.ReadFull(server, payload); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(payload, bytes.Repeat(payload[:1], size)) {
			t.Fatal("a packet mixes writers: frames interleaved")
		}
		seen[payload[0]]++
	}
	wait.Wait()
	for writer := range writers {
		if seen[byte('a'+writer)] != perWriter {
			t.Errorf("writer %d: %d packets, want %d", writer, seen[byte('a'+writer)], perWriter)
		}
	}
}
