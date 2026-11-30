package vless

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

// testClientHello is a ClientHello (session id, two cipher suites, null compression, server_name and
// supported_versions; early_data when asked) in one handshake record, or in the records split gives.
func testClientHello(earlyData bool, split int) []byte {
	var extensions []byte
	extension := func(kind int, data []byte) {
		extensions = append(extensions, byte(kind>>8), byte(kind), byte(len(data)>>8), byte(len(data)))
		extensions = append(extensions, data...)
	}
	extension(0, []byte{0, 14, 0, 0, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'})
	extension(43, []byte{2, 0x03, 0x04})
	if earlyData {
		extension(42, nil)
	}
	body := []byte{0x03, 0x03}
	body = append(body, bytes.Repeat([]byte{7}, 32)...)
	body = append(body, 32)
	body = append(body, bytes.Repeat([]byte{9}, 32)...)
	body = append(body, 0, 4, 0x13, 0x01, 0x13, 0x02, 1, 0)
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)
	handshake := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	record := func(fragment []byte) []byte {
		return append([]byte{0x16, 0x03, 0x01, byte(len(fragment) >> 8), byte(len(fragment))}, fragment...)
	}
	if split <= 0 || split >= len(handshake) {
		return record(handshake)
	}
	return append(record(handshake[:split]), record(handshake[split:])...)
}

// TestVLESSFirstFlightIsTLSHandshake: a refused 0-RTT ticket over an unauthenticated transport is replayed only for
// a TCP request whose payload is exactly one ClientHello, without early data, whatever the address form, the
// addons and the records it is split into.
func TestVLESSFirstFlightIsTLSHandshake(t *testing.T) {
	user := [16]byte{0x0f, 0x3c, 0x2a, 0x6e}
	hello := testClientHello(false, 0)
	appData := []byte{0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5}
	tcp := func(destination string, flow string) vless.Request {
		return vless.Request{UUID: user, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr(destination), Flow: flow}
	}
	for _, c := range []struct {
		name    string
		request vless.Request
		payload []byte
		want    bool
	}{
		{"domain, ClientHello", tcp("example.com:443", ""), hello, true},
		{"IPv4, ClientHello", tcp("192.0.2.1:443", ""), hello, true},
		{"IPv6, ClientHello, flow addons", tcp("[2001:db8::1]:443", "xtls-rprx-vision"), hello, true},
		{"ClientHello in two handshake records", tcp("example.com:443", ""), testClientHello(false, 40), true},
		{"ClientHello and application data", tcp("example.com:443", ""), append(append([]byte(nil), hello...), appData...), false},
		{"ClientHello, ChangeCipherSpec, early data", tcp("example.com:443", ""), append(append(append([]byte(nil), hello...), 0x14, 0x03, 0x03, 0x00, 0x01, 0x01), appData...), false},
		{"ClientHello offering early data", tcp("example.com:443", ""), testClientHello(true, 0), false},
		{"ClientHello cut short", tcp("example.com:443", ""), hello[:len(hello)-3], false},
		{"garbage behind 0x16 0x03 0x01", tcp("example.com:443", ""), []byte{0x16, 0x03, 0x01, 0x00, 0x04, 1, 0, 0, 9}, false},
		{"garbage behind 0x16 0x03", tcp("example.com:443", ""), []byte{0x16, 0x03, 0x01, 'P', 'O', 'S', 'T'}, false},
		{"HTTP POST", tcp("example.com:80", ""), []byte("POST / HTTP/1.1\r\n"), false},
		{"UDP", vless.Request{UUID: user, Command: vmess.CommandUDP, Destination: M.ParseSocksaddr("1.1.1.1:53")}, nil, false},
		{"TCP, no payload yet (the server speaks first)", tcp("example.com:25", ""), nil, true},
		{"mux, no payload", vless.Request{UUID: user, Command: vmess.CommandMux}, nil, false},
	} {
		var b bytes.Buffer
		if err := vless.WriteRequest(&b, c.request, c.payload); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := vlessFirstFlightIsTLSHandshake(b.Bytes()); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if vlessFirstFlightIsTLSHandshake(hello) {
		t.Error("a ClientHello without the VLESS header taken for a request")
	}
}

// TestTLSAuthenticatesStream: REALITY authenticates what the encryption layer reads, under a v2ray transport too;
// verified TLS only without one (under XHTTP, WebSocket, gRPC, HTTPUpgrade it may end at a CDN); TLS with
// insecure, no TLS, TLS turned off never.
func TestTLSAuthenticatesStream(t *testing.T) {
	reality := &option.OutboundTLSOptions{Enabled: true, Reality: &option.OutboundRealityOptions{Enabled: true}}
	verified := &option.OutboundTLSOptions{Enabled: true}
	for _, c := range []struct {
		name      string
		options   *option.OutboundTLSOptions
		transport string
		want      bool
	}{
		{"none", nil, "", false},
		{"disabled", &option.OutboundTLSOptions{}, "", false},
		{"TLS", verified, "", true},
		{"TLS insecure", &option.OutboundTLSOptions{Enabled: true, Insecure: true}, "", false},
		{"REALITY", reality, "", true},
		{"XHTTP over TLS", verified, "xhttp", false},
		{"WebSocket over TLS", verified, "ws", false},
		{"gRPC over TLS", verified, "grpc", false},
		{"HTTPUpgrade over TLS", verified, "httpupgrade", false},
		{"XHTTP over REALITY", reality, "xhttp", true},
	} {
		if got := tlsAuthenticatesStream(c.options, c.transport); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// TestReplayPolicyUnderTransport: under XHTTP over TLS (not REALITY) a refused 0-RTT ticket replays a first flight
// that is not a ClientHello nowhere; under XHTTP over REALITY all of it goes again.
func TestReplayPolicyUnderTransport(t *testing.T) {
	var post bytes.Buffer
	vless.WriteRequest(&post, vless.Request{UUID: [16]byte{1}, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("example.com:80")}, []byte("POST /pay HTTP/1.1\r\n\r\n"))
	overTLS := &vlessDialer{encryptionUnderAuthenticatedTLS: tlsAuthenticatesStream(&option.OutboundTLSOptions{Enabled: true}, "xhttp")}
	if policy := overTLS.replayPolicy(); policy == nil || policy(post.Bytes()) {
		t.Fatal("XHTTP over TLS: a POST would be sent again after an unauthenticated refusal")
	}
	overREALITY := &vlessDialer{encryptionUnderAuthenticatedTLS: tlsAuthenticatesStream(&option.OutboundTLSOptions{Enabled: true, Reality: &option.OutboundRealityOptions{Enabled: true}}, "xhttp")}
	if overREALITY.replayPolicy() != nil {
		t.Fatal("XHTTP over REALITY: the replay is limited, the refusal is authenticated there")
	}
}

// TestRealClientHelloIsReplaySafe: the ClientHello crypto/tls sends (TLS 1.3, no session to resume) passes the parse.
func TestRealClientHelloIsReplaySafe(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go tls.Client(client, &tls.Config{ServerName: "example.com"}).Handshake()
	defer client.Close()
	server.SetDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	fragment := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, fragment); err != nil {
		t.Fatal(err)
	}
	hello := append(header, fragment...)
	var b bytes.Buffer
	vless.WriteRequest(&b, vless.Request{UUID: [16]byte{1}, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("example.com:443")}, hello)
	if !vlessFirstFlightIsTLSHandshake(b.Bytes()) {
		t.Fatal("crypto/tls's ClientHello refused")
	}
}
