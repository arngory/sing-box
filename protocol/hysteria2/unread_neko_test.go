//go:build with_quic

package hysteria2_test

import (
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	qtls "github.com/sagernet/sing-quic"
)

// neko: downloads an app has paused (a video player with its buffer full) do not stop the others of the connection.
// Before, three of Hysteria2's streams of 6 MB took its window of 15 MB, two of TUIC's of 2 MB its 3 MB.
func TestNekoUnreadStreamsLeaveOthers(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	var sent atomic.Int64
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for block := make([]byte, 64<<10); ; {
					n, err := conn.Write(block)
					sent.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	certificate, key := nekoSelfSigned(t)
	defer func(phone bool) { qtls.PhoneWindows = phone }(qtls.PhoneWindows)
	for _, phone := range []bool{false, true} {
		qtls.PhoneWindows = phone
		nekoUnreadStreams(t, map[bool]string{false: "", true: "phone "}[phone], target.Addr().(*net.TCPAddr), &sent, certificate, key)
	}
}

func nekoUnreadStreams(t *testing.T, where string, target *net.TCPAddr, sent *atomic.Int64, certificate, key string) {
	for _, protocol := range []struct{ name, user, client string }{
		{"hysteria2", `"password":"neko"`, `"password":"neko"`},
		{"hysteria2 without the parrot", `"password":"neko"`, `"password":"neko","disable_chrome_parrot":true`},
		{"hysteria2 with a window of its own", `"password":"neko"`, `"password":"neko","connection_receive_window":"64MB"`},
		{"tuic", `"uuid":"00000000-0000-4000-8000-000000000001"`, `"uuid":"00000000-0000-4000-8000-000000000001"`},
	} {
		t.Run(where+protocol.name, func(t *testing.T) {
			kind := "hysteria2"
			if protocol.name == "tuic" {
				kind = "tuic"
			}
			serverPort, socksPort := nekoFreePort(t, "udp"), nekoFreePort(t, "tcp")
			nekoStartBox(t, fmt.Sprintf(`{"log":{"level":"error"},
				"inbounds":[{"type":"%s","listen":"127.0.0.1","listen_port":%d,"users":[{%s}],
					"tls":{"enabled":true,"alpn":["h3"],"certificate":%s,"key":%s}}],
				"outbounds":[{"type":"direct"}]}`, kind, serverPort, protocol.user, nekoLines(certificate), nekoLines(key)))
			nekoStartBox(t, fmt.Sprintf(`{"log":{"level":"error"},
				"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
				"outbounds":[{"type":"%s","server":"127.0.0.1","server_port":%d,%s,
					"tls":{"enabled":true,"server_name":"localhost","insecure":true,"alpn":["h3"]}}]}`,
				socksPort, kind, serverPort, protocol.client))
			for range 5 {
				paused := nekoSocksConnect(t, socksPort, target)
				defer paused.Close()
				paused.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, err := io.ReadFull(paused, make([]byte, 1000)); err != nil {
					t.Fatal("a paused download has not begun: ", err)
				}
			}
			// the paused ones fill what they may: nothing more leaves the target
			for last, deadline := int64(-1), time.Now().Add(20*time.Second); sent.Load() != last; {
				if time.Now().After(deadline) {
					t.Fatal("the paused downloads go on")
				}
				last = sent.Load()
				time.Sleep(time.Second)
			}
			conn := nekoSocksConnect(t, socksPort, target)
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if n, err := io.CopyN(io.Discard, conn, 30<<20); err != nil {
				t.Fatalf("beside five paused downloads another stopped at %d bytes: %v", n, err)
			}
		})
	}
}
