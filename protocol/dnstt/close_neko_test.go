//go:build with_dnstt

package dnstt_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"www.bamsoftware.com/git/dnstt.git/noise"
)

// neko: closing the core closes its dnstt outbounds, and their resolver hears nothing more of them. The outbound had a
// Close but not the Start by which the outbound manager puts an outbound's cleanup in the core's scope, so the core's
// Close never reached it: after a profile switch the old tunnel's session kept polling through the closed core
// ("dnstt: DoH: Post …: dns router closed") until the process ended.
func TestNekoDNSTTClosedWithBox(t *testing.T) {
	t.Run("UDP", func(t *testing.T) {
		var queries atomic.Int64
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		go func() {
			buf := make([]byte, 4096)
			for {
				if _, _, err := conn.ReadFrom(buf); err != nil {
					return
				}
				queries.Add(1)
			}
		}()
		testClosedWithBox(t, `"resolver":"udp://`+conn.LocalAddr().String()+`"`, &queries)
	})
	t.Run("DoH", func(t *testing.T) {
		var queries atomic.Int64
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			queries.Add(1)
			w.Header().Set("Content-Type", "application/dns-message")
		}))
		server.EnableHTTP2 = true
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.StartTLS()
		t.Cleanup(server.Close)
		certificate, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
		_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
		testClosedWithBox(t, `"resolver":"https://127.0.0.1:`+port+`/dns-query",
			"tls":{"server_name":"example.com","certificate":`+string(certificate)+`}`, &queries)
	})
}

func testClosedWithBox(t *testing.T, resolver string, queries *atomic.Int64) {
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	ctx := include.Context(context.Background())
	var options option.Options
	err = options.UnmarshalJSONContext(ctx, []byte(`{"log":{"disabled":true},"outbounds":[{"type":"dnstt","tag":"dnstt",
		"domain":"t.example.com","public_key":"`+noise.EncodeKey(noise.PubkeyFromPrivkey(privkey))+`",`+resolver+`}]}`))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			instance.Close()
		}
	}()
	tunnel, loaded := instance.Outbound().Outbound("dnstt")
	if !loaded {
		t.Fatal("no dnstt outbound")
	}
	// a stream sets a session up; the resolver never answers, and the handshake goes on after the dial gave up
	dialCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	if conn, err := tunnel.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddr("example.com:80")); err == nil {
		conn.Close()
	}
	cancel()
	for deadline := time.Now().Add(5 * time.Second); queries.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no query reached the resolver")
		}
	}
	if err = instance.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	// a query on its way at the close may still arrive
	time.Sleep(500 * time.Millisecond)
	before := queries.Load()
	time.Sleep(3 * time.Second)
	if after := queries.Load(); after != before {
		t.Fatal(strconv.FormatInt(after-before, 10), " queries reached the resolver after the box was closed")
	}
	if left := dnsttGoroutines(); len(left) > 0 {
		t.Fatal("the dnstt client's goroutines outlive the box: ", strings.Join(left, ", "))
	}
	// the outbound itself was closed: it sets no session up any more
	dialCtx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err = tunnel.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddr("example.com:80")); !errors.Is(err, net.ErrClosed) {
		t.Fatal("a dial after the box was closed: ", err)
	}
}

// dnsttGoroutines are the top frames of the goroutines of dnstt clients: their sessions' loops, the DoH senders and
// their HTTP/2 connections, the KCP and smux of the sessions. The test has no dnstt server of its own.
func dnsttGoroutines() []string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	var found []string
	for _, goroutine := range strings.Split(string(buf), "\n\n") {
		for _, marker := range []string{"sing-box/transport/dnstt.", "kcp-go/v5.(*UDPSession)", "xtaci/smux.", "golang.org/x/net/http2."} {
			if strings.Contains(goroutine, marker) {
				found = append(found, strings.SplitN(goroutine, "\n", 3)[1])
				break
			}
		}
	}
	return found
}
