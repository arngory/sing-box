package mieru_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/mieru"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// neko: closing the core closes its mieru outbounds. The outbound had a Close but not the Start by which the outbound
// manager puts an outbound's cleanup in the core's scope, so the core's Close never reached it: the client's
// multiplexer and its connections to the server outlived the core, and a dial to the old outbound reached the server.
func TestNekoMieruClosedWithBox(t *testing.T) {
	port := mieru.StartTestServer(t)
	// the client reaches the server through a listener that counts its connections
	var accepts atomic.Int32
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	go func() {
		for {
			conn, err := front.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go relay(conn, fmt.Sprint("127.0.0.1:", port))
		}
	}()
	// the server's own goroutines, once each of them runs: counted before, one is missing from the baseline and is
	// taken for the client's later
	var baseline int
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		server := mieruGoroutines()
		all := strings.Join(server, "\n")
		if strings.Contains(all, "(*Mux).Accept(") && strings.Contains(all, "(*Mux).acceptUnderlayLoop.func1(") &&
			strings.Contains(all, "NewMux.func1(") {
			baseline = len(server)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the server's goroutines do not run: ", all)
		}
	}

	ctx := include.Context(context.Background())
	var options option.Options
	err = options.UnmarshalJSONContext(ctx, []byte(fmt.Sprint(`{"log":{"disabled":true},"outbounds":[{"type":"mieru",
		"tag":"mieru","server":"127.0.0.1","server_port":`, M.SocksaddrFromNet(front.Addr()).Port,
		`,"username":"user","password":"secret"}]}`)))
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
	tunnel, loaded := instance.Outbound().Outbound("mieru")
	if !loaded {
		t.Fatal("no mieru outbound")
	}
	// a stream through the server, open at the close
	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	conn, err := tunnel.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddr("example.com:80"))
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if line, err := bufio.NewReader(conn).ReadString('\n'); err != nil || strings.TrimSpace(line) != "example.com:80" {
		t.Fatalf("the server saw %q: %v", line, err)
	}
	if err = instance.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	connections := accepts.Load()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		left := mieruGoroutines()
		if len(left) <= baseline {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the mieru client's goroutines outlive the box: ", strings.Join(left, ", "))
		}
	}
	// the outbound itself was closed: it reaches the server no more
	dialCtx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err = tunnel.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddr("example.com:80")); !errors.Is(err, net.ErrClosed) {
		t.Fatal("a dial after the box was closed: ", err)
	}
	time.Sleep(500 * time.Millisecond)
	if after := accepts.Load(); after != connections {
		t.Fatal(after-connections, " connections to the server after the box was closed")
	}
}

// relay carries a connection to the server and back, closing each side when the other ends.
func relay(conn net.Conn, server string) {
	defer conn.Close()
	upstream, err := net.Dial("tcp", server)
	if err != nil {
		return
	}
	defer upstream.Close()
	go func() {
		io.Copy(upstream, conn)
		upstream.Close()
	}()
	io.Copy(conn, upstream)
}

// mieruGoroutines are the top frames of the goroutines in mieru's code: the server's own (the baseline) and, until it
// is stopped, the client's multiplexer, its connections' loops and the server's for them.
func mieruGoroutines() []string {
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
		if strings.Contains(goroutine, "enfein/mieru/v3") {
			found = append(found, strings.SplitN(goroutine, "\n", 3)[1])
		}
	}
	return found
}
