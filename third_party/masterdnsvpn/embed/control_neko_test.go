package embed

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// neko: the client's upstream sockets go to Options.Control before they are connected or bound, the core binds them
// to the uplink with it. A Control that refuses every socket leaves the client none to send from: not one query
// reaches the resolver. Without one the client sends as it did before Control.
func TestNekoControlRefused(t *testing.T) {
	for _, c := range []struct {
		name   string
		refuse bool
	}{
		{"no control", false},
		{"refusing control", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			var queries atomic.Int32
			go func() {
				buf := make([]byte, 65535)
				for {
					if _, _, err := resolver.ReadFromUDP(buf); err != nil {
						return
					}
					queries.Add(1)
				}
			}()
			var calls atomic.Int32
			var control func(network, address string, rc syscall.RawConn) error
			if c.refuse {
				control = func(network, address string, rc syscall.RawConn) error {
					calls.Add(1)
					return errors.New("refused by the test")
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- Run(ctx, nekoClientOptions(t, resolver.LocalAddr().String(), control, make(chan net.Conn)))
			}()
			// the client's MTU probes start at once: a query, or a refusal and time for the queries it would send
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) && queries.Load() == 0 && calls.Load() == 0 {
				time.Sleep(50 * time.Millisecond)
			}
			if c.refuse {
				time.Sleep(500 * time.Millisecond)
			}
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the client did not stop")
			}
			if c.refuse {
				if calls.Load() == 0 {
					t.Fatal("Control was not called")
				}
				if n := queries.Load(); n != 0 {
					t.Fatalf("%d queries reached the resolver from sockets Control refused", n)
				}
			} else if queries.Load() == 0 {
				t.Fatal("no query reached the resolver")
			}
		})
	}
}

// nekoClientOptions is a client in TCP mode for v.example.com, method 5 with the key nekoKey, through resolver.
func nekoClientOptions(t *testing.T, resolver string, control func(network, address string, rc syscall.RawConn) error, conns <-chan net.Conn) Options {
	return Options{
		Config: map[string]any{
			"DOMAINS":                []string{"v.example.com"},
			"PROTOCOL_TYPE":          "TCP",
			"DATA_ENCRYPTION_METHOD": 5,
			"ENCRYPTION_KEY":         nekoKey,
			"MTU_TEST_TIMEOUT":       1.0,
			"LOG_LEVEL":              "ERROR",
		},
		Resolvers: []string{resolver},
		WorkDir:   t.TempDir(),
		Conns:     conns,
		Control:   control,
	}
}

var nekoKey = strings.Repeat("k", 32)

// nekoServer runs the server on a local socket, its TCP mode's upstream an echo, until ctx is done: its address.
func nekoServer(t *testing.T, ctx context.Context) *net.UDPAddr {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		<-ctx.Done()
		echo.Close()
	}()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err = os.WriteFile(keyFile, []byte(nekoKey), 0o600); err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		RunServer(ctx, ServerOptions{
			Domains: []string{"v.example.com"},
			Method:  5,
			KeyFile: keyFile,
			Conn:    conn,
			Dial: func(timeout time.Duration) (net.Conn, error) {
				return net.DialTimeout("tcp", echo.Addr().String(), timeout)
			},
		})
	}()
	t.Cleanup(func() {
		wg.Wait()
		conn.Close()
	})
	return conn.LocalAddr().(*net.UDPAddr)
}
