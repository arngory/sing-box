package v2rayxhttp

import (
	"bytes"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// goAwayServer is a raw HTTP/2 server without TLS. On its first connection it answers the first DATA of a stream
// with GOAWAY(last stream 0, NO_ERROR): the stream was not processed. On the later ones it answers 200 and echoes
// the body. It counts the connections.
func goAwayServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	var connections atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			n := connections.Add(1)
			go serveRawH2(conn, n == 1)
		}
	}()
	return listener.Addr().String(), &connections
}

func serveRawH2(conn net.Conn, goAway bool) {
	defer conn.Close()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	framer := http2.NewFramer(conn, conn)
	framer.WriteSettings()
	answered := map[uint32]bool{}
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				framer.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				framer.WritePing(true, f.Data)
			}
		case *http2.DataFrame:
			if goAway {
				framer.WriteGoAway(0, http2.ErrCodeNo, nil)
				continue
			}
			data := append([]byte(nil), f.Data()...)
			if len(data) > 0 {
				framer.WriteWindowUpdate(0, uint32(len(data)))
				framer.WriteWindowUpdate(f.StreamID, uint32(len(data)))
			}
			if !answered[f.StreamID] {
				answered[f.StreamID] = true
				var block bytes.Buffer
				hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				framer.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: block.Bytes(), EndHeaders: true})
			}
			if len(data) > 0 {
				framer.WriteData(f.StreamID, false, data)
			}
		}
	}
}
