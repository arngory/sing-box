package tcpsent

import (
	"io"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// With the system told to put small writes together (Nagle), those of Apart still go each in its own packet.
func TestApart(t *testing.T) {
	packets := func(write func(conn *net.TCPConn, b []byte) (int, error)) uint32 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		got := make(chan int, 1)
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				got <- 0
				return
			}
			defer conn.Close()
			data, _ := io.ReadAll(conn)
			got <- len(data)
		}()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		tcp := conn.(*net.TCPConn)
		_ = tcp.SetNoDelay(false)
		for range 40 {
			if n, writeErr := write(tcp, []byte{1}); n != 1 || writeErr != nil {
				t.Fatal(n, writeErr)
			}
		}
		_ = tcp.CloseWrite()
		if n := <-got; n != 40 {
			t.Fatal("arrived: ", n)
		}
		raw, err := tcp.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var sent uint32
		_ = raw.Control(func(fd uintptr) {
			if info, infoErr := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); infoErr == nil {
				sent = info.Data_segs_out
			}
		})
		return sent
	}
	if n := packets(Apart); n < 40 {
		t.Errorf("40 writes went in %d packets", n)
	}
	t.Log("plain writes: ", packets((*net.TCPConn).Write))
}
