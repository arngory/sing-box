package quic

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
)

// neko: unread data grows the connection's window by doublings, up to its maximum and only where asked to
func TestNekoConnectionWindowGrowsForUnread(t *testing.T) {
	now := monotime.Now()
	for _, grow := range []bool{false, true} {
		allowed := protocol.ByteCount(0)
		c := newConnectionFlowController(1000, 3000, func(size protocol.ByteCount) bool { allowed += size; return true },
			utils.NewRTTStats(), utils.DefaultLogger)
		c.growForUnread = grow
		receive := func(n protocol.ByteCount) {
			t.Helper()
			if err := c.IncrementHighestReceived(n, now); err != nil {
				t.Fatal(err)
			}
		}
		receive(500)
		if offset := c.GetWindowUpdate(now); offset != 0 {
			t.Fatalf("grow %v: half of the window unread gives an update to %d", grow, offset)
		}
		receive(1)
		want := protocol.ByteCount(0)
		if grow {
			want = 2000
		}
		if offset := c.GetWindowUpdate(now.Add(time.Second)); offset != want {
			t.Fatalf("grow %v: more than half unread gives %d, want %d", grow, offset, want)
		}
		if !grow {
			continue
		}
		receive(500)
		if offset := c.GetWindowUpdate(now.Add(time.Second)); offset != 3000 {
			t.Fatalf("the maximum: %d, want 3000", offset)
		}
		receive(1999)
		if offset := c.GetWindowUpdate(now.Add(time.Second)); offset != 0 || c.receiveWindowSize != 3000 || allowed != 2000 {
			t.Fatalf("past the maximum: update %d, window %d, allowed %d", offset, c.receiveWindowSize, allowed)
		}
		if err := c.IncrementHighestReceived(1, now); err == nil {
			t.Fatal("data past the window is taken")
		}
	}
}

// neko: at its maximum the window still moves for a stream that is read, whatever part of it is unread, by updates
// that are few
func TestNekoConnectionWindowMovesBesideUnread(t *testing.T) {
	const maximum, packet = 64 << 20, 1200
	for _, unread := range []protocol.ByteCount{0, 30 << 20, 48 << 20, 60 << 20, 63 << 20} {
		c := newConnectionFlowController(15<<20, maximum, nil, utils.NewRTTStats(), utils.DefaultLogger)
		c.growForUnread = true
		now, peer, updates := monotime.Now(), protocol.ByteCount(15<<20), 0
		receive := func() {
			t.Helper()
			if c.highestReceived+packet > peer {
				t.Fatalf("%d MB unread: the peer is stopped at %d", unread>>20, c.highestReceived)
			}
			if err := c.IncrementHighestReceived(packet, now); err != nil {
				t.Fatal(err)
			}
		}
		update := func() {
			if offset := c.GetWindowUpdate(now); offset > 0 {
				peer = offset
				updates++
			}
		}
		for c.highestReceived < unread {
			receive()
			update()
		}
		updates = 0
		const read = 100 << 20
		for n := 0; n < read; n += packet {
			receive()
			c.AddBytesRead(packet)
			update()
		}
		if most := 2 + 2*read/(maximum-int(unread)); updates > 2*most {
			t.Fatalf("%d MB unread: %d updates, want about %d", unread>>20, updates, most)
		}
	}
}
