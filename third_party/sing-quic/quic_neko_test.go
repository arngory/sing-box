package qtls

import (
	"testing"

	"github.com/sagernet/quic-go"
)

// neko: five streams left unread whole leave a part of the connection's window to the others, on a phone too. The
// end-to-end test (protocol/hysteria2) cannot tell: the sockets on the way take a part of each stream.
func TestNekoFiveUnreadStreamsFit(t *testing.T) {
	defer func(phone bool) { PhoneWindows = phone }(PhoneWindows)
	hysteria2 := quic.Config{
		InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20,
		InitialConnectionReceiveWindow: 20 << 20, MaxConnectionReceiveWindow: 20 << 20,
	}
	for _, PhoneWindows = range []bool{false, true} {
		config := hysteria2
		GrowForUnread(&config, QUICOptions{})
		if !config.GrowConnectionWindowForUnread || config.InitialStreamReceiveWindow > config.MaxStreamReceiveWindow ||
			5*config.MaxStreamReceiveWindow+1<<20 > config.MaxConnectionReceiveWindow {
			t.Errorf("phone %v: streams of %d to %d in a connection of %d", PhoneWindows, config.InitialStreamReceiveWindow,
				config.MaxStreamReceiveWindow, config.MaxConnectionReceiveWindow)
		}
		// the profile's own windows stay
		options := QUICOptions{StreamReceiveWindow: 10 << 20, ConnectionReceiveWindow: 70 << 20}
		config = hysteria2
		ApplyQUICOptions(&config, options)
		GrowForUnread(&config, options)
		if config.MaxStreamReceiveWindow != 10<<20 || config.InitialStreamReceiveWindow != 10<<20 ||
			config.MaxConnectionReceiveWindow != 70<<20 || !config.GrowConnectionWindowForUnread {
			t.Errorf("phone %v: the profile's windows became %d and %d", PhoneWindows, config.MaxStreamReceiveWindow, config.MaxConnectionReceiveWindow)
		}
		// TUIC sets none: quic-go's own defaults, a stream's of 6 MB, must stay the defaults and not become 0 and 6 MB
		config = quic.Config{}
		GrowForUnread(&config, QUICOptions{})
		t.Logf("phone %v, no windows set: stream %d to %d", PhoneWindows, config.InitialStreamReceiveWindow, config.MaxStreamReceiveWindow)
		if config.InitialStreamReceiveWindow != 0 || config.MaxStreamReceiveWindow != 0 {
			t.Errorf("phone %v: windows set where the protocol sets none", PhoneWindows)
		}
	}
}
