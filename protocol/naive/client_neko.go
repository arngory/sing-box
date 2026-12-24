//go:build with_naive_outbound

package naive

import (
	"context"
	"net"
	"net/http"
	"sync"

	"github.com/sagernet/cronet-go"
	M "github.com/sagernet/sing/common/metadata"
)

// closingClient is a Cronet client that can be closed while flows are opened and end on it (neko). The library destroys
// its engine too early and crashes the process: it looks at its state before it starts a stream, not under one that
// starts just then; it counts a stream out when it is closed, not when its network thread is done with it; and it does
// not count the datagram requests at all. So nothing starts here once Close has begun, and Close waits for the real end
// of every stream before the engine goes.
type closingClient struct {
	*cronet.NaiveClient

	// starting: held for reading while a stream starts
	starting sync.RWMutex
	closed   bool

	access sync.Mutex
	// open: the streams that have not ended, and some that have: swept once there are sweepAt
	open    map[clientStream]struct{}
	sweepAt int
}

// clientStream is a stream of Cronet's or a datagram request. Done is closed once the library is through with it.
type clientStream interface {
	Close() error
	Done() <-chan struct{}
}

const clientSweepMin = 64

func (c *closingClient) track(stream clientStream) {
	c.access.Lock()
	defer c.access.Unlock()
	if len(c.open) >= max(c.sweepAt, clientSweepMin) {
		for other := range c.open {
			select {
			case <-other.Done():
				delete(c.open, other)
			default:
			}
		}
		c.sweepAt = 2 * len(c.open)
	}
	if c.open == nil {
		c.open = make(map[clientStream]struct{})
	}
	c.open[stream] = struct{}{}
}

func (c *closingClient) dial(start func() (cronet.NaiveConn, error)) (cronet.NaiveConn, error) {
	c.starting.RLock()
	defer c.starting.RUnlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	conn, err := start()
	if err != nil {
		return nil, err
	}
	if stream, isStream := upstreamOf[*cronet.BidirectionalConn](conn); isStream {
		c.track(stream)
	}
	return conn, nil
}

func (c *closingClient) DialEarly(ctx context.Context, destination M.Socksaddr) (cronet.NaiveConn, error) {
	return c.dial(func() (cronet.NaiveConn, error) { return c.NaiveClient.DialEarly(ctx, destination) })
}

func (c *closingClient) DialEarlyWithHeaders(ctx context.Context, destination M.Socksaddr, header http.Header) (cronet.NaiveConn, error) {
	return c.dial(func() (cronet.NaiveConn, error) {
		return c.NaiveClient.DialEarlyWithHeaders(ctx, destination, header)
	})
}

// openDatagram opens one connect-udp request; the answer comes later (WaitReady)
func (c *closingClient) openDatagram(ctx context.Context, url string, headers map[string]string) (datagramConn, error) {
	c.starting.RLock()
	defer c.starting.RUnlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	conn, err := openDatagram(ctx, c.NaiveClient, url, headers)
	if err != nil {
		return nil, err
	}
	c.track(conn)
	return conn, nil
}

func (c *closingClient) Close() error {
	c.starting.Lock()
	c.closed = true
	c.starting.Unlock()
	// no stream is added any more
	c.access.Lock()
	open := c.open
	c.open = nil
	c.access.Unlock()
	for stream := range open {
		stream.Close()
	}
	for stream := range open {
		<-stream.Done()
	}
	return c.NaiveClient.Close()
}
