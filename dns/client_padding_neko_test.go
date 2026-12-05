package dns

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// recordingTransport answers every query with an address and keeps a copy of each query it was sent.
type recordingTransport struct {
	access  sync.Mutex
	queries []*mDNS.Msg
}

func (t *recordingTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *recordingTransport) Type() string                                   { return "recording" }
func (t *recordingTransport) Tag() string                                    { return "recording" }
func (t *recordingTransport) Dependencies() []string                         { return nil }
func (t *recordingTransport) Reset()                                         {}

func (t *recordingTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.access.Lock()
	t.queries = append(t.queries, message.Copy())
	t.access.Unlock()
	return FixedResponse(message.Id, message.Question[0], []netip.Addr{netip.MustParseAddr("192.0.2.7")}, 300), nil
}

func (t *recordingTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	go func() {
		callback(t.Exchange(ctx, message))
	}()
}

func (t *recordingTransport) sent() []*mDNS.Msg {
	t.access.Lock()
	defer t.access.Unlock()
	return append([]*mDNS.Msg(nil), t.queries...)
}

// paddedQueryOfSize is an A query with the options an app's resolver sends (a UDP size, the DO bit, a client subnet)
// and EDNS0 padding that makes it size bytes.
func paddedQueryOfSize(t *testing.T, name string, size int, dnssecOK bool) *mDNS.Msg {
	t.Helper()
	query := new(mDNS.Msg)
	query.SetQuestion(name, mDNS.TypeA)
	query.Id = 0x4e4b
	query.SetEdns0(1232, dnssecOK)
	opt := query.IsEdns0()
	opt.Option = append(opt.Option, &mDNS.EDNS0_SUBNET{
		Code: mDNS.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0).To4(),
	})
	opt.Option = append(opt.Option, &mDNS.EDNS0_PADDING{Padding: make([]byte, size-query.Len()-4)})
	packed, err := query.Pack()
	require.NoError(t, err)
	require.Len(t, packed, size)
	return query
}

func optionCodes(message *mDNS.Msg) []uint16 {
	var codes []uint16
	if opt := message.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			codes = append(codes, option.Option())
		}
	}
	return codes
}

// A padded query goes to the transport without its padding and with the rest of its OPT record, by Exchange and by
// ExchangeAsync alike; the caller's message keeps its padding.
func TestNekoQueryPaddingStripped(t *testing.T) {
	client := NewClient(ClientOptions{Context: context.Background(), DisableCache: true})
	transport := &recordingTransport{}
	query := paddedQueryOfSize(t, "example.com.", 1400, true)

	response, err := client.Exchange(context.Background(), transport, query, adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, query.Id, response.Id)
	asyncDone := make(chan error, 1)
	client.ExchangeAsync(context.Background(), transport, query, adapter.DNSQueryOptions{}, nil, func(response *mDNS.Msg, err error) {
		asyncDone <- err
	})
	require.NoError(t, <-asyncDone)

	sent := transport.sent()
	require.Len(t, sent, 2)
	for _, message := range sent {
		require.Equal(t, []uint16{mDNS.EDNS0SUBNET}, optionCodes(message))
		opt := message.IsEdns0()
		require.True(t, opt.Do())
		require.Equal(t, uint16(1232), opt.UDPSize())
		require.Equal(t, netip.MustParsePrefix("192.0.2.0/24"), clientSubnetFromMessage(message))
		require.Less(t, message.Len(), 100)
	}
	require.Equal(t, []uint16{mDNS.EDNS0SUBNET, mDNS.EDNS0PADDING}, optionCodes(query))
}

// Without the padding a query of nothing but padding is as simple as one without it: its answer is cached, and the
// second query is answered from the cache.
func TestNekoQueryPaddingCached(t *testing.T) {
	client := NewClient(ClientOptions{Context: context.Background()})
	transport := &recordingTransport{}
	query := new(mDNS.Msg)
	query.SetQuestion("example.com.", mDNS.TypeA)
	query.SetEdns0(1232, false)
	query.IsEdns0().Option = []mDNS.EDNS0{&mDNS.EDNS0_PADDING{Padding: make([]byte, 400)}}

	for range 2 {
		response, err := client.Exchange(context.Background(), transport, query, adapter.DNSQueryOptions{}, nil)
		require.NoError(t, err)
		require.Len(t, response.Answer, 1)
	}
	require.Len(t, transport.sent(), 1)
	require.Empty(t, optionCodes(transport.sent()[0]))
}
