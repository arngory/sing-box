//go:build with_naive_outbound && with_purego && with_gvisor

package naive_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"sync/atomic"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"
)

// exactClient: a naive outbound to 127.0.0.1 by its address, as a relay's entry is reached (relay-entry-v1 §4.2)
func exactClient(t *testing.T, port uint16, app *attestApp, change func(*option.NaiveOutboundOptions)) (adapter.Outbound, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	t.Cleanup(cancel)
	options := &option.NaiveOutboundOptions{
		ServerOptions:               option.ServerOptions{Server: "127.0.0.1", ServerPort: port},
		Username:                    "niko",
		Password:                    "naive-test",
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true}},
	}
	if app != nil {
		ctx = service.ContextWith[adapter.NikoAttest](ctx, app)
		options.Attest = &option.NaiveAttestOptions{NodeID: attestTestNode, ListsVersion: 7}
	}
	change(options)
	instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
		Log:       &option.LogOptions{Level: "error"},
		Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct"}, {Type: C.TypeNaive, Tag: "naive-out", Options: options}},
	}})
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { instance.Close() })
	if err = instance.Start(); err != nil {
		return nil, err
	}
	outbound, _ := instance.Outbound().Outbound("naive-out")
	return outbound, nil
}

func exactLeaf(t *testing.T, pki nekoPKI) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(pki.certPEM))
	if block == nil {
		t.Fatal("no certificate")
	}
	return block.Bytes
}

// The server is taken with any of the profile's certificates and with no other, by its address and without a name.
func TestNekoExactCertificates(t *testing.T) {
	current, spare, foreign := nekoMakePKI(t), nekoMakePKI(t), nekoMakePKI(t)
	set := badoption.Listable[[]byte]{exactLeaf(t, current), exactLeaf(t, spare)}
	for _, test := range []struct {
		name  string
		shown nekoPKI
		taken bool
	}{{"the current one", current, true}, {"the spare", spare, true}, {"another", foreign, false}} {
		t.Run(test.name, func(t *testing.T) {
			node := &attestNode{}
			startAttestNode(t, test.shown, node)
			outbound, err := exactClient(t, node.port, nil, func(o *option.NaiveOutboundOptions) { o.ExactCertificates = set })
			if err != nil {
				t.Fatal(err)
			}
			if err = attestEcho(t, outbound, ""); (err == nil) != test.taken {
				t.Fatalf("taken %v: %v", err == nil, err)
			}
		})
	}
}

// Under attest the proof is bound to the whole set, and a tagged flow passes.
func TestNekoExactCertificatesAttest(t *testing.T) {
	current, spare := nekoMakePKI(t), nekoMakePKI(t)
	set := badoption.Listable[[]byte]{exactLeaf(t, current), exactLeaf(t, spare)}
	sums := [][sha256.Size]byte{sha256.Sum256(set[0]), sha256.Sum256(set[1])}
	if string(sums[0][:]) > string(sums[1][:]) {
		sums[0], sums[1] = sums[1], sums[0]
	}
	hash := sha256.New()
	hash.Write([]byte("app-attest-v1 binding\x00\x02\x02"))
	hash.Write(sums[0][:])
	hash.Write(sums[1][:])
	app := newAttestApp(t)
	node := &attestNode{key: &app.key.PublicKey, keyID: app.keyID, binding: hash.Sum(nil), strict: true}
	startAttestNode(t, current, node)
	outbound, err := exactClient(t, node.port, app, func(o *option.NaiveOutboundOptions) { o.ExactCertificates = set })
	if err != nil {
		t.Fatal(err)
	}
	if err = attestEcho(t, outbound, "bank-inside"); err != nil {
		t.Fatal(err)
	}
	if count, loaded := node.tags.Load("bank-inside"); !loaded || count.(*atomic.Int32).Load() != 1 {
		t.Fatal("the entry saw no tag")
	}
}

func TestNekoExactCertificatesAlone(t *testing.T) {
	pki := nekoMakePKI(t)
	leaf := exactLeaf(t, pki)
	if _, err := x509.ParseCertificate(leaf); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*option.NaiveOutboundOptions){
		"with roots": func(o *option.NaiveOutboundOptions) { o.TLS.Certificate = badoption.Listable[string]{pki.caPEM} },
		"with pins": func(o *option.NaiveOutboundOptions) {
			o.TLS.CertificatePublicKeySHA256 = badoption.Listable[[]byte]{pki.leafPin}
		},
		"not a certificate": func(o *option.NaiveOutboundOptions) { o.ExactCertificates = badoption.Listable[[]byte]{{1, 2, 3}} },
	} {
		if _, err := exactClient(t, netip.MustParseAddrPort("127.0.0.1:443").Port(), nil, func(o *option.NaiveOutboundOptions) {
			o.ExactCertificates = badoption.Listable[[]byte]{leaf}
			change(o)
		}); err == nil {
			t.Error(name, ": taken")
		}
	}
}
