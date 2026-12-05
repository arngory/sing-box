//go:build with_naive_outbound && with_purego

package naive_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// What the tests of the naive outbound with its library share (neko): a root and a leaf of their own, the core's own
// naive inbound on loopback as the server, an echo behind it, and a box with the outbound. libcronet is loaded with
// purego from beside the test's executable.

const nekoNaiveName = "naive.test"

type nekoPKI struct {
	dir      string
	caPEM    string
	caPath   string
	certPEM  string
	keyPEM   string
	leafPin  []byte
	caSerial *big.Int
}

// nekoMakePKI: a root of its own and a leaf for nekoNaiveName under it, the leaf's key pin besides
func nekoMakePKI(t *testing.T) nekoPKI {
	t.Helper()
	now := time.Now()
	serial := func() *big.Int {
		n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "niko naive test root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: nekoNaiveName},
		DNSNames:     []string{nekoNaiveName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	pki := nekoPKI{
		dir:      t.TempDir(),
		caPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		certPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		keyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		caSerial: caCert.SerialNumber,
	}
	pin := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
	pki.leafPin = pin[:]
	pki.caPath = filepath.Join(pki.dir, "root.pem")
	if err := os.WriteFile(pki.caPath, []byte(pki.caPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	return pki
}

func nekoStartBox(t *testing.T, options option.Options) *box.Box {
	t.Helper()
	options.Log = &option.LogOptions{Level: "warn"}
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		instance.Close()
		cancel()
	})
	return instance
}

// nekoFreePort: a loopback port nothing listens on now, of the network the server takes (tcp for HTTP/2, udp for QUIC)
func nekoFreePort(t *testing.T, network string) uint16 {
	t.Helper()
	if network == N.NetworkUDP {
		packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer packetConn.Close()
		return uint16(packetConn.LocalAddr().(*net.UDPAddr).Port)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

// nekoStartServer: the core's naive inbound on loopback with the leaf, over HTTP/2 (tcp) or QUIC (udp)
func nekoStartServer(t *testing.T, pki nekoPKI, network string) uint16 {
	t.Helper()
	certPath := filepath.Join(pki.dir, "leaf-"+network+".pem")
	keyPath := filepath.Join(pki.dir, "leaf-"+network+".key")
	if err := os.WriteFile(certPath, []byte(pki.certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(pki.keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	port := nekoFreePort(t, network)
	nekoStartBox(t, option.Options{
		Inbounds: []option.Inbound{{
			Type: C.TypeNaive,
			Tag:  "naive-in",
			Options: &option.NaiveInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
					ListenPort: port,
				},
				Users:   []auth.User{{Username: "niko", Password: "naive-test"}},
				Network: option.NetworkList(network),
				InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
					TLS: &option.InboundTLSOptions{
						Enabled:         true,
						ServerName:      nekoNaiveName,
						CertificatePath: certPath,
						KeyPath:         keyPath,
					},
				},
			},
		}},
		Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct"}},
	})
	return port
}

// nekoStartEcho: a loopback TCP server that sends back what it reads
func nekoStartEcho(t *testing.T) M.Socksaddr {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return M.SocksaddrFromNet(listener.Addr())
}

// nekoClient: a box with the naive outbound to the server on loopback, the profile's root and key pins as given
func nekoClient(t *testing.T, port uint16, quic bool, certificate string, pins [][]byte) adapter.Outbound {
	t.Helper()
	tlsOptions := &option.OutboundTLSOptions{Enabled: true, ServerName: nekoNaiveName}
	if certificate != "" {
		tlsOptions.Certificate = badoption.Listable[string]{certificate}
	}
	if len(pins) > 0 {
		tlsOptions.CertificatePublicKeySHA256 = pins
	}
	instance := nekoStartBox(t, option.Options{
		Outbounds: []option.Outbound{
			{Type: C.TypeDirect, Tag: "direct"},
			{
				Type: C.TypeNaive,
				Tag:  "naive-out",
				Options: &option.NaiveOutboundOptions{
					ServerOptions:               option.ServerOptions{Server: "127.0.0.1", ServerPort: port},
					Username:                    "niko",
					Password:                    "naive-test",
					QUIC:                        quic,
					OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: tlsOptions},
				},
			},
		},
	})
	outbound, loaded := instance.Outbound().Outbound("naive-out")
	if !loaded {
		t.Fatal("no naive-out")
	}
	return outbound
}

// nekoRoundTrip: a stream through the outbound to the echo, and back
func nekoRoundTrip(outbound adapter.Outbound, echo M.Socksaddr) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, echo)
	if err != nil {
		return err
	}
	defer conn.Close()
	done := make(chan error, 1)
	go func() {
		payload := []byte("niko naive on windows")
		if _, err := conn.Write(payload); err != nil {
			done <- err
			return
		}
		back := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, back); err != nil {
			done <- err
			return
		}
		if !bytes.Equal(back, payload) {
			done <- fmt.Errorf("echo %q, want %q", back, payload)
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		conn.Close()
		return ctx.Err()
	}
}
