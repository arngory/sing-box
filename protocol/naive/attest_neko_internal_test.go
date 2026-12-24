//go:build with_naive_outbound

package naive

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func repeated(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

func counting(from byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = from + byte(i)
	}
	return out
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	out, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The vectors of raycontrol app-attest-v1 §4.2.
func TestNekoAttestVectors(t *testing.T) {
	binding1, err := attestBinding(1, [][]byte{repeated(0x22, 32), repeated(0x11, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(binding1[:], mustHex(t, "e45dab2ebb807e93837a09ac0a796d6d246d1f634b35a6bf3c3d53a6c82b9b89")) {
		t.Fatalf("binding(1) = %x", binding1)
	}
	message := attestMessage(counting(0x00, 32), [16]byte(counting(0xa0, 16)), binding1)
	if sum := sha256.Sum256(message); !bytes.Equal(sum[:], mustHex(t, "1460cb71b819ee1eea47a3d58377c9e4f5b19da4a978dd409428cd58916f24ac")) {
		t.Fatalf("SHA-256 of the message = %x", sum)
	}
	certA, certB := sha256.Sum256([]byte("cert-a")), sha256.Sum256([]byte("cert-b"))
	binding2, err := attestBinding(2, [][]byte{certA[:], certB[:]})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(binding2[:], mustHex(t, "359129aa5eb00880bfee773dc6a278fdddf0e14407cf07ed7e7c7f29f03804af")) {
		t.Fatalf("binding(2) = %x", binding2)
	}
	binding3, err := attestBinding(3, [][]byte{repeated(0x33, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(binding3[:], mustHex(t, "40e9e884cc3c2faa8102e6d9f44c037bb992fedf204d42fa36c17de226fd82b2")) {
		t.Fatalf("binding(3) = %x", binding3)
	}
}

func TestNekoAttestBindingSet(t *testing.T) {
	once, err := attestBinding(1, [][]byte{repeated(0x11, 32)})
	if err != nil {
		t.Fatal(err)
	}
	twice, err := attestBinding(1, [][]byte{repeated(0x11, 32), repeated(0x11, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if once != twice {
		t.Fatal("a repeated value changes the binding")
	}
	nine := make([][]byte, 9)
	for i := range nine {
		nine[i] = repeated(byte(i+1), 32)
	}
	for name, set := range map[string][][]byte{
		"empty":     nil,
		"nine":      nine,
		"not 32":    {repeated(0x11, 31)},
		"one short": {repeated(0x11, 32), repeated(0x22, 33)},
	} {
		if _, err := attestBinding(1, set); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestNekoAttestFrame(t *testing.T) {
	keyID := repeated(0x5a, 32)
	frame, err := attestFrame(keyID, repeated(0x30, 70))
	if err != nil {
		t.Fatal(err)
	}
	want := append(append(append([]byte{1}, keyID...), 0x00, 70), repeated(0x30, 70)...)
	if !bytes.Equal(frame, want) {
		t.Fatalf("frame %x", frame)
	}
	for name, input := range map[string][2][]byte{
		"short key ID": {repeated(1, 31), repeated(1, 70)},
		"7 bytes":      {keyID, repeated(1, 7)},
		"73 bytes":     {keyID, repeated(1, 73)},
		"no signature": {keyID, nil},
		"long key ID":  {repeated(1, 33), repeated(1, 70)},
	} {
		if _, err := attestFrame(input[0], input[1]); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	for _, size := range []int{8, 72} {
		if _, err := attestFrame(keyID, repeated(1, size)); err != nil {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

func testCertificatePEM(t *testing.T, isCA bool) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "attest.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

func attestProfile(pins ...[]byte) option.NaiveOutboundOptions {
	var options option.NaiveOutboundOptions
	options.TLS = &option.OutboundTLSOptions{Enabled: true, CertificatePublicKeySHA256: badoption.Listable[[]byte](pins)}
	return options
}

func TestNekoAttestChannel(t *testing.T) {
	rootKey := repeated(0x99, 32)
	// kind 1: the profile's pins
	binding, exact, bound, err := attestChannel(attestProfile(repeated(0x11, 32)), "", [][]byte{rootKey})
	if err != nil || !bound || exact != nil {
		t.Fatalf("pins: bound %t, exact %t, %v", bound, exact != nil, err)
	}
	if want, _ := attestBinding(1, [][]byte{repeated(0x11, 32)}); binding != want {
		t.Fatal("the binding is not of the pins")
	}
	// a root's key among the pins: Chromium would take a fake node with that CA's certificate, so nothing binds
	for _, pins := range [][][]byte{{repeated(0x11, 32), rootKey}, {rootKey}} {
		if _, _, bound, err = attestChannel(attestProfile(pins...), "", [][]byte{rootKey}); !errors.Is(err, errAttestRootPin) || bound {
			t.Fatalf("a root's key pinned: bound %t, %v", bound, err)
		}
	}
	// kind 2: one own leaf, checked exactly
	leafPEM, leafDER := testCertificatePEM(t, false)
	binding, exact, bound, err = attestChannel(attestProfile(), leafPEM, nil)
	if err != nil || !bound || len(exact) != 1 || !bytes.Equal(exact[0], leafDER) {
		t.Fatalf("own leaf: bound %t, %v", bound, err)
	}
	sum := sha256.Sum256(leafDER)
	if want, _ := attestBinding(2, [][]byte{sum[:]}); binding != want {
		t.Fatal("kind 2 is not the leaf's SHA-256")
	}
	// a relay's entry: all the certificates it may show, whatever their order
	_, spareDER := testCertificatePEM(t, false)
	spare := sha256.Sum256(spareDER)
	want, _ := attestBinding(2, [][]byte{sum[:], spare[:]})
	for _, certificates := range [][][]byte{{leafDER, spareDER}, {spareDER, leafDER}} {
		options := attestProfile()
		options.ExactCertificates = certificates
		binding, exact, bound, err = attestChannel(options, "", nil)
		if err != nil || !bound || binding != want || len(exact) != 2 {
			t.Fatalf("exact certificates: bound %t, %d exact, %v", bound, len(exact), err)
		}
	}
	// a CA's certificate, or two certificates: a list of roots, nothing binds
	caPEM, _ := testCertificatePEM(t, true)
	for name, roots := range map[string]string{"a CA": caPEM, "two": leafPEM + caPEM, "none": ""} {
		if _, _, bound, err = attestChannel(attestProfile(), roots, nil); err != nil || bound {
			t.Errorf("%s: bound %t, %v", name, bound, err)
		}
	}
}

// NekoSetAttestTimes sets how long a proof holds and how often it is repeated, for the tests outside the package.
func NekoSetAttestTimes(hold, repeat time.Duration) (restore func()) {
	oldHold, oldRepeat := attestHold, attestRepeat
	attestHold, attestRepeat = hold, repeat
	return func() { attestHold, attestRepeat = oldHold, oldRepeat }
}

// NekoSetAwaitLimit sets how long a dial waits for the server's answer, for the tests outside the package.
func NekoSetAwaitLimit(limit time.Duration) (restore func()) {
	old := awaitLimit
	awaitLimit = limit
	return func() { awaitLimit = old }
}

// NekoSetEntryLinger sets how long an entry's connection outlives its last stream, for the tests outside the package.
func NekoSetEntryLinger(linger time.Duration) (restore func()) {
	old := entryLinger
	entryLinger = linger
	return func() { entryLinger = old }
}

// NekoSetAttestRefusedGap sets how often refused flows may start a proof, for the tests outside the package.
func NekoSetAttestRefusedGap(gap time.Duration) (restore func()) {
	old := attestRefusedGap
	attestRefusedGap = gap
	return func() { attestRefusedGap = old }
}

// NekoSetEntryUDPTimes sets how long a UDP socket waits for the entry's proof and for its answer, for the tests outside
// the package.
func NekoSetEntryUDPTimes(ready, answer time.Duration) (restore func()) {
	oldReady, oldAnswer := entryUDPReady, entryUDPAnswer
	entryUDPReady, entryUDPAnswer = ready, answer
	return func() { entryUDPReady, entryUDPAnswer = oldReady, oldAnswer }
}
