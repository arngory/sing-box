//go:build with_naive_outbound && with_purego && windows

package naive_test

import (
	"bytes"
	"crypto/sha256"
	"os"
	"os/exec"
	"strconv"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The naive outbound on Windows (neko): libcronet.dll of the fork's cronet-go, loaded with purego from beside the
// executable (the desktop workflow builds the test and puts the library there, as beside the desktop's). Server and
// client run in this process on loopback, the server being the core's own naive inbound; what the outbound carries is
// echoed back (helpers_neko_test.go).

// TestNekoNaiveWindows: over HTTP/2 and over QUIC, the profile's own root carries, a pin of the leaf's key with it
// too, and a pin of another key does not
func TestNekoNaiveWindows(t *testing.T) {
	pki := nekoMakePKI(t)
	echo := nekoStartEcho(t)
	otherPin := sha256.Sum256([]byte("another key"))
	for _, carriage := range []struct {
		name    string
		network string
		quic    bool
	}{{"h2", N.NetworkTCP, false}, {"quic", N.NetworkUDP, true}} {
		t.Run(carriage.name, func(t *testing.T) {
			port := nekoStartServer(t, pki, carriage.network)
			if err := nekoRoundTrip(nekoClient(t, port, carriage.quic, pki.caPEM, nil), echo); err != nil {
				t.Fatalf("with the profile's root: %v", err)
			}
			if err := nekoRoundTrip(nekoClient(t, port, carriage.quic, pki.caPEM, [][]byte{pki.leafPin}), echo); err != nil {
				t.Fatalf("with the leaf's key pinned: %v", err)
			}
			if err := nekoRoundTrip(nekoClient(t, port, carriage.quic, pki.caPEM, [][]byte{otherPin[:]}), echo); err == nil {
				t.Fatal("with another key pinned: carried, want refused")
			} else {
				t.Logf("with another key pinned: refused (%v)", err)
			}
		})
	}
}

// TestNekoNaiveWindowsSystemRoots: a root in the Windows store (a corporate interceptor's, say) is not taken without
// CRONET_WINDOWS_SYSTEM_ROOTS=1, and is with it, in a process of its own. It changes the machine's store (the
// LocalMachine Root, as administrator, taken out again after), so it runs only where NEKO_NAIVE_WINDOWS_ROOTS=1 asks
// for it: the desktop workflow's runner.
func TestNekoNaiveWindowsSystemRoots(t *testing.T) {
	if os.Getenv("NEKO_NAIVE_WINDOWS_ROOTS") != "1" {
		t.Skip("changes the machine's Root store: NEKO_NAIVE_WINDOWS_ROOTS=1 runs it")
	}
	pki := nekoMakePKI(t)
	if out, err := exec.Command("certutil", "-addstore", "-f", "Root", pki.caPath).CombinedOutput(); err != nil {
		t.Fatalf("certutil -addstore: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("certutil", "-delstore", "Root", pki.caSerial.Text(16)).CombinedOutput(); err != nil {
			t.Logf("certutil -delstore: %v\n%s", err, out)
		}
	})
	echo := nekoStartEcho(t)
	port := nekoStartServer(t, pki, N.NetworkTCP)

	if os.Getenv("CRONET_WINDOWS_SYSTEM_ROOTS") != "" {
		t.Fatal("CRONET_WINDOWS_SYSTEM_ROOTS is set for the test itself")
	}
	if err := nekoRoundTrip(nekoClient(t, port, false, "", nil), echo); err == nil {
		t.Fatal("a root of the Windows store alone carried, want refused without CRONET_WINDOWS_SYSTEM_ROOTS")
	} else {
		t.Logf("without CRONET_WINDOWS_SYSTEM_ROOTS: refused (%v)", err)
	}

	child := exec.Command(os.Args[0], "-test.run=^TestNekoNaiveWindowsSystemRootsChild$", "-test.v", "-test.count=1")
	child.Env = append(os.Environ(),
		"CRONET_WINDOWS_SYSTEM_ROOTS=1",
		"NEKO_NAIVE_CHILD_PORT="+strconv.Itoa(int(port)),
		"NEKO_NAIVE_CHILD_ECHO="+echo.String(),
	)
	out, err := child.CombinedOutput()
	t.Logf("with CRONET_WINDOWS_SYSTEM_ROOTS=1:\n%s", out)
	if err != nil {
		t.Fatalf("with CRONET_WINDOWS_SYSTEM_ROOTS=1 the root of the Windows store did not carry: %v", err)
	}
	if !bytes.Contains(out, []byte("--- PASS: TestNekoNaiveWindowsSystemRootsChild")) {
		t.Fatal("the child did not run its check")
	}
}

// TestNekoNaiveWindowsSystemRootsChild: TestNekoNaiveWindowsSystemRoots's process with CRONET_WINDOWS_SYSTEM_ROOTS=1,
// against the server and echo it names
func TestNekoNaiveWindowsSystemRootsChild(t *testing.T) {
	portText := os.Getenv("NEKO_NAIVE_CHILD_PORT")
	if portText == "" {
		t.Skip("TestNekoNaiveWindowsSystemRoots runs it")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	echo := M.ParseSocksaddr(os.Getenv("NEKO_NAIVE_CHILD_ECHO"))
	if err := nekoRoundTrip(nekoClient(t, uint16(port), false, "", nil), echo); err != nil {
		t.Fatalf("a root of the Windows store with CRONET_WINDOWS_SYSTEM_ROOTS=1: %v", err)
	}
}
