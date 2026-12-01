package boxdd

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"testing"

	E "github.com/sagernet/sing/common/exceptions"
)

// unixRelayClientHandshake is the window's side of the handshake (niko-desktop's lib/daemon/release.dart).
func unixRelayClientHandshake(connection net.Conn, secret []byte) error {
	clientNonce := make([]byte, unixRelayNonceSize)
	_, err := rand.Read(clientNonce)
	if err != nil {
		return err
	}
	_, err = connection.Write(clientNonce)
	if err != nil {
		return err
	}
	reply := make([]byte, unixRelayNonceSize+sha256.Size)
	_, err = io.ReadFull(connection, reply)
	if err != nil {
		return err
	}
	serverNonce := reply[:unixRelayNonceSize]
	if !hmac.Equal(reply[unixRelayNonceSize:], unixRelayMAC(secret, unixRelayDomainS2C, clientNonce, serverNonce)) {
		return E.New("the worker does not know the secret")
	}
	_, err = connection.Write(unixRelayMAC(secret, unixRelayDomainC2S, clientNonce, serverNonce))
	return err
}

func testRelaySecret(t *testing.T) []byte {
	secret := make([]byte, unixRelaySecretSize)
	_, err := rand.Read(secret)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func TestUnixRelayHandshake(t *testing.T) {
	secret := testRelaySecret(t)
	other := testRelaySecret(t)
	for _, test := range []struct {
		name         string
		clientSecret []byte
	}{
		{"the same secret", secret},
		{"another secret", other},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			serverError := make(chan error, 1)
			go func() {
				serverError <- unixRelayServerHandshake(server, secret)
			}()
			clientError := unixRelayClientHandshake(client, test.clientSecret)
			if clientError != nil {
				client.Close()
			}
			err := <-serverError
			if bytes.Equal(test.clientSecret, secret) {
				if clientError != nil || err != nil {
					t.Fatalf("refused: client %v, worker %v", clientError, err)
				}
				return
			}
			// each side finds the other out: the client by the worker's MAC, the worker by the client's (here: the
			// client stops, the worker reads nothing)
			if clientError == nil || err == nil {
				t.Fatalf("taken: client %v, worker %v", clientError, err)
			}
		})
	}
}

// the worker's MAC is of both nonces and its own domain: the client's MAC sent back is refused
func TestUnixRelayHandshakeReflected(t *testing.T) {
	secret := testRelaySecret(t)
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	serverError := make(chan error, 1)
	go func() {
		serverError <- unixRelayServerHandshake(server, secret)
	}()
	clientNonce := make([]byte, unixRelayNonceSize)
	client.Write(clientNonce)
	reply := make([]byte, unixRelayNonceSize+sha256.Size)
	io.ReadFull(client, reply)
	client.Write(reply[unixRelayNonceSize:])
	if err := <-serverError; err == nil {
		t.Fatal("the worker's own MAC taken for the client's")
	}
}
