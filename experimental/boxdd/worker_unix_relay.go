package boxdd

// niko: the handshake of the window's relay over AF_UNIX (worker_unix_relay_windows.go), before any byte of HTTP/2.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	unixRelaySecretSize       = 32
	unixRelayNonceSize        = 32
	unixRelayHandshakeTimeout = 5 * time.Second
	unixRelayDomainS2C        = "niko-worker-v1:s2c:"
	unixRelayDomainC2S        = "niko-worker-v1:c2s:"
)

func unixRelayMAC(secret []byte, domain string, clientNonce []byte, serverNonce []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(domain))
	mac.Write(clientNonce)
	mac.Write(serverNonce)
	return mac.Sum(nil)
}

// unixRelayServerHandshake: the client's nonce; the worker's nonce and its MAC; the client's MAC, checked in constant
// time. Both MACs are over both nonces, each side's with a domain of its own.
func unixRelayServerHandshake(connection net.Conn, secret []byte) error {
	err := connection.SetDeadline(time.Now().Add(unixRelayHandshakeTimeout))
	if err != nil {
		return err
	}
	clientNonce := make([]byte, unixRelayNonceSize)
	_, err = io.ReadFull(connection, clientNonce)
	if err != nil {
		return E.Cause(err, "read the client's nonce")
	}
	serverNonce := make([]byte, unixRelayNonceSize)
	_, err = rand.Read(serverNonce)
	if err != nil {
		return err
	}
	reply := make([]byte, 0, unixRelayNonceSize+sha256.Size)
	reply = append(reply, serverNonce...)
	reply = append(reply, unixRelayMAC(secret, unixRelayDomainS2C, clientNonce, serverNonce)...)
	_, err = connection.Write(reply)
	if err != nil {
		return E.Cause(err, "write the worker's handshake")
	}
	clientMAC := make([]byte, sha256.Size)
	_, err = io.ReadFull(connection, clientMAC)
	if err != nil {
		return E.Cause(err, "read the client's MAC")
	}
	if !hmac.Equal(clientMAC, unixRelayMAC(secret, unixRelayDomainC2S, clientNonce, serverNonce)) {
		return E.New("the client does not know the relay's secret")
	}
	return connection.SetDeadline(time.Time{})
}
