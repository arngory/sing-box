package adapter

// NikoAttest is the app's side of raycontrol app-attest-v1 for the naive outbound (neko): it signs a proof with the
// device key registered at a node, and hears of the node's attest refusals. The core holds no key: the key lives in
// the app (on Android, in the Keystore), so the outbound asks for every signature, and the app answers with the key
// registered at the node now, whichever that is.
type NikoAttest interface {
	// AttestSign signs message with the key registered at the node nodeID (32 hex digits): the key's ID (SHA-256
	// of its SubjectPublicKeyInfo, 32 bytes) and an ECDSA P-256 signature over SHA-256 of message, DER. An error when
	// there is no key: the connection then stays unattested. previous: with the key before that one, where the app still
	// has it, for a relay's entry that has just not known the last (app-attest-v1 §3.3); with the last one where it has
	// not.
	AttestSign(nodeID string, message []byte, previous bool) (keyID []byte, signature []byte, err error)
	// AttestRefused tells of a 403 whose Niko-Refused is attest or attest-required (never policy) on the outbound
	// outbound, udp for a connect-udp. Called on the dial's goroutine: it must not block.
	AttestRefused(outbound string, refused string, udp bool)
	// AttestRegister: the exit does not know the key (status 0x01), or its verdict no longer fits the node's settings
	// (0x03): the app registers at the node nodeID again. It must not block.
	AttestRegister(nodeID string)
}
