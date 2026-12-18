package main

import "crypto/ed25519"

// Verify only fixed-size Ed25519 inputs at the use boundary, even when
// enrollment or request parsing also validates them.
func verifyPanelEd25519(pub, message, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
		ed25519.Verify(ed25519.PublicKey(pub), message, sig)
}
