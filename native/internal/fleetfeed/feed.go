// Package fleetfeed is a one-way, signed summary; it cannot carry commands or credentials.
package fleetfeed

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const Dir = "/run/oa-fleet"
const TTL = 120

type Sample struct {
	Origin            string
	Checked           int64
	State             string
	Ack               int64
	Receipt           string
	CPU, Memory, Disk float64
}
type Envelope struct {
	Report         Sample
	Key, Signature string
}

func Fingerprint(key []byte) string { h := sha256.Sum256(key); return hex.EncodeToString(h[:]) }
func IsDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func message(r Sample) []byte {
	b, _ := json.Marshal(r)
	return append([]byte("OA-FLEET-1\n"), b...)
}
func Sign(key ed25519.PrivateKey, r Sample) Envelope {
	return Envelope{r, hex.EncodeToString(key.Public().(ed25519.PublicKey)), hex.EncodeToString(ed25519.Sign(key, message(r)))}
}
// canonicalHex reports whether s is the lowercase fixed-width form emitted by Sign.
func canonicalHex(s string, n int) bool {
	if len(s) != hex.EncodedLen(n) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (e Envelope) Valid(pin, origin string, now int64) bool {
	if !canonicalHex(e.Key, ed25519.PublicKeySize) || !canonicalHex(e.Signature, ed25519.SignatureSize) {
		return false
	}
	k, err := hex.DecodeString(e.Key)
	sig, err2 := hex.DecodeString(e.Signature)
	r := e.Report
	if err != nil || err2 != nil || len(k) != ed25519.PublicKeySize || Fingerprint(k) != pin || r.Origin != origin || r.Checked <= 0 || r.Checked > now+5 || !ed25519.Verify(k, message(r), sig) {
		return false
	}
	switch r.State {
	case "ok":
		return IsDigest(r.Receipt) && r.Ack >= r.Checked-35 && r.Ack <= r.Checked+35 && r.CPU >= 0 && r.CPU <= 100 && r.Memory >= 0 && r.Memory <= 100 && r.Disk >= 0 && r.Disk <= 100
	case "denied", "tls", "unreachable", "failed", "scope":
		return r.Ack == 0 && r.Receipt == "" && r.CPU == 0 && r.Memory == 0 && r.Disk == 0
	}
	return false
}
