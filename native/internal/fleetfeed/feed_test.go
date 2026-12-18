package fleetfeed

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

func TestCanonicalHex(t *testing.T) {
	for _, tc := range []struct {
		input string
		size  int
		want  bool
	}{
		{"00abef", 3, true},
		{"00aBEF", 3, false},
		{"00abcg", 3, false},
		{"00ab", 3, false},
		{"00abef00", 3, false},
	} {
		if got := canonicalHex(tc.input, tc.size); got != tc.want {
			t.Errorf("canonicalHex(%q, %d) = %t, want %t", tc.input, tc.size, got, tc.want)
		}
	}
}

func TestSignerWireRoundTrip(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pin := Fingerprint(key.Public().(ed25519.PublicKey))
	const origin = "https://panel.example.test"
	const now = int64(1700000000)
	for _, report := range []Sample{
		{Origin: origin, Checked: now, State: "ok", Ack: now, Receipt: strings.Repeat("ab", 32), CPU: 12, Memory: 24, Disk: 36},
		{Origin: origin, Checked: now, State: "unreachable"},
	} {
		t.Run(report.State, func(t *testing.T) {
			env := Sign(key, report)
			if !canonicalHex(env.Key, ed25519.PublicKeySize) || !canonicalHex(env.Signature, ed25519.SignatureSize) {
				t.Fatal("official signer did not supply canonical fields")
			}
			wire, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			var got Envelope
			if err := json.Unmarshal(wire, &got); err != nil {
				t.Fatal(err)
			}
			if !got.Valid(pin, origin, now) || got.Report != report {
				t.Fatal("normal signed envelope did not survive JSON transport")
			}
		})
	}
}
