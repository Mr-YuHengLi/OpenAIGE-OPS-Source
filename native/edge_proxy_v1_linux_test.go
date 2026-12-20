//go:build linux

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestEdgeProxyV1ReadsOnlyPeerHeader(t *testing.T) {
	for _, test := range []struct{ header, peer string }{
		{"PROXY TCP4 198.51.100.10 192.0.2.2 59500 443\r\n", "198.51.100.10:59500"},
		{"PROXY TCP6 2001:db8::1 2001:db8::2 59500 443\r\n", "[2001:db8::1]:59500"},
	} {
		r := strings.NewReader(test.header + "next TLS bytes")
		peer, err := readProxyV1Peer(r)
		if err != nil || peer.String() != test.peer || r.Len() != len("next TLS bytes") {
			t.Fatalf("peer=%v err=%v residual=%d", peer, err, r.Len())
		}
	}
}

func TestEdgeProxyV1RejectsInvalidFrame(t *testing.T) {
	for _, frame := range []string{
		"PROXY UNKNOWN\r\n", "PROXY TCP4 0.0.0.0 192.0.2.2 59500 443\r\n",
		"PROXY TCP4 198.51.100.10 192.0.2.2 59500 443\n",
		"PROXY TCP4 198.51.100.10 192.0.2.2 59500 0\r\n",
		"PROXY TCP4 198.51.100.10 192.0.2.2 59500 0443\r\n",
		"PROXY TCP4 2001:db8::1 2001:db8::2 59500 443\r\n",
		strings.Repeat("a", maxProxyV1Header) + "\r\n",
	} {
		if _, err := readProxyV1Peer(strings.NewReader(frame)); err == nil {
			t.Fatalf("accepted invalid peer frame %q", frame)
		}
	}
}

func TestEdgeLegacyFrameRemainsExact(t *testing.T) {
	b := []byte{'O', 'A', 'P', '1', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 5, 1, 187}
	r := bytes.NewBuffer(append(b, 22))
	peer, err := edgePeerFromOAP1(r)
	if err != nil || peer.String() != "192.0.2.5:443" || r.Len() != 1 {
		t.Fatalf("peer=%v err=%v residual=%d", peer, err, r.Len())
	}
	if _, err := edgePeerFromOAP1(strings.NewReader("PROXY TCP4 198.51.100.10 192.0.2.2 59500 443\r\n")); err == nil {
		t.Fatal("accepted a different protocol in OAP1 mode")
	}
}
