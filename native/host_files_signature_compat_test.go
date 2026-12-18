package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHostFilesSignatureHexCaseCompatibility(t *testing.T) {
	const host = "ops.example.test"
	const slot = "0a0123456789abcd"
	const id = "af0123456789abcdef0123456789abcd"
	base := t.TempDir()
	marker := filepath.Join(base, "active")
	if err := os.WriteFile(marker, []byte(portalRelease), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(marker, 0644); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg := &agentRegistry{dir: base, host: host}
	link := reg.entry(slot)
	now := time.Now().Unix()
	if err := link.save(linkState{ID: id, Key: hex.EncodeToString(pub), Granted: now}); err != nil {
		t.Fatal(err)
	}
	portal := &nativePortal{account: &console{agents: reg}, base: base, host: host, owner: uint32(os.Getuid())}
	urlPath := agentPrefix + slot + fileAgentSuffix
	mixed := func(s string) string {
		b := []byte(s)
		n := 0
		for i, c := range b {
			if c >= 'a' && c <= 'f' {
				n++
				if n%2 == 0 {
					b[i] -= 'a' - 'A'
				}
			}
		}
		return string(b)
	}
	for _, tc := range []struct {
		name   string
		nonce  string
		encode func(string) string
	}{
		{"lowercase", strings.Repeat("1", 32), func(s string) string { return s }},
		{"uppercase", strings.Repeat("2", 32), strings.ToUpper},
		{"mixed-case", strings.Repeat("3", 32), mixed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest := sumHex([]byte("OA-HOST-FILES/1\n\n\n\n\n\n" + sumHex(nil) + "\nfalse"))
			frame := machineRequest{audience: "https://" + host + urlPath, ID: id, Op: "host.files.info", At: now, Nonce: tc.nonce, Digest: digest}
			signature := tc.encode(hex.EncodeToString(ed25519.Sign(key, frame.message())))
			reqData, err := json.Marshal(filesFrame{ID: frame.ID, Op: frame.Op, At: frame.At, Nonce: frame.Nonce, Digest: frame.Digest, Signature: signature})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, urlPath, bytes.NewReader(reqData))
			req.Host = host
			req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: host}
			req.Header.Set("Content-Type", "application/json")
			req = req.WithContext(context.WithValue(req.Context(), directKey{}, true))
			rec := &hostFileDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			portal.ServeHTTP(rec, req)
			var body struct{ Nonce string }
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK || body.Nonce != tc.nonce {
				t.Fatalf("status=%d body=%q decode=%v", rec.Code, rec.Body.String(), err)
			}
		})
	}
}
