//go:build linux

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRuntimeInstallScopedStatusProjection(t *testing.T) {
	rows, ok := runtimeStatusRows([]byte(`{"schema":1,"runtimes":{"node-22.24.0":"available","node-26.15.0":"ready"}}`))
	if !ok || len(rows) != 2 ||
		rows[0] != (runtimeInstallRow{"node-22.24.0", "22.24.0", "not_installed"}) ||
		rows[1] != (runtimeInstallRow{"node-26.15.0", "26.15.0", "ready"}) {
		t.Fatalf("unexpected status projection: %#v", rows)
	}
}
func TestRuntimeInstallMatchesHostProofFormat(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	challenge := []byte(strings.Repeat("n", 32))
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("openaige-runtime-owner-v1\x00" + string(challenge) + "\x00node-26.15.0"))
	if got := runtimeProof(key, challenge, "node-26.15.0"); got != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("wire proof did not match")
	}
}
func TestRuntimeInstallAuthenticatedRescueStatusRemainsDisabled(t *testing.T) {
	id, csrf := strings.Repeat("a", 64), strings.Repeat("b", 64)
	now := time.Now()
	a := &console{sessions: map[string]session{id: {csrf: csrf, last: now, until: now.Add(time.Hour)}}}
	req := httptest.NewRequest("POST", runtimeInstallStatusPath, strings.NewReader("{}"))
	req.Host = domain
	req.TLS = &tls.ConnectionState{ServerName: domain}
	req.Header.Set("Origin", "https://"+domain)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Ops-CSRF", csrf)
	req.AddCookie(&http.Cookie{Name: cookie, Value: id})
	w := httptest.NewRecorder()
	a.servePanel(w, req, "unused", "unused")
	var v runtimeInstallView
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Enabled || v.Runtimes == nil || len(v.Runtimes) != 0 {
		t.Fatalf("unexpected response: %d %s", w.Code, w.Body.String())
	}
	if a.sessions[id].last != now {
		t.Fatal("passive polling renewed session")
	}
}
