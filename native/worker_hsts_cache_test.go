package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkerLaneReservesAlertCapacity(t *testing.T) {
	a := &console{slots: make(chan struct{}, 2), alertSlots: make(chan struct{}, 1)}
	resp := httptest.NewRecorder()
	if !a.claim(resp) || !claimWorker(resp, a.workerLane("overview")) {
		t.Fatal("ordinary work was not admitted")
	}
	resp = httptest.NewRecorder()
	if claimWorker(resp, a.workerLane("deploy")) || resp.Code != http.StatusServiceUnavailable {
		t.Fatal("ordinary work used the reserved slot")
	}
	resp = httptest.NewRecorder()
	if !claimWorker(resp, a.workerLane("alerthead")) {
		t.Fatal("urgent health cannot use its reserved slot")
	}
	<-a.workerLane("alerthead")
	<-a.workerLane("overview")
	<-a.slots
}

func TestUpstreamConfigCacheReplacesAndWithdraws(t *testing.T) {
	p := filepath.Join(t.TempDir(), "upstreams.json")
	replace := func(content string) {
		t.Helper()
		next := p + ".tmp"
		if err := os.WriteFile(next, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, p); err != nil {
			t.Fatal(err)
		}
	}
	var c upstreamConfigCache
	replace("{\"sample\":10001}")
	if got := c.port(p, "sample"); got != 10001 {
		t.Fatalf("initial port = %d", got)
	}
	if got := c.port(p, "sample"); got != 10001 {
		t.Fatalf("cached port = %d", got)
	}
	replace("{\"sample\":10002}")
	if got := c.port(p, "sample"); got != 10002 {
		t.Fatalf("replacement port = %d", got)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if got := c.port(p, "sample"); got != 0 {
		t.Fatalf("withdrawn port = %d", got)
	}
	replace("{\"sample\":10003}")
	if got := c.port(p, "sample"); got != 10003 {
		t.Fatalf("reinstated port = %d", got)
	}
	replace("{}")
	if got := c.port(p, "sample"); got != 0 {
		t.Fatalf("removed mapping port = %d", got)
	}
}

func TestManagementHSTSOnlyOnExactDirectTLSHost(t *testing.T) {
	const host = "ops.example.test"
	h := managementHSTS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }), host)
	for _, tc := range []struct {
		name, authority, sni, want string
		direct, secure             bool
	}{
		{"public", host, host, "max-age=300", true, true},
		{"rescue", host + ":9443", host, "", false, true},
		{"mismatched SNI", host, "other.example.test", "", true, true},
		{"customer", "other.example.test", "other.example.test", "", true, true},
		{"non-TLS", host, host, "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://"+tc.authority+"/", nil)
			if tc.secure {
				r.TLS = &tls.ConnectionState{Version: tls.VersionTLS12, ServerName: tc.sni}
			}
			if tc.direct {
				r = r.WithContext(context.WithValue(r.Context(), directKey{}, true))
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if got := w.Header().Get("Strict-Transport-Security"); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
