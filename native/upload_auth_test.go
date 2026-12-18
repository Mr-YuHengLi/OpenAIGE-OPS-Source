package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	localOwnerCookie = "fixture-session"
	localOwnerCSRF   = "fixture-csrf"
)

type countedUploadBody struct {
	read  func([]byte) (int, error)
	calls int
}

func (b *countedUploadBody) Read(p []byte) (int, error) { b.calls++; return b.read(p) }
func (b *countedUploadBody) Close() error               { return nil }

func uploadFixtureRequest(op, proof string, owner bool, body io.Reader) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/"+op, body)
	r.Host = domain
	r.TLS = &tls.ConnectionState{ServerName: domain}
	r.Header.Set("Origin", "https://"+domain)
	r.Header.Set("Content-Type", "application/json")
	if op == "blockput" {
		r.Header.Set("Content-Type", "application/octet-stream")
	}
	if proof != "" {
		r.Header.Set("X-Ops-CSRF", proof)
	}
	if owner {
		r.AddCookie(&http.Cookie{Name: cookie, Value: localOwnerCookie})
	}
	return r
}

func uploadFixtureConsole(first bool) *console {
	now := time.Now()
	return &console{
		sessions: map[string]session{localOwnerCookie: {first: first, csrf: localOwnerCSRF, last: now, until: now.Add(time.Hour)}},
		slots:    make(chan struct{}, 1),
	}
}

func TestUploadChecksOwnerBeforeConsumingRequest(t *testing.T) {
	for _, tc := range []struct {
		op, csrf     string
		owner, first bool
		want         int
	}{
		{"deploy", localOwnerCSRF, false, false, http.StatusUnauthorized},
		{"site", "wrong-csrf", true, false, http.StatusForbidden},
		{"put", localOwnerCSRF, true, true, http.StatusForbidden},
		{"importdb", localOwnerCSRF, true, false, http.StatusRequestEntityTooLarge},
		{"blockput", "wrong-csrf", true, false, http.StatusForbidden},
		{"blockcheck", localOwnerCSRF, true, false, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.op, func(t *testing.T) {
			a := uploadFixtureConsole(tc.first)
			body := &countedUploadBody{read: func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }}
			w := httptest.NewRecorder()
			a.servePanel(w, uploadFixtureRequest(tc.op, tc.csrf, tc.owner, body), "", "")
			if w.Code != tc.want {
				t.Fatalf("HTTP status = %d, want %d", w.Code, tc.want)
			}
			accepted := tc.want == http.StatusRequestEntityTooLarge
			if (body.calls > 0) != accepted {
				t.Fatalf("body was read %d times (authorized=%v)", body.calls, accepted)
			}
			if len(a.slots) != 0 || len(uploadLanes) != 0 {
				t.Fatal("upload slot not returned")
			}
		})
	}
}

func TestUploadRevalidatesRevokedSessionBeforeDispatch(t *testing.T) {
	for _, op := range []string{"deploy", "blockcheck"} {
		t.Run(op, func(t *testing.T) {
			a := uploadFixtureConsole(false)
			jsonBody := strings.NewReader("{}")
			body := &countedUploadBody{read: func(p []byte) (int, error) {
				a.mu.Lock()
				delete(a.sessions, localOwnerCookie)
				a.mu.Unlock()
				return jsonBody.Read(p)
			}}
			w := httptest.NewRecorder()
			a.servePanel(w, uploadFixtureRequest(op, localOwnerCSRF, true, body), "", "")
			if body.calls == 0 || w.Code != http.StatusUnauthorized {
				t.Fatalf("revoked request: body reads=%d, HTTP status=%d", body.calls, w.Code)
			}
		})
	}
}

func TestPasswordValidationDoesNotContendWithLoginMutex(t *testing.T) {
	a := uploadFixtureConsole(false)
	a.loginWork.Lock()
	defer a.loginWork.Unlock()
	w := httptest.NewRecorder()
	a.auth(w, uploadFixtureRequest("password", localOwnerCSRF, true, nil), "password", nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("authenticated password request should reach format validation, status=%d", w.Code)
	}
}

func TestPasswordLockIsCheckedOnlyAfterSessionAndCSRF(t *testing.T) {
	a := uploadFixtureConsole(false)
	a.passwordWork.Lock()
	defer a.passwordWork.Unlock()
	for _, tc := range []struct {
		owner bool
		csrf  string
		want  int
	}{
		{false, localOwnerCSRF, http.StatusUnauthorized},
		{true, "wrong", http.StatusForbidden},
		{true, localOwnerCSRF, http.StatusTooManyRequests},
	} {
		w := httptest.NewRecorder()
		a.auth(w, uploadFixtureRequest("password", tc.csrf, tc.owner, nil), "password", nil)
		if w.Code != tc.want {
			t.Fatalf("status=%d want=%d", w.Code, tc.want)
		}
	}
}
