package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const qaOldPassword = "synthetic-original-password"
const qaNewPassword = "synthetic-replacement-password"

func qaPasswordConsole(t *testing.T) *console {
	t.Helper()
	a := uploadFixtureConsole(false)
	a.path = filepath.Join(t.TempDir(), "account.json")
	if err := savePassword(a.path, qaOldPassword, false); err != nil {
		t.Fatal(err)
	}
	a.sessions["second-session"] = session{csrf: "second-csrf", last: time.Now(), until: time.Now().Add(time.Hour)}
	return a
}

func qaPasswordRequest(t *testing.T, a *console, current string) *http.Response {
	t.Helper()
	body, err := json.Marshal(map[string]string{"Current": current, "Password": qaNewPassword, "Confirmation": qaNewPassword})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, uploadFixtureRequest("password", localOwnerCSRF, true, strings.NewReader(string(body))))
	return w.Result()
}

func qaExpiredOwnerCookie(t *testing.T, r *http.Response) {
	t.Helper()
	for _, c := range r.Cookies() {
		if c.Name == cookie && c.Value == "" && c.MaxAge < 0 && c.HttpOnly && c.Secure && c.Path == "/" && c.SameSite == http.SameSiteStrictMode {
			return
		}
	}
	t.Fatal("expected secure owner cookie expiry")
}

func TestQAPasswordChangeCommitsWhileLoginWorkIsBusy(t *testing.T) {
	a := qaPasswordConsole(t)
	a.loginWork.Lock()
	r := qaPasswordRequest(t, a, qaOldPassword)
	a.loginWork.Unlock()
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("password change status=%d, want 200", r.StatusCode)
	}
	qaExpiredOwnerCookie(t, r)
	if len(a.sessions) != 0 {
		t.Fatal("successful credential change must close all old sessions")
	}
	u, err := loadAccount(a.path)
	if err != nil || !u.matches(qaNewPassword) || u.matches(qaOldPassword) {
		t.Fatal("replacement password was not committed")
	}
}

func TestQAPasswordFailureCeilingRespondsWithExpiry(t *testing.T) {
	a := qaPasswordConsole(t)
	s := a.sessions[localOwnerCookie]
	s.passwordFailures = maxPasswordChangeFailures - 1
	a.sessions[localOwnerCookie] = s
	r := qaPasswordRequest(t, a, "fictional-nonmatching-password")
	defer r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d want 401", r.StatusCode)
	}
	qaExpiredOwnerCookie(t, r)
	if _, ok := a.sessions[localOwnerCookie]; ok {
		t.Fatal("rejected session remained active")
	}
	if _, ok := a.sessions["second-session"]; !ok {
		t.Fatal("unrelated session was closed")
	}
}
