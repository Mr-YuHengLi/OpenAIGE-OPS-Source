package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestRescueLoginCooldownStartsAfterVerification(t *testing.T) {
	const password = "synthetic-rescue-owner-password"
	path := filepath.Join(t.TempDir(), "account.json")
	if err := savePassword(path, password, false); err != nil {
		t.Fatal(err)
	}
	u, err := loadAccount(path)
	if err != nil {
		t.Fatal(err)
	}
	a := &console{path: path, code: "synthetic-rescue-proof", deadline: time.Now().Add(time.Minute), failures: 4}
	r := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	start := time.Now()

	a.mu.Lock()
	allowed := a.tryLogin(rec, r, loginInput{User: u.User, Password: "synthetic-different-password", Code: a.code}, u, start.Add(-10*time.Second))
	a.mu.Unlock()

	if allowed || rec.Code != http.StatusUnauthorized || a.code != "" || a.failures != 5 {
		t.Fatal("an unsuccessful verification must retain the existing rescue lockout behavior")
	}
	if a.block.Before(start.Add(time.Minute)) || a.block.After(time.Now().Add(time.Minute)) {
		t.Fatalf("cooldown should start when verification completes, got %s", a.block.Sub(start))
	}
}
