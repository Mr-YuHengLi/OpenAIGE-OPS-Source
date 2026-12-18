package main

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestPasswordChangeFailureRevokesOnlyCurrentSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.json")
	if err := savePassword(path, "fixture-original-password", false); err != nil {
		t.Fatal(err)
	}
	s := session{csrf: "fixture-csrf", until: time.Now().Add(time.Minute), passwordFailures: maxPasswordChangeFailures - 1}
	other := session{csrf: "other-csrf", until: s.until}
	a := console{path: path, sessions: map[string]session{"current": s, "other": other}}
	body, err := json.Marshal(map[string]string{"Current": "different-password", "Password": "fixture-new-password", "Confirmation": "fixture-new-password"})
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	msg := a.changePassword("current", s, body)
	a.mu.Unlock()
	if _, ok := a.sessions["current"]; ok || msg == "" {
		t.Fatal("session must be revoked and password change rejected")
	}
	if a.sessions["other"] != other {
		t.Fatal("unrelated session was changed")
	}
	u, err := loadAccount(path)
	if err != nil || !u.matches("fixture-original-password") {
		t.Fatal("existing credentials changed on rejected request")
	}
}

func TestPasswordChangeCurrentPasswordVerificationClearsFailureStreak(t *testing.T) {
	const original = "fixture-original-password"
	path := filepath.Join(t.TempDir(), "account.json")
	if err := savePassword(path, original, false); err != nil {
		t.Fatal(err)
	}
	s := session{csrf: "fixture-csrf", until: time.Now().Add(time.Minute), passwordFailures: maxPasswordChangeFailures - 1}
	a := console{path: path, sessions: map[string]session{"current": s}}
	body, err := json.Marshal(map[string]string{"Current": original, "Password": original, "Confirmation": original})
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	msg := a.changePassword("current", s, body)
	a.mu.Unlock()
	got, ok := a.sessions["current"]
	if msg != "新密码与原密码相同" || !ok || got.passwordFailures != 0 {
		t.Fatal("valid current password must clear the streak without revoking the session when the proposed password is already in use")
	}
}
