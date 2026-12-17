package owner

import (
	"errors"
	"testing"
	"time"
)

func TestLoginLimitAndSessionIndependence(t *testing.T) {
	const password = "test-owner-password-only"
	raw, err := NewCredential("owner", password)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	auth.now = func() time.Time { return now }
	valid := Login{"owner", password}
	ticket, err := auth.Login(valid)
	if err != nil {
		t.Fatal(err)
	}
	auth.loginMu.Lock()
	done := make(chan bool, 1)
	go func() { _, ok := auth.Check(ticket.Token, true); done <- ok }()
	select {
	case ok := <-done:
		if !ok {
			auth.loginMu.Unlock()
			t.Fatal("existing session was lost")
		}
	case <-time.After(time.Second):
		auth.loginMu.Unlock()
		t.Fatal("existing session depends on the login gate")
	}
	auth.loginMu.Unlock()
	for i := 0; i < 5; i++ {
		if _, err = auth.Login(Login{"owner", "incorrect-password"}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err = auth.Login(valid); !errors.Is(err, ErrLocked) {
		t.Fatalf("gate did not preserve hold: %v", err)
	}
	if _, ok := auth.Check(ticket.Token, false); !ok {
		t.Fatal("login hold invalidated existing session")
	}
	now = now.Add(time.Minute)
	if _, err = auth.Login(valid); err != nil {
		t.Fatal(err)
	}
	auth.Logout(ticket.Token)
	if _, ok := auth.Check(ticket.Token, false); ok {
		t.Fatal("logout did not revoke session")
	}
}
