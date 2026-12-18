package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBrowserSSHTicketHTTPFlow(t *testing.T) {
	const host = "ops.example.test"
	const accountID = "synthetic-owner-session"
	csrf := strings.Repeat("a", 64)
	now := time.Now()
	terminal := &browserSSH{}
	owner := &console{browserTerminal: terminal, sessions: map[string]session{
		accountID: {csrf: csrf, last: now, until: now.Add(time.Minute)},
	}}
	req := httptest.NewRequest(http.MethodPost, "https://"+host+"/terminal/socket", nil)
	req = req.WithContext(context.WithValue(req.Context(), directKey{}, true))
	req.Header.Set("Origin", "https://"+host)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Ops-CSRF", csrf)
	req.AddCookie(&http.Cookie{Name: cookie, Value: accountID})
	issue := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		owner.serveBrowserSSH(w, req)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("ticket POST status=%d cache=%q", w.Code, w.Header().Get("Cache-Control"))
		}
		var body struct{ Ticket string }
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Ticket) != 64 || body.Ticket == csrf {
			t.Fatal("unexpected ticket response")
		}
		return body.Ticket
	}
	first := issue()
	second := issue()
	if first == second {
		t.Fatal("ticket issuance did not rotate ticket")
	}
	if _, ok := terminal.consumeTicket(accountID, first, time.Now()); ok {
		t.Fatal("superseded ticket still valid")
	}
	got, ok := terminal.consumeTicket(accountID, second, time.Now())
	if !ok || got != csrf || !owner.validTerminalOwner(accountID, got) {
		t.Fatal("current ticket did not redeem for its owner")
	}
	if _, ok := terminal.consumeTicket(accountID, second, time.Now()); ok {
		t.Fatal("ticket should be single-use")
	}
}

func TestBrowserSSHAssetsUseTicketProtocol(t *testing.T) {
	js, err := assets.ReadFile("ui/ops.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, script := range [][]byte{nativeJS, js} {
		if !bytes.Contains(script, []byte("fetch('/terminal/socket',{method:'POST'")) ||
			!bytes.Contains(script, []byte("['"+browserSSHProtocol+"','ticket.'+ticket]")) ||
			bytes.Contains(script, []byte("'csrf.'+session.csrf")) {
			t.Fatal("terminal assets do not use the browser SSH ticket protocol")
		}
	}
}
