package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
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
	rejected := httptest.NewRecorder()
	owner.serveBrowserSSH(rejected, req)
	if rejected.Code != http.StatusTooManyRequests || rejected.Header().Get("Retry-After") != "20" || rejected.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("third pending ticket must return a bounded retry response")
	}
	if first == second {
		t.Fatal("ticket issuance did not rotate ticket")
	}
	if other, ok := terminal.consumeTicket(accountID, first, time.Now()); !ok || other != csrf {
		t.Fatal("first tab lost its unexpired ticket")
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

func TestBrowserSSHTicketCapsAndRate(t *testing.T) {
	terminal := &browserSSH{}
	now := time.Unix(3000, 0)
	const id, other = "first-owner", "different-owner"
	issue := func(at time.Time) string {
		t.Helper()
		token, limit, _ := terminal.issueTicket(id, "synthetic", at)
		if limit != ticketAllowed || token == "" {
			t.Fatal("fixture ticket issuance failed")
		}
		return token
	}
	a, b := issue(now), issue(now)
	_, limit, logged := terminal.issueTicket(id, "synthetic", now)
	if limit != ticketPendingLimit || !logged {
		t.Fatal("per-session pending cap must be logged once")
	}
	_, limit, logged = terminal.issueTicket(id, "synthetic", now)
	if limit != ticketPendingLimit || logged {
		t.Fatal("repeated pending-cap diagnostic was not suppressed")
	}
	if _, ok := terminal.consumeTicket(other, a, now); ok {
		t.Fatal("ticket ownership changed")
	}
	if _, ok := terminal.consumeTicket(id, b, now); !ok {
		t.Fatal("second tab ticket rejected")
	}
	if _, ok := terminal.consumeTicket(id, a, now); !ok {
		t.Fatal("first tab ticket rejected")
	}
	for i := 2; i < browserSSHTicketIssuesPerWindow; i++ {
		token := issue(now)
		if _, ok := terminal.consumeTicket(id, token, now); !ok {
			t.Fatal("fixture redemption failed")
		}
	}
	_, limit, logged = terminal.issueTicket(id, "synthetic", now)
	if limit != ticketRateLimit || !logged {
		t.Fatal("consumption must not reset rolling rate, or hide a different diagnostic")
	}
	_, limit, logged = terminal.issueTicket(id, "synthetic", now.Add(browserSSHTicketTTL-time.Nanosecond))
	if limit != ticketRateLimit || logged {
		t.Fatal("rolling rate released early or duplicate log")
	}
	_ = issue(now.Add(browserSSHTicketTTL))
}

func TestBrowserSSHTicketGlobalBoundsAndAbandonment(t *testing.T) {
	terminal := &browserSSH{}
	now := time.Unix(4000, 0)
	for i := 0; i < browserSSHTicketCapacity; i++ {
		id := strconv.Itoa(i)
		if _, limit, _ := terminal.issueTicket(id, "synthetic", now); limit != ticketAllowed {
			t.Fatal("global cap not filled")
		}
	}
	if _, limit, _ := terminal.issueTicket("extra", "synthetic", now); limit != ticketGlobalLimit {
		t.Fatal("global pending bound not enforced")
	}
	if got := len(terminal.tickets); got != browserSSHTicketCapacity {
		t.Fatalf("unexpected retained sessions: %d", got)
	}
	if _, limit, _ := terminal.issueTicket("extra", "synthetic", now.Add(browserSSHTicketTTL)); limit != ticketAllowed {
		t.Fatal("abandoned tickets did not expire")
	}
	if got := len(terminal.tickets); got != 1 {
		t.Fatalf("expired owners retained: %d", got)
	}
}

func TestBrowserSSHTicketConcurrentRedemption(t *testing.T) {
	terminal := &browserSSH{}
	now := time.Unix(5000, 0)
	ticket, limit, _ := terminal.issueTicket("owner", "synthetic", now)
	if limit != ticketAllowed {
		t.Fatal("fixture ticket not issued")
	}
	redeemed := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		go func() { _, ok := terminal.consumeTicket("owner", ticket, now); redeemed <- ok }()
	}
	if (<-redeemed) == (<-redeemed) {
		t.Fatal("exactly one redemption must succeed")
	}
}

func TestBrowserSSHTicketRejectionAuditCooldown(t *testing.T) {
	terminal := &browserSSH{}
	now := time.Unix(6000, 0)
	for reason := ticketGlobalLimit; reason < ticketLimitCount; reason++ {
		if !terminal.ticketRejectionShouldLogLocked(reason, now) {
			t.Fatal("first audit event for fixed reason was suppressed")
		}
		if terminal.ticketRejectionShouldLogLocked(reason, now.Add(time.Second)) {
			t.Fatal("audit spam was not suppressed")
		}
		if !terminal.ticketRejectionShouldLogLocked(reason, now.Add(browserSSHTicketAuditInterval)) {
			t.Fatal("audit event never recovered after cooldown")
		}
	}
}

func TestBrowserSSHTicketConnectionAdmissionAudit(t *testing.T) {
	const host = "ops.example.test"
	const ownerID = "synthetic-owner"
	const key = "synthetic-CSRF"
	now := time.Now()
	terminal := &browserSSH{owners: map[string]bool{ownerID: true}, slots: make(chan struct{}, 1)}
	owner := &console{browserTerminal: terminal, sessions: map[string]session{ownerID: {csrf: key, last: now, until: now.Add(time.Hour)}}}
	request := func(method string, withCookie bool) *http.Request {
		req := httptest.NewRequest(method, "https://"+host+"/terminal/socket", nil)
		req = req.WithContext(context.WithValue(req.Context(), directKey{}, true))
		req.Header.Set("Origin", "https://"+host)
		if withCookie {
			req.AddCookie(&http.Cookie{Name: cookie, Value: ownerID})
		}
		return req
	}
	post := httptest.NewRecorder()
	owner.serveBrowserSSH(post, request(http.MethodPost, false))
	if post.Code != http.StatusForbidden || terminal.lastTicketLimitLog[ticketPostSessionRejected].IsZero() {
		t.Fatal("POST session denial was not recorded")
	}
	runGet := func(withTicket bool) int {
		req := request(http.MethodGet, true)
		req.Header.Set("Upgrade", "websocket")
		if withTicket {
			token, limit, _ := terminal.issueTicket(ownerID, key, now)
			if limit != ticketAllowed {
				t.Fatal("fixture ticket unavailable")
			}
			req.Header.Set("Sec-WebSocket-Protocol", browserSSHProtocol+", ticket."+token)
		}
		w := httptest.NewRecorder()
		owner.serveBrowserSSH(w, req)
		return w.Code
	}
	if runGet(false) != http.StatusForbidden || terminal.lastTicketLimitLog[ticketClaimRejected].IsZero() {
		t.Fatal("upgrade claim denial was not recorded")
	}
	if runGet(true) != http.StatusConflict || terminal.lastTicketLimitLog[ticketOwnerBusy].IsZero() {
		t.Fatal("active-owner admission was not recorded")
	}
	delete(terminal.owners, ownerID)
	terminal.slots <- struct{}{}
	if runGet(true) != http.StatusTooManyRequests || terminal.lastTicketLimitLog[ticketSlotsBusy].IsZero() {
		t.Fatal("terminal capacity denial was not recorded")
	}
}
