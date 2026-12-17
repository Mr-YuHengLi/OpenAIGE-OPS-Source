package workspace

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClosedMountPolicy(t *testing.T) {
	for _, row := range []struct {
		verb, path, query string
		ws, allowed       bool
	}{
		{"GET", "/", "", false, true}, {"GET", "/api/session", "", false, true}, {"POST", "/api/end", "", false, true},
		{"GET", "/api/resources", "since=12", false, true}, {"GET", "/api/resources", "since=0&since=1", false, false},
		{"GET", "/api/database/alpha", "table=users&offset=2", false, true},
		{"GET", "/api/file/alpha", "path=docs%2Ffile.txt", false, true}, {"GET", "/api/file/alpha", "path=x&path=y", false, false},
		{"GET", "/api/backups/alpha/" + strings.Repeat("a", 64), "", false, true},
		{"POST", "/api/backups/alpha/" + strings.Repeat("a", 64), "", false, false},
		{"GET", "/terminal", "", true, true}, {"GET", "/terminal", "", false, false}, {"GET", "/api/terminal", "", true, false},
		{"POST", "/api/terminal", "", true, false}, {"GET", "/api/session", "next=%2F", false, false},
		{"POST", "/mcp", "", false, false}, {"GET", "/mcp/challenge", "", false, false}, {"GET", "/machine/v1", "", false, false},
		{"POST", "/api/login", "origin=fake", false, false}, {"HEAD", "/", "", false, false}, {"OPTIONS", "/api/sites", "", false, false},
		{"GET", "/api/clients", "session=token", false, false}, {"GET", "/assets/../pages/agents.js", "", false, false},
	} {
		if Permitted(row.verb, row.path, row.query, row.ws) != row.allowed {
			t.Errorf("policy %+v", row)
		}
	}
	req := httptest.NewRequest("POST", "/workspace/api/end", nil)
	req.Host = "control.invalid"
	if Direction(req, "control.invalid") {
		t.Fatal("no origin")
	}
	req.Header.Set("Origin", "https://control.invalid")
	if !Direction(req, "control.invalid") {
		t.Fatal("same origin")
	}
	req.Header.Add("Origin", "https://sibling.invalid")
	if Direction(req, "control.invalid") {
		t.Fatal("ambiguous origin")
	}
}

func TestPrivateCookie(t *testing.T) {
	seed := make([]byte, 32)
	if _, e := rand.Read(seed); e != nil {
		t.Fatal(e)
	}
	block, e := aes.NewCipher(seed)
	if e != nil {
		t.Fatal(e)
	}
	auth, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		t.Fatal(e)
	}
	live := &epoch{ctx: context.Background(), seal: auth}
	worker := strings.Repeat("s", 45)
	owner := strings.Repeat("o", 64)
	sealed := live.bind(owner, worker)
	if strings.Contains(sealed, worker) || strings.Contains(sealed, owner) || sealed == live.bind(owner, worker) {
		t.Fatalf("secret or nonce reuse")
	}
	request := httptest.NewRequest("GET", "/workspace/", nil)
	c := &http.Cookie{Name: MountedCookie, Value: sealed}
	request.AddCookie(c)
	token, ok := live.open(request, owner)
	if !ok || token != worker {
		t.Fatal("binding")
	}
	if _, ok = live.open(request, "other"); ok {
		t.Fatal("recipient")
	}
	request.AddCookie(c)
	if _, ok = live.open(request, owner); ok {
		t.Fatal("duplicate cookie")
	}
	for _, code := range []int{200, 301, 302, 307, 308} {
		resp := &http.Response{Header: http.Header{"Location": []string{"https://sibling.invalid/anything"}}, StatusCode: code}
		if mountResponse(resp, "/api/login", owner, live) == nil {
			t.Fatal("redirect", code)
		}
	}
	reply := &http.Response{Header: http.Header{}, StatusCode: 200}
	reply.Header.Add("Set-Cookie", (&http.Cookie{Name: PanelCookie, Value: worker, Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteStrictMode, MaxAge: 100}).String())
	if mountResponse(reply, "/api/sites", owner, live) == nil {
		t.Fatal("non-login cookie")
	}
	if mountResponse(reply, "/api/login", owner, live) != nil || len(reply.Cookies()) != 1 || reply.Cookies()[0].Path != Prefix {
		t.Fatal("correct login cookie")
	}
}
