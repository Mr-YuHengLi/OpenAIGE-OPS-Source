package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"openaige.dev/ops/internal/owner"
	"openaige.dev/ops/internal/panel"
	"openaige.dev/ops/internal/state"
)

func TestLocalAuthority(t *testing.T) {
	const hostname = "ops-00112233445566778899aabbccddeeff.admin.localhost"
	if a, e := localAuthority(hostname, 12345); e != nil || a != hostname+":12345" {
		t.Fatal("valid printed address refused")
	}
	for _, h := range []string{"", "127.0.0.1", "ops.example.com", hostname + ":12345", "http://" + hostname, hostname + "."} {
		if _, e := localAuthority(h, 12345); e == nil {
			t.Fatalf("non-preview address accepted: %q", h)
		}
	}
	for _, p := range []int{0, -1, 65536} {
		if _, e := localAuthority(hostname, p); e == nil {
			t.Fatal("bad port accepted")
		}
	}
}

func TestSignedLocalPanelRoundTrip(t *testing.T) {
	cred, e := owner.NewCredential("open", owner.Random())
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(t.TempDir(), "state")
	if e = state.Init(root, cred); e != nil {
		t.Fatal(e)
	}
	db, e := state.Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	pub, key, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	list, e := db.Agents()
	if e != nil {
		t.Fatal(e)
	}
	head := fmt.Sprintf("%x", sha256.Sum256(pub))
	_, e = db.EditAgent(list.Head, state.AgentEdit{Action: "add", Client: state.Agent{Label: "local fixture", PublicKey: pub, Fingerprint: head, Active: true}})
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	_, p, e := net.SplitHostPort(listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	port, e := strconv.Atoi(p)
	if e != nil {
		t.Fatal(e)
	}
	auth, e := localAuthority("ops-0123456789abcdef0123456789abcdef.admin.localhost", port)
	if e != nil {
		t.Fatal(e)
	}
	h, e := panel.New(db, auth, "65535")
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	server := panel.Server(h)
	defer server.Close()
	go server.Serve(listener)
	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	c := &local{peer: listener.Addr().String(), authority: auth, secret: key, fingerprint: head, http: &http.Client{Transport: tr, Timeout: 5 * time.Second}}
	body, e := c.send([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if e != nil {
		t.Fatal(e)
	}
	var reply struct {
		Result struct{ Tools []json.RawMessage }
		Error  json.RawMessage
	}
	if json.Unmarshal(body, &reply) != nil || len(reply.Result.Tools) != 1 || len(reply.Error) != 0 {
		t.Fatal("valid signed client did not receive scoped tools")
	}
}
