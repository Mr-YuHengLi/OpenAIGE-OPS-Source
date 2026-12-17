package panel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"openaige.dev/ops/internal/owner"
	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/internal/state"
	"openaige.dev/ops/workspace"
)

func isolatedLoopback(t *testing.T) {
	t.Helper()
	dev, err := net.Interfaces()
	status, read := os.ReadFile("/proc/self/status")
	if err != nil || read != nil || len(dev) != 1 || dev[0].Name != "lo" || dev[0].Flags&net.FlagLoopback == 0 ||
		os.Getuid() <= 0 || os.Getpid() <= 1 || !bytes.Contains(status, []byte("CapEff:\t0000000000000000")) ||
		!bytes.Contains(status, []byte("NoNewPrivs:\t1")) {
		if os.Getenv("OPS_ISOLATED_TEST") == "1" {
			t.Fatal("expected private Linux test namespace")
		}
		t.Skip("requires strictly isolated nonroot, no_new_privs, zero caps, loopback only")
	}
}

// A fresh real TLS listener and a separate verification store. The transport is
// pinned to this test listener; it cannot resolve or dial any external host.
func localHTTPS(t *testing.T, host string, handler http.Handler) *http.Client {
	t.Helper()
	now := time.Now()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(pub)
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != host+":443" {
			return nil, fmt.Errorf("unknown authority")
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", s.Listener.Addr().String())
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestWorkspace(t *testing.T) {
	isolatedLoopback(t)
	const host = "control.invalid"
	const origin = "https://" + host
	a := newLocal(t)
	a.login()
	app := a.service.Config.Handler.(*Handler)
	terminal := bench(t, app)
	sibling := newLocal(t)
	sibling.login()
	sibling.change(state.Change{ID: "bravo", Action: "create", Enabled: true, Names: []string{"bravo.invalid"}})
	sibling.change(state.Change{ID: "bravo", Action: "write", Path: "index.html", Payload: []byte("independent")})
	dir, e := os.MkdirTemp("", "ws-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(dir)
	actor := platform.LocalPeer{UID: os.Getuid(), PID: os.Getpid(), Path: filepath.Join(dir, "workspace.sock")}
	server, ln, e := app.Workspace(host, actor)
	if e != nil {
		t.Fatal("private receiver", e, len(actor.Path))
	}
	defer server.Close()
	oldToken := owner.Random()
	other := owner.Random()
	var active, leaked atomic.Bool
	active.Store(true)
	original := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Owner") != "" || r.Header.Get("X-CSRF") != "" ||
			r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-OPS-CSRF") == "not-forwardable" ||
			strings.Contains(r.Header.Get("Cookie"), oldToken) || strings.Contains(r.Header.Get("Cookie"), workspace.MountedCookie) {
			leaked.Store(true)
		}
		original.ServeHTTP(w, r)
	})
	go server.Serve(ln)
	resolve := func(r *http.Request) (workspace.Owner, bool) {
		c, e := r.Cookie("previous-operator")
		if e != nil || c.Value != oldToken && c.Value != other {
			return workspace.Owner{}, false
		}
		return workspace.Owner{ID: c.Value, Alive: active.Load}, active.Load()
	}
	wrong := actor
	wrong.PID++
	rejected, e := workspace.New(host, wrong, resolve)
	if e == nil && rejected.Enable() == nil {
		t.Fatal("wrong worker process accepted")
	}
	gate, e := workspace.New(host, actor, resolve)
	if e != nil {
		t.Fatal(e)
	}
	defer gate.Disable()
	legacy := map[string]string{"/": "owner login", "/machine/v1": "default", "/machine/v1/0123456789abcdef": "separate", "/releases/mcp/1.4.0/client": "legacy-catalogue", "/.well-known/acme-challenge/untouched": "separate-proof"}
	client := localHTTPS(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gate.Intercept(w, r) {
			return
		}
		if normal, ok := legacy[r.URL.Path]; ok {
			fmt.Fprint(w, normal)
			return
		}
		http.NotFound(w, r)
	}))
	request := func(path string, body any, old, workspaceToken, csrf, source, head string, want int) ([]byte, *http.Response) {
		t.Helper()
		method := "GET"
		var payload []byte
		if body != nil {
			method = "POST"
			payload, _ = json.Marshal(body)
		}
		ctx, stop := context.WithTimeout(t.Context(), 6*time.Second)
		defer stop()
		r, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(payload))
		if e != nil {
			t.Fatal(e)
		}
		if old != "" {
			r.AddCookie(&http.Cookie{Name: "previous-operator", Value: old})
		}
		if workspaceToken != "" {
			r.AddCookie(&http.Cookie{Name: workspace.MountedCookie, Value: workspaceToken})
		}
		if csrf != "" {
			r.Header.Set("X-Workspace-CSRF", csrf)
		}
		if head != "" {
			r.Header.Set("If-Match", head)
		}
		if source != "" {
			r.Header.Set("Origin", source)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Owner", "untrusted")
		r.Header.Set("X-CSRF", "untrusted")
		r.Header.Set("X-OPS-CSRF", "not-forwardable")
		r.Header.Set("Authorization", "untrusted")
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal(path, e)
		}
		defer resp.Body.Close()
		data, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if e != nil || resp.StatusCode != want {
			t.Fatalf("%s expected %d got %d: %v", path, want, resp.StatusCode, e)
		}
		return data, resp
	}
	untouched := func() string {
		witness := sha256.New()
		for _, path := range []string{"/", "/machine/v1", "/machine/v1/0123456789abcdef", "/releases/mcp/1.4.0/client", "/.well-known/acme-challenge/untouched"} {
			body, resp := request(path, nil, "", "", "", "", "", 200)
			if string(body) != legacy[path] || len(resp.Cookies()) != 0 {
				t.Fatal("old route touched", path)
			}
			witness.Write(body)
		}
		witness.Write([]byte(sibling.live("bravo", "/", 200)))
		witness.Write([]byte(sibling.view().Head))
		status, audit, _ := sibling.send("/api/audit", nil, "")
		if status != 200 {
			t.Fatal("neighbor audit unavailable")
		}
		witness.Write(audit)
		return fmt.Sprintf("%x", witness.Sum(nil))
	}
	before := untouched()
	request("/workspace/", nil, oldToken, "", "", "", "", 404)
	if e = gate.Enable(); e != nil {
		t.Fatal(e)
	}
	request("/workspace/", nil, "", "", "", "", "", 401)
	request("/workspace/api/session", nil, oldToken, "", "", "", "", 401)
	root, _ := request("/workspace/", nil, oldToken, "", "", "", "", 200)
	if !bytes.Contains(root, []byte("./app.js")) || bytes.Contains(root, []byte("src=\"/")) {
		t.Fatal("mount paths")
	}
	for _, path := range []string{"app.js", "pages/overview.js", "assets/dragon-ops.png", "styles/base.css"} {
		request("/workspace/"+path, nil, oldToken, "", "", "", "", 200)
	}
	for _, path := range []string{"machine/v1", "machine/v1/0123456789abcdef", "mcp", "releases/mcp/1.4.0/client", "app.js?to=other.invalid", "api/sites?continue=other.invalid", "api/file/alpha?path=x&source=y", "../api/session", "//external.invalid", "terminal"} {
		request("/workspace/"+path, nil, oldToken, "", "", "", "", 404)
	}
	login := func() (string, string) {
		b, r := request("/workspace/api/login", owner.Login{User: "open", Password: a.password}, oldToken, "", "", origin, "", 200)
		var view struct{ Mode, CSRF, PreviewPort string }
		if json.Unmarshal(b, &view) != nil || view.Mode != "workspace" || view.PreviewPort != "" || view.CSRF == "" {
			t.Fatal("invalid workspace identity")
		}
		items := r.Cookies()
		if len(items) != 1 || items[0].Name != workspace.MountedCookie || items[0].Path != "/workspace/" || !items[0].HttpOnly || !items[0].Secure || items[0].SameSite != http.SameSiteStrictMode {
			t.Fatal("workspace cookie scope")
		}
		return items[0].Value, view.CSRF
	}
	tok, csrf := login()
	request("/workspace/api/session", nil, oldToken, tok, "", "", "", 200)
	request("/workspace/api/session", nil, other, tok, "", "", "", 401)
	request("/workspace/api/session", nil, oldToken, tok+"x", "", "", "", 401)
	request("/workspace/api/session", nil, "", tok, "", "", "", 401)
	old := a.view().Head
	change := state.Change{Action: "create", ID: "alpha", Names: []string{"alpha.invalid"}, Enabled: true}
	request("/workspace/api/sites", change, oldToken, tok, "", origin, old, 403)
	request("/workspace/api/sites", change, oldToken, tok, csrf, "https://sibling.invalid", old, 403)
	if a.view().Head != old {
		t.Fatal("unauthorized change")
	}
	request("/workspace/api/sites", change, oldToken, tok, csrf, origin, old, 200)
	request("/workspace/api/sites", change, oldToken, tok, csrf, origin, old, 409)
	b, _ := request("/workspace/api/sites", nil, oldToken, tok, "", "", "", 200)
	if !bytes.Contains(b, []byte("alpha.invalid")) || a.view().Head == old {
		t.Fatal("write/readback")
	}
	ticket, _ := request("/workspace/api/terminal", struct{}{}, oldToken, tok, csrf, origin, "", 200)
	var one struct{ Ticket string }
	if json.Unmarshal(ticket, &one) != nil || one.Ticket == "" {
		t.Fatal("ticket issuance")
	}
	ws := func(source string, expected int) *websocket.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		header := http.Header{"Origin": {source}, "Cookie": {"previous-operator=" + oldToken + "; " + workspace.MountedCookie + "=" + tok}}
		socket, resp, err := websocket.Dial(ctx, "wss://"+host+"/workspace/terminal", &websocket.DialOptions{HTTPClient: client, HTTPHeader: header, Subprotocols: []string{"ops.terminal.v1", "access." + one.Ticket}})
		if resp == nil || resp.StatusCode != expected || (err != nil) != (expected != 101) {
			t.Fatalf("unexpected WS response %d: %v", expected, err)
		}
		return socket
	}
	ws("https://sibling.invalid", 403)
	conn := ws(origin, 101)
	defer conn.CloseNow()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if _, data, e := conn.Read(ctx); e != nil || !bytes.Contains(data, []byte("TERMINAL VISIBLE")) {
		t.Fatal("no PTY output", e)
	}
	ws(origin, 403)
	active.Store(false)
	request("/workspace/api/session", nil, oldToken, tok, "", "", "", 401)
	select {
	case <-terminal.Input:
	case <-time.After(3 * time.Second):
		t.Fatal("old owner logout did not revoke websocket")
	}
	active.Store(true)
	_, end := request("/workspace/api/end", struct{}{}, oldToken, tok, csrf, origin, "", 200)
	if len(end.Cookies()) != 1 || end.Cookies()[0].Path != "/workspace/" || end.Cookies()[0].MaxAge >= 0 {
		t.Fatal("cookie not cleared")
	}
	request("/workspace/api/session", nil, oldToken, tok, "", "", "", 401)
	tok, _ = login()
	gate.Disable()
	request("/workspace/", nil, oldToken, "", "", "", "", 404)
	if e = gate.Enable(); e != nil {
		t.Fatal(e)
	}
	request("/workspace/api/session", nil, oldToken, tok, "", "", "", 401)
	tok, _ = login()
	if before != untouched() {
		t.Fatal("old or neighbor changed while enabled")
	}
	server.Close()
	request("/workspace/api/session", nil, oldToken, tok, "", "", "", 503)
	if before != untouched() {
		t.Fatal("sidecar failure affected old or neighbor")
	}
	gate.Disable()
	request("/workspace/", nil, oldToken, "", "", "", "", 404)
	if before != untouched() || leaked.Load() {
		t.Fatal("legacy impact or forwarded identity")
	}
	t.Logf("PASS TLS SNI + private Unix pair, separate sessions, verified CSRF and CAS, WSS/SSH revoked, opt-out/enable/sidecar loss/opt-out; legacy fixture and sibling audit SHA %s", before)
}
