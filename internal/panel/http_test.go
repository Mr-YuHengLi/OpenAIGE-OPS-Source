package panel

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"openaige.dev/ops/internal/owner"
	"openaige.dev/ops/internal/state"
)

type local struct {
	t                *testing.T
	root             string
	db               *state.Store
	service, preview *httptest.Server
	csrf, password   string
	auth             *http.Cookie
}

func newLocal(t *testing.T) *local {
	a := &local{t: t, root: filepath.Join(t.TempDir(), "fresh"), password: owner.Random()}
	data, e := owner.NewCredential("open", a.password)
	if e != nil {
		t.Fatal(e)
	}
	if e = state.Init(a.root, data); e != nil {
		t.Fatal(e)
	}
	a.start()
	t.Cleanup(a.stop)
	return a
}
func (a *local) start() {
	db, e := state.Open(a.root)
	if e != nil {
		a.t.Fatal(e)
	}
	a.db = db
	control := httptest.NewUnstartedServer(nil)
	preview := httptest.NewUnstartedServer(nil)
	_, port, _ := net.SplitHostPort(preview.Listener.Addr().String())
	h, e := New(db, control.Listener.Addr().String(), port)
	if e != nil {
		a.t.Fatal(e)
	}
	control.Config.Handler = h
	preview.Config.Handler = http.HandlerFunc(h.Preview)
	control.Start()
	preview.Start()
	a.service = control
	a.preview = preview
	a.csrf = ""
	a.auth = nil
}
func (a *local) stop() {
	a.service.Close()
	a.preview.Close()
	a.service.Config.Handler.(*Handler).Close()
	a.db.Close()
}
func (a *local) send(route string, x any, head string) (int, []byte, *http.Response) {
	mode := "GET"
	var b []byte
	if x != nil {
		mode = "POST"
		b, _ = json.Marshal(x)
	}
	r, e := http.NewRequest(mode, a.service.URL+route, bytes.NewReader(b))
	if e != nil {
		panic(e)
	}
	if a.auth != nil {
		r.AddCookie(a.auth)
	}
	r.Header.Set("Origin", a.service.URL)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-OPS-CSRF", a.csrf)
	r.Header.Set("If-Match", head)
	resp, e := a.service.Client().Do(r)
	if e != nil {
		panic(e)
	}
	defer resp.Body.Close()
	data, e := io.ReadAll(resp.Body)
	if e != nil {
		panic(e)
	}
	return resp.StatusCode, data, resp
}
func (a *local) login() {
	status, b, r := a.send("/api/login", owner.Login{User: "open", Password: a.password}, "")
	if status != 200 || len(r.Cookies()) != 1 {
		a.t.Fatal(status, string(b))
	}
	a.auth = r.Cookies()[0]
	if !a.auth.HttpOnly || !a.auth.Secure || a.auth.SameSite != http.SameSiteStrictMode {
		a.t.Fatal("cookie protection")
	}
	var s struct{ CSRF string }
	if json.Unmarshal(b, &s) != nil || len(s.CSRF) < 40 {
		a.t.Fatal("csrf")
	}
	a.csrf = s.CSRF
}
func (a *local) view() state.Snapshot {
	status, b, _ := a.send("/api/sites", nil, "")
	var s state.Snapshot
	if status != 200 || json.Unmarshal(b, &s) != nil {
		a.t.Fatal(status, string(b))
	}
	return s
}
func (a *local) change(x state.Change) state.Snapshot {
	before := a.view()
	status, b, _ := a.send("/api/sites", x, before.Head)
	if status != 200 {
		a.t.Fatalf("%s %d %s", x.Action, status, b)
	}
	after := a.view()
	if before.Revision+1 != after.Revision || !bytes.Contains(b, []byte(after.Head)) {
		a.t.Fatal("receipt mismatch")
	}
	return after
}
func (a *local) live(key, route string, status int) string {
	r, _ := http.NewRequest("GET", a.preview.URL+route, nil)
	_, port, _ := net.SplitHostPort(a.preview.Listener.Addr().String())
	r.Host = key + ".localhost:" + port
	resp, e := a.preview.Client().Do(r)
	if e != nil {
		a.t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != status || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") || resp.Header.Get("Set-Cookie") != "" {
		a.t.Fatal("preview isolation", resp.StatusCode)
	}
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}
func bundle(entries map[string]string) []byte {
	buf := new(bytes.Buffer)
	w := zip.NewWriter(buf)
	for p, b := range entries {
		f, _ := w.Create(p)
		fmt.Fprint(f, b)
	}
	w.Close()
	return buf.Bytes()
}
func TestOwnerLifecycle(t *testing.T) {
	a := newLocal(t)
	if n, _, _ := a.send("/api/sites", nil, ""); n != 401 {
		t.Fatal("anonymous read")
	}
	a.login()
	if n, _, _ := a.send("/api/sites", state.Change{}, "stale"); n == 200 {
		t.Fatal("invalid operation")
	}
	next := state.Change{Action: "create", ID: "alpha", Names: []string{"alpha.invalid"}, Enabled: true}
	before := a.view()
	csrf := a.csrf
	a.csrf = ""
	if n, _, _ := a.send("/api/sites", next, before.Head); n != 403 {
		t.Fatal("csrf")
	}
	a.csrf = csrf
	a.change(next)
	if n, _, _ := a.send("/api/sites", next, before.Head); n != 409 {
		t.Fatal("stale")
	}
	a.change(state.Change{Action: "create", ID: "bravo", Names: []string{"bravo.invalid"}, Enabled: true})
	peer := a.change(state.Change{Action: "write", ID: "bravo", Path: "index.html", Payload: []byte("peer")}).Sites[1]
	first := a.change(state.Change{Action: "publish", ID: "alpha", Payload: bundle(map[string]string{"index.html": "hello", "css/app.css": "body{}"})})
	if a.live("alpha", "/", 200) != "hello" || a.live("alpha", "/css/app.css", 200) != "body{}" {
		t.Fatal("preview")
	}
	if a.live("bravo", "/", 200) != "peer" {
		t.Fatal("other site")
	}
	if n, _, _ := a.send("/api/sites", state.Change{Action: "configure", ID: "alpha", Names: []string{"bravo.invalid"}}, first.Head); n != 422 {
		t.Fatal("domain conflict")
	}
	for _, filename := range []string{"../foo", "/tmp/file", "assets/.secret", "..\\bar", "double//slash", "USER.PEM"} {
		if n, _, _ := a.send("/api/sites", state.Change{Action: "publish", ID: "alpha", Replace: true, Payload: bundle(map[string]string{"index.html": "changed", filename: "no"})}, first.Head); n != 422 {
			t.Fatal("bad package accepted", filename)
		}
	}
	if a.view().Head != first.Head {
		t.Fatal("rejected request recorded as publication")
	}
	a.change(state.Change{Action: "write", ID: "alpha", Path: "index.html", Replace: true, Payload: []byte("edited")})
	if a.live("alpha", "/", 200) != "edited" {
		t.Fatal("edited not available")
	}
	a.change(state.Change{Action: "configure", ID: "alpha", Names: []string{"renamed.invalid"}, QuotaMiB: 7100})
	a.live("alpha", "/", 404)
	a.change(state.Change{Action: "rollback", ID: "alpha", Restore: first.Sites[0].Version})
	if a.live("alpha", "/", 200) != "hello" || a.view().Sites[1].Version != peer.Version {
		t.Fatal("restore crossed site boundary")
	}
	_, audit, _ := a.send("/api/audit", nil, "")
	if !bytes.Contains(audit, []byte("rollback")) || bytes.Contains(audit, []byte(a.password)) || bytes.Contains(audit, []byte(a.csrf)) {
		t.Fatal("audit")
	}
	a.stop()
	a.start()
	a.login()
	after := a.view()
	if after.Sites[0].QuotaMiB != 8192 || after.Sites[0].Names[0] != "alpha.invalid" || a.live("alpha", "/", 200) != "hello" || a.live("bravo", "/", 200) != "peer" {
		t.Fatal("persistence")
	}
	a.send("/api/end", struct{}{}, "")
	if n, _, _ := a.send("/api/sites", nil, ""); n != 401 {
		t.Fatal("logout")
	}
	t.Log("loopback HTTP: auth, CSRF, two websites, ZIP, edit, domain/quota, pause, rollback, restart, sibling, audit")
}
func TestCompetingOwners(t *testing.T) {
	a := newLocal(t)
	a.login()
	if _, e := state.Open(a.root); e != state.ErrBusy {
		t.Fatal("second writer", e)
	}
	head := a.view().Head
	var wg sync.WaitGroup
	responses := make(chan int, 8)
	for n := 0; n < 8; n++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			code, _, _ := a.send("/api/sites", state.Change{Action: "create", ID: fmt.Sprintf("site%d", n), Names: []string{"example.invalid"}}, head)
			responses <- code
		}(n)
	}
	wg.Wait()
	close(responses)
	counts := map[int]int{}
	for code := range responses {
		counts[code]++
	}
	if counts[200] != 1 || counts[409] != 7 || len(a.view().Sites) != 1 {
		t.Fatal(counts)
	}
}
