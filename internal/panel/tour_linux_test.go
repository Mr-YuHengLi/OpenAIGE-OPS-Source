package panel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"openaige.dev/ops/internal/owner"
	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/internal/state"
	"openaige.dev/ops/workspace"
)

func TestWorkspaceTour(t *testing.T) {
	isolatedLoopback(t)
	const host = "visit.invalid"
	const origin = "https://" + host
	a := newLocal(t)
	a.login()
	a.change(state.Change{ID: "bravo", Action: "create", Enabled: true, Names: []string{"bravo.invalid"}})
	a.change(state.Change{ID: "bravo", Action: "write", Path: "index.html", Payload: []byte("NOT-SHARED-FILE-DATA")})
	head := a.view().Head
	app := a.service.Config.Handler.(*Handler)
	dir, e := os.MkdirTemp("", "vt-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(dir)
	peer := platform.LocalPeer{UID: os.Getuid(), PID: os.Getpid(), Path: filepath.Join(dir, "workspace.sock")}
	serve, ln, e := app.Workspace(host, peer)
	if e != nil {
		t.Fatal(e)
	}
	defer serve.Close()
	var alive atomic.Bool
	alive.Store(true)
	old, other := owner.Random(), owner.Random()
	gate, err := workspace.New(host, peer, func(r *http.Request) (workspace.Owner, bool) {
		c, e := r.Cookie("prior")
		if e != nil || c.Value != old && c.Value != other {
			return workspace.Owner{}, false
		}
		return workspace.Owner{ID: c.Value, Alive: alive.Load}, alive.Load()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Disable()
	// Verify the actual root-only control on a nonroot caller. The positive
	// test below explicitly fixes the operator to the test UID, never CLI input.
	stopOperator := func(stop context.CancelFunc) {
		t.Helper()
		stop()
		file := filepath.Join(dir, fmt.Sprintf("visit-%d.sock", os.Getpid()))
		until := time.Now().Add(time.Second)
		for time.Now().Before(until) {
			if _, e := os.Lstat(file); os.IsNotExist(e) {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("listener not retired")
	}
	prev, finish := context.WithCancel(t.Context())
	denied := &Handler{}
	if e = denied.EnableTour(prev, peer.Path); e != nil {
		finish()
		t.Fatal(e)
	}
	cmd := func(command string) string {
		t.Helper()
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, fmt.Sprintf("visit-%d.sock", os.Getpid())), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		io.WriteString(c, command)
		c.CloseWrite()
		msg, _ := io.ReadAll(c)
		return string(msg)
	}
	if cmd("arm") != "" || denied.trial.operator("status") != "off" {
		t.Fatal("non-root activation")
	}
	stopOperator(finish)
	ctx, stop := context.WithCancel(t.Context())
	if e = app.tourServer(ctx, peer.Path, uint32(os.Getuid())); e != nil {
		stop()
		t.Fatal(e)
	}
	defer stopOperator(stop)
	var stamp atomic.Int64
	stamp.Store(time.Now().Unix())
	app.trial.now = func() time.Time { return time.Unix(stamp.Load(), 0) }
	go serve.Serve(ln)
	if err = gate.Enable(); err != nil {
		t.Fatal(err)
	}
	client := localHTTPS(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !gate.Intercept(w, r) {
			http.NotFound(w, r)
		}
	}))
	if os.Getenv("OPS_TEST_BROWSER") == "1" {
		visitBrowser(t, client, old, cmd, &alive)
		if a.view().Head != head {
			t.Fatal("browser wrote state")
		}
		return
	}
	type out struct {
		status, age                   int
		cookie, CSRF, Challenge, Mode string
		OfferSeconds                  int
		ReadOnly                      bool
		Until                         int64
	}
	send := func(path string, body any, binding, token, csrf, src string) out {
		method := "GET"
		var data []byte
		if body != nil {
			method = "POST"
			data, _ = json.Marshal(body)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, origin+"/workspace/api/"+path, bytes.NewReader(data))
		if err != nil {
			t.Error(err)
			return out{}
		}
		if binding != "" {
			req.AddCookie(&http.Cookie{Name: "prior", Value: binding})
		}
		if token != "" {
			req.AddCookie(&http.Cookie{Name: workspace.MountedCookie, Value: token})
		}
		if src != "" {
			req.Header.Set("Origin", src)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Workspace-CSRF", csrf)
		req.Header.Set("X-Owner-Role", "owner")
		resp, err := client.Do(req)
		if err != nil {
			t.Error(err)
			return out{}
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if path == "sites" && resp.StatusCode == 200 && bytes.Contains(raw, []byte("index.html")) {
			t.Error("private index disclosed")
		}
		if err != nil || bytes.Contains(raw, []byte("NOT-SHARED-FILE-DATA")) {
			t.Error("body or disclosure")
		}
		var item out
		_ = json.Unmarshal(raw, &item)
		item.status = resp.StatusCode
		if cookies := resp.Cookies(); len(cookies) > 0 {
			c := cookies[0]
			if len(cookies) != 1 || c.Name != workspace.MountedCookie || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/workspace/" {
				t.Error("cookie scope")
			}
			item.cookie = c.Value
			item.age = c.MaxAge
		}
		return item
	}
	check := func(got out, want int) {
		t.Helper()
		if got.status != want {
			t.Fatalf("wanted %d, got %d", want, got.status)
		}
	}
	begin, accept := map[string]string{"Tour": "begin"}, map[string]string{"Tour": "accept"}
	start := func() out {
		t.Helper()
		p := send("login", begin, old, "", "", origin)
		check(p, 200)
		if p.cookie == "" || p.Challenge == "" || p.CSRF != "" || p.age > 30 || p.age <= 0 {
			t.Fatal("invalid nonce lease")
		}
		return p
	}
	visit := func() out {
		t.Helper()
		if cmd("arm") != "armed\n" {
			t.Fatal("arm")
		}
		x := start()
		r := send("login", accept, old, x.cookie, x.Challenge, origin)
		check(r, 200)
		return r
	}
	if cmd("status") != "off\n" || cmd("arm\n") != "" {
		t.Fatal("default policy")
	}
	check(send("login", begin, old, "", "", origin), 403)
	if send("session", nil, old, "", "", "").OfferSeconds != 0 {
		t.Fatal("advertised closed grant")
	}
	if cmd("arm") != "armed\n" || cmd("arm") != "busy\n" {
		t.Fatal("duplicate arm")
	}
	if send("session", nil, old, "", "", "").OfferSeconds != 120 {
		t.Fatal("grant not visible")
	}
	check(send("login", begin, "", "", "", origin), 401)
	check(send("login", begin, old, "", "", "https://other.invalid"), 403)
	check(send("login", begin, old, "", "", ""), 403)
	x := start()
	check(send("login", begin, other, "", "", origin), 409)
	check(send("sites", nil, old, x.cookie, "", ""), 401)
	check(send("login", accept, other, x.cookie, x.Challenge, origin), 403)
	check(send("login", accept, old, x.cookie, "", origin), 403)
	stamp.Add(31)
	check(send("login", accept, old, x.cookie, x.Challenge, origin), 403)
	x = start()
	// One authorized click in many tabs: exactly one claim and one live session.
	const contenders = 10
	results := make(chan out, contenders)
	var wg sync.WaitGroup
	for range contenders {
		wg.Add(1)
		go func() { defer wg.Done(); results <- send("login", accept, old, x.cookie, x.Challenge, origin) }()
	}
	wg.Wait()
	close(results)
	var r out
	n := 0
	for v := range results {
		if v.status == 200 {
			r = v
			n++
		} else {
			check(v, 403)
			if v.cookie != "" {
				t.Fatal("replay wrote cookie")
			}
		}
	}
	if n != 1 || r.cookie == "" || r.cookie == x.cookie || r.CSRF == "" || r.CSRF == x.Challenge || !r.ReadOnly || r.Mode != "workspace" || r.age != 1200 || r.Until != stamp.Load()+1200 || cmd("status") != "viewing\n" {
		t.Fatal("claim or capability")
	}
	if cmd("arm") != "busy\n" {
		t.Fatal("operator accidentally extended visit")
	}
	for _, p := range []string{"session", "sites", "clients", "resources", "ssl", "terminal", "firewall"} {
		check(send(p, nil, old, r.cookie, "", ""), 200)
	}
	for _, p := range []string{"audit", "file/bravo?path=index.html", "database/bravo", "history/bravo", "backups/bravo", "schedule/bravo", "routes/bravo"} {
		check(send(p, nil, old, r.cookie, "", ""), 403)
	}
	for _, p := range []string{"clients", "sites", "ssl", "terminal", "firewall", "database/bravo", "backups/bravo", "schedule/bravo", "routes/bravo"} {
		check(send(p, map[string]string{"Action": "remove", "ID": "bravo"}, old, r.cookie, r.CSRF, origin), 403)
	}
	check(send("login", owner.Login{User: "open", Password: a.password}, old, r.cookie, r.CSRF, origin), 403)
	check(send("end", struct{}{}, old, r.cookie, "", origin), 403)
	if a.view().Head != head {
		t.Fatal("visitor wrote state")
	}
	check(send("session", nil, other, r.cookie, "", ""), 401)
	alive.Store(false)
	check(send("session", nil, old, r.cookie, "", ""), 401)
	alive.Store(true)
	if cmd("revoke") != "off\n" {
		t.Fatal("operator revoke")
	}
	check(send("session", nil, old, r.cookie, "", ""), 401)
	r = visit()
	stamp.Add(1199)
	check(send("resources", nil, old, r.cookie, "", ""), 200)
	stamp.Add(1)
	check(send("resources", nil, old, r.cookie, "", ""), 401)
	r = visit()
	check(send("end", struct{}{}, old, r.cookie, r.CSRF, origin), 200)
	check(send("session", nil, old, r.cookie, "", ""), 401)
	r = visit()
	gate.Disable()
	if e = gate.Enable(); e != nil {
		t.Fatal(e)
	}
	check(send("session", nil, old, r.cookie, "", ""), 401)
	if cmd("revoke") != "off\n" || cmd("arm") != "armed\n" {
		t.Fatal("fresh offer")
	}
	stamp.Add(121)
	check(send("login", begin, old, "", "", origin), 403)
	r = visit()
	stamp.Add(-1)
	check(send("session", nil, old, r.cookie, "", ""), 401)
	ordinary := send("login", owner.Login{User: "open", Password: a.password}, old, "", "", origin)
	check(ordinary, 200)
	if ordinary.ReadOnly || ordinary.age != 28800 || ordinary.CSRF == "" {
		t.Fatal("regular login changed")
	}
	check(send("audit", nil, old, ordinary.cookie, "", ""), 200)
	if a.view().Head != head {
		t.Fatal("state changed")
	}
	t.Log("default off; root-only operator; sealed owner + CSRF; 10 parallel -> 1; 7 read paths; all writes, archive and content denied; expiry, withdrawal, owner logout, epoch, unchanged admin")
}

// The Chrome test's sole transport is stdio to an isolated, TLS-pinned local
// HTTP client. Commands below are in the test process, not HTTP endpoints.
func visitBrowser(t *testing.T, client *http.Client, ownerKey string, cmd func(string) string, alive *atomic.Bool) {
	if os.Getenv("OPS_TEST_BROWSER") != "1" {
		t.Fatal("requires isolated browser test")
	}
	before := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(before)
	emit := func(label string, x any) {
		raw, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("%s %s\n", label, raw)
	}
	emit("READY", []string{ownerKey})
	input := bufio.NewScanner(os.Stdin)
	count := 0
	for input.Scan() {
		count++
		if count > 500 {
			t.Fatal("request budget")
		}
		var x struct {
			Control, Method, Path string
			Headers               map[string]string
			Body                  []byte
		}
		if json.Unmarshal(input.Bytes(), &x) != nil {
			t.Fatal("bad message")
		}
		if x.Control != "" {
			switch x.Control {
			case "DONE":
				fmt.Println("DONE")
				return
			case "REVOKE":
				if cmd("revoke") != "off\n" {
					t.Fatal("revoke")
				}
				fmt.Println("OFF")
			case "ARM":
				if cmd("arm") != "armed\n" {
					t.Fatal("arm")
				}
				fmt.Println("ARMED")
			case "EXIT":
				alive.Store(false)
				fmt.Println("ENDED")
			default:
				t.Fatal("invalid test control")
			}
			continue
		}
		if x.Method != "GET" && x.Method != "POST" || !strings.HasPrefix(x.Path, "/workspace/") || strings.Contains(x.Path, "..") {
			t.Fatal("target outside workspace")
		}
		r, err := http.NewRequestWithContext(t.Context(), x.Method, "https://visit.invalid"+x.Path, bytes.NewReader(x.Body))
		if err != nil || r.URL.Host != "visit.invalid" {
			t.Fatal("target")
		}
		for name, v := range x.Headers {
			key := http.CanonicalHeaderKey(name)
			switch key {
			case "Origin", "Cookie", "Content-Type", "Sec-Fetch-Site", "X-Workspace-Csrf", "X-Workspace-Active", "If-Match":
				r.Header.Set(key, v)
			}
		}
		response, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		head := map[string]string{}
		for name, values := range response.Header {
			switch name {
			case "Date", "Content-Length", "Connection", "Transfer-Encoding":
				continue
			}
			if len(values) != 1 {
				t.Fatal("duplicate response header")
			}
			head[name] = values[0]
		}
		data, e := io.ReadAll(io.LimitReader(response.Body, 2<<20))
		response.Body.Close()
		if e != nil || bytes.Contains(data, []byte("NOT-SHARED-FILE-DATA")) {
			t.Fatal("disclosure")
		}
		emit("RESPONSE", []any{response.StatusCode, head, data})
	}
	t.Fatal("browser run unfinished")
}
