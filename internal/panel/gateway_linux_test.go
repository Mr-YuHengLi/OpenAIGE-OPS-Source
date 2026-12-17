//go:build linux

package panel

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/internal/state"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A throw-away independent Python application, not a request fixture. No shell,
// TCP listeners, arbitrary command execution, outbound requests or stored secrets.
const pythonApp = `import http.server,os,socketserver,sys,json
path=sys.argv[1]
class Reply(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_GET(self):
        if self.headers.get('Host')!='alpha.localhost' or any(k in self.headers for k in
            ['Cookie','Authorization','Forwarded','X-Forwarded-Host','X-Forwarded-For']):
            self.send_error(403);return
        self.server.counter+=1
        if self.path=='/go':
            self.send_response(302)
            self.send_header('Location','https://else.invalid/')
            self.end_headers();return
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Set-Cookie','isolated=untrusted')
        self.send_header('X-Untrusted','ignored')
        self.end_headers()
        self.wfile.write(json.dumps([self.path,self.server.counter],separators=(',',':')).encode())
with socketserver.UnixStreamServer(path,Reply) as server:
    os.chmod(path,0o600)
    server.counter=0
    print('ready',flush=True)
    server.serve_forever()
`

func TestBoundProxy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("test requires the isolated non-root acceptance account")
	}
	work, e := os.MkdirTemp("", "ops-origin-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(work) })
	sock := filepath.Join(work, "a.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	p := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-u", "-c", pythonApp, sock)
	out, e := p.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = p.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { p.Process.Kill(); p.Wait() }()
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatal("private app unavailable")
	}
	file := filepath.Join(work, "allow.json")
	app := platform.Origin{Alias: "orders", Site: "alpha", Runtime: "python", Peer: platform.LocalPeer{Path: sock, UID: os.Geteuid(), PID: p.Process.Pid}}
	load := func(item platform.Origin) platform.Registry {
		raw, _ := json.Marshal([]platform.Origin{item})
		if os.WriteFile(file, raw, 0600) != nil {
			t.Fatal("allow list")
		}
		reg, e := platform.LoadRegistry(file)
		if e != nil {
			t.Fatal(e)
		}
		return reg
	}
	reg := load(app)
	a := newLocal(t)
	a.login()
	a.change(state.Change{ID: "alpha", Action: "create", Enabled: true, Names: []string{"alpha.invalid"}})
	base := a.change(state.Change{ID: "alpha", Action: "write", Path: "index.html", Payload: []byte("alpha stable")})
	a.change(state.Change{ID: "bravo", Action: "create", Enabled: true, Names: []string{"bravo.invalid"}})
	a.change(state.Change{ID: "bravo", Action: "write", Path: "index.html", Payload: []byte("sibling")})
	h := a.service.Config.Handler.(*Handler)
	h.EnableRegistry(reg)
	route := func(id string) state.RouteView {
		t.Helper()
		code, b, _ := a.send("/api/routes/"+id, nil, "")
		var v state.RouteView
		if code != 200 || json.Unmarshal(b, &v) != nil {
			t.Fatalf("GET route %s: %d %s", id, code, b)
		}
		return v
	}
	post := func(confirmed, id, head string, choice state.Destination, want int) {
		t.Helper()
		code, b, _ := a.send("/api/routes/"+id, map[string]any{"Action": "switch", "Confirm": confirmed, "To": choice}, head)
		if code != want {
			t.Fatalf("switch %s got %d want %d %s", id, code, want, b)
		}
	}
	start := route("alpha")
	if len(start.Options) != 1 || len(route("bravo").Options) > 0 || !start.Active.Static() {
		t.Fatal("site scope")
	}
	target := start.Options[0]
	post("bravo", "bravo", start.Head, target, 403)
	post("wrong", "alpha", start.Head, target, 422)
	post("alpha", "alpha", base.Head, target, 409)
	wrong := app
	wrong.Peer.PID++
	h.EnableRegistry(load(wrong))
	post("alpha", "alpha", start.Head, target, 503)
	if a.live("alpha", "/", 200) != "alpha stable" || a.view().Head != start.Head {
		t.Fatal("origin failure wrote routing")
	}
	h.EnableRegistry(reg)
	post("alpha", "alpha", start.Head, target, 200)
	if current := route("alpha"); current.Active != target || !current.Ready || !current.Previous.Static() {
		t.Fatal("target readback")
	}
	active := a.view()
	if active.Serving["alpha"] != target || active.Sites[0].Version != base.Sites[0].Version {
		t.Fatal("changed files")
	}
	if _, e := a.db.Change(active.Head, state.Change{ID: "alpha", Action: "write", Path: "index.html", Replace: true, Payload: []byte("bypass")}); e == nil {
		t.Fatal("external route confused with editable local release")
	}
	req, _ := http.NewRequest("GET", a.preview.URL+"/live?q=actual", nil)
	_, port, _ := net.SplitHostPort(a.preview.Listener.Addr().String())
	req.Host = "alpha.localhost:" + port
	req.Header.Set("Cookie", "opaque=not-forwarded")
	req.Header.Set("Authorization", "not-forwarded")
	resp, e := a.preview.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	data, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || resp.StatusCode != 200 || !strings.HasPrefix(string(data), "[\"/live?q=actual\",") || resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("X-Untrusted") != "" {
		t.Fatal("headers or response", resp.StatusCode)
	}
	next := a.live("alpha", "/live?q=actual", 200)
	if next == string(data) || !strings.HasPrefix(next, "[\"/live?q=actual\",") {
		t.Fatal("not a dynamic response")
	}
	a.live("alpha", "/go", 503)
	if a.live("bravo", "/", 200) != "sibling" {
		t.Fatal("neighbor content changed")
	}
	a.stop()
	a.start()
	a.login()
	h = a.service.Config.Handler.(*Handler)
	a.live("alpha", "/", 503)
	if route("alpha").Ready {
		t.Fatal("target unexpectedly ready")
	}
	h.EnableRegistry(reg)
	again := route("alpha")
	if !again.Ready || again.Active != target {
		t.Fatal("restart")
	}
	a.change(state.Change{ID: "alpha", Action: "configure", Names: []string{"alpha.invalid"}, Enabled: false})
	a.live("alpha", "/", 404)
	a.change(state.Change{ID: "alpha", Action: "configure", Names: []string{"alpha.invalid"}, Enabled: true})
	if !h.checkWebsite(ctx, "alpha", "/") {
		t.Fatal("dynamic health")
	}
	post("alpha", "alpha", route("alpha").Head, again.Previous, 200)
	if a.live("alpha", "/", 200) != "alpha stable" || a.live("bravo", "/", 200) != "sibling" || route("alpha").Previous != target {
		t.Fatal("restore")
	}
	t.Log("PASS actual private Python Unix origin; owner switch, exact UID/PID, host and cookie isolation, CSP, SHA-bound alias, no redirects, pause/restart, restore and sibling")
}
