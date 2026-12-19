package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Set at release build time, never regenerated on service startup.
var panelVersion = "1.1.7"

var domain = "ops.example.test"

const cookie = "__Host-oa-ops"
const sock = "/run/oa-console/pair.sock"
const web = "/var/lib/oa-ops/web"
const tlsDir = "/var/lib/oa-tls"
const maxBody = 16 << 20

//go:embed ui/*
var assets embed.FS
var hostname = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
var revision = regexp.MustCompile("^[a-f0-9]{24}$")
var handle = regexp.MustCompile("^[a-z][a-z0-9-]{0,31}$")
var challenge = regexp.MustCompile("^/\\.well-known/acme-challenge/[A-Za-z0-9_-]{16,180}$")

func main() {
	if len(os.Args) == 2 && os.Args[1] == "init-owner" {
		if err := initNativeOwner(os.Stdin); err != nil {
			log.Fatal(err)
		}
		return
	}
	log.SetFlags(log.Ldate | log.Ltime | log.LUTC)
	if len(os.Args) != 2 || (os.Args[1] != "panel" && os.Args[1] != "sites-local" && os.Args[1] != "sites-tls-edge") {
		log.Fatal("panel only")
	}
	host := os.Getenv("OPS_PANEL_HOST")
	if !hostname.MatchString(host) || len(host) > 244 {
		log.Fatal("set a valid OPS_PANEL_HOST in this installation")
	}
	domain = host
	if os.Args[1] == "sites-local" || os.Args[1] == "sites-tls-edge" {
		if os.Getuid() == 0 || os.Getuid() != os.Geteuid() {
			log.Fatal("run the site gateway as the dedicated non-root service user")
		}
		if os.Args[1] == "sites-tls-edge" {
			run("127.0.0.1:9343", &gateway{}, true, false)
			return
		}
		// Per-install owner-side HTTP witness. No public listener; no
		// trusted proxy or interface pretense. Domain selection stays in gateway.
		run("127.0.0.1:9080", &gateway{}, false, false)
		return
	}
	if _, e := loadAccount(loginPath); e != nil {
		log.Fatal("SSH account initialization required: ", e)
	}
	a := &console{link: &machineLink{path: "/var/lib/oa-ops/data/agent-link.json"}, path: loginPath, sessions: map[string]session{}, slots: make(chan struct{}, 2), alertSlots: make(chan struct{}, 1)}
	a.staticOwner = staticControls(filepath.Dir(a.link.path))
	a.agents = &agentRegistry{dir: filepath.Dir(a.link.path), host: domain, dot: a.link}
	if tty, e := loadBrowserSSH(); e != nil {
		log.Print("browser SSH disabled: invalid setup")
	} else {
		a.browserTerminal = tty
	}
	a.activateFrom = bootstrapIP()
	go a.pairing()
	go monitorHost()
	run("127.0.0.1:9443", nativePanel(a), true, true)
}

// Panel-only observer. It owns no listeners and is independent of the site gateway and timers.
func monitorHost() {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		err := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "/opt/oa-ops/current/ops.py", "observe").Run()
		cancel()
		if err != nil {
			log.Print("host sample unavailable")
		}
		<-tick.C
	}
}

func readPair(name string) (*tls.Certificate, error) {
	b, e := os.ReadFile(name)
	if e != nil {
		return nil, e
	}
	p, e := tls.X509KeyPair(b, b)
	if e != nil {
		return nil, e
	}
	if p.Leaf == nil {
		p.Leaf, e = x509.ParseCertificate(p.Certificate[0])
	}
	return &p, e
}
func getCert(host string, panel bool) (*tls.Certificate, error) {
	if !hostname.MatchString(host) || len(host) > 253 || (host == domain) != panel {
		return nil, errors.New("unmanaged name")
	}
	dir := "sites"
	if panel {
		dir = "panel"
	}
	p, e := readPair(tlsDir + "/" + dir + "/" + host + ".pem")
	if e != nil {
		return nil, e
	}
	now := time.Now()
	if now.Before(p.Leaf.NotBefore) || !now.Before(p.Leaf.NotAfter) || p.Leaf.VerifyHostname(host) != nil {
		return nil, errors.New("invalid certificate")
	}
	return p, nil
}
func run(addr string, h http.Handler, secure, panel bool) {
	s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 50 * time.Second, MaxHeaderBytes: 32768}
	if !secure {
		log.Fatal(s.ListenAndServe())
		return
	}
	s.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(ch *tls.ClientHelloInfo) (*tls.Certificate, error) {
		host := strings.ToLower(ch.ServerName)
		if g, ok := h.(*gateway); ok {
			if _, live := g.lookup(host); !live {
				return nil, errors.New("site is not active")
			}
		}
		return getCert(host, panel)
	}}
	if panel {
		listenPublic(s)
	}
	log.Fatal(s.ListenAndServeTLS("", ""))
}
func newToken() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func same(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

type session struct {
	first            bool
	csrf             string
	until, last      time.Time
	passwordFailures int
}
type console struct {
	firewallPeerPath string
	staticOwner      *staticOwnerSettings
	fleet            fleetBook
	browserTerminal  *browserSSH
	downloads        map[string]fileTicket
	agents           *agentRegistry
	link             *machineLink
	guards           map[string]tries
	loginWork        sync.Mutex
	passwordWork     sync.Mutex
	hashWindow       time.Time
	hashCount        int
	activateFrom     string
	path             string
	mu               sync.Mutex
	sessions         map[string]session
	code             string
	deadline, block  time.Time
	failures         int
	slots            chan struct{}
	alertSlots       chan struct{} // Reserved for alerthead, which does not take the worker business lock.
}

func (a *console) pairing() {
	l, e := listenPairingSocket(sock)
	if e != nil {
		log.Fatal(e)
	}
	for {
		c, e := l.Accept()
		if e != nil {
			log.Fatal(e)
		}
		cert, e := getCert(domain, true)
		if e != nil {
			c.Close()
			log.Print("TLS not ready")
			continue
		}
		h := sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo)
		n, e := rand.Int(rand.Reader, big.NewInt(1000000000000))
		if e != nil {
			log.Fatal(e)
		}
		code := fmt.Sprintf("%012d", n)
		a.mu.Lock()
		a.code = code
		a.deadline = time.Now().Add(2 * time.Minute)
		a.block = time.Time{}
		a.failures = 0
		a.mu.Unlock()
		c.SetWriteDeadline(time.Now().Add(time.Second))
		fmt.Fprintf(c, "%s %s\n", base64.StdEncoding.EncodeToString(h[:]), code)
		c.Close()
		log.Print("SSH pairing requested")
	}
}

var workerFailureNotice struct {
	sync.Mutex
	next  time.Time
	count uint64
}

func logWorkerFailure(reason string, exitCode int) {
	now := time.Now()
	workerFailureNotice.Lock()
	workerFailureNotice.count++
	if now.Before(workerFailureNotice.next) {
		workerFailureNotice.Unlock()
		return
	}
	count := workerFailureNotice.count
	workerFailureNotice.count = 0
	workerFailureNotice.next = now.Add(time.Minute)
	workerFailureNotice.Unlock()
	log.Printf("panel_worker_failure reason=%s exit_code=%d failures_since_last_notice=%d", reason, exitCode, count)
}

func reply(w http.ResponseWriter, status int, x any) {
	body, err := json.Marshal(x)
	if err != nil {
		responseEncodeFailure.report("panel_json_encode")
		status = http.StatusInternalServerError
		body = []byte(`{"error":"操作未完成"}`)
	}
	body = append(body, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if n, err := w.Write(body); err != nil || n != len(body) {
		responseWriteFailure.report("panel_json_write")
	}
}
func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

// sessionForRequest reports an active session with the console mutex held.
func (a *console) sessionForRequest(w http.ResponseWriter, r *http.Request, now time.Time) (*http.Cookie, session, bool) {
	c, e := r.Cookie(cookie)
	if e != nil {
		fail(w, 401, "请登录")
		return nil, session{}, false
	}
	s, ok := a.sessions[c.Value]
	if !ok || now.After(s.until) || now.Sub(s.last) > 30*time.Minute {
		fail(w, 401, "会话已结束")
		return nil, session{}, false
	}
	return c, s, true
}

func checkRequestCSRF(w http.ResponseWriter, r *http.Request, s session) bool {
	if !same(s.csrf, r.Header.Get("X-Ops-CSRF")) {
		fail(w, 403, "请刷新页面")
		return false
	}
	return true
}

// Check the session before taking a scarce upload slot or buffering a large
// body. Do not refresh the session here: auth rechecks it after reading.
func (a *console) authorizeUpload(w http.ResponseWriter, r *http.Request) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, s, ok := a.sessionForRequest(w, r, time.Now())
	if !ok || !checkRequestCSRF(w, r, s) {
		return false
	}
	if s.first {
		fail(w, 403, "首次登录必须先修改密码")
		return false
	}
	return true
}

func (a *console) auth(w http.ResponseWriter, r *http.Request, op string, body []byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, s := range a.sessions {
		if now.After(s.until) || now.Sub(s.last) > 30*time.Minute {
			delete(a.sessions, k)
		}
	}
	if op == "login" {
		if !a.loginWork.TryLock() {
			fail(w, 429, "登录校验繁忙，稍后重试")
			return false
		}
		defer a.loginWork.Unlock()
		var in loginInput
		u, e := loadAccount(a.path)
		if e != nil {
			fail(w, 503, "登录状态异常，请通过 SSH 检查")
			return false
		}
		if len(body) > 4096 || json.Unmarshal(body, &in) != nil {
			fail(w, 400, "登录格式错误")
			return false
		}
		if !a.tryLogin(w, r, in, u, now) {
			return false
		}
		a.failures = 0
		if len(a.sessions) >= 6 {
			oldest := ""
			for k, v := range a.sessions {
				if oldest == "" || v.last.Before(a.sessions[oldest].last) {
					oldest = k
				}
			}
			delete(a.sessions, oldest)
		}
		k := newToken()
		life := 8 * time.Hour
		if u.First {
			life = 10 * time.Minute
		}
		a.sessions[k] = session{first: u.First, csrf: newToken(), until: now.Add(life), last: now}
		http.SetCookie(w, &http.Cookie{Name: cookie, Value: k, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		log.Print("session opened")
		reply(w, 200, true)
		return false
	}
	c, s, ok := a.sessionForRequest(w, r, now)
	if !ok {
		return false
	}
	if op == "session" {
		reply(w, 200, map[string]any{"version": panelVersion, "browserSSH": a.browserTerminal != nil && direct(r) && !s.first, "first": s.first, "csrf": s.csrf, "count": len(a.sessions), "until": s.until.Unix(), "failures": a.failures})
		return false
	}
	if !checkRequestCSRF(w, r, s) {
		return false
	}
	s.last = now
	a.sessions[c.Value] = s
	if op == "logout" {
		delete(a.sessions, c.Value)
		http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		log.Print("logout")
		reply(w, 200, true)
		return false
	}
	if op == "password" {
		if !a.passwordWork.TryLock() {
			fail(w, 429, "密码校验繁忙，稍后重试")
			return false
		}
		defer a.passwordWork.Unlock()
		if msg := a.changePassword(c.Value, s, body); msg != "" {
			if _, active := a.sessions[c.Value]; !active {
				http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
				fail(w, 401, msg)
				return false
			}
			fail(w, 400, msg)
			return false
		}
		http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		log.Print("password replaced; sessions closed")
		reply(w, 200, true)
		return false
	}
	if s.first {
		fail(w, 403, "首次登录必须先修改密码")
		return false
	}
	if op == "revoke" {
		clear(a.sessions)
		a.sessions[c.Value] = s
		a.code = ""
		log.Print("revoked other sessions and codes")
		reply(w, 200, true)
		return false
	}
	return true
}
func (a *console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.servePanel(w, r, web, "/opt/oa-ops/current/ops.py")
}
func (a *console) servePanel(w http.ResponseWriter, r *http.Request, webRoot, worker string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if r.TLS == nil || r.TLS.ServerName != domain || (r.Host != domain && r.Host != domain+":9443") || r.URL.RawQuery != "" || r.URL.IsAbs() {
		fail(w, 403, "入口不匹配")
		return
	}
	if r.URL.Path == runtimeInstallStatusPath || r.URL.Path == runtimeInstallActionPath {
		a.serveRuntimeInstall(w, r)
		return
	}
	if r.URL.Path == "/terminal/socket" {
		a.serveBrowserSSH(w, r)
		return
	}
	if (r.Method == "GET" || r.Method == "HEAD") && (r.URL.Path == "/" || r.URL.Path == "/ops.js" || r.URL.Path == "/ops.css" || r.URL.Path == "/xterm.js" || r.URL.Path == "/xterm.css" || r.URL.Path == "/xterm-fit.js" || r.URL.Path == "/ops-wordmark.svg") {
		name := r.URL.Path
		if name == "/" {
			name = "/index.html"
		}
		data, e := assets.ReadFile("ui" + name)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		if name == "/index.html" && !direct(r) {
			data = bytes.Replace(data, []byte("<body>"), []byte("<body data-rescue=\"true\">"), 1)
		}
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
		return
	}
	if (r.Method == "GET" || r.Method == "HEAD") && strings.HasPrefix(r.URL.Path, filePrefix) {
		a.downloadFile(w, r, webRoot)
		return
	}
	if strings.HasPrefix(r.URL.Path, mcpReleaseBase) {
		servePackage(w, r)
		return
	}
	if a.agents != nil && strings.HasPrefix(r.URL.Path, agentPrefix) {
		a.agents.serve(w, r)
		return
	}
	if r.URL.Path == machinePath && a.link != nil {
		// No handler before an owner action. The machine handler also checks the active scope.
		if _, err := os.Lstat(a.link.path); err != nil && !a.link.inviting() {
			http.NotFound(w, r)
			return
		}
		a.link.serve(w, r)
		return
	}
	op, found := strings.CutPrefix(r.URL.Path, "/api/")
	if !found || r.Method != "POST" || !handle.MatchString(op) {
		http.NotFound(w, r)
		return
	}
	contentType := "application/json"
	if op == "blockput" {
		contentType = "application/octet-stream"
	}
	if r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != contentType || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		fail(w, 403, "来源无效")
		return
	}
	if op != "login" && op != "session" && r.Header.Get("X-Ops-CSRF") == "" {
		fail(w, 403, "缺少防伪标识")
		return
	}
	size := int64(65536)
	part := op == "blockput" || op == "blockcheck"
	large := op == "deploy" || op == "site" || op == "put" || op == "importdb"
	if (part || large) && !a.authorizeUpload(w, r) {
		return
	}
	if part {
		select {
		case uploadLanes <- struct{}{}:
			defer func() { <-uploadLanes }()
		default:
			fail(w, 429, "上传繁忙，请继续上传")
			return
		}
		if op == "blockput" {
			size = 2 << 20
		}
	}
	if op == "termrun" {
		size = 1024
	}
	if large {
		size = maxBody
		if !a.claim(w) {
			return
		}
		defer func() { <-a.slots }()
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, size))
	if e != nil {
		fail(w, 413, "请求过大或网络中断")
		return
	}
	if op == "blockput" && (len(data) == 0 || !same(sumHex(data), r.Header.Get("X-Ops-Hash"))) {
		fail(w, 400, "分块摘要不匹配，请重试")
		return
	}
	if !a.auth(w, r, op, data) {
		return
	}
	switch op {
	case "fleet-list", "fleet-add", "fleet-remove", "fleet-bind", "fleet-unbind":
		a.fleetAPI(w, r, op, data)
		return
	}
	if op == "owner-firewall" {
		path := a.firewallPeerPath
		if path == "" {
			path = ownerFirewallSocket
		}
		ownerFirewall(w, r, data, path)
		return
	}
	if op == "static-controls" {
		if a.staticOwner == nil || !direct(r) {
			http.NotFound(w, r)
			return
		}
		a.staticOwner.serveOwner(w, data)
		return
	}
	// Never forward local acceptance operations to a production worker.
	switch op {
	case "hostopen", "hostclose", "hostkey", "hoststate", "tty", "ttyconnect", "ttyrequest", "ttycancel":
		fail(w, 403, "主机终端未启用")
		return
	}
	if op == "agentdownload" && a.agents != nil {
		if !a.claim(w) {
			return
		}
		defer func() { <-a.slots }()
		serveInstaller(w, data)
		return
	}
	if a.agents != nil && strings.HasPrefix(op, "agent") {
		a.agents.owner(w, op, data)
		return
	}
	if a.link != nil && (op == "linkstatus" || op == "linkgrant" || op == "linkrevoke" || op == "linkname" || op == "linkinvite" || op == "linkcancel" || op == "linkapprove") {
		a.link.owner(w, op, data)
		return
	}
	if !large && !part {
		lane := a.workerLane(op)
		if !claimWorker(w, lane) {
			return
		}
		defer func() { <-lane }()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", worker, "api", op)
	cmd.Stdin = bytes.NewReader(data)
	out, e := runWorkerStdout(cmd, apiWorkerStdoutLimit(op))
	if e != nil || !json.Valid(out) {
		reason := "invalid_output"
		if e != nil {
			reason = "process_error"
			if ctx.Err() != nil {
				reason = "context_done"
			} else if errors.Is(e, errWorkerStdoutLimit) {
				reason = "output_limit"
			}
		}
		exitCode := -1
		if cmd.ProcessState != nil {
			exitCode = cmd.ProcessState.ExitCode()
		}
		logWorkerFailure(reason, exitCode)
		fail(w, 500, "操作未完成，请刷新确认状态并查阅服务日志")
		return
	}
	status := 200
	if workerResponseHasError(out) {
		status = 400
	} else if op == "fileticket" || op == "dbticket" || op == "sealbackup" {
		a.prepareDownload(w, r, out)
		return
	}
	writeWorkerResponse(w, status, out)
}
func (a *console) workerLane(op string) chan struct{} {
	if op == "alerthead" {
		return a.alertSlots
	}
	return a.slots
}

func (a *console) claim(w http.ResponseWriter) bool { return claimWorker(w, a.slots) }

func claimWorker(w http.ResponseWriter, lane chan struct{}) bool {
	select {
	case lane <- struct{}{}:
		return true
	default:
		fail(w, 503, "正在执行其他操作，请稍后重试")
		return false
	}
}

type route struct {
	Domains                    []string
	Enabled                    bool
	Release, Upstream, Runtime string
}
type table struct{ Sites map[string]route }
type gateway struct {
	mu        sync.Mutex
	last      os.FileInfo
	routes    map[string]route
	upstreams upstreamConfigCache
}

func (g *gateway) lookup(host string) (route, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	const cfg = web + "/live.json"
	if fi, e := os.Stat(cfg); e == nil && (g.last == nil || !os.SameFile(g.last, fi) || g.last.ModTime() != fi.ModTime()) {
		var t table
		if b, e := os.ReadFile(cfg); e == nil && json.Unmarshal(b, &t) == nil && t.Sites != nil {
			next := map[string]route{}
			for _, v := range t.Sites {
				if v.Enabled && revision.MatchString(v.Release) {
					for _, d := range v.Domains {
						if d != domain && hostname.MatchString(d) {
							next[d] = v
						}
					}
				}
			}
			g.routes = next
			g.last = fi
		}
	}
	v, ok := g.routes[host]
	return v, ok
}
func openStatic(w http.ResponseWriter, r *http.Request, dir, name string) {
	if name == "" || strings.Contains(name, "\\") || backendFile(name) {
		http.NotFound(w, r)
		return
	}
	for _, p := range strings.Split(name, "/") {
		if strings.HasPrefix(p, ".") {
			http.NotFound(w, r)
			return
		}
	}
	f, err := os.OpenInRoot(dir, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, path.Base(name), st.ModTime(), f)
}
func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !hostname.MatchString(host) || len(host) > 253 || r.URL.IsAbs() || (r.TLS != nil && strings.ToLower(r.TLS.ServerName) != host) {
		http.NotFound(w, r)
		return
	}
	if r.Method == "CONNECT" || r.Method == "TRACE" {
		http.Error(w, "Method not allowed", 405)
		return
	}
	if host == domain {
		// Only the independent proof service handles the management host.
		http.NotFound(w, r)
		return
	}
	v, ok := g.lookup(host)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if challenge.MatchString(r.URL.Path) {
		openStatic(w, r, tlsDir+"/http/"+host+"/.well-known/acme-challenge", path.Base(r.URL.Path))
		return
	}
	logw := &measured{ResponseWriter: w}
	defer logw.record(r, host, time.Now())
	w = logw
	if v.Upstream == "" && v.Runtime != "" && v.Runtime != "static" {
		serveApp(w, r, v, host)
		return
	}
	if v.Upstream != "" {
		port := g.upstreams.port("/etc/oa-ops/upstreams.json", v.Upstream)
		if port < 10000 || port > 59999 {
			http.Error(w, "Upstream unavailable", 503)
			return
		}
		target := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(port)}
		forward(w, r, host, target, transport)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		http.Error(w, "Method not allowed", 405)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" || strings.HasSuffix(name, "/") {
		name += "index.html"
	}
	w.Header().Set("Cache-Control", "no-cache")
	openStatic(w, r, filepath.Join(web, "releases", v.Release), name)
}

var transport = &http.Transport{DialContext: (&net.Dialer{Timeout: 4 * time.Second}).DialContext, MaxIdleConns: 24, IdleConnTimeout: 35 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
