//go:build linux

package main

// A presentation-only entry in front of the existing owner service. Existing
// mutations, login, rescue, website delivery, terminal, TLS and all agent
// requests remain owned by their previous handlers.
import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
 "sync/atomic"
	"syscall"
	"time"

	cloudfw "openaige.dev/cloud-firewall"
	metrics "openaige.dev/ops/measure"
 sshlease "openaige.dev/ops/sshlease"
)

const portalRelease = "openaige-console-v65-owner-pilot\n"
const portalRoot = "/etc/openaige-native-v65-owner-pilot"

type nativePortal struct {
	account            *console
	previous           http.Handler
	host, base, volume string
	owner              uint32
	lock               sync.Mutex
	stream             *metrics.Sampler
	timer              *time.Timer
	cloudHandler       http.Handler
 hostOps *hostBridge
 fileOps *hostBridge
 sshBoot atomic.Pointer[liveSSHBoot]
 sshHistoryLock sync.Mutex
 sshRetired []*liveSSHBoot
 sshGate *sshlease.Gate
 sshScope string
 sshStreamLive atomic.Bool
 sshStreamRequired bool
 sshPermit func()bool
	cloudBinding       string
}

func nativePanel(a *console) http.Handler {
	if os.Getuid() == 0 || os.Geteuid() != os.Getuid() {
		return a
	}
	p := &nativePortal{account: a, previous: a, host: domain, base: portalRoot, volume: "/", cloudBinding: newToken(),hostOps:localHostBroker(),fileOps:localHostFiles()}
	if connected := cloudLocalIPC(p.cloudOwner); connected != nil {
		p.cloudHandler = connected
	} else if service := cloudReadOnly(); service != nil {
		p.cloudHandler = cloudfw.Handler(service, p.cloudOwner)
	}
    p.startApprovedSSH()
	return p
}

func (p *nativePortal) enabled() bool {
	dir, err := os.Lstat(p.base)
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 ||
		dir.Sys().(*syscall.Stat_t).Uid != p.owner {
		return false
	}
	real, e := filepath.EvalSymlinks(p.base)
	if e != nil || real != p.base {
		return false
	}
	marker := filepath.Join(p.base, "active")
	f, e := os.OpenFile(marker, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return false
	}
	defer f.Close()
	meta, e := f.Stat()
	if e != nil || !meta.Mode().IsRegular() || meta.Mode().Perm() != 0644 || meta.Size() != int64(len(portalRelease)) {
		return false
	}
	st := meta.Sys().(*syscall.Stat_t)
	if st.Uid != p.owner || st.Nlink != 1 {
		return false
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(len(portalRelease)+1)))
	return e == nil && string(b) == portalRelease
}

func (p *nativePortal) retire() {
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	if p.stream != nil {
		p.stream.Close()
		p.stream = nil
	}
}

func (p *nativePortal) samples(cursor int64) metrics.History {
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.stream == nil {
		p.stream = metrics.New(p.volume)
	}
	// One sampler is shared across browser sessions. A stopped timer can already
	// be queued, so a stale callback may only close its own idle generation.
	if p.timer != nil {
		p.timer.Stop()
	}
	var token *time.Timer
	token = time.AfterFunc(90*time.Second, func() {
		p.lock.Lock()
		defer p.lock.Unlock()
		if p.timer == token {
			p.stream.Close()
			p.stream = nil
			p.timer = nil
		}
	})
	p.timer = token
	return p.stream.Since(cursor)
}

func nativeHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
}

func (p *nativePortal) resources(w http.ResponseWriter, r *http.Request) {
	h := r.Header
	if r.Method != "POST" || len(h.Values("Origin")) != 1 || h.Get("Origin") != "https://"+p.host ||
		len(h.Values("Content-Type")) != 1 || h.Get("Content-Type") != "application/json" ||
		len(h.Values("Sec-Fetch-Site")) > 1 || (h.Get("Sec-Fetch-Site") != "" && h.Get("Sec-Fetch-Site") != "same-origin") ||
		len(h.Values("X-Ops-CSRF")) != 1 || len(h.Get("X-Ops-CSRF")) != 64 {
		fail(w, 403, "来源或防伪标识无效")
		return
	}
	cookies := r.CookiesNamed(cookie)
	if len(cookies) != 1 || len(cookies[0].Value) != 64 || !p.account.validTerminalOwner(cookies[0].Value, h.Get("X-Ops-CSRF")) {
		fail(w, 401, "请重新登录")
		return
	}
	var req struct{ Cursor *int64 }
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 80))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || req.Cursor == nil || *req.Cursor < 0 {
		fail(w, 400, "采样游标无效")
		return
	}
	if !p.enabled() || !p.account.validTerminalOwner(cookies[0].Value, h.Get("X-Ops-CSRF")) {
		fail(w, 401, "请重新登录")
		return
	}
	history := p.samples(*req.Cursor)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(history)
}

func (p *nativePortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
 rootEnrollment:=path==rootEnrollmentPath
	data := path == "/api/native-resource"
	cloud := cloudIsPath(path)
 hostOwner:=path==hostOwnerPath
 slot:=hostSlot(path)
 fileOwner:=path==fileOwnerPath
 fslot:=fileSlot(path)
 accessOwner:=path==accessOwnerRoute;accessAgent:=accessSlot(path)
 sshOwner:=path==sshOwnerPath
 sshslot:=sshAgentSlot(path)
 if terminalSlot:=sshStreamSlot(path);terminalSlot!=""{
  p.serveSSHStream(w,r,terminalSlot)
  return
 }
	asset := (path == "/" || path == "/native-control.js" || path == "/native-control.css" || path == "/native-xterm.js") && (r.Method == "GET" || r.Method == "HEAD")
	if !direct(r) || (!asset && !data && !cloud && !hostOwner && slot=="" && !fileOwner && fslot=="" && !sshOwner && sshslot=="" && !accessOwner && accessAgent=="" && !rootEnrollment) {
		p.previous.ServeHTTP(w, r)
		return
	}
	if !p.enabled() {
        p.dropSSHBoot(nil)
        if p.sshGate!=nil {p.sshGate.Retire()}
		p.retire()
		if path == "/" {
			p.previous.ServeHTTP(w, r)
			return
		}
		nativeHeaders(w)
		http.NotFound(w, r)
		return
	}
	nativeHeaders(w)
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS12 || r.TLS.ServerName != p.host || r.Host != p.host || r.URL.RawQuery != "" ||
		r.URL.IsAbs() || r.URL.Host != "" || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.Opaque != "" ||
		strings.Contains(r.RequestURI, "#") || len(r.Header.Values("Upgrade")) != 0 {
		fail(w, 403, "入口不匹配")
		return
	}
	if rootEnrollment{p.ownerRootEnrollment(w,r);return}
 if accessOwner{p.ownerAccess(w,r);return}; if accessAgent!=""{p.machineAccess(w,r,accessAgent);return}
 if sshOwner{p.ownerSSH(w,r);return}
 if sshslot!=""{p.agentSSH(w,r,sshslot);return}
 if fileOwner{p.ownerFiles(w,r);return}
 if fslot!=""{p.agentFiles(w,r,fslot);return}
 if hostOwner{p.ownerHost(w,r);return}
 if slot!=""{p.agentHost(w,r,slot);return}
 if cloud {
		p.cloudAPI(w, r)
		return
	}
	if data {
		p.resources(w, r)
		return
	}
	var src []byte
	typ := "text/html"
	switch path {
	case "/":
		// Only the two runtime xterm styles receive this one-use style nonce.
		nonce := newToken()
		w.Header().Set("Content-Security-Policy", strings.Replace(w.Header().Get("Content-Security-Policy"), "style-src 'self'", "style-src 'self' 'nonce-"+nonce+"'", 1))
		src = bytes.Replace(nativeIndex, []byte("STYLE_NONCE"), []byte(nonce), 1)
	case "/native-xterm.js":
		src = nativeTerminal
		typ = "text/javascript"
	case "/native-control.js":
		src = nativeJS
		typ = "text/javascript"
	case "/native-control.css":
		src = nativeCSS
		typ = "text/css"
	}
	w.Header().Set("Content-Type", typ+"; charset=utf-8")
	http.ServeContent(w, r, path, time.Time{}, bytes.NewReader(src))
}
