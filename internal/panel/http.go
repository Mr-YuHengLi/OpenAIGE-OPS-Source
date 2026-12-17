// Package panel exposes an owner-only administration origin. Published content is never served here.
package panel

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"openaige.dev/ops/internal/owner"
	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/internal/release"
	"openaige.dev/ops/internal/state"
)

//go:embed ui
var embedded embed.FS

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
const cookie = "__Host-openaige-owner"

type Handler struct {
	routes            platform.Registry
	scheduler         *state.Scheduler
	certs             *state.Certificates
	issuer            *platform.LocalPeer
	firewall          *platform.LocalPeer
	terminal          terminals
	machine           *MCP
	Host, PreviewPort string
	trial             *shortAccess
	auth              *owner.Service
	store             *state.Store
	web               fs.FS
	mux               *http.ServeMux
}

func New(store *state.Store, host, previewPort string) (*Handler, error) {
	raw, e := store.Owner()
	if e != nil {
		return nil, e
	}
	auth, e := owner.Open(raw)
	if e != nil {
		return nil, e
	}
	web, e := fs.Sub(embedded, "ui")
	if e != nil {
		return nil, e
	}
	h := &Handler{Host: host, PreviewPort: previewPort, auth: auth, store: store, web: web, mux: http.NewServeMux()}
	h.scheduler = &state.Scheduler{Store: store, Probe: h.checkWebsite}
	h.mux.HandleFunc("GET /api/routes/{id}", h.route)
	h.mux.HandleFunc("POST /api/routes/{id}", h.route)
	h.mux.HandleFunc("GET /api/schedule/{id}", h.schedule)
	h.mux.HandleFunc("POST /api/schedule/{id}", h.schedule)
	h.certs = &state.Certificates{Store: store}
	h.mux.HandleFunc("GET /api/ssl", h.certificateStatus)
	h.mux.HandleFunc("POST /api/ssl", h.certificateEdit)
	sampler := platform.New(store.Volume())
	h.machine = &MCP{pending: map[string]challenge{}, receipts: map[string]Receipt{}, store: store, sampler: sampler}
	h.mux.HandleFunc("GET /api/firewall", h.hostFirewall)
	h.mux.HandleFunc("POST /api/firewall", h.hostFirewall)
	h.mux.HandleFunc("GET /api/terminal", h.terminalStatus)
	h.mux.HandleFunc("POST /api/terminal", h.terminalTicket)
	h.mux.HandleFunc("GET /api/clients", h.clients)
	h.mux.HandleFunc("POST /api/clients", h.modifyClient)
	h.mux.HandleFunc("GET /api/backups/{id}", h.backups)
	h.mux.HandleFunc("POST /api/backups/{id}", h.backups)
	h.mux.HandleFunc("GET /api/backups/{id}/{ref}", h.download)
	h.mux.HandleFunc("GET /api/database/{id}", h.database)
	h.mux.HandleFunc("POST /api/database/{id}", h.database)
	h.mux.HandleFunc("GET /api/resources", func(w http.ResponseWriter, r *http.Request) {
		cursor, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		reply(w, 200, sampler.Since(cursor))
	})
	h.mux.HandleFunc("GET /api/session", h.session)
	h.mux.HandleFunc("POST /api/end", h.logout)
	h.mux.HandleFunc("GET /api/sites", h.sites)
	h.mux.HandleFunc("POST /api/sites", h.mutate)
	h.mux.HandleFunc("GET /api/history/{id}", h.history)
	h.mux.HandleFunc("GET /api/file/{id}", h.file)
	h.mux.HandleFunc("GET /api/audit", h.audit)
	return h, nil
}
func Server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 90 * time.Second, IdleTimeout: 35 * time.Second, WriteTimeout: 90 * time.Second, MaxHeaderBytes: 16384}
}
func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=()")
}
func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, status int, label string) {
	reply(w, status, map[string]string{"error": label})
}
func result(w http.ResponseWriter, v any, e error) {
	if e == nil {
		reply(w, 200, v)
		return
	}
	switch {
	case errors.Is(e, state.ErrMissing):
		problem(w, 404, "未找到该对象")
	case errors.Is(e, state.ErrBad):
		problem(w, 422, e.Error())
	case errors.Is(e, state.ErrConflict):
		problem(w, 409, e.Error())
	case errors.Is(e, state.ErrDenied):
		problem(w, 403, "权限不足")
	default:
		problem(w, 503, "无法核验服务器回执，请刷新后检查操作日志")
	}
}
func decode(w http.ResponseWriter, r *http.Request, dst any, size int64) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, size))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		problem(w, 400, "请求格式不正确或超过上限")
		return false
	}
	return true
}
func Loopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	return err == nil && net.ParseIP(host).IsLoopback() && !r.URL.IsAbs() && r.Header.Get("Forwarded") == "" && r.Header.Get("X-Forwarded-For") == "" && r.Header.Get("X-Forwarded-Host") == ""
}
func (s *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	if !Loopback(r) || r.Host != s.Host {
		problem(w, 403, "入口不匹配")
		return
	}
	s.servePanel(w, r, "http://"+s.Host)
}

func (s *Handler) servePanel(w http.ResponseWriter, r *http.Request, origin string) {
	if r.URL.Path == "/terminal" {
		s.socket(w, r, origin)
		return
	}
	if r.URL.Path == "/mcp" || r.URL.Path == "/mcp/challenge" {
		s.machine.serve(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		s.assets(w, r)
		return
	}
	if f := r.Header.Get("Sec-Fetch-Site"); f != "" && f != "same-origin" {
		problem(w, 403, "仅允许同源操作")
		return
	}
	if r.Method == "POST" {
		typ, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Header.Get("Origin") != origin || e != nil || typ != "application/json" {
			problem(w, 403, "请从面板发起操作")
			return
		}
		if r.URL.Path == "/api/login" {
			s.login(w, r)
			return
		}
	} else if r.Method != "GET" {
		problem(w, 405, "不支持的请求方式")
		return
	}
	c, e := r.Cookie(cookie)
	if e != nil {
		s.unauthenticated(w, r, "请先登录")
		return
	}
	t, ok := s.auth.Check(c.Value, false)
	if !ok {
		if s.serveVisit(w, r, c.Value) {
			return
		}
		s.unauthenticated(w, r, "请重新登录")
		return
	}
	if r.Method == "POST" && subtle.ConstantTimeCompare([]byte(t.CSRF), []byte(r.Header.Get("X-OPS-CSRF"))) != 1 {
		problem(w, 403, "会话校验失败")
		return
	}
	if r.Method == "POST" || r.Header.Get("X-OPS-Active") == "1" {
		if _, ok = s.auth.Check(t.Token, true); !ok {
			problem(w, 401, "请重新登录")
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}
func (s *Handler) assets(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	if r.Method != "GET" && r.Method != "HEAD" || !fs.ValidPath(name) || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	typ := map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".html": "text/html; charset=utf-8", ".png": "image/png"}[path.Ext(name)]
	if typ == "" {
		http.NotFound(w, r)
		return
	}
	b, e := fs.ReadFile(s.web, name)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	if name == "index.html" {
		token := owner.Random()
		b = bytes.Replace(b, []byte("STYLE_NONCE"), []byte(token), 1)
		b = bytes.ReplaceAll(b, []byte("OPS_RELEASE_TAG"), []byte(release.Tag))
		w.Header().Set("Content-Security-Policy", strings.Replace(csp, "style-src 'self'", "style-src 'self' 'nonce-"+token+"'", 1))
	}
	w.Header().Set("Content-Type", typ)
	_, _ = w.Write(b)
}
func ownerCookie(token string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: cookie, Value: token, MaxAge: maxAge, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}
func (s *Handler) login(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookie); err == nil && s.serveVisit(w, r, c.Value) {
		return
	}
	var input struct {
		owner.Login
		Tour string
	}
	if !decode(w, r, &input, 2048) {
		return
	}
	if input.Tour != "" {
		if input.User != "" || input.Password != "" {
			problem(w, 400, "不能混合登录方式")
			return
		}
		s.exchange(w, r, input.Tour)
		return
	}
	t, err := s.auth.Login(input.Login)
	if errors.Is(err, owner.ErrLocked) {
		w.Header().Set("Retry-After", "60")
		problem(w, 429, err.Error())
		return
	}
	if err != nil {
		problem(w, 401, "账号或密码错误")
		return
	}
	http.SetCookie(w, ownerCookie(t.Token, 28800))
	s.identity(w, r, t)
}
func (s *Handler) identity(w http.ResponseWriter, r *http.Request, t owner.Ticket) {
	port, mode := s.PreviewPort, "loopback"
	if r.Context().Value(acceptedOwner{}) == true {
		port, mode = "", "workspace"
	}
	reply(w, 200, map[string]any{"User": s.auth.User(), "CSRF": t.CSRF, "Until": t.Expires.Unix(), "PreviewPort": port, "Mode": mode})
}
func (s *Handler) session(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie(cookie)
	t, ok := s.auth.Check(c.Value, false)
	if !ok {
		problem(w, 401, "请重新登录")
		return
	}
	s.identity(w, r, t)
}
func (s *Handler) logout(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie(cookie)
	s.auth.Logout(c.Value)
	s.terminal.revoke(c.Value)
	http.SetCookie(w, ownerCookie("", -1))
	reply(w, 200, map[string]bool{"Closed": true})
}
func (s *Handler) sites(w http.ResponseWriter, r *http.Request) {
	v, e := s.store.Snapshot()
	result(w, v, e)
}
func (s *Handler) history(w http.ResponseWriter, r *http.Request) {
	v, e := s.store.History(r.PathValue("id"))
	result(w, v, e)
}
func (s *Handler) audit(w http.ResponseWriter, r *http.Request) {
	v, e := s.store.Audit()
	result(w, v, e)
}
func (s *Handler) mutate(w http.ResponseWriter, r *http.Request) {
	var x state.Change
	if !decode(w, r, &x, 90<<20) {
		return
	}
	head, e := s.store.Change(r.Header.Get("If-Match"), x)
	result(w, map[string]string{"Head": head}, e)
}
func (s *Handler) file(w http.ResponseWriter, r *http.Request) {
	b, e := s.store.Read(r.PathValue("id"), r.URL.Query().Get("path"), false)
	result(w, map[string]any{"Payload": b}, e)
}

func (s *Handler) Close() { s.machine.sampler.Close() }
