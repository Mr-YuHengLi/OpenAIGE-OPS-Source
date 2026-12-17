package workspace

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"

	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"openaige.dev/ops/internal/platform"
)

// The original login must resolve a current, fully enrolled owner. ID is an
// opaque in-process session identity and is never placed on the wire. Alive
// rechecks that same session, without extending it or trusting a browser header.
type Owner struct {
	ID    string
	Alive func() bool
}
type Resolver func(*http.Request) (Owner, bool)

// Peer pins the Unix transport to the configured local PID and non-root UID.
type Peer = platform.LocalPeer

type epoch struct {
	ctx  context.Context
	stop context.CancelFunc
	seal cipher.AEAD
}
type Mount struct {
	mu      sync.RWMutex
	host    string
	peer    platform.LocalPeer
	resolve Resolver
	run     *epoch
}

func New(host string, peer Peer, resolve Resolver) (*Mount, error) {
	if !ValidHost(host) || resolve == nil || peer.UID <= 0 || peer.PID <= 1 || peer.Check() != nil {
		return nil, errors.New("invalid private workspace peer or authority")
	}
	return &Mount{host: host, peer: peer, resolve: resolve}, nil
}

// No global switch or HTTP endpoint. Only the embedding process controls this
// mount. Every transition retires all previously issued browser bindings.
func (m *Mount) Enable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.run != nil {
		return errors.New("workspace already active")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, e := m.peer.Connect(ctx)
	if e != nil {
		return e
	}
	c.Close()
	current := &epoch{}
	var secret [32]byte
	defer clear(secret[:])
	if _, e = rand.Read(secret[:]); e != nil {
		return e
	}
	aesKey, e := aes.NewCipher(secret[:])
	if e != nil {
		return e
	}
	current.seal, e = cipher.NewGCMWithRandomNonce(aesKey)
	if e != nil {
		return e
	}
	current.ctx, current.stop = context.WithCancel(context.Background())
	m.run = current
	return nil
}
func (m *Mount) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.run != nil {
		m.run.stop()
		m.run = nil
	}
}

// The browser gets neither a reusable raw worker credential nor any fragment
// of the old session ID. The binding dies on epoch change or old owner logout.
func (key *epoch) bind(id, token string) string {
	encrypted := key.seal.Seal(nil, nil, []byte(token), []byte(id))
	return base64.RawURLEncoding.EncodeToString(encrypted)
}
func (key *epoch) open(r *http.Request, id string) (string, bool) {
	items := r.CookiesNamed(MountedCookie)
	if len(items) == 0 {
		return "", true
	}
	if len(items) != 1 || len(items[0].Value) > 256 {
		return "", false
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(items[0].Value)
	if e != nil || len(raw) < key.seal.Overhead()+1 {
		return "", false
	}
	token, e := key.seal.Open(nil, nil, raw, []byte(id))
	if e != nil || len(token) == 0 || len(token) > 128 {
		return "", false
	}
	return string(token), true
}

func privateHeaders(r *http.Request, token string) http.Header {
	kept := make(http.Header)
	for _, name := range []string{"Origin", "Sec-Fetch-Site", "Content-Type", "If-Match"} {
		if values := r.Header.Values(name); len(values) == 1 {
			kept.Set(name, values[0])
		}
	}
	if token != "" {
		kept.Set("Cookie", (&http.Cookie{Name: PanelCookie, Value: token}).String())
	}
	if values := r.Header.Values("X-Workspace-CSRF"); len(values) == 1 {
		kept.Set("X-OPS-CSRF", values[0])
	}
	if r.Header.Get("X-Workspace-Active") == "1" {
		kept.Set("X-OPS-Active", "1")
	}
	if IsWebSocket(r) {
		kept.Set("Connection", "Upgrade")
		kept.Set("Upgrade", "websocket")
		for _, name := range []string{"Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol"} {
			if values := r.Header.Values(name); len(values) == 1 {
				kept.Set(name, values[0])
			}
		}
	}
	return kept
}

func mountResponse(r *http.Response, path, id string, live *epoch) error {
	bad := errors.New("invalid workspace response")
	if live.ctx.Err() != nil || r.StatusCode >= 300 && r.StatusCode < 400 || len(r.Header.Values("Location")) != 0 ||
		r.StatusCode == 101 && path != "/terminal" {
		return bad
	}
	out := make(http.Header)
	for _, name := range []string{"Cache-Control", "Content-Type", "Content-Length", "Content-Disposition",
		"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
		"Permissions-Policy", "Retry-After"} {
		if v := r.Header.Values(name); len(v) == 1 {
			out.Set(name, v[0])
		}
	}
	if r.StatusCode == 101 {
		if r.Header.Get("Sec-WebSocket-Protocol") != "ops.terminal.v1" {
			return bad
		}
		for _, name := range []string{"Connection", "Upgrade", "Sec-WebSocket-Accept", "Sec-WebSocket-Protocol"} {
			out.Set(name, r.Header.Get(name))
		}
	}
	if rows := r.Header.Values("Set-Cookie"); len(rows) > 0 {
		cookies := r.Cookies()
		if len(rows) != 1 || len(cookies) != 1 || r.StatusCode != 200 || path != "/api/login" && path != "/api/end" {
			return bad
		}
		c := cookies[0]
		if c.Name != PanelCookie || !c.Secure || !c.HttpOnly || c.Domain != "" || c.Path != "/" || c.SameSite != http.SameSiteStrictMode {
			return bad
		}
		if path == "/api/login" {
			if c.Value == "" || len(c.Value) > 128 || c.MaxAge < 1 || c.MaxAge > 28800 {
				return bad
			}
			c.Value = live.bind(id, c.Value)
		} else if c.MaxAge >= 0 || c.Value != "" {
			return bad
		}
		c.Path = Prefix
		c.Name = MountedCookie
		out.Set("Set-Cookie", c.String())
	}
	r.Trailer = nil
	r.Header = out
	return nil
}

func (m *Mount) Intercept(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, Prefix) {
		return false
	}
	fail := func(code int) bool {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		http.Error(w, http.StatusText(code), code)
		return true
	}
	m.mu.RLock()
	live := m.run
	m.mu.RUnlock()
	subpath := strings.TrimPrefix(r.URL.Path, strings.TrimSuffix(Prefix, "/"))
	if live == nil || !Permitted(r.Method, subpath, r.URL.RawQuery, IsWebSocket(r)) {
		return fail(404)
	}
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS12 || r.TLS.ServerName != m.host || !Direction(r, m.host) {
		return fail(403)
	}
	owner, ok := m.resolve(r)
	if !ok || owner.ID == "" || owner.Alive == nil || !owner.Alive() {
		return fail(401)
	}
	token, ok := live.open(r, owner.ID)
	if !ok {
		if subpath != "/api/login" {
			http.SetCookie(w, &http.Cookie{Name: MountedCookie, Path: Prefix, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		}
		if subpath != "/api/login" && strings.HasPrefix(subpath, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, "{\"error\":\"工作区会话已失效，请重新登录。\"}\n")
			return true
		}
		if subpath == "/terminal" {
			return fail(401)
		}
		token = ""
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	finish := context.AfterFunc(live.ctx, cancel)
	defer finish()
	// Revoke open consoles promptly, not just on their next browser request.
	if subpath == "/terminal" {
		go func() {
			timer := time.NewTicker(time.Second)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
					if !owner.Alive() {
						cancel()
						return
					}
				}
			}
		}()
	}
	transport := &http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768,
		ResponseHeaderTimeout: 90 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if live.ctx.Err() != nil || ctx.Err() != nil || !owner.Alive() {
				return nil, errors.New("inactive workspace")
			}
			dctx, stop := context.WithTimeout(ctx, 2*time.Second)
			defer stop()
			c, e := m.peer.Connect(dctx)
			if e != nil {
				return nil, e
			}
			if c.SetDeadline(time.Time{}) != nil {
				c.Close()
				return nil, errors.New("socket deadline")
			}
			return c, nil
		}}
	defer transport.CloseIdleConnections()
	proxy := httputil.ReverseProxy{Transport: transport, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme = "http"
			p.Out.URL.Host = m.host
			p.Out.URL.Path = subpath
			p.Out.URL.RawPath = ""
			p.Out.Host = m.host
			p.Out.Header = privateHeaders(p.In, token)
			p.Out.Trailer = nil
		},
		ModifyResponse: func(response *http.Response) error {
			if !owner.Alive() {
				return errors.New("original session revoked")
			}
			return mountResponse(response, subpath, owner.ID, live)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { fail(503) },
	}
	proxy.ServeHTTP(w, r.WithContext(ctx))
	return true
}
