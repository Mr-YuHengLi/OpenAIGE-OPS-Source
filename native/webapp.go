package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

func forward(w http.ResponseWriter, r *http.Request, host string, target *url.URL, tr http.RoundTripper) {
	proxy := httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(target)
		p.Out.Host = host
		p.Out.Header.Del("Forwarded")
		p.Out.Header.Del("X-Real-IP")
		p.Out.Header.Del("Proxy")
		p.SetXForwarded()
	}, Transport: tr}
	proxy.ServeHTTP(w, r)
}

func serveApp(w http.ResponseWriter, r *http.Request, v route, host string) {
	if !revision.MatchString(v.Release) || (v.Runtime != "node" && v.Runtime != "php" && v.Runtime != "python") {
		http.Error(w, "Application unavailable", 503)
		return
	}
	sock := "/run/oa-" + v.Release + "/http.sock"
	f, err := os.Lstat(sock)
	if err != nil || f.Mode()&os.ModeSocket == 0 {
		http.Error(w, "Application not ready", 503)
		return
	}
	tr := &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 32 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", sock)
		}}
	forward(w, r, host, &url.URL{Scheme: "http", Host: "localhost"}, tr)
}

type requestLog struct {
	When   int64  `json:"time"`
	Domain string `json:"domain"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Code   int    `json:"code"`
	MS     int64  `json:"ms"`
}
type measured struct {
	http.ResponseWriter
	code int
}

func (w *measured) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *measured) WriteHeader(c int) {
	if c >= 200 && w.code == 0 {
		w.code = c
	}
	w.ResponseWriter.WriteHeader(c)
}
func (w *measured) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = 200
	}
	return w.ResponseWriter.Write(b)
}

var recent = make(chan requestLog, 256)
var siteAccessLogWriteFailure boundedIOEvent

func (w *measured) record(r *http.Request, host string, begin time.Time) {
	code := w.code
	if code == 0 {
		code = 200
	}
	// Exclude IP, cookies, headers and query strings. Never block website traffic for logging.
	p := r.URL.EscapedPath()
	if len(p) > 140 {
		p = p[:140] + "…"
	}
	m := r.Method
	if len(m) > 16 {
		m = "OTHER"
	}
	select {
	case recent <- requestLog{time.Now().Unix(), host, m, p, code, time.Since(begin).Milliseconds()}:
	default:
	}
}
func storeRequests(dir string) {
	file := dir + "/access.jsonl"
	for e := range recent {
		if st, err := os.Lstat(file); err == nil {
			if !st.Mode().IsRegular() {
				continue
			}
			if st.Size() >= 1024*1024 {
				if os.Rename(file, file+".old") != nil {
					continue
				}
			}
		}
		f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0640)
		if err != nil {
			continue
		}
		writeErr := json.NewEncoder(f).Encode(e)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			siteAccessLogWriteFailure.report("site_access_log_write")
		}
	}
}

func backendFile(name string) bool {
	n := strings.ToLower(name)
	for _, ext := range []string{".php", ".phtml", ".py", ".pyc", ".pem", ".key", ".env", ".ini", ".conf", ".sql", ".sqlite", ".sqlite3", ".db", ".bak", ".log", ".sh", ".toml", ".yaml", ".yml"} {
		if strings.HasSuffix(n, ext) {
			return true
		}
	}
	return n == "server.js" || n == "package.json" || n == "package-lock.json"
}
