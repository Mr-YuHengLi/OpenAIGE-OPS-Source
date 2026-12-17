package panel

import (
	"mime"
	"net"
	"net/http"
	"openaige.dev/ops/internal/state"
	"path"
	"strings"
)

// Preview is a separate loopback origin with no admin credentials, active content or directory listing.
func (s *Handler) Preview(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self' data:; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	host, port, e := net.SplitHostPort(r.Host)
	id, ok := strings.CutSuffix(host, ".localhost")
	if !Loopback(r) || e != nil || port != s.PreviewPort || !ok || !state.ValidSiteID(id) || (r.Method != "GET" && r.Method != "HEAD") {
		http.NotFound(w, r)
		return
	}
	s.deliver(w, r, func(filename string) (state.Selected, []byte, error) { return s.store.ServeSite(id, filename) })
}
func (s *Handler) deliver(w http.ResponseWriter, r *http.Request, selectSite func(string) (state.Selected, []byte, error)) {
	filename := strings.TrimPrefix(r.URL.Path, "/")
	if filename == "" || strings.HasSuffix(filename, "/") {
		filename += "index.html"
	}
	choice, b, e := selectSite(filename)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	if !choice.To.Static() {
		peer, ok := s.routes.Match(choice.ID, choice.To)
		if !ok {
			http.Error(w, "Service unavailable", 503)
			return
		}
		result, e := peer.Request(r.Context(), r.Method, r.URL)
		if e != nil {
			http.Error(w, "Service unavailable", 503)
			return
		}
		again, _, err := selectSite(filename)
		if err != nil || again != choice || result.Status != 200 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", result.MIME)
		w.Write(result.Body)
		return
	}
	typ := mime.TypeByExtension(path.Ext(filename))
	if typ == "" {
		typ = "application/octet-stream"
	}
	w.Header().Set("Content-Type", typ)
	_, _ = w.Write(b)
}
