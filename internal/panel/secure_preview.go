package panel

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"

	"openaige.dev/ops/internal/certificate"
	"openaige.dev/ops/internal/state"
)

type leaseKey struct{}
type domainLease struct{ host, fingerprint string }

// SecurePreview can only serve an exact SNI and a currently active leaf for that domain.
// Keeping no sessions across rotations lets a rebinding invalidate old keep-alive clients.
func (h *Handler) SecurePreview() *http.Server {
	s := Server(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w)
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self' data:; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		lease, ok := r.Context().Value(leaseKey{}).(*domainLease)
		host, _, e := net.SplitHostPort(r.Host)
		if e != nil {
			host = r.Host
		}
		if !ok || !Loopback(r) || r.TLS == nil || lease.host != strings.ToLower(host) || lease.fingerprint == "" || (r.Method != "GET" && r.Method != "HEAD") {
			http.NotFound(w, r)
			return
		}
		h.deliver(w, r, func(filename string) (state.Selected, []byte, error) {
			return h.certs.ReadActive(lease.host, lease.fingerprint, filename)
		})
	}))
	s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, leaseKey{}, new(domainLease))
	}
	s.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		lease, ok := hello.Context().Value(leaseKey{}).(*domainLease)
		if !ok {
			return nil, certificate.ErrUnverified
		}
		pair, e := h.certs.Resolve(hello)
		if e != nil {
			return nil, e
		}
		lease.host = strings.ToLower(hello.ServerName)
		lease.fingerprint = certificate.Fingerprint(pair.Leaf)
		return pair, nil
	}}
	return s
}
