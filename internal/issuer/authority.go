// Package issuer is the isolated DNS-name and account boundary for issuance.
// The production constructor can only use an existing account at the fixed
// Let's Encrypt ACME directory. It does not register users or accept terms.
package issuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"openaige.dev/ops/internal/certificate"
	"openaige.dev/ops/internal/state"
)

var ErrDenied = errors.New("issuer refused an unverified request")
var tokenRE = regexp.MustCompile("^[a-zA-Z0-9_-]{22,256}$")
var numberRE = regexp.MustCompile("^[1-9][0-9]{0,20}$")

const verificationPrefix = "/.well-known/acme-challenge/"

type Account struct {
	Number string
	Key    *ecdsa.PrivateKey
	Grants []certificate.Grant
}
type proof struct {
	domain, path, answer string
	expires              time.Time
}
type Service struct {
	grants    []certificate.Grant
	allow     map[certificate.Grant]bool
	client    *acme.Client
	order     sync.Mutex
	mu        sync.RWMutex
	published proof
	next      map[string]time.Time
}

// Outbound requests are limited to one HTTPS endpoint, even if a CA directory
// returns an off-origin link. No proxy, redirect, ambient cookie or crosstalk.
type pinned struct {
	host   string
	client *http.Transport
}

func (p *pinned) RoundTrip(r *http.Request) (*http.Response, error) {
	u := r.URL
	if u.Scheme != "https" || u.Host != p.host || r.Host != p.host || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawQuery != "" || !strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "..") || u.RawPath != "" {
		return nil, ErrDenied
	}
	resp, err := p.client.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, ErrDenied
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (256<<10)+1))
	if err != nil || len(data) > 256<<10 {
		return nil, ErrDenied
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return resp, nil
}

func Production(account Account) (*Service, error) {
	return open(account, acme.LetsEncryptURL, nil)
}

// Offline permits only reserved .invalid test names, an ephemeral authority and
// a literal loopback address. It is unreachable from the operator command.
func Offline(account Account, origin string, roots *x509.CertPool) (*Service, error) {
	uri, e := url.Parse(origin)
	if e != nil || roots == nil || uri.Scheme != "https" || uri.Hostname() != "127.0.0.1" || uri.Port() == "" || origin != "https://"+uri.Host {
		return nil, ErrDenied
	}
	return open(account, origin+"/directory", roots)
}
func open(a Account, directory string, roots *x509.CertPool) (*Service, error) {
	if !numberRE.MatchString(a.Number) || a.Key == nil || a.Key.Curve != elliptic.P256() || len(a.Grants) < 1 || len(a.Grants) > 128 {
		return nil, ErrDenied
	}
	dir, e := url.Parse(directory)
	if e != nil || dir.Path != "/directory" {
		return nil, ErrDenied
	}
	local := roots != nil
	if !local && directory != acme.LetsEncryptURL {
		return nil, ErrDenied
	}
	s := &Service{grants: append([]certificate.Grant(nil), a.Grants...), allow: map[certificate.Grant]bool{}, next: map[string]time.Time{}}
	registered := map[string]bool{}
	for _, g := range s.grants {
		if !state.ValidSiteID(g.Site) || !state.ValidDomain(g.Domain) || registered[g.Domain] || strings.HasSuffix(g.Domain, ".invalid") != local {
			return nil, ErrDenied
		}
		if !local {
			for _, suffix := range []string{".internal", ".localhost", ".example", ".local", ".test", ".onion"} {
				if strings.HasSuffix(g.Domain, suffix) {
					return nil, ErrDenied
				}
			}
		}
		registered[g.Domain] = true
		s.allow[g] = true
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout: 6 * time.Second, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 16384}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(addr)
		if e != nil || host != dir.Hostname() || local && addr != dir.Host || !local && port != "443" {
			return nil, ErrDenied
		}
		var d net.Dialer
		if local {
			return d.DialContext(ctx, "tcp4", addr)
		}
		// Resolve once; use only the vetted literal, leaving TLS verification
		// on the original service name. Never dial loopback or private links.
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if e != nil || len(ips) == 0 {
			return nil, ErrDenied
		}
		for _, ip := range ips {
			if !publicIP(ip.Unmap()) {
				return nil, ErrDenied
			}
		}
		for _, ip := range ips {
			if c, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); e == nil {
				return c, nil
			}
		}
		return nil, ErrDenied
	}
	agent := &http.Client{Timeout: 12 * time.Second, Transport: &pinned{host: dir.Host, client: transport}, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrDenied }}
	s.client = &acme.Client{DirectoryURL: directory, KID: acme.KeyID("https://" + dir.Host + "/acme/acct/" + a.Number),
		Key: a.Key, HTTPClient: agent, UserAgent: "Openaige-OPS/1",
		RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return -1 }}
	return s, nil
}
func publicIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.Zone() != "" {
		return false
	}
	for _, rangeStr := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fec0::/10"} {
		if netip.MustParsePrefix(rangeStr).Contains(ip) {
			return false
		}
	}
	return true
}

// A challenge can only be fetched through its exact host and token for the
// lifetime of the single corresponding ACME authorization.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mu.RLock()
	value := s.published
	s.mu.RUnlock()
	if value.domain == "" || !time.Now().Before(value.expires) || r.Method != "GET" || r.RequestURI != value.path || r.URL.RawPath != "" || r.ContentLength != 0 ||
		(r.Host != value.domain && r.Host != value.domain+":80") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, value.answer)
}

func scopedCSR(domain string, b []byte) bool {
	if len(b) == 0 || len(b) > 2048 {
		return false
	}
	csr, e := x509.ParseCertificateRequest(b)
	if e != nil || csr.CheckSignature() != nil || !bytes.Equal(csr.RawSubject, []byte{48, 0}) || csr.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		len(csr.DNSNames) != 1 || csr.DNSNames[0] != domain || len(csr.Extensions) != 1 || !csr.Extensions[0].Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) || csr.Extensions[0].Critical {
		return false
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return false
	}
	expected, e := asn1.Marshal([]asn1.RawValue{{Class: 2, Tag: 2, Bytes: []byte(domain)}})
	return e == nil && bytes.Equal(expected, csr.Extensions[0].Value)
}

func (s *Service) authorize(ctx context.Context, grant certificate.Grant, uri string, id acme.AuthzID) error {
	auth, e := s.client.GetAuthorization(ctx, uri)
	if e != nil || auth.Identifier != id || auth.Wildcard {
		return ErrDenied
	}
	if auth.Status == acme.StatusValid {
		return nil
	}
	if auth.Status != acme.StatusPending {
		return ErrDenied
	}
	var chosen *acme.Challenge
	for _, c := range auth.Challenges {
		if c != nil && c.Type == "http-01" && c.Status == acme.StatusPending && tokenRE.MatchString(c.Token) {
			if chosen != nil {
				return ErrDenied
			}
			chosen = c
		}
	}
	if chosen == nil {
		return ErrDenied
	}
	answer, e := s.client.HTTP01ChallengeResponse(chosen.Token)
	if e != nil {
		return ErrDenied
	}
	deadline, _ := ctx.Deadline()
	s.mu.Lock()
	s.published = proof{grant.Domain, verificationPrefix + chosen.Token, answer, deadline}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.published = proof{}; s.mu.Unlock() }()
	if _, e = s.client.Accept(ctx, chosen); e != nil {
		return ErrDenied
	}
	auth, e = s.client.WaitAuthorization(ctx, uri)
	if e != nil || auth.Identifier != id || auth.Wildcard || auth.Status != acme.StatusValid {
		return ErrDenied
	}
	return nil
}

// Order accepts only the panel's generated single-name CSR for a pre-bound
// site/domain pair. Signed requests and challenge data are never logged.
func (s *Service) Order(ctx context.Context, g certificate.Grant, csr []byte) ([][]byte, error) {
	if !s.allow[g] || !scopedCSR(g.Domain, csr) || !s.order.TryLock() {
		return nil, ErrDenied
	}
	defer s.order.Unlock()
	now := time.Now()
	if now.Before(s.next[g.Domain]) {
		return nil, ErrDenied
	}
	s.next[g.Domain] = now.Add(10 * time.Minute)
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	ids := acme.DomainIDs(g.Domain)
	valid := func(o *acme.Order) bool {
		return o != nil && len(o.Identifiers) == 1 && o.Identifiers[0] == ids[0] && len(o.AuthzURLs) == 1 && o.FinalizeURL != ""
	}
	order, e := s.client.AuthorizeOrder(ctx, ids)
	if e != nil || !valid(order) || order.URI == "" || order.Status != acme.StatusPending && order.Status != acme.StatusReady {
		return nil, ErrDenied
	}
	if e = s.authorize(ctx, g, order.AuthzURLs[0], ids[0]); e != nil {
		return nil, e
	}
	ready, e := s.client.WaitOrder(ctx, order.URI)
	if e != nil || !valid(ready) || ready.URI != "" && ready.URI != order.URI || ready.Status != acme.StatusReady || ready.FinalizeURL != order.FinalizeURL || ready.AuthzURLs[0] != order.AuthzURLs[0] {
		return nil, ErrDenied
	}
	chain, _, e := s.client.CreateOrderCert(ctx, ready.FinalizeURL, csr, true)
	if e != nil || len(chain) < 1 || len(chain) > 8 {
		return nil, ErrDenied
	}
	return chain, nil
}
