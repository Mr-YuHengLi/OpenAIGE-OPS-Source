//go:build linux

package panel

// An offline RFC 8555 test authority. It verifies each ES256 signature, nonce,
// ordered identifier, challenge proof and CSR. No DNS or public CA is used.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"openaige.dev/ops/internal/certificate"
	"openaige.dev/ops/internal/issuer"
	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/internal/state"
)

type acmeLab struct {
	mu                                    sync.Mutex
	owner                                 *ecdsa.PublicKey
	key                                   *ecdsa.PrivateKey
	root                                  *x509.Certificate
	origin, host, challenge, token, nonce string
	count, issued, checked                int
	valid                                 bool
	cert                                  []byte
}

func labKey() *ecdsa.PrivateKey {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		panic(e)
	}
	return k
}
func (l *acmeLab) signed(r *http.Request) ([]byte, bool) {
	var item struct{ Protected, Payload, Signature string }
	if r.Method != "POST" || r.Header.Get("Content-Type") != "application/jose+json" || json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&item) != nil {
		return nil, false
	}
	decode := base64.RawURLEncoding.DecodeString
	protected, e1 := decode(item.Protected)
	payload, e2 := decode(item.Payload)
	sig, e3 := decode(item.Signature)
	var auth struct{ Alg, Nonce, KID, URL string }
	hash := sha256.Sum256([]byte(item.Protected + "." + item.Payload))
	if e1 != nil || e2 != nil || e3 != nil || len(sig) != 64 || json.Unmarshal(protected, &auth) != nil || auth.Alg != "ES256" || auth.Nonce != l.nonce ||
		auth.URL != l.origin+r.URL.Path || auth.KID != l.origin+"/acme/acct/42" || !ecdsa.Verify(l.owner, hash[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, false
	}
	l.checked++
	return payload, true
}
func (l *acmeLab) probe(host, path string, status int, answer string) bool {
	req, e := http.NewRequest("GET", l.challenge+path, nil)
	if e != nil {
		return false
	}
	req.Host = host
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	resp, e := tr.RoundTrip(req)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	data, e := io.ReadAll(io.LimitReader(resp.Body, 512))
	return e == nil && resp.StatusCode == status && (status != 200 || string(data) == answer)
}
func (l *acmeLab) validation() bool {
	encode := base64.RawURLEncoding.EncodeToString
	x, y := encode(l.owner.X.FillBytes(make([]byte, 32))), encode(l.owner.Y.FillBytes(make([]byte, 32)))
	key := fmt.Sprintf("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}", x, y)
	hash := sha256.Sum256([]byte(key))
	proof := l.token + "." + encode(hash[:])
	path := "/.well-known/acme-challenge/" + l.token
	return l.probe("other.invalid", path, 404, "") && l.probe(l.host, path+"bad", 404, "") && l.probe(l.host, path+"?foreign", 404, "") && l.probe(l.host, path, 200, proof)
}
func (l *acmeLab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r.TLS == nil {
		http.Error(w, "TLS", 400)
		return
	}
	var payload []byte
	if r.Method == "POST" {
		data, ok := l.signed(r)
		if !ok {
			http.Error(w, "JWS", 400)
			return
		}
		payload = data
	} else if !(r.Method == "GET" && r.URL.Path == "/directory" || r.Method == "HEAD" && r.URL.Path == "/nonce") {
		http.Error(w, "unexpected", 400)
		return
	}
	l.count++
	l.nonce = base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprint("nonce-for-request-", l.count)))
	w.Header().Set("Replay-Nonce", l.nonce)
	w.Header().Set("Content-Type", "application/json")
	type record = map[string]any
	ident := record{"type": "dns", "value": l.host}
	order := record{"status": "pending", "identifiers": []record{ident}, "authorizations": []string{l.origin + "/authz"}, "finalize": l.origin + "/finalize"}
	challenge := record{"type": "http-01", "url": l.origin + "/check", "token": l.token, "status": "pending"}
	if l.valid {
		order["status"] = "ready"
		challenge["status"] = "valid"
	}
	send := func(v any) { json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case "/directory":
		send(record{"newOrder": l.origin + "/new", "newNonce": l.origin + "/nonce", "newAccount": l.origin + "/unused"})
	case "/nonce":
		w.WriteHeader(200)
	case "/new":
		var v struct {
			Identifiers []struct{ Type, Value string }
		}
		if json.Unmarshal(payload, &v) != nil || len(v.Identifiers) != 1 || v.Identifiers[0].Type != "dns" || v.Identifiers[0].Value != l.host {
			http.Error(w, "identifier", 400)
			return
		}
		w.Header().Set("Location", l.origin+"/order")
		w.WriteHeader(201)
		send(order)
	case "/authz":
		if len(payload) != 0 {
			http.Error(w, "not a POST-as-GET", 400)
			return
		}
		send(record{"status": challenge["status"], "identifier": ident, "challenges": []record{challenge}})
	case "/check":
		if string(payload) != "{}" || !l.validation() {
			http.Error(w, "HTTP-01", 400)
			return
		}
		l.valid = true
		challenge["status"] = "valid"
		send(challenge)
	case "/order":
		send(order)
	case "/finalize":
		var form struct{ CSR string }
		if !l.valid || json.Unmarshal(payload, &form) != nil {
			http.Error(w, "unapproved", 400)
			return
		}
		raw, e := base64.RawURLEncoding.DecodeString(form.CSR)
		if e != nil {
			http.Error(w, "encoding", 400)
			return
		}
		req, e := x509.ParseCertificateRequest(raw)
		if e != nil || req.CheckSignature() != nil || len(req.DNSNames) != 1 || req.DNSNames[0] != l.host {
			http.Error(w, "invalid CSR", 400)
			return
		}
		if key, ok := req.PublicKey.(*ecdsa.PublicKey); !ok || key.Equal(l.owner) {
			http.Error(w, "account key reused", 400)
			return
		}
		now := time.Now()
		template := &x509.Certificate{SerialNumber: big.NewInt(20 + int64(l.issued)), DNSNames: req.DNSNames, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, e := x509.CreateCertificate(rand.Reader, template, l.root, req.PublicKey, l.key)
		if e != nil {
			http.Error(w, "bad leaf", 400)
			return
		}
		l.cert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		l.issued++
		order["status"] = "valid"
		order["certificate"] = l.origin + "/cert"
		send(order)
	case "/cert":
		if len(payload) != 0 || len(l.cert) == 0 {
			http.Error(w, "not finalized", 400)
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(l.cert)
	default:
		http.NotFound(w, r)
	}
}
func TestScopedACME(t *testing.T) {
	if os.Geteuid() == 0 || os.Getpid() == 1 {
		t.Fatal("non-root isolated test only")
	}
	t.Setenv("NO_PROXY", "127.0.0.1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now()
	owner := labKey()
	host := "unit.invalid"
	scope := certificate.Grant{Site: "unit", Domain: host}
	lab := &acmeLab{host: host, key: labKey(), owner: &owner.PublicKey, token: "test-only-proof-of-control-10293847"}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Temporary private test authority"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &lab.key.PublicKey, lab.key)
	if e != nil {
		t.Fatal(e)
	}
	lab.root, e = x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(lab.root)
	ca := httptest.NewTLSServer(lab)
	defer ca.Close()
	lab.origin = ca.URL
	transportRoots := x509.NewCertPool()
	transportRoots.AddCert(ca.Certificate())
	account := issuer.Account{Number: "42", Key: owner, Grants: []certificate.Grant{scope}}
	if _, e = issuer.Production(account); e == nil {
		t.Fatal("test scope accepted by production constructor")
	}
	if _, e = issuer.Offline(account, "http://127.0.0.1:4443", transportRoots); e == nil {
		t.Fatal("non-TLS CA")
	}
	svc, e := issuer.Offline(account, ca.URL, transportRoots)
	if e != nil {
		t.Fatal(e)
	}
	verify := httptest.NewServer(svc)
	defer verify.Close()
	lab.challenge = verify.URL
	challengePath := "/.well-known/acme-challenge/" + lab.token
	if !lab.probe(host, challengePath, 404, "") {
		t.Fatal("early token")
	}
	badCSR, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{host, "else.invalid"}}, labKey())
	if _, e = svc.Order(ctx, scope, badCSR); e == nil || lab.count != 0 {
		t.Fatal("multiple names reached CA")
	}
	work := t.TempDir()
	sock := filepath.Join(work, "i.sock")
	unix, e := net.Listen("unix", sock)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close()
	if e = os.Chmod(sock, 0600); e != nil {
		t.Fatal(e)
	}
	peer := platform.LocalPeer{Path: sock, UID: os.Geteuid(), PID: os.Getpid()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, e := unix.Accept()
			if e != nil {
				return
			}
			svc.ServeOne(ctx, c, peer)
		}
	}()
	defer func() { unix.Close(); <-done }()
	a := newLocal(t)
	a.login()
	a.change(state.Change{Action: "create", ID: "unit", Enabled: true, Names: []string{host, "additional.invalid"}})
	a.change(state.Change{Action: "write", ID: "unit", Path: "index.html", Payload: []byte("signed preview")})
	h := a.service.Config.Handler.(*Handler)
	h.certs.Authority.Roots = roots
	wrong := peer
	wrong.PID++
	if e = h.EnableIssuer(wrong); e == nil {
		t.Fatal("accepted replacement PID")
	}
	if e = h.EnableIssuer(peer); e != nil {
		t.Fatal(e)
	}
	issue := func(domain string) int {
		code, _, _ := a.send("/api/ssl", map[string]any{"Action": "issue", "ID": "unit", "Name": domain, "Confirm": domain}, a.view().Head)
		return code
	}
	if code := issue("additional.invalid"); code != 403 || lab.count != 0 {
		t.Fatal("additional domain", code, lab.count)
	}
	if code := issue(host); code != 200 {
		t.Fatal("issue failed", code, lab.checked, lab.count, lab.valid, lab.issued)
	}
	if !lab.probe(host, challengePath, 404, "") || lab.issued != 1 || lab.checked < 7 {
		t.Fatal("JWS or cleanup")
	}
	first, e := h.certs.Inventory()
	if e != nil || len(first.Records) != 2 {
		t.Fatal("inventory")
	}
	var fingerprint string
	for _, record := range first.Records {
		if record.Name == host && record.Valid && record.Permitted {
			fingerprint = record.Fingerprint
		}
		if record.Name != host && (record.Valid || record.Permitted) {
			t.Fatal("wrong authority")
		}
	}
	if len(fingerprint) != 64 {
		t.Fatal("missing certificate")
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	server := h.SecurePreview()
	defer server.Close()
	go server.ServeTLS(listener, "", "")
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: roots}}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "https://"+listener.Addr().String()+"/", nil)
	req.Host = host
	resp, e := tr.RoundTrip(req)
	if e != nil {
		t.Fatal(e)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(data, []byte("signed preview")) || certificate.Fingerprint(resp.TLS.PeerCertificates[0]) != fingerprint {
		t.Fatal("SNI")
	}
	if code := issue(host); code != 502 || lab.issued != 1 {
		t.Fatal("duplicate issue")
	}
	last, _ := h.certs.Inventory()
	for _, item := range last.Records {
		if item.Name == host && (!item.Valid || item.Fingerprint != fingerprint) {
			t.Fatal("failed order replaced verified leaf")
		}
	}
	unix.Close()
	<-done
	code, raw, _ := a.send("/api/ssl", nil, "")
	var offline state.Inventory
	if code != 200 || json.Unmarshal(raw, &offline) != nil || offline.Configured || len(offline.Records) != 2 {
		t.Fatal("disconnected issuer shown as connected")
	}
	for _, item := range offline.Records {
		if item.Permitted || item.Name == host && (!item.Valid || item.Fingerprint != fingerprint) {
			t.Fatal("disconnection changed leaf")
		}
	}
	t.Logf("PASS private issuer with UID/PID, %d verified ES256 signed messages, dedicated HTTP-01 proof, SNI, cross-domain and repeat rejection; offline .invalid CA only", lab.checked)
}
