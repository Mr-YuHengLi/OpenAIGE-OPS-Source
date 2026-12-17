package panel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"openaige.dev/ops/internal/certificate"
	"openaige.dev/ops/internal/state"
	"testing"
	"time"
)

func TestCertificateLifecycle(t *testing.T) {
	a := newLocal(t)
	a.login()
	ctx := context.Background()
	host := "studio.invalid"
	edit := state.Change{Action: "create", ID: "studio", Names: []string{host}, Enabled: true}
	a.change(edit)
	a.change(state.Change{Action: "write", ID: "studio", Path: "index.html", Payload: []byte("verified leaf")})
	h := a.service.Config.Handler.(*Handler)
	renewal := state.Renewal{Domain: state.Domain{ID: "studio", Name: host}, Auto: true, Days: 30}
	payload := map[string]any{"Action": "configure", "ID": "studio", "Name": host, "Auto": true, "Days": 30}
	old := a.view().Head
	if status, b, _ := a.send("/api/ssl", payload, old); status != 200 {
		t.Fatal(status, string(b))
	}
	if status, _, _ := a.send("/api/ssl", payload, old); status != 409 {
		t.Fatal("accepted stale policy")
	}
	read := func() state.Inventory {
		code, b, _ := a.send("/api/ssl", nil, "")
		var result state.Inventory
		if code != 200 || json.Unmarshal(b, &result) != nil || len(result.Records) != 1 || bytes.Contains(b, []byte("Bundle")) || bytes.Contains(b, []byte("Key")) {
			t.Fatal("inventory")
		}
		return result
	}
	if list := read(); list.Configured || list.Records[0].Renewal != renewal || list.Records[0].Valid {
		t.Fatal("missing issuer")
	}
	if code, _, _ := a.send("/api/ssl", map[string]any{"Action": "issue", "ID": "studio", "Name": host, "Confirm": host}, a.view().Head); code != 503 {
		t.Fatal("unconfigured issuer")
	}
	now := time.Now().Truncate(time.Second)
	clock := func() time.Time { return now }
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "Temporary test only"}, SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	encoded, e := x509.CreateCertificate(rand.Reader, ca, ca, &rootKey.PublicKey, rootKey)
	if e != nil {
		t.Fatal(e)
	}
	root, e := x509.ParseCertificate(encoded)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	serial := int64(1)
	bad := ""
	authority := certificate.Authority{Roots: roots, Sign: func(_ context.Context, _ string, domain string, csr []byte) ([][]byte, error) {
		request, err := x509.ParseCertificateRequest(csr)
		if err != nil || request.CheckSignature() != nil || len(request.DNSNames) != 1 || request.DNSNames[0] != host || domain != host {
			t.Fatal("invalid CSR")
		}
		serial++
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour), DNSNames: []string{domain},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		key := request.PublicKey
		switch bad {
		case "foreign":
			leaf.DNSNames = []string{"else.invalid"}
		case "multiple":
			leaf.DNSNames = append(leaf.DNSNames, "else.invalid")
		case "expired":
			leaf.NotBefore = now.Add(-48 * time.Hour)
			leaf.NotAfter = now.Add(-time.Hour)
		case "wrong-key":
			key = &rootKey.PublicKey
		}
		b, e := x509.CreateCertificate(rand.Reader, leaf, root, key, rootKey)
		return [][]byte{b}, e
	}}
	h.certs.Authority = authority
	h.certs.Now = clock
	if e = h.certs.Sweep(ctx); e != nil {
		t.Fatal(e)
	}
	first := read().Records[0]
	if !first.Valid || first.DueAt <= now.Unix() || serial != 2 {
		t.Fatal("first issuance")
	}
	if e = h.certs.Sweep(ctx); e != nil || serial != 2 {
		t.Fatal("renewed too soon")
	}
	// Read over a real TLS socket. Only the local socket is dialed; no DNS or external trust changes.
	testServer := h.SecurePreview()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer testServer.Close()
	go testServer.ServeTLS(listener, "", "")
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: host, RootCAs: roots, Time: clock, MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	get := func(host string, status int) string {
		r, _ := http.NewRequest("GET", "https://"+listener.Addr().String()+"/", nil)
		r.Host = host
		res, e := tr.RoundTrip(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != status || status == 200 && string(b) != "verified leaf" {
			t.Fatal("host isolation", res.StatusCode)
		}
		return certificate.Fingerprint(res.TLS.PeerCertificates[0])
	}
	if get(host, 200) != first.Fingerprint {
		t.Fatal("leaf mismatch")
	}
	get("else.invalid", 404)
	for _, reason := range []string{"foreign", "expired", "multiple", "wrong-key", "untrusted"} {
		bad = reason
		if reason == "untrusted" {
			h.certs.Authority.Roots = x509.NewCertPool()
		}
		if _, e = h.certs.Issue(ctx, read().Head, renewal.Domain, false); !errors.Is(e, certificate.ErrUnverified) {
			t.Fatal(reason, e)
		}
		h.certs.Authority.Roots = roots
		if get(host, 200) != first.Fingerprint || read().Records[0].FailedAt == 0 {
			t.Fatal("failed issuance changed active leaf")
		}
	}
	bad = ""
	now = now.Add(63 * 24 * time.Hour)
	if e = h.certs.Sweep(ctx); e != nil {
		t.Fatal(e)
	}
	second := read().Records[0]
	if second.Fingerprint == first.Fingerprint || !second.Valid || second.FailedAt != 0 {
		t.Fatal("rotation")
	}
	get(host, 404) // old connection fails closed after rotation
	tr.CloseIdleConnections()
	if get(host, 200) != second.Fingerprint {
		t.Fatal("new handshake")
	}
	testServer.Close()
	a.stop()
	a.start()
	a.login()
	h = a.service.Config.Handler.(*Handler)
	h.certs.Authority = authority
	h.certs.Now = clock
	if got := read().Records[0]; got != second {
		t.Fatal("restart readback")
	}
	edit.Action = "configure"
	edit.Names = []string{"new.invalid"}
	a.change(edit)
	edit.Names = []string{host}
	a.change(edit)
	if got := read().Records[0]; got.Valid || got.Auto || got.Fingerprint != "" {
		t.Fatal("rebound stale TLS authority")
	}
	t.Log("local test authority only: initial issue, verified SNI TLS, invalid responses retained old leaf, due renewal, stale connection rejected, restart, domain removal")
}
