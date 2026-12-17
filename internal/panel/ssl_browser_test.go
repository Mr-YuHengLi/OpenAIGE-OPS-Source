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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCertificateInChromium(t *testing.T) {
	if os.Getenv("OPS_BROWSER_TEST") != "1" {
		t.Skip("requires local browser")
	}
	testKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	template := &x509.Certificate{Subject: pkix.Name{CommonName: "OPS 临时测试 CA"}, SerialNumber: big.NewInt(7), NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &testKey.PublicKey, testKey)
	if e != nil {
		t.Fatal(e)
	}
	root, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	var issued atomic.Int64
	authority := certificate.Authority{Roots: roots, Sign: func(_ context.Context, _ string, domain string, csr []byte) ([][]byte, error) {
		claim, e := x509.ParseCertificateRequest(csr)
		if e != nil || claim.CheckSignature() != nil || domain != "preview.invalid" || len(claim.DNSNames) != 1 || claim.DNSNames[0] != domain {
			return nil, errors.New("untrusted request")
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(100 + issued.Add(1)), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour), DNSNames: []string{domain}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		data, e := x509.CreateCertificate(rand.Reader, leaf, root, claim.PublicKey, testKey)
		return [][]byte{data}, e
	}}
	for i, w := range []int{320, 390, 1280} {
		a := newLocal(t)
		a.login()
		a.change(state.Change{ID: "preview", Action: "create", Names: []string{"preview.invalid"}, Enabled: true})
		a.change(state.Change{ID: "preview", Action: "write", Path: "index.html", Payload: []byte("TLS local acceptance")})
		h := a.service.Config.Handler.(*Handler)
		h.certs.Authority = authority
		cmd := exec.Command("python", "-X", "utf8", "-B", filepath.Join("..", "..", "tests", "ssl_browser.py"))
		params, _ := json.Marshal([]any{a.service.URL, a.password, w})
		cmd.Stdin = bytes.NewReader(params)
		output, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatal(e, string(output))
		}
		inventory, e := h.certs.Inventory()
		if e != nil || len(inventory.Records) != 1 || issued.Load() != int64((i+1)*2) {
			t.Fatal("issuance count", e)
		}
		cert := inventory.Records[0]
		if !cert.Auto || !cert.Valid || cert.Days != 22 || strings.TrimSpace(string(output)) != cert.Fingerprint {
			t.Fatal("mismatch on independent readback")
		}
		live := h.SecurePreview()
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		go live.ServeTLS(l, "", "")
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: cert.Name, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
		req, _ := http.NewRequest("GET", "https://"+l.Addr().String()+"/", nil)
		req.Host = cert.Name
		resp, e := tr.RoundTrip(req)
		if e != nil {
			live.Close()
			t.Fatal(e)
		}
		body, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		live.Close()
		if e != nil || resp.StatusCode != 200 || string(body) != "TLS local acceptance" || certificate.Fingerprint(resp.TLS.PeerCertificates[0]) != cert.Fingerprint {
			t.Fatal("SNI fingerprint mismatch")
		}
		t.Log("PASS", w, "real Chromium issue+renew+readback → independent SNI TLS handshake with temporary isolated CA")
	}
}
