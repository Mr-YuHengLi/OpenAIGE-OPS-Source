// Package certificate creates local keys and validates a narrowly scoped issuer reply.
// Only a PKCS#10 CSR leaves this process. It does not install a trust root.
package certificate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

type Chain struct {
	DER [][]byte
	Key []byte
}
type Sign func(context.Context, string, string, []byte) ([][]byte, error)
type Authority struct {
	Sign      Sign
	Permitted func(site, domain string) bool
	Roots     *x509.CertPool // nil means platform roots; tests explicitly supply a per-run root.
}

var ErrUnverified = errors.New("证书链或域名未通过验证")

func Fingerprint(leaf *x509.Certificate) string { return fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)) }

func (a Authority) Request(ctx context.Context, site, name string, now time.Time) (Chain, error) {
	if a.Sign == nil || (a.Permitted != nil && !a.Permitted(site, name)) {
		return Chain{}, ErrUnverified
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return Chain{}, e
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{name}}, key)
	if e != nil {
		return Chain{}, e
	}
	der, e := a.Sign(ctx, site, name, csr)
	if e != nil {
		return Chain{}, e
	}
	private, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return Chain{}, e
	}
	out := Chain{DER: der, Key: private}
	pair, e := a.Verify(out, name, now)
	if e != nil || !pair.Leaf.NotAfter.After(now.Add(24*time.Hour)) {
		return Chain{}, ErrUnverified
	}
	return out, nil
}
func (a Authority) Verify(x Chain, name string, now time.Time) (*tls.Certificate, error) {
	if len(x.DER) < 1 || len(x.DER) > 8 || len(x.Key) > 4096 {
		return nil, ErrUnverified
	}
	chain := make([]*x509.Certificate, len(x.DER))
	for i, b := range x.DER {
		if len(b) > 16384 {
			return nil, ErrUnverified
		}
		c, e := x509.ParseCertificate(b)
		if e != nil {
			return nil, ErrUnverified
		}
		chain[i] = c
	}
	leaf := chain[0]
	if leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != name || len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) > 0 {
		return nil, ErrUnverified
	}
	parsed, e := x509.ParsePKCS8PrivateKey(x.Key)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if e != nil || !ok || key.Curve != elliptic.P256() || !key.PublicKey.Equal(leaf.PublicKey) {
		return nil, ErrUnverified
	}
	pool := x509.NewCertPool()
	for _, c := range chain[1:] {
		pool.AddCert(c)
	}
	paths, e := leaf.Verify(x509.VerifyOptions{DNSName: name, CurrentTime: now, Roots: a.Roots, Intermediates: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if e != nil {
		return nil, ErrUnverified
	}
	for _, p := range paths {
		if len(p) < len(chain) {
			continue
		}
		good := true
		for i, c := range chain {
			good = good && bytes.Equal(c.Raw, p[i].Raw)
		}
		if good {
			return &tls.Certificate{Certificate: x.DER, PrivateKey: key, Leaf: leaf}, nil
		}
	}
	return nil, ErrUnverified
}
