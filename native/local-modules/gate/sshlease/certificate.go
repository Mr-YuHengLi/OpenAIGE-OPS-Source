package sshlease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"golang.org/x/crypto/ssh"
)

// verifier binds the generated short certificate to an independent pinned CA
// and the exact temporary client key. It stores no private material.
type certificateVerifier struct {
	hostPin, scope string
	issuer         ssh.PublicKey
	clock          func() time.Time
}

func parseOne(raw []byte, format string) (ssh.PublicKey, error) {
	if len(raw) == 0 || len(raw) > 4095 {
		return nil, bad
	}
	line := bytes.TrimSuffix(raw, []byte{'\n'})
	if bytes.IndexAny(line, "\r\n\x00") >= 0 {
		return nil, bad
	}
	k, _, options, rest, err := ssh.ParseAuthorizedKey(line)
	if err != nil || k == nil || k.Type() != format || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, bad
	}
	return k, nil
}
func keyDigest(k ssh.PublicKey) string {
	d := sha256.Sum256(k.Marshal())
	return hex.EncodeToString(d[:])
}
func newCertificateVerifier(scope string, host, ca []byte, clock func() time.Time) (*certificateVerifier, error) {
	hk, e := parseOne(host, ssh.KeyAlgoED25519)
	if e != nil {
		return nil, bad
	}
	c, e := parseOne(ca, ssh.KeyAlgoED25519)
	if e != nil || clock == nil || !hex32.MatchString(scope) || bytes.Equal(hk.Marshal(), c.Marshal()) {
		return nil, bad
	}
	return &certificateVerifier{keyDigest(hk), scope, c, clock}, nil
}

// NewLocal requires two distinct trusted public keys; it never accepts the
// request's reported CA or host key as a source of authority.
func NewLocal(scope string, host, ca []byte, supervisor Supervisor, gate Stamp) (*Gate, error) {
	t, e := newCertificateVerifier(scope, host, ca, time.Now)
	if e != nil {
		return nil, e
	}
	g, err := newGate(scope, t.hostPin, supervisor, gate, time.Now, func() string {
		var b [16]byte
		if _, e := rand.Read(b[:]); e != nil {
			return ""
		}
		return hex.EncodeToString(b[:])
	}, t.verify)
	if err != nil {
		return nil, err
	}
	// Serialize the original verified owner-supplied public pins, not
	// network discovery or any certificate returned by a transport.
	hk, err := parseOne(host, ssh.KeyAlgoED25519)
	if err != nil || keyDigest(hk) != t.hostPin {
		return nil, bad
	}
	g.hostKey = string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(hk)))
	g.caKey = string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(t.issuer)))
	return g, nil
}

// Approval is the three-field operator file, not a bearer token.
type Approval struct {
	Scope string `json:"scope"`
	Host  string `json:"host_public_key"`
	CA    string `json:"ca_public_key"`
}

func (g *Gate) ApprovalFor(bound Subject, scope, epoch string, current func() bool) (Approval, error) {
	if !subjectValid(bound) || current == nil || g.machine != scope || !hex64.MatchString(epoch) ||
		g.hostKey == "" || g.caKey == "" || g.caKey == g.hostKey {
		return Approval{}, bad
	}
	err := g.nowStamp.Within(bound, func() error {
		g.mu.Lock()
		defer g.mu.Unlock()
		b := g.slots[bound.Slot]
		if b == nil || b.grant.Bound != bound || b.grant.Epoch != epoch || b.revoked || b.spent ||
			b.current != nil || b.terminal != nil || !current() || !g.clock().Before(b.grant.Deadline) {
			return bad
		}
		return nil
	})
	if err != nil {
		return Approval{}, err
	}
	return Approval{Scope: scope, Host: g.hostKey, CA: g.caKey}, nil
}
func (v *certificateVerifier) verify(subject Subject, pub []byte, p Public) bool {
	k, e := parseOne(pub, ssh.KeyAlgoED25519)
	if e != nil || keyDigest(k) == v.hostPin || bytes.Equal(k.Marshal(), v.issuer.Marshal()) ||
		p.HostFingerprint != v.hostPin || p.Scope != v.scope || !hex32.MatchString(p.Ref) || p.Principal != "oa-lease-"+p.Ref {
		return false
	}
	raw, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return false
	}
	ed, ok := raw.CryptoPublicKey().(ed25519.PublicKey)
	if !ok || subject.PairKey == [32]byte{} || bytes.Equal(ed, subject.PairKey[:]) {
		return false
	}
	x, e := parseOne(p.Certificate, ssh.CertAlgoED25519v01)
	if e != nil {
		return false
	}
	c, ok := x.(*ssh.Certificate)
	if !ok || c.CertType != ssh.UserCert || c.KeyId != p.Principal || c.Serial == 0 || len(c.ValidPrincipals) != 1 ||
		c.ValidPrincipals[0] != p.Principal || !bytes.Equal(c.Key.Marshal(), k.Marshal()) ||
		c.SignatureKey == nil || !bytes.Equal(c.SignatureKey.Marshal(), v.issuer.Marshal()) ||
		c.Signature == nil || c.Signature.Format != ssh.KeyAlgoED25519 ||
		len(c.CriticalOptions) != 1 || c.CriticalOptions["source-address"] != "127.0.0.1" || len(c.Extensions) != 1 {
		return false
	}
	if a, yes := c.Extensions["permit-pty"]; !yes || a != "" {
		return false
	}
	now := v.clock()
	if now.Unix() <= 5 || !p.Deadline.Equal(time.Unix(p.Deadline.Unix(), 0)) ||
		!now.Before(p.Deadline) || p.Deadline.After(now.Add(90*time.Second)) ||
		c.ValidAfter < uint64(now.Unix()-5) || c.ValidAfter > uint64(now.Unix()) ||
		c.ValidBefore != uint64(p.Deadline.Unix()) || c.ValidBefore <= c.ValidAfter {
		return false
	}
	cc := ssh.CertChecker{SupportedCriticalOptions: []string{"source-address"}, Clock: func() time.Time { return now }}
	return cc.CheckCert(p.Principal, c) == nil
}
