package accesspolicy

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationNeverCrossesGenerationTargetOrExpiry(t *testing.T) {
	now := time.Date(2026, 12, 17, 6, 0, 0, 0, time.UTC)
	id, err := IdentityFor(strings.Repeat("a", 16), strings.Repeat("b", 32), make(ed25519.PublicKey, 32))
	if err != nil {
		t.Fatal(err)
	}
	target := Target{"site", "site-1"}
	a := Approval{Identity: id, Target: target, Permissions: Permissions{Read: true, Write: true, SSH: true}, Generation: strings.Repeat("c", 64), GrantedAt: now.Unix(), ExpiresAt: now.Add(45 * time.Second).Unix()}
	if got, err := a.SessionDeadline(now, id, target); err != nil || !got.Equal(now.Add(45*time.Second)) {
		t.Fatalf("%v %v", got, err)
	}
	replacement := id
	replacement.Pairing = strings.Repeat("d", 32)
	if a.Authorize(now, replacement, target, SSH) == nil || a.Authorize(now, id, Target{"site", "site-2"}, SSH) == nil ||
		a.Authorize(now.Add(45*time.Second), id, target, SSH) == nil {
		t.Fatal("invalid session allowed")
	}
	a.RevokedAt = now.Add(time.Second).Unix()
	if a.Authorize(now.Add(time.Second), id, target, Read) == nil {
		t.Fatal("revoked scope allowed")
	}
	a.RevokedAt = 0
	a.Permissions.Write = false
	if a.Valid() {
		t.Fatal("shell was treated as read-only")
	}
	a.Permissions.SSH = false
	if a.Authorize(now, id, target, Read) != nil || a.Authorize(now, id, target, Write) == nil {
		t.Fatal("read-only permission not enforced")
	}
	a.Target = Target{"host", "all"}
	if a.Valid() {
		t.Fatal("unbounded host grant")
	}
}
func TestDefaultExpirationBeijing(t *testing.T) {
	now := time.Date(2026, 12, 17, 16, 30, 0, 0, time.UTC)
	got := DefaultExpiration(now)
	if got.Format("2006-01-02 15:04 -0700") != "2026-12-25 23:59 +0800" {
		t.Fatal(got)
	}
}
