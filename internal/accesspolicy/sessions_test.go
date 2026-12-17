package accesspolicy

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestSessionsNeedExplicitDrainAndOldRevokeCannotKillReplacement(t *testing.T) {
	now := time.Now()
	id, _ := IdentityFor(strings.Repeat("1", 16), strings.Repeat("2", 32), make(ed25519.PublicKey, 32))
	target := Target{"site", "site-1"}
	a := Approval{Identity: id, Target: target, Permissions: Permissions{Read: true, Write: true, SSH: true}, Generation: strings.Repeat("3", 64), GrantedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	var tr Sessions
	h, err := tr.Register(now, a, id, target)
	if err != nil {
		t.Fatal(err)
	}
	other := a
	other.Generation = strings.Repeat("4", 64)
	if _, e := tr.Register(now, other, id, target); e == nil {
		t.Fatal("parallel session")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if tr.Stop(ctx, id, a.Generation) == nil || h.Context().Err() == nil {
		t.Fatal("cancellation must not constitute a close receipt")
	}
	if _, e := tr.Register(now, other, id, target); e == nil {
		t.Fatal("permitted re-entry before verified close")
	}
	h.FinishVerified()
	second, e := tr.Register(now, other, id, target)
	if e != nil {
		t.Fatal(e)
	}
	defer second.FinishVerified()
	if tr.Stop(context.Background(), id, a.Generation) != nil || second.Context().Err() != nil {
		t.Fatal("stale revoke touched replacement")
	}
}
