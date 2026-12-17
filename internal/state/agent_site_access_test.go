package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openaige.dev/ops/internal/accesspolicy"
)

func TestSiteAccessPersistsAndRevokes(t *testing.T) {
	volume := filepath.Join(t.TempDir(), "state")
	if e := Init(volume, []byte("synthetic owner")); e != nil {
		t.Fatal(e)
	}
	st, e := Open(volume)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { st.Close() }()
	head, e := st.Change(st.head, Change{Action: "create", ID: "lab", Names: []string{"lab.invalid"}, Enabled: true})
	if e != nil {
		t.Fatal(e)
	}
	pk, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	id, e := accesspolicy.IdentityFor(strings.Repeat("1", 16), strings.Repeat("2", 32), pk)
	if e != nil {
		t.Fatal(e)
	}
	head, e = st.EditAgent(head, AgentEdit{Action: "add", Client: Agent{Fingerprint: id.Fingerprint, Label: "fixture", PublicKey: pk, Active: true, Sites: map[string]Grant{"lab": {Read: true, Write: true}}}})
	if e != nil {
		t.Fatal(e)
	}
	list, e := st.Agents()
	if e != nil {
		t.Fatal(e)
	}
	edit := SiteAccessEdit{Identity: id, RegistryGeneration: list.Clients[id.Fingerprint].Generation, Site: "lab",
		Permissions: accesspolicy.Permissions{Read: true, Write: true, SSH: true}, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	head, e = st.EditSiteAccess(head, edit)
	if e != nil {
		t.Fatal(e)
	}
	e = st.Close()
	if e != nil {
		t.Fatal(e)
	}
	st, e = Open(volume)
	if e != nil {
		t.Fatal(e)
	}
	if e = st.WithSiteAccess(id, "lab", accesspolicy.SSH, func(a accesspolicy.Approval) error {
		edit.ExpectedGeneration = a.Generation
		if a.ExpiresAt != edit.ExpiresAt {
			t.Fatal("deadline changed after restart")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	edit.Revoke = true
	stale := edit
	stale.ExpectedGeneration = strings.Repeat("4", 64)
	if _, e = st.EditSiteAccess(head, stale); !errors.Is(e, ErrConflict) {
		t.Fatalf("stale revoke: %v", e)
	}
	if _, e = st.EditSiteAccess(head, edit); e != nil {
		t.Fatal(e)
	}
	e = st.WithSiteAccess(id, "lab", accesspolicy.SSH, func(a accesspolicy.Approval) error { t.Fatal("revoked access admitted"); return nil })
	if !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
}
