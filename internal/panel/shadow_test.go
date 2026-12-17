package panel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"openaige.dev/ops/internal/state"
)

func TestStaticShadow(t *testing.T) {
	ctx := t.Context()
	// Both hashes are deterministic, independently pinned hashes of the synthetic
	// test bundle and its private projection. This helper never takes a source path.
	const manifest = "8b313cd2355c40aa532cbc2cf23bbf978e9824fbbd21710a19a1af0da201bcd9"
	const source = "b621541ab05c48bd277f89d357f017e166cf354c285d335a11c033231ece3c66"
	test := readSynthetic(t, "--stage-fixture", source, manifest)
	a := newLocal(t)
	a.login()
	head := a.view().Head
	broken := true
	load := func(release, filename string) ([]byte, error) {
		if broken && release == strings.Repeat("3", 24) {
			return nil, errors.New("incomplete fixture")
		}
		data, ok := test.Data["web/"+release+"/"+filename]
		if !ok {
			return nil, errors.New("not found")
		}
		return data, nil
	}
	if _, e := a.db.StageStatic(head, source, "bad", test.Manifest, load); e == nil {
		t.Fatal("untrusted projection")
	}
	if _, e := a.db.StageStatic(head, source, manifest, test.Manifest, load); e == nil {
		t.Fatal("missing current release")
	}
	if snap := a.view(); snap.Head != head || len(snap.Sites) > 0 {
		t.Fatal("partial stage")
	}
	broken = false
	if _, e := a.db.StageStatic(head, source, manifest, test.Manifest, load); e != nil {
		t.Fatal(e)
	}
	a.stop()
	a.start()
	a.login()
	got := a.view()
	if len(got.Sites) != 1 || got.Revision != 2 {
		t.Fatal("not atomic")
	}
	current := got.Sites[0]
	if current.ID != "alpha" || !current.Enabled || current.Changed != 1700000179 || current.QuotaMiB != 8192 || current.DBBytes != 0 ||
		!slices.Equal(current.Names, []string{"alpha.invalid", "www.alpha.invalid"}) || a.live("alpha", "/", 200) != "test-site-3" || a.live("alpha", "/assets/logo.svg", 200) != "<svg/>" {
		t.Fatal("current state")
	}
	if _, e := a.db.StageStatic(got.Head, source, manifest, test.Manifest, load); e == nil {
		t.Fatal("repeat stage")
	}
	h := a.service.Config.Handler.(*Handler)
	plan, e := h.scheduler.Plan("alpha")
	if e != nil || plan.Jobs[0].At != "02:47" || plan.Jobs[1].At != "07:23" {
		t.Fatal("timing")
	}
	for _, job := range plan.Jobs {
		if job.Origin != "legacy" || !job.Enabled || job.Next != 0 || job.Run != "" || job.Ref == "" {
			t.Fatal("legacy job should not run")
		}
	}
	h.scheduler.Clock = func() time.Time { return time.Unix(1990000000, 0) }
	if h.scheduler.Tick(ctx) != nil || a.view().Head != got.Head || h.scheduler.CheckNow(ctx, got.Head, "alpha") == nil {
		t.Fatal("double scheduler")
	}
	if _, e := h.scheduler.Set(got.Head, "alpha", state.Setting{Backup: state.Daily{At: "09:00"}, Health: state.Daily{At: "07:23", Enabled: true}}); e == nil {
		t.Fatal("duplicate scheduler")
	}
	held, e := h.certs.Inventory()
	if e != nil || len(held.Records) != 2 || !held.Records[0].Retained || held.Records[0].Auto || held.Records[0].Valid || held.Records[1].Retained {
		t.Fatal("false TLS readiness")
	}
	if _, e := h.certs.Set(got.Head, held.Records[0].Renewal); e == nil {
		t.Fatal("duplicate policy")
	}
	issuerCalled := false
	h.certs.Authority.Sign = func(context.Context, string, string, []byte) ([][]byte, error) {
		issuerCalled = true
		return nil, errors.New("not provisioned")
	}
	if _, e := h.certs.Issue(ctx, got.Head, held.Records[0].Domain, false); e == nil || issuerCalled {
		t.Fatal("duplicate issue")
	}
	agents, e := a.db.Agents()
	if e != nil || len(agents.Clients) != 0 || len(agents.Retained) != 1 {
		t.Fatal("unexpected ACL")
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(key))
	if agents.Retained[0].Fingerprint != fingerprint {
		t.Fatal("public fingerprint")
	}
	if _, e := a.db.EditAgent(got.Head, state.AgentEdit{Action: "add", Client: state.Agent{Label: "old key", PublicKey: key, Fingerprint: fingerprint, Active: true}}); e == nil {
		t.Fatal("duplicate client")
	}
	if _, e := a.db.AgentRead(fingerprint, "", "alpha", "index.html"); !errors.Is(e, state.ErrDenied) {
		t.Fatal("retained grants active")
	}
	if _, e := a.db.Change(got.Head, state.Change{Action: "remove", ID: "alpha", Restore: "alpha"}); e == nil {
		t.Fatal("orphaned external references")
	}
	versions, e := a.db.History("alpha")
	if e != nil || len(versions) != 3 || versions[1].Enabled || versions[2].Changed != 1700000059 || versions[2].SourceRevision != strings.Repeat("4", 24) {
		t.Fatal("lost historical mapping", e)
	}
	if a.view().Head != got.Head {
		t.Fatal("blocked effects changed isolated state")
	}
	a.change(state.Change{ID: "alpha", Action: "rollback", Restore: versions[1].Version})
	a.live("alpha", "/", 404)
	a.change(state.Change{ID: "alpha", Action: "rollback", Restore: versions[2].Version})
	if a.live("alpha", "/", 200) != "test-site-1" {
		t.Fatal("history rollback mismatch")
	}
	a.change(state.Change{ID: "alpha", Action: "rollback", Restore: versions[0].Version})
	a.stop()
	a.start()
	a.login()
	if a.live("alpha", "/", 200) != "test-site-3" {
		t.Fatal("restored current")
	}
	t.Log("PASS synthetic 5188: 4 snapshots -> 3 site versions incl paused; 2 aliases, immutable sources, CAS, restart and rollback; 02:47/07:23 retained, no job replay or issuer/ACL activation")
}

type offlineFixture struct {
	Data        map[string][]byte
	Manifest    []byte
	Source, SHA string
}

func readSynthetic(t *testing.T, mode, source, manifest string) offlineFixture {
	t.Helper()
	fixture := filepath.Join("..", "..", "tests", "migration.py")
	python := "/usr/bin/python3"
	if runtime.GOOS == "windows" {
		python = "python"
	}
	wd, _ := os.Getwd()
	if filepath.Base(wd) == "scratch" && filepath.Dir(filepath.Dir(wd)) == "/var/tmp" && strings.HasPrefix(filepath.Base(filepath.Dir(wd)), "openaige-") {
		fixture = filepath.Join("..", "migration.py")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	raw, e := exec.CommandContext(ctx, python, "-I", "-B", fixture, mode).CombinedOutput()
	if e != nil {
		t.Fatalf("offline synthetic projection: %v %s", e, raw)
	}
	var test offlineFixture
	if json.Unmarshal(raw, &test) != nil || test.Source != source || test.SHA != manifest {
		t.Fatal("fixture identity")
	}
	return test
}
