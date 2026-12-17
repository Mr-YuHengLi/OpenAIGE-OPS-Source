package panel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"openaige.dev/ops/internal/state"
)

func TestForgetBackupHidesIndexAndPreservesHistory(t *testing.T) {
	a := newLocal(t)
	a.login()
	for _, id := range []string{"alpha", "bravo"} {
		a.change(state.Change{Action: "create", ID: id, Names: []string{id + ".invalid"}, Enabled: true})
		a.change(state.Change{Action: "write", ID: id, Path: "index.html", Payload: []byte(id + " fixture")})
	}
	create := func(id string) state.Backup {
		t.Helper()
		status, body, _ := a.send("/api/backups/"+id, state.BackupAction{Action: "create"}, a.view().Head)
		var out state.Backups
		if status != http.StatusOK || json.Unmarshal(body, &out) != nil || len(out.Records) != 1 {
			t.Fatalf("create %s: %d %s", id, status, body)
		}
		return out.Records[0]
	}
	alpha, bravo := create("alpha"), create("bravo")
	before, err := os.ReadFile(filepath.Join(a.root, "private", alpha.Ref))
	if err != nil {
		t.Fatal(err)
	}
	archivePath := "/api/backups/alpha/" + alpha.Ref
	status, body, _ := a.send(archivePath, nil, "")
	if status != http.StatusOK || !bytes.Equal(before, body) {
		t.Fatalf("archive fixture: %d", status)
	}
	status, body, _ = a.send("/api/backups/alpha", state.BackupAction{Action: "forget", Ref: alpha.Ref, Confirm: "alpha"}, a.view().Head)
	var out state.Backups
	if status != http.StatusOK || json.Unmarshal(body, &out) != nil || len(out.Records) != 0 || out.Head != a.view().Head {
		t.Fatalf("forget: %d %s", status, body)
	}
	if status, _, _ = a.send(archivePath, nil, ""); status != http.StatusNotFound {
		t.Fatalf("unlisted backup remains downloadable: %d", status)
	}
	preserved, err := os.ReadFile(filepath.Join(a.root, "private", alpha.Ref))
	if err != nil || !bytes.Equal(before, preserved) {
		t.Fatal("immutable historical archive was deleted or modified", err)
	}
	if status, _, _ = a.send("/api/backups/bravo/"+bravo.Ref, nil, ""); status != http.StatusOK {
		t.Fatalf("another site's backup was affected: %d", status)
	}
	status, body, _ = a.send("/api/audit", nil, "")
	var events []state.Event
	if status != http.StatusOK || json.Unmarshal(body, &events) != nil || len(events) == 0 ||
		events[0].Action != "backup.forget" || events[0].Target != "alpha" || events[0].Actor != "owner" {
		t.Fatalf("no owner audit record: %d %s", status, body)
	}
}
