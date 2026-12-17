package panel

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"openaige.dev/ops/internal/sqlite"
	"openaige.dev/ops/internal/state"
)

func TestDatabaseArchive(t *testing.T) {
	a := newLocal(t)
	a.login()
	makeSite := func(name string) {
		a.change(state.Change{Action: "create", ID: name, Names: []string{name + ".invalid"}, Enabled: true, QuotaMiB: 1})
	}
	makeSite("alpha")
	makeSite("other")
	peer := a.change(state.Change{Action: "write", ID: "other", Path: "index.html", Payload: []byte("kept")}).Sites[1]
	a.change(state.Change{Action: "write", ID: "alpha", Path: "index.html", Payload: []byte("published")})
	data := func(cmd any, want int) state.DataView {
		t.Helper()
		head := a.view().Head
		status, b, _ := a.send("/api/database/alpha", cmd, head)
		if status != want {
			t.Fatalf("database response %d: %s", status, b)
		}
		var got state.DataView
		if want == 200 {
			if json.Unmarshal(b, &got) != nil || got.Head != a.view().Head || got.ID != "alpha" || bytes.Contains(b, []byte("Image")) {
				t.Fatal("unexpected database data")
			}
		} else if a.view().Head != head {
			t.Fatal("failed request changed head")
		}
		return got
	}
	if got := data(nil, 200); got.Size != 0 || len(got.Tables) != 0 {
		t.Fatal("empty database")
	}
	create := sqlite.Command{Action: "create", Table: "stock", Columns: []sqlite.Column{{Name: "sku", Type: "TEXT"}, {Name: "count", Type: "INTEGER"}}}
	bad := create
	bad.Table = "not a valid identifier"
	data(bad, 422)
	v := data(create, 200)
	if v.Selected != "stock" || v.Size <= 0 {
		t.Fatal("missing real SQLite image")
	}
	data(create, 422)
	insert := sqlite.Command{Action: "insert", Table: "stock", Values: map[string]string{"sku": "货品'<&", "count": "7"}}
	data(insert, 200)
	current := data(nil, 200)
	if current.Rows[0].Values["count"] != "7" || current.Rows[0].Values["sku"] != "货品'<&" {
		t.Fatal("readback")
	}
	if current.Size != a.view().Sites[0].DBBytes {
		t.Fatal("database size not charged")
	}
	settings := a.view()
	tooBig := state.Change{Action: "write", ID: "alpha", Path: "large.txt", Payload: bytes.Repeat([]byte("a"), (1<<20)-4096)}
	if status, _, _ := a.send("/api/sites", tooBig, settings.Head); status != 422 || a.view().Head != settings.Head {
		t.Fatal("database quota not enforced")
	}
	backup := func(op state.BackupAction, want int) state.Backups {
		t.Helper()
		head := a.view().Head
		code, b, _ := a.send("/api/backups/alpha", op, head)
		if code != want {
			t.Fatalf("backup response %d: %s", code, b)
		}
		var got state.Backups
		if code == 200 {
			if json.Unmarshal(b, &got) != nil || got.Head != a.view().Head {
				t.Fatal("backup receipt")
			}
		} else if a.view().Head != head {
			t.Fatal("failed backup changed state")
		}
		return got
	}
	created := backup(state.BackupAction{Action: "create"}, 200)
	if len(created.Records) != 1 || created.Records[0].Checked == 0 {
		t.Fatal("invalid backup record")
	}
	ref := created.Records[0].Ref
	backup(state.BackupAction{Action: "create"}, 422)
	backup(state.BackupAction{Action: "verify", Ref: ref}, 200)
	if code, _, _ := a.send("/api/backups/other/"+ref, nil, ""); code != 404 {
		t.Fatal("cross-site download")
	}
	code, b, _ := a.send("/api/backups/alpha/"+ref, nil, "")
	if code != 200 || fmt.Sprintf("%x", sha256.Sum256(b)) != ref {
		t.Fatal("digest")
	}
	aZip, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if e != nil || len(aZip.File) != 3 {
		t.Fatal("archive invalid")
	}
	expected := map[string][]byte{"manifest.json": []byte("{"), "files/index.html": []byte("published"), "database/site.sqlite": []byte("SQLite format 3\x00")}
	for _, z := range aZip.File {
		r, e := z.Open()
		if e != nil {
			t.Fatal(e)
		}
		raw, e := io.ReadAll(r)
		r.Close()
		prefix, ok := expected[z.Name]
		if e != nil || !ok || !bytes.HasPrefix(raw, prefix) {
			t.Fatal("unexpected backup entry", z.Name)
		}
		delete(expected, z.Name)
	}
	if len(expected) != 0 {
		t.Fatal("incomplete export")
	}
	updated := insert
	updated.Action = "update"
	updated.Row = 1
	updated.Values = map[string]string{"sku": "B", "count": "8"}
	data(updated, 200)
	if data(nil, 200).Rows[0].Values["count"] != "8" {
		t.Fatal("update")
	}
	remove := sqlite.Command{Action: "delete", Table: "stock", Row: 1}
	data(remove, 422)
	remove.Confirm = "1"
	data(remove, 200)
	if data(nil, 200).Total != 0 {
		t.Fatal("delete row")
	}
	data(sqlite.Command{Action: "drop", Table: "stock", Confirm: "stock"}, 200)
	if data(nil, 200).Size != 0 {
		t.Fatal("drop last table")
	}
	a.change(state.Change{Action: "write", ID: "alpha", Path: "index.html", Replace: true, Payload: []byte("changed")})
	restore := state.BackupAction{Action: "restore", Ref: ref}
	backup(restore, 422)
	restore.Confirm = "alpha"
	backup(restore, 200)
	a.stop()
	a.start()
	a.login()
	if data(nil, 200).Rows[0].Values["count"] != "7" || a.live("alpha", "/", 200) != "published" ||
		a.view().Sites[1].Version != peer.Version || a.live("other", "/", 200) != "kept" {
		t.Fatal("backup persisted state")
	}
	t.Log("typed SQLite create/insert/update/delete/drop, shared quota, download ZIP+SQLite, typed restore, restart and neighboring site isolation")
}
