//go:build linux

package state

import (
	"bytes"
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"openaige.dev/ops/internal/sqlite"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

// Opt-in, local synthetic workload only. The production worker accepts no SQL.
func TestStorageEnvelope(t *testing.T) {
	n, e := strconv.Atoi(os.Getenv("OPS_FIXTURE_MIB"))
	if e != nil || n < 1 || n > 32 {
		t.Skip("opt in: OPS_FIXTURE_MIB=1..32")
	}
	name := filepath.Join(t.TempDir(), "volume")
	if e = Init(name, []byte("non-auth fixture")); e != nil {
		t.Fatal(e)
	}
	st, e := Open(name)
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	head, e := st.Change(st.head, Change{Action: "create", ID: "lab", Names: []string{"lab.invalid"}, Enabled: true})
	if e != nil {
		t.Fatal(e)
	}
	body := bytes.Repeat([]byte{'x'}, 1<<20)
	for i := 0; i < n; i++ {
		head, e = st.Change(head, Change{Action: "write", ID: "lab", Path: fmt.Sprintf("%d.txt", i), Payload: body})
		if e != nil {
			t.Fatal(e)
		}
	}
	stage := filepath.Join(t.TempDir(), "size.db")
	build := exec.Command("/usr/bin/python3", "-I", "-B", "-S", "-c", `
import sqlite3,sys
db=sqlite3.connect(sys.argv[1])
db.execute("CREATE TABLE inventory (id INTEGER PRIMARY KEY, sku TEXT NOT NULL)")
db.executemany("INSERT INTO inventory(sku) VALUES(?)", (("a"*3950,) for _ in range(int(sys.argv[2])*256-(20 if int(sys.argv[2])==32 else 18))))
db.commit()
db.close()
`, stage, strconv.Itoa(n))
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	db, e := os.ReadFile(stage)
	if e != nil || len(db) > n<<20 {
		t.Fatalf("fixture invalid: %d, %v", len(db), e)
	}
	head, e = st.event(head, "owner", "test.fixture", "lab", func(c *commit) error {
		s, err := st.site(*c, "lab")
		if err != nil {
			return err
		}
		if err = st.putDatabase(c, &s, bytes.NewReader(db), int64(len(db))); err != nil {
			return err
		}
		return st.saveSite(c, s)
	})
	if e != nil {
		t.Fatal(e)
	}
	log := func(phase string) {
		var own, child unix.Rusage
		unix.Getrusage(unix.RUSAGE_SELF, &own)
		unix.Getrusage(unix.RUSAGE_CHILDREN, &child)
		t.Logf("%s Go MaxRSS = %.2f MiB, max child RSS = %.2f MiB", phase, float64(own.Maxrss)/1024, float64(child.Maxrss)/1024)
	}
	t.Log("bytes", len(db), "site data", n<<20)
	db = nil
	runtime.GC()
	log("prepared")
	ctx := context.Background()
	v, e := st.Table(ctx, head, "lab", sqlite.Command{Action: "update", Table: "inventory", Row: 1, Values: map[string]string{"sku": "updated"}})
	if e != nil {
		t.Fatal(e)
	}
	log("edited")
	save, e := st.ArchiveChange(ctx, v.Head, "lab", BackupAction{Action: "create"})
	if e != nil {
		t.Fatal(e)
	}
	log("verified backup")
	restore, e := st.ArchiveChange(ctx, save.Head, "lab", BackupAction{Action: "restore", Ref: save.Records[0].Ref, Confirm: "lab"})
	if e != nil || restore.Head == save.Head {
		t.Fatal(e)
	}
	log("restored")
}
