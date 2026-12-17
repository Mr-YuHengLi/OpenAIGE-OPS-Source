package panel

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"openaige.dev/ops/internal/state"
)

// Use a controlled clock, never a synthetic response: daily health probes hit
// the actual isolated HTTP server, and backups are independently verified ZIPs.
func TestLocalSchedules(t *testing.T) {
	a := newLocal(t)
	a.login()
	a.change(state.Change{Action: "create", ID: "alpha", Names: []string{"alpha.invalid"}, Enabled: true})
	a.change(state.Change{Action: "create", ID: "bravo", Names: []string{"bravo.invalid"}, Enabled: true})
	a.change(state.Change{Action: "write", ID: "alpha", Path: "index.html", Payload: []byte("Hello")})
	now := time.Date(2026, 12, 17, 23, 53, 0, 0, time.FixedZone("local", 8*3600))
	clock := func() time.Time { return now }
	q := a.service.Config.Handler.(*Handler).scheduler
	q.Clock = clock
	read := func(id string) state.Plan {
		code, b, _ := a.send("/api/schedule/"+id, nil, "")
		var plan state.Plan
		if code != 200 || json.Unmarshal(b, &plan) != nil || len(plan.Jobs) != 2 {
			t.Fatalf("plan: %d %s", code, b)
		}
		return plan
	}
	post := func(body any, head string, want int) {
		code, b, _ := a.send("/api/schedule/alpha", body, head)
		if code != want {
			t.Fatalf("plan update: got %d want %d %s", code, want, b)
		}
	}
	tick := func() {
		t.Helper()
		if e := q.Tick(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	before := read("alpha")
	enabled := func(at string) state.Daily { return state.Daily{At: at, Enabled: true} }
	edit := map[string]any{"Action": "edit", "Backup": enabled("23:56"), "Health": enabled("24:00")}
	post(edit, before.Head, 422)
	edit["Health"] = enabled("00:02")
	post(edit, before.Head, 200)
	post(edit, before.Head, 409)
	first := read("alpha")
	if first.Jobs[0].Next != now.Add(3*time.Minute).Unix() || first.Jobs[1].Next != now.Add(9*time.Minute).Unix() {
		t.Fatal("Beijing hour wrap", first)
	}
	tick()
	if read("alpha").Head != first.Head {
		t.Fatal("ran too early")
	}
	now = now.Add(3 * time.Minute)
	tick()
	after := read("alpha")
	if after.Jobs[0].Result != "verified" || after.Jobs[1].Result != "" {
		t.Fatal("wrong first task", after)
	}
	copies, e := a.db.Backups("alpha")
	if e != nil || len(copies.Records) != 1 {
		t.Fatal("backup", e)
	}
	a.stop()
	a.start()
	a.login()
	q = a.service.Config.Handler.(*Handler).scheduler
	q.Clock = clock
	tick()
	if read("alpha").Head != after.Head {
		t.Fatal("duplicate after restart")
	}
	now = now.Add(6 * time.Minute)
	tick()
	next := read("alpha")
	if next.Jobs[1].Result != "healthy" || next.Jobs[1].Next != now.Add(24*time.Hour).Unix() {
		t.Fatal("health", next)
	}
	now = now.Add(24 * time.Hour)
	tick()
	repeated, e := a.db.Backups("alpha")
	if e != nil || len(repeated.Records) != 1 || repeated.Records[0].Ref != copies.Records[0].Ref || read("alpha").Jobs[0].Result != "verified" {
		t.Fatal("duplicate backup or failure", e)
	}
	a.change(state.Change{Action: "configure", ID: "alpha", Names: []string{"alpha.invalid"}, QuotaMiB: 8192, Enabled: false})
	post(map[string]string{"Action": "health"}, read("alpha").Head, 200)
	if read("alpha").Jobs[1].Result != "paused" {
		t.Fatal("paused site reported live")
	}
	other := read("bravo")
	if other.Jobs[0].Enabled || other.Jobs[1].Enabled || other.Jobs[1].Started != 0 {
		t.Fatal("sibling scope")
	}
	if q.CheckNow(context.Background(), other.Head, "bravo") != nil || read("bravo").Jobs[1].Result != "failed" {
		t.Fatal("false success on missing home page")
	}
	if copies, e := a.db.Backups("bravo"); e != nil || len(copies.Records) > 0 {
		t.Fatal("sibling backup")
	}
	t.Log("PASS persisted daily tasks, UTC+8 rollover, no early/duplicate run, verified ZIP, isolated HTTP health/paused/failed and CAS")
}
