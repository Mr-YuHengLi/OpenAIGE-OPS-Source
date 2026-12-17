package state

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestRollbackClearsRemovedMarker(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fresh")
	if err := Init(root, []byte("fixture-owner")); err != nil {
		t.Fatal(err)
	}
	st, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const id = "freshsite"
	create := Change{Action: "create", ID: id, Names: []string{"freshsite.invalid"}, Enabled: true}
	change := func(req Change) {
		t.Helper()
		if _, err := st.Change(st.head, req); err != nil {
			t.Fatal(req.Action, err)
		}
	}
	assertIDOccupied := func() {
		t.Helper()
		head := st.head
		if _, err := st.Change(head, create); !errors.Is(err, ErrBad) || st.head != head {
			t.Fatal("existing or retired ID can be recreated", err)
		}
	}
	change(create)
	change(Change{Action: "write", ID: id, Path: "index.html", Payload: []byte("original")})
	version := st.tip.Sites[id]
	change(Change{Action: "remove", ID: id, Restore: id})
	retiredHead := st.head
	if st.tip.Settings["removed/"+id] == nil {
		t.Fatal("missing retirement record")
	}
	assertIDOccupied()
	change(Change{Action: "rollback", ID: id, Restore: version})
	if st.tip.Settings["removed/"+id] != nil {
		t.Fatal("restored site still marked removed")
	}
	body, err := st.Read(id, "index.html", true)
	if err != nil || string(body) != "original" {
		t.Fatal("restored content", err)
	}
	var retired commit
	if err = st.loadJSON("events", retiredHead, &retired); err != nil || retired.Action != "remove" || retired.Settings["removed/"+id] == nil {
		t.Fatal("historical removal record changed", err)
	}
	assertIDOccupied()
	change(Change{Action: "remove", ID: id, Restore: id})
	if st.tip.Settings["removed/"+id] == nil {
		t.Fatal("a later removal must reserve the ID again")
	}
	assertIDOccupied()
}
