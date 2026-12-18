package main

import (
	"encoding/json"
	"testing"
)

func TestInspectionPendingUsesSeparateQuota(t *testing.T) {
	var s linkState
	for i := 0; i < 24; i++ {
		s.Pending = append(s.Pending, outstanding{Nonce: "file inspection", Until: 90, AckBy: inspectPendingMarker})
	}
	s.Pending = append(s.Pending, outstanding{Nonce: "write", Until: 90}, outstanding{Nonce: "metrics", Digest: "metrics digest", Until: 90, AckBy: 70})
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var persisted linkState
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	if normal, inspect := pendingLaneCount(persisted.Pending, false), pendingLaneCount(persisted.Pending, true); normal != 2 || inspect != 24 {
		t.Fatalf("after persistence: normal=%d inspect=%d", normal, inspect)
	}
	if persisted.Pending[0].Nonce != "file inspection" || persisted.Pending[0].AckBy >= 0 || persisted.Pending[0].Digest != "" {
		t.Fatal("inspection must keep its nonce without becoming an acknowledgeable receipt")
	}
}

func TestInspectionGrantRevalidation(t *testing.T) {
	const now = 100
	p := opsPolicy{Actions: []string{fileWriteGrant}, Name: "site", Epoch: "old", Expires: 200}
	q := machineRequest{ID: "agent", Nonce: "request"}
	cases := []struct {
		name   string
		change func(*linkState)
		want   bool
	}{
		{"unchanged", func(s *linkState) {}, true},
		{"revoked", func(s *linkState) { s.Revoked = now }, false},
		{"deleted", func(s *linkState) { s.Deleted = now }, false},
		{"replaced identity", func(s *linkState) { s.ID = "other" }, false},
		{"replaced key", func(s *linkState) { s.Key = "other" }, false},
		{"removed policy", func(s *linkState) { s.Policy = nil }, false},
		{"replaced epoch", func(s *linkState) { s.Policy.Epoch = "next" }, false},
		{"expired policy", func(s *linkState) { s.Policy.Expires = now }, false},
		{"changed release", func(s *linkState) { s.Policy.Release = "next" }, false},
		{"missing reservation", func(s *linkState) { s.Pending = nil }, false},
		{"expired reservation", func(s *linkState) { s.Pending[0].Until = now - 1 }, false},
		{"wrong lane", func(s *linkState) { s.Pending[0].AckBy = 0 }, false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			current := p
			s := linkState{ID: q.ID, Key: "key", Policy: &current, Pending: []outstanding{{Nonce: q.Nonce, Until: now + 15, AckBy: inspectPendingMarker}}}
			tt.change(&s)
			if got := inspectionGrantCurrent(s, q, p, "key", now); got != tt.want {
				t.Fatalf("grant current = %v, want %v", got, tt.want)
			}
		})
	}
}
