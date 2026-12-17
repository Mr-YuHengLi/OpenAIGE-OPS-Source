package panel

import (
	"fmt"
	"testing"
	"time"
)

func TestMCPChallengeBudgetByFingerprint(t *testing.T) {
	m := &MCP{pending: make(map[string]challenge)}
	now := time.Now()
	for i := 0; i < 64; i++ {
		id := fmt.Sprintf("fixture-%d", i)
		for j := 0; j < maxPendingPerFingerprint; j++ {
			n, ok := m.reserveChallenge(now, id, "g1")
			if !ok || n == "" || m.pending[n].ID != id || m.pending[n].Generation != "g1" {
				t.Fatalf("slot %s %d", id, j)
			}
		}
		if _, ok := m.reserveChallenge(now, id, "g2"); ok {
			t.Fatalf("identity %s exceeded its budget", id)
		}
	}
	if len(m.pending) != maxPendingMCP {
		t.Fatalf("unexpected total %d", len(m.pending))
	}
	if _, ok := m.reserveChallenge(now, "additional-fixture", "g1"); ok {
		t.Fatal("global resource ceiling changed")
	}
	if _, ok := m.reserveChallenge(now.Add(30*time.Second), "fixture-0", "g2"); !ok || len(m.pending) != 1 {
		t.Fatal("expired entries did not release slots")
	}
}
