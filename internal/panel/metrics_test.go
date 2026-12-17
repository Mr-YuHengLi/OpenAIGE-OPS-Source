package panel

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"openaige.dev/ops/internal/platform"
)

func TestSharedSamples(t *testing.T) {
	a := newLocal(t)
	const url = "/api/resources"
	if c, _, _ := a.send(url, nil, ""); c != 401 {
		t.Fatal("unauthenticated resource endpoint")
	}
	a.login()
	b := *a
	b.login()
	read := func(client *local, suffix string) platform.History {
		code, raw, _ := client.send(url+suffix, nil, "")
		var h platform.History
		if code != 200 || json.Unmarshal(raw, &h) != nil || len(h.Samples) == 0 || h.IntervalMS != 1000 || h.DiskIntervalMS != 15000 {
			t.Fatalf("invalid telemetry: %d %s", code, raw)
		}
		return h
	}
	first := read(a, "")
	start := first.Samples[len(first.Samples)-1]
	if start.Sequence == 0 || start.MemoryTotal == 0 || !start.DiskOK || start.DiskAt == 0 {
		t.Fatalf("no live counters: %+v", start)
	}
	cursor := fmt.Sprintf("?since=%d", start.TimeMS)
	for i := 0; i < 30; i++ {
		for _, client := range []*local{a, &b} {
			v := read(client, cursor)
			if !v.Partial || v.Samples[0].Sequence != start.Sequence || v.Samples[0].TimeMS != start.TimeMS {
				t.Fatal("read triggered separate measurement")
			}
		}
	}
	// No readers for two seconds: the server, not a browser tab, advances time.
	time.Sleep(2120 * time.Millisecond)
	v := read(&b, cursor)
	last := v.Samples[len(v.Samples)-1]
	if !v.Partial || last.Sequence < start.Sequence+2 || last.DiskAt != start.DiskAt || last.CPU == nil {
		t.Fatalf("missing independent shared samples: %+v", v)
	}
	for i := 1; i < len(v.Samples); i++ {
		left, right := v.Samples[i-1], v.Samples[i]
		if dt := right.TimeMS - left.TimeMS; dt < 650 || dt > 1550 || right.Sequence != left.Sequence+1 {
			t.Fatalf("cadence=%d", dt)
		}
	}
	after := read(a, "?since=1000")
	if after.Partial || after.Samples[0].Sequence != 1 {
		t.Fatal("expired cursor should reset a full window")
	}
	t.Logf("independent sessions, 60 cursor reads; seq %d..%d over %d ms; volume unchanged; unknown cursor reset", start.Sequence, last.Sequence, last.TimeMS-start.TimeMS)
}
