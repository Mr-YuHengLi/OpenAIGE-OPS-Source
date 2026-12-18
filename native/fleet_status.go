package main

import (
	"io"
	"openaige/ops/internal/fleetfeed"
	"os"
	"path/filepath"
	"runtime"
)

type fleetReading struct {
	State  string            `json:"state"`
	At     int64             `json:"at,omitempty"`
	Sample *fleetfeed.Sample `json:"sample,omitempty"`
}

// This path is local-only. No outbound requests, remote credentials or live file watchers.
func readFleetReport(dir string, row fleetEntry, now int64) fleetReading {
	bad := fleetReading{State: "invalid"}
	waiting := fleetReading{State: "waiting"}
	if !fleetfeed.IsDigest(row.Pin) || row.Bound <= 0 {
		return bad
	}
	path := filepath.Join(dir, row.Pin+".json")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return waiting
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2048 || (runtime.GOOS != "windows" && info.Mode().Perm()&0027 != 0) {
		return bad
	}
	f, err := os.Open(path)
	if err != nil {
		return bad
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(st, info) {
		return bad
	}
	b, err := io.ReadAll(io.LimitReader(f, 2049))
	var signed fleetfeed.Envelope
	if err != nil || len(b) > 2048 || fleetDecode(b, &signed) != nil || !signed.Valid(row.Pin, "https://"+row.Host, now) {
		return bad
	}
	r := signed.Report
	if r.Checked <= row.Bound {
		return waiting
	}
	out := fleetReading{State: r.State, At: r.Checked}
	if now-r.Checked >= fleetfeed.TTL {
		out.State = "stale"
	} else if r.State == "ok" {
		out.Sample = &r
	}
	return out
}
