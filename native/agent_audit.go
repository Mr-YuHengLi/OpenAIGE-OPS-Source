package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Keep 32 sealed blocks, plus a spare so a failed state replacement cannot
// overwrite anything reachable by its predecessor. Never store client secrets.
const historyPages = 32

type auditTrail struct {
	Seq   uint64
	Head  string
	Fresh int
	Gap   bool
}
type auditPage struct {
	Seq    uint64
	Before string
	Events []linkEvent
}

func (l *machineLink) pagePath(seq uint64) string {
	slot := l.slot
	if slot == "" {
		slot = "dot"
	}
	return filepath.Join(filepath.Dir(l.path), fmt.Sprintf(".audit-%s-%02d", slot, seq%(historyPages+1)))
}
func (l *machineLink) archivePage(s *linkState) error {
	t := &s.Trail
	b, err := json.Marshal(auditPage{t.Seq + 1, t.Head, s.archive})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(l.path), ".audit-stage-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), l.pagePath(t.Seq+1)); err != nil {
		return err
	}
	t.Seq++
	t.Head = sumHex(b)
	return nil
}

// The live window overlaps the newest block. Check both the hash chain
// and the overlap, e.g. if a previous release has written a newer record.
func (l *machineLink) history(s linkState) ([]linkEvent, bool) {
	out := s.Audit
	t := s.Trail
	head := t.Head
	for i := uint64(0); i < min(t.Seq, uint64(historyPages)); i++ {
		seq := t.Seq - i
		path := l.pagePath(seq)
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 65536 {
			return out, true
		}
		b, err := os.ReadFile(path)
		var p auditPage
		if err != nil || head != sumHex(b) || json.Unmarshal(b, &p) != nil || p.Seq != seq || len(p.Events) != 120 {
			return out, true
		}
		if i == 0 {
			if t.Fresh < 1 || t.Fresh > 120 || len(out) != 120 {
				return out, true
			}
			for j, x := range out[t.Fresh:] {
				if x != p.Events[j] {
					return out, true
				}
			}
			out = out[:t.Fresh]
		}
		out = append(out, p.Events...)
		head = p.Before
	}
	return out, t.Gap
}
