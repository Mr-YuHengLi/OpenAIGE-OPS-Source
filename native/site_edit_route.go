package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"time"
)

// Negative AckBy marks a read-only inspection nonce that cannot be acknowledged.
// Keep the on-disk Pending format and global replay protection across all routes.
const inspectPendingMarker = -1

func pendingLaneCount(pending []outstanding, inspect bool) int {
	count := 0
	for _, entry := range pending {
		if (entry.AckBy == inspectPendingMarker) == inspect {
			count++
		}
	}
	return count
}

func inspectionGrantCurrent(s linkState, q machineRequest, p opsPolicy, key string, now int64) bool {
	if s.ID != q.ID || s.Key != key || s.Revoked != 0 || s.Deleted != 0 ||
		s.Policy == nil || s.Policy.Expires <= now || !reflect.DeepEqual(*s.Policy, p) {
		return false
	}
	return slices.ContainsFunc(s.Pending, func(entry outstanding) bool {
		return entry.Nonce == q.Nonce && entry.AckBy == inspectPendingMarker && entry.Until >= now
	})
}

func hasStaticGrants(a []string) bool {
	return slices.Contains(a, fileWriteGrant) || slices.Contains(a, fileOrganizeGrant)
}
func (l *machineLink) staticPolicyAllowed(p opsPolicy) bool {
	return hasStaticGrants(p.Actions) && staticGrantAllowed(staticControls(filepath.Dir(l.path)).current(), p.StaticGeneration)
}
func (l *machineLink) serveStaticFileWrite(w http.ResponseWriter, r *http.Request) {
	host, path := l.address()
	inspect := r.URL.Path == path+"/file-inspect"
	if inspect {
		path += "/file-inspect"
	} else {
		path += "/file-write"
	}
	if l.slot == "" || r.Host != host || r.URL.RequestURI() != path || !direct(r) ||
		r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "" ||
		r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Ops-CSRF") != "" {
		http.NotFound(w, r)
		return
	}
	// Parse request before taking the per-agent mutex so slow bodies cannot block revocation.
	q, i, err := decodeFileWrite(w, r, "https://"+host+path, opsPolicy{})
	if err != nil || inspect != (q.Op == fileInspectOp) || inspect && len(i.Body) > 512 {
		fail(w, 400, "invalid write request")
		return
	}
	if !l.mu.TryLock() {
		fail(w, 429, "agent busy")
		return
	}
	locked := true
	defer func() {
		if locked {
			l.mu.Unlock()
		}
	}()
	s, err := l.read()
	now := time.Now().Unix()
	if err != nil || s.ID != q.ID || s.Revoked != 0 || s.Deleted != 0 || s.Policy == nil || s.Policy.Expires-now < 30 ||
		q.At < now-30 || q.At > now+30 || l.uncertain(s) {
		fail(w, 403, "site write not granted")
		return
	}
	p := *s.Policy
	if !l.staticPolicyAllowed(p) {
		fail(w, 403, "site write not granted")
		return
	}
	i.Site, i.Release = p.Name, p.Release
	pub, err := hex.DecodeString(s.Key)
	if err != nil || !verifyFileWriteFrame(q, p, i, ed25519.PublicKey(pub), now) {
		fail(w, 403, "invalid site intent")
		return
	}
	active := s.Pending[:0]
	for _, a := range s.Pending {
		if a.Until >= now {
			if a.Nonce == q.Nonce {
				fail(w, 409, "request already used")
				return
			}
			active = append(active, a)
		}
	}
	s.Pending = active
	if inspect {
		if pendingLaneCount(active, true) >= 24 {
			fail(w, 429, "agent busy")
			return
		}
		select {
		case inspectionLanes <- struct{}{}:
			defer func() { <-inspectionLanes }()
		default:
			fail(w, 429, "inspection busy")
			return
		}
		s.Pending = append(s.Pending, outstanding{Nonce: q.Nonce, Until: now + 65, AckBy: inspectPendingMarker})
		if l.save(s) != nil {
			fail(w, 503, "state unavailable")
			return
		}
		// The worker still checks and holds the authoritative grant leases for the read.
		l.mu.Unlock()
		locked = false
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		data, e := l.siteFileWorker(ctx, q, p, s.Key, i, "scoped-site-inspect")
		if e != nil || len(data) > 256*1024 || !json.Valid(data) {
			fail(w, 409, "static file unavailable")
			return
		}
		// No stale content is authorized if the grant changed while the worker ran.
		// Never wait for a concurrent administrative change to release the slot.
		if !l.mu.TryLock() {
			fail(w, 429, "agent busy")
			return
		}
		current, err := l.read()
		allowed := err == nil && !l.uncertain(current) && l.cancel == nil &&
			inspectionGrantCurrent(current, q, p, s.Key, time.Now().Unix()) && l.staticPolicyAllowed(p)
		l.mu.Unlock()
		if !allowed {
			fail(w, 403, "site write not granted")
			return
		}
		reply(w, 200, map[string]any{"nonce": q.Nonce, "data": json.RawMessage(data)})
		return
	}
	if pendingLaneCount(active, false) >= 24 || l.cancel != nil {
		fail(w, 429, "agent busy")
		return
	}
	select {
	case operationLane <- struct{}{}:
	default:
		fail(w, 429, "worker busy")
		return
	}
	if !l.staticPolicyAllowed(p) {
		<-operationLane
		fail(w, 403, "site write not granted")
		return
	}
	s.Pending = append(s.Pending, outstanding{Nonce: q.Nonce, Until: now + 65})
	s.Task = &opsJob{Ref: q.Nonce, Action: q.Op, State: "running", At: now, Name: p.Name}
	s.record(now, "site file edit started · "+p.Name, q.Nonce)
	if l.save(s) != nil {
		<-operationLane
		fail(w, 503, "state unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	l.cancel = cancel
	go l.finishStaticFileWrite(ctx, cancel, q, p, s.Key, i)
	reply(w, 202, map[string]any{"task": q.Nonce, "state": "running"})
}

func (l *machineLink) finishStaticFileWrite(ctx context.Context, cancel context.CancelFunc, q machineRequest, p opsPolicy, key string, i fileWriteIntent) {
	defer func() { cancel(); <-operationLane }()
	mode := "scoped-site-file"
	if q.Op == fileOrganizeGrant {
		mode = "scoped-site-organize"
	}
	raw, err := l.siteFileWorker(ctx, q, p, key, i, mode)
	result := struct{ Release string }{}
	if err == nil {
		if len(raw) > 512 {
			err = fmt.Errorf("oversize worker receipt")
		} else {
			err = json.Unmarshal(raw, &result)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cancel = nil
	s, e := l.read()
	if e != nil {
		log.Printf("static site receipt state unavailable, reconcile task=%s; mutation not retried", q.Nonce)
		return
	}
	if s.ID != q.ID || s.Task == nil || s.Task.Ref != q.Nonce || s.Deleted != 0 {
		return
	}
	s.Task.State = "review"
	if err == nil && revision.MatchString(result.Release) {
		s.Task.State = "done"
	}
	if s.Policy != nil && s.Policy.Epoch == p.Epoch {
		if s.Task.State != "done" {
			s.Policy = nil
		} else {
			s.Policy.Release = result.Release
			s.Policy.Epoch = newToken()
		}
	}
	s.record(time.Now().Unix(), "site file edit · "+s.Task.State+" · "+p.Name, q.Nonce)
	if l.save(s) != nil {
		// The worker may already have switched the website. Do not replay the edit
		// or report success; record only the existing correlation ID, never content.
		log.Printf("static site receipt persistence uncertain, reconcile task=%s; mutation not retried", q.Nonce)
	}
}

func (l *machineLink) siteFileWorker(ctx context.Context, q machineRequest, p opsPolicy, key string, i fileWriteIntent, mode string) ([]byte, error) {
	bin, err := os.Executable()
	if err != nil {
		return nil, err
	}
	payload, _ := json.Marshal(map[string]any{"slot": l.slot, "ref": q.Nonce, "id": q.ID, "key": key, "policy": p, "body": i.Body})
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", filepath.Join(filepath.Dir(bin), "ops.py"), mode)
	cmd.Stdin = bytes.NewReader(payload)
	cmd.WaitDelay = time.Second
	limit := 512 // Mutation receipt.
	if mode == "scoped-site-inspect" {
		limit = 256 * 1024
	}
	return runWorkerStdout(cmd, limit)
}
