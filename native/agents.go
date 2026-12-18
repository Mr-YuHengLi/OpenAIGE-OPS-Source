package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Independent, bounded records. The existing Dot file and endpoint are not migrated.
const agentPrefix = machinePath + "/"
const agentLimit = 12

var slotPattern = regexp.MustCompile("^[a-f0-9]{16}$")
var archivedFile = regexp.MustCompile("^removed-([a-f0-9]{16})[.]json$")
var agentFile = regexp.MustCompile("^agent-([a-f0-9]{16})[.]json([.]profile)?$")

type agentRegistry struct {
	dot       *machineLink
	waiting   string
	mu        sync.Mutex
	dir, host string
	slots     map[string]*machineLink
	archived  map[string]*machineLink
}

func (a *agentRegistry) entry(slot string) *machineLink {
	return &machineLink{slot: slot, host: a.host, path: filepath.Join(a.dir, "agent-"+slot+".json")}
}

func (a *agentRegistry) load() error {
	if a.slots != nil {
		return nil
	}
	files, err := os.ReadDir(a.dir)
	if err != nil {
		return err
	}
	rows := map[string]*machineLink{}
	archive := map[string]*machineLink{}
	for _, f := range files {
		if m := archivedFile.FindStringSubmatch(f.Name()); m != nil {
			if !f.Type().IsRegular() {
				return errors.New("unsafe archived record")
			}
			l := a.entry(m[1])
			l.path = filepath.Join(a.dir, f.Name())
			archive[m[1]] = l
			continue
		}
		m := agentFile.FindStringSubmatch(f.Name())
		if m == nil {
			continue
		}
		if !f.Type().IsRegular() {
			return errors.New("unsafe record")
		}
		rows[m[1]] = a.entry(m[1])
	}
	// A crash between committing revocation and moving the record must never revive an identity.
	for id, l := range rows {
		if archive[id] != nil {
			delete(rows, id)
			continue
		}
		if s, e := l.read(); e == nil && s.Deleted != 0 {
			archive[id] = l
			delete(rows, id)
		}
	}
	if len(rows) > agentLimit {
		return errors.New("too many clients")
	}
	a.archived = archive
	a.slots = rows
	return nil
}

// The saved tombstone already revokes access. Archive that authoritative
// record before the optional pre-pairing profile, whose failure cannot undo it.
func archiveRevokedAgent(src, dest string, paired bool, rename func(string, string) error) bool {
	if !paired {
		src += ".profile"
	}
	if err := rename(src, dest); err != nil {
		log.Printf("agent_delete: tombstone retained at its original location; archive move failed")
		return false
	}
	if paired {
		if err := rename(src+".profile", dest+".profile"); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("agent_delete: tombstone archived; previous profile move failed")
		}
	}
	return true
}

var machineSlots = make(chan struct{}, 6)

func (a *agentRegistry) serve(w http.ResponseWriter, r *http.Request) {
	select {
	case machineSlots <- struct{}{}:
		defer func() { <-machineSlots }()
	default:
		fail(w, 429, "请求繁忙")
		return
	}
	slot := strings.TrimPrefix(r.URL.Path, agentPrefix)
	fileWrite := strings.HasSuffix(slot, "/file-write")
	fileInspect := strings.HasSuffix(slot, "/file-inspect")
	if fileWrite {
		slot = strings.TrimSuffix(slot, "/file-write")
	}
	if fileInspect {
		slot = strings.TrimSuffix(slot, "/file-inspect")
	}
	if !slotPattern.MatchString(slot) || r.Host != a.host || !direct(r) {
		http.NotFound(w, r)
		return
	}
	a.mu.Lock()
	err := a.load()
	l := a.slots[slot]
	a.mu.Unlock()
	if err != nil || l == nil {
		http.NotFound(w, r)
		return
	}
	// A saved display profile alone never opens the signing interface.
	if _, err := os.Lstat(l.path); err != nil && !l.inviting() {
		http.NotFound(w, r)
		return
	}
	if fileWrite || fileInspect {
		l.serveStaticFileWrite(w, r)
		return
	}
	l.serve(w, r)
}

// A default Dot can have no grant or even no file. Bind destructive confirmations
// to this incarnation so an old tab cannot delete a newly re-added profile.
func dotRevision(s linkState) string {
	ref := s.ID
	if (s.ID == "" || s.Deleted != 0) && len(s.Audit) > 0 {
		ref = s.Audit[0].Ref
	}
	return sumHex([]byte("dot:" + ref + ":" + s.Name))
}

var historyLane = make(chan struct{}, 1)

func (a *agentRegistry) owner(w http.ResponseWriter, op string, b []byte) {
	if op == "agenthistory" {
		select {
		case historyLane <- struct{}{}:
			defer func() { <-historyLane }()
		default:
			fail(w, 429, "正在读取审计记录，请稍后重试")
			return
		}
	}
	var q struct{ Slot, Name, ID, PairID, Confirm, Revision string }
	if len(b) > 1024 || json.Unmarshal(b, &q) != nil {
		fail(w, 400, "请核对接入资料")
		return
	}
	a.mu.Lock()

	if err := a.load(); err != nil {
		a.mu.Unlock()
		fail(w, 503, "智能体记录不可用")
		return
	}
	if op == "agenthistory" && q.Slot != "" {
		l := a.slots[q.Slot]
		if l == nil {
			l = a.archived[q.Slot]
		}
		if q.Slot == "dot" {
			l = a.dot
		}
		a.mu.Unlock()
		if l == nil {
			fail(w, 404, "未找到该接入记录")
			return
		}
		l.mu.Lock()
		s, err := l.read()
		l.mu.Unlock()
		if err != nil {
			fail(w, 503, "授权记录不可用")
			return
		}

		events, gap := l.history(s)
		reply(w, 200, map[string]any{"events": events, "gap": gap, "name": s.Name, "slot": q.Slot})
		return
	}
	defer a.mu.Unlock()
	// Unclaimed automatic installs never persist, consume a slot long term, or affect Dot.
	if a.waiting != "" {
		if temp := a.slots[a.waiting]; temp != nil {
			temp.mu.Lock()
			p := temp.current(time.Now().Unix())
			if p == nil || p.key != "" {
				if _, err := os.Lstat(temp.path + ".profile"); os.IsNotExist(err) {
					delete(a.slots, a.waiting)
				}
				a.waiting = ""
			}
			temp.mu.Unlock()
		} else {
			a.waiting = ""
		}
	}
	if op == "agentinstall" {
		now := time.Now().Unix()
		slot := q.Slot
		fresh := false
		if slot == "" {
			slot = a.waiting
			if slot == "" {
				if len(a.slots) >= agentLimit {
					fail(w, 409, "名册已满，请先删除不再使用的记录")
					return
				}
				slot = newToken()[:16]
				if a.archived[slot] != nil || a.slots[slot] != nil {
					fail(w, 409, "请重试")
					return
				}
				a.slots[slot] = a.entry(slot)
				a.waiting = slot
				fresh = true
			}
		}
		l := a.slots[slot]
		if l == nil {
			fail(w, 404, "请选择未授权的智能体")
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		s, e := l.read()
		inv := l.current(now)
		if e != nil || s.Deleted != 0 || s.visibleID() != "" || (!fresh && q.Slot != "" && s.Name != q.Name) || (inv != nil && (!inv.selfRequest || inv.key != "")) {
			fail(w, 409, "接入状态已变化，请刷新")
			return
		}
		if inv == nil {
			inv = &dotInvite{id: newToken()[:32], selfRequest: true}
			l.invite = inv
		}
		if !l.joined(inv) { inv.expires = now + 300 }
		reply(w, 200, map[string]any{"slot": slot, "expires": inv.expires})
		return
	}
	if op == "agentreadd" {
		l := a.dot
		if l == nil || q.Slot != "dot" {
			fail(w, 404, "接入记录不存在")
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		s, err := l.read()
		if err != nil || s.Deleted == 0 || q.Confirm != "重新添加" || !same(q.Revision, dotRevision(s)) {
			fail(w, 409, "记录已变化，请刷新")
			return
		}
		// Write an unbound profile first. Until the old primary record is archived
		// it remains an authoritative, keyless tombstone even after a crash.
		profile := linkState{Name: s.Name, Audit: s.Audit, Trail: s.Trail}
		profile.record(time.Now().Unix(), "重新添加 Dot · 等待新配对", newToken()[:32])
		if l.save(profile) != nil || (s.ID != "" && os.Rename(l.path, l.path+".retired") != nil) {
			fail(w, 503, "未能确认重新添加结果，请刷新")
			return
		}
		l.invite = nil
		reply(w, 200, true)
		return
	}
	if op == "agentdelete" {
		l := a.slots[q.Slot]
		if q.Slot == "dot" {
			l = a.dot
		}
		if l == nil {
			fail(w, 404, "该记录不可删除")
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		s, err := l.read()
		if err != nil {
			fail(w, 503, "接入记录不可用")
			return
		}
		now := time.Now().Unix()
		pair := ""
		if inv := l.current(now); inv != nil {
			pair = inv.id
		}
		if (q.Slot == "dot" && !same(q.Revision, dotRevision(s))) || q.Confirm != "删除" || q.ID != s.visibleID() || q.Name != s.Name || q.PairID != pair || s.Deleted != 0 {
			fail(w, 409, "记录或配对状态已变更，请刷新后重新确认")
			return
		}
		l.stopRun()
		if l.sshInvalidation!=nil {l.sshInvalidation(s);l.sshInvalidation=nil}
		s.revoke(now)
		s.Deleted = now
		s.record(now, "删除智能体 · 授权和配对失效", newToken()[:32])
		if l.save(s) != nil {
			fail(w, 503, "未能确认删除结果，请刷新后检查")
			return
		}
		l.invite = nil
		if q.Slot == "dot" {
			// Keep the tombstone at the private adapter's fixed path. All legacy
			// link methods and the signed endpoint check Deleted before use.
			reply(w, 200, true)
			return
		}
		delete(a.slots, q.Slot)
		a.archived[q.Slot] = l
		// Keep the full audit. Ignore any pre-grant profile on restart and on rollback.
		dest := filepath.Join(a.dir, "removed-"+q.Slot+".json")
		if archiveRevokedAgent(l.path, dest, s.ID != "", os.Rename) {
			a.archived[q.Slot] = &machineLink{slot: q.Slot, path: dest, host: a.host}
		}
		reply(w, 200, true)
		return
	}
	if op == "agents" || op == "agentlist" || op == "agenthistory" {
		// Keep /agents unchanged for clients with the older two-tab panel cached.
		unified := op != "agents"
		rows := []map[string]any{}
		events := []map[string]any{}
		sources := []map[string]any{}
		removedDot := ""
		add := func(slot string, l *machineLink) {
			l.mu.Lock()
			s, err := l.read()
			data := l.status(s, time.Now().Unix())
			l.mu.Unlock()
			if err != nil {
				data = map[string]any{"state": "记录异常", "unavailable": true}
			} else {
				if op == "agenthistory" && len(s.Audit) > 0 {
					sources = append(sources, map[string]any{"slot": slot, "name": s.Name, "removed": s.Deleted != 0, "gap": s.Trail.Gap})
				}
				if len(s.Audit) > 3 {
					data["audit"] = s.Audit[:3]
				}
				if unified {
					for i, x := range s.Audit {
						if op != "agenthistory" && i >= 5 {
							break
						}
						events = append(events, map[string]any{"slot": slot, "name": s.Name, "at": x.At, "ref": x.Ref, "event": x.Event})
					}
				}
			}
			if slot == "dot" && err == nil {
				data["revision"] = dotRevision(s)
				if s.Deleted != 0 {
					removedDot = dotRevision(s)
					return
				}
			}
			if slot == a.waiting && s.Name == "" {
				return
			}
			if a.archived[slot] != nil {
				return
			}
			data["slot"] = slot
			rows = append(rows, data)
		}
		for slot, l := range a.slots {
			add(slot, l)
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i]["slot"].(string) < rows[j]["slot"].(string) })
		response := map[string]any{"limit": agentLimit, "origin": "https://" + a.host}
		if unified {
			if a.dot != nil {
				add("dot", a.dot)
				if removedDot != "" {
					response["removedDot"] = removedDot
				} else {
					rows = append([]map[string]any{rows[len(rows)-1]}, rows[:len(rows)-1]...)
				}
			}
			for slot, l := range a.archived {
				add(slot, l)
			}
			sort.SliceStable(events, func(i, j int) bool { return events[i]["at"].(int64) > events[j]["at"].(int64) })
			if op == "agenthistory" {
				reply(w, 200, map[string]any{"events": events[:min(120, len(events))], "sources": sources})
				return
			}
			response["events"] = events[:min(5, len(events))]
			response["tools"] = []map[string]string{{"name": "openaige_metrics", "scope": machineScope}}
			response["installers"] = installerCatalog()
		}
		response["items"] = rows
		reply(w, 200, response)
		return
	}
	if op == "agentcreate" {
		if len(a.slots) >= agentLimit {
			fail(w, 409, "接入位已满，请复用已撤销的记录")
			return
		}
		slot := newToken()[:16]
		if a.slots[slot] != nil || a.archived[slot] != nil {
			fail(w, 409, "请重试")
			return
		}
		l := a.entry(slot)
		// Only the name can be chosen at creation. A registration is not a grant.
		b, _ = json.Marshal(map[string]string{"name": q.Name})
		l.owner(w, "linkname", b)
		if _, err := os.Lstat(l.path + ".profile"); err == nil {
			a.slots[slot] = l
		}
		return
	}
	action := map[string]string{"agentpolicy": "linkpolicy", "agentstop": "linkstop", "agentstatus": "linkstatus", "agentname": "linkname", "agentinvite": "linkinvite", "agentcancel": "linkcancel", "agentapprove": "linkapprove", "agentrevoke": "linkrevoke"}[op]
	l := a.slots[q.Slot]
	if q.Slot == "dot" {
		l = a.dot
	}
	if action == "" || l == nil {
		fail(w, 404, "接入记录不存在")
		return
	}
	l.owner(w, action, b)
}
