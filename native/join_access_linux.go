//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"openaige.dev/ops/sshlease"
)

// This state never substitutes for a pairing or a lease. Losing it during
// a process restart closes the enrollment; durable operator actions still
// live in the normal serialized agent history, including on rollback.
type pendingAccess struct {
	id, pin, key, phase, epoch string
	until                      int64
	gate                       *sshlease.Gate
	seen                       map[string]int64
}

func (l *machineLink) joined(inv *dotInvite) bool {
	return l.join != nil && inv != nil && inv.id == l.join.id && inv.selfRequest
}
func (p *pendingAccess) consume(q accessFrame, now int64) bool {
	for n, t := range p.seen {
		if now > t {
			delete(p.seen, n)
		}
	}
	if _, found := p.seen[q.Nonce]; found || len(p.seen) >= 48 {
		return false
	}
	p.seen[q.Nonce] = q.At + 30
	return true
}

type ownerAccessForm struct{ Action, Slot, ID, Fingerprint, Confirm string }

func accessSlot(path string) string {
	if !strings.HasPrefix(path, agentPrefix) || !strings.HasSuffix(path, accessSuffix) {
		return ""
	}
	slot := strings.TrimSuffix(strings.TrimPrefix(path, agentPrefix), accessSuffix)
	if !slotPattern.MatchString(slot) {
		return ""
	}
	return slot
}

func (p *nativePortal) ownerAccess(w http.ResponseWriter, r *http.Request) {
	owner, ok := p.cloudOwner(r)
	if !ok || r.Method != "POST" {
		fail(w, 403, "仅允许已登录的所有者")
		return
	}
	var q ownerAccessForm
	if !decodeHostBody(w, r, &q, 1024) || !slotPattern.MatchString(q.Slot) ||
		(q.Action != "ticket" && q.Action != "approve") ||
		(q.Action == "ticket" && (q.ID != "" || q.Fingerprint != "" || q.Confirm != "")) ||
		(q.Action == "approve" && (!accessHexNonce.MatchString(q.ID) || !accessHexKey.MatchString(q.Fingerprint) || q.Confirm != "核对并授权")) {
		fail(w, 400, "请核对申请与授权范围")
		return
	}
	a := p.sshAdmission()
	current := func() bool {
		fresh, ok := p.cloudOwner(r)
		return ok && fresh == owner && r.Context().Err() == nil && p.sshCurrent(a)
	}
	link, e := p.account.agents.activeHostLink(q.Slot)
	if e != nil || link == nil {
		fail(w, 409, "申请已失效，请刷新名册")
		return
	}
	if !link.mu.TryLock() {
		fail(w, 429, "正在核对身份，请刷新名册")
		return
	}
	locked := true
	defer func() {
		if locked {
			link.mu.Unlock()
		}
	}()
	now := time.Now().Unix()
	inv := link.current(now)
	state, e := link.read()
	if e != nil || state.visibleID() != "" || state.Key != "" || state.Revoked != 0 || state.Deleted != 0 || inv == nil || !inv.selfRequest || !accessHexNonce.MatchString(inv.id) {
		fail(w, 409, "接入记录已变化，请刷新")
		return
	}
	if q.Action == "ticket" && inv.key != "" {
		fail(w, 409, "已收到申请，请先核对该身份")
		return
	}
	if !p.sshCurrent(a) {
		if q.Action == "ticket" && !link.joined(inv) {
			reply(w, 200, map[string]any{"ready": false, "reason": "broker_unavailable"})
			return
		}
		fail(w, 503, "隔离终端暂不可用，未批准")
		return
	}
	profile, ok := a.gate.InviteProfile(a.scope)
	if !ok || !current() {
		fail(w, 409, "授权环境已变化，请重新核对")
		return
	}
	pin := joinDigest("https://"+p.host, q.Slot, inv.id, profile.Scope, profile.Host, profile.CA)
	if q.Action == "ticket" {
        if !pilotClaim(a.boot,"","",""){
            fail(w,409,"本次单身份试用已使用或剩余时间不足，未创建新授权")
            return
        }
        // Re-copy never changes the identity or extends the original invitation.
		if !link.joined(inv) {
			link.join = &pendingAccess{id: inv.id, pin: pin, phase: "issued", until: inv.expires, gate: a.gate, seen: make(map[string]int64)}
		}
		j := link.join
		if j.gate != a.gate || j.pin != pin || j.until <= now || j.phase == "approving" {
			fail(w, 409, "邀请已变化，取消后重新接入")
			return
		}
		reply(w, 200, map[string]any{"ready": true, "token": q.Slot + "." + inv.id + "." + pin, "expires": j.until})
		return
	}
	j := link.join
	if !link.joined(inv) || j.phase != "offered" || j.id != q.ID || j.gate != a.gate || j.pin != pin || j.until <= now ||
		inv.key == "" || j.key != inv.key || !same(inv.fingerprint, q.Fingerprint) || !validKey(inv.key) {
		fail(w, 409, "身份或指纹已变化，未批准")
		return
	}
	key, _ := hex.DecodeString(inv.key)
	if sumHex(key) != q.Fingerprint {
		fail(w, 409, "公钥不匹配，未批准")
		return
	}
	approved := linkState{Name: state.Name, SSHOnly: &pilotIdentity{ID:inv.id,Key:inv.key,Registered:now}, Audit: state.Audit, Trail: state.Trail}
	sub, ok := sshSubject(q.Slot, approved)
	if !ok {
		fail(w, 409, "请重新核对身份")
		return
	}
	for _, b := range p.sshHistory() {
		if b.gate.Undrained(&sub) {
			fail(w, 409, "上一会话仍在关闭")
			return
		}
	}
	if !current() || !pilotClaim(a.boot,q.Slot,q.ID,q.Fingerprint){
        fail(w,409,"试用机会已使用或实例已变化，本次未配对")
        return
    }
    approved.record(now, "已核对身份 · 仅限一次隔离 SSH", inv.id)
	if !current() || link.save(approved) != nil {
		fail(w, 503, "接入结果未确认，请刷新核对")
		return
	}
	link.invite = nil
	j.phase = "approving"
	gate := a.gate
	link.sshInvalidation = func(old linkState) {
		if identity, bound := sshSubject(q.Slot, old); bound {
			if receipt, e := gate.MarkPairingInvalidated(identity); e == nil {
				go func() { _, _ = receipt() }()
			}
		}
	}
	link.mu.Unlock()
	locked = false
	// Same canonical gate and kill-on-retire semantics as manual grants.
	// This is a claim window, NOT a session timer; Gate.Begin caps the
	// actual session at the lesser of 90s and the remaining owner's window.
	grant, err := gate.EnableChecked(sub, a.scope, "", joinClaimSeconds*time.Second, current)
	link.mu.Lock()
	locked = true
	latest, readErr := link.read()
	live, bound := sshSubject(q.Slot, latest)
	sameLink := readErr == nil && bound && live == sub && link.join == j
	if err == nil && sameLink && current() && time.Now().Before(grant.Deadline) {
		latest.record(time.Now().Unix(), "已授权一次隔离终端 · 等待领取", sub.ID)
		if link.save(latest) == nil {
			j.epoch = grant.Epoch
			j.until = grant.Deadline.Unix()
			j.phase = "ready"
			reply(w, 200, map[string]any{"paired": true, "authorized": true, "claim_until": j.until})
			return
		}
	}
	// The identity-only profile may have committed. No metric scope exists. Never
	// indicate the SSH lease is open when durable audit or re-read failed.
	j.phase = "failed"
	if sameLink {
		latest.record(time.Now().Unix(), "隔离终端授权未完成 · 未确认接通", sub.ID)
		_ = link.save(latest)
	}
	if err == nil {
		if finish, e := gate.MarkWithdrawal(sub, grant.Epoch); e == nil {
			go func() { _, _ = finish() }()
		}
	}
	if !sameLink {
		fail(w, 409, "身份已变化，请直接核对名册")
		return
	}
	reply(w, 200, map[string]any{"paired": true, "authorized": false, "reason": "ssh_not_granted"})
}

var accessLane = make(chan struct{}, 4)

func (p *nativePortal) machineAccess(w http.ResponseWriter, r *http.Request, slot string) {
	h := r.Header
	if r.Method != "POST" || r.ContentLength < 1 || r.ContentLength > 1024 || len(h.Values("Content-Type")) != 1 ||
		h.Get("Content-Type") != "application/json" || len(h.Values("Origin"))+len(h.Values("Cookie"))+
		len(h.Values("Authorization"))+len(h.Values("X-Ops-CSRF")) != 0 {
		http.NotFound(w, r)
		return
	}
	select {
	case accessLane <- struct{}{}:
		defer func() { <-accessLane }()
	default:
		fail(w, 429, "busy")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(3 * time.Second))
	var q accessFrame
	parsed := decodeHostBody(w, r, &q, 1024)
	_ = rc.SetReadDeadline(time.Time{})
	deny := func() { fail(w, 403, "request_not_current") }
	now := time.Now().Unix()
	if !parsed || !q.valid("https://"+p.host, slot, now) || !validKey(q.Key) {
		deny()
		return
	}
	link, e := p.account.agents.activeHostLink(slot)
	if e != nil || link == nil {
		deny()
		return
	}
	if !link.mu.TryLock() {
		fail(w, 429, "busy")
		return
	}
	locked := true
	defer func() {
		if locked {
			link.mu.Unlock()
		}
	}()
	a := p.sshAdmission()
	j := link.join
	if j == nil || j.gate != a.gate || j.id != q.ID || j.pin != q.Pin || j.until <= now || !p.sshCurrent(a) || r.Context().Err() != nil ||
		(j.key != "" && j.key != q.Key) || !j.consume(q, now) {
		deny()
		return
	}
	s, e := link.read()
	if e != nil || s.Revoked != 0 || s.Deleted != 0 {
		deny()
		return
	}
	key, _ := hex.DecodeString(q.Key)
	fp := sha256.Sum256(key)
	res := accessReply{ID: j.id, Nonce: q.Nonce, State: "pending", Fingerprint: hex.EncodeToString(fp[:]), Until: j.until}
	inv := link.current(now)
	if s.visibleID() == "" && s.Key == "" && link.joined(inv) && j.until <= inv.expires {
		switch q.Op {
		case "prepare":
			if inv.key != "" || j.phase != "issued" && j.phase != "prepared" {
				deny()
				return
			}
			pub, ok := a.gate.InviteProfile(a.scope)
			if !ok {
				deny()
				return
			}
			j.key = q.Key
			j.phase = "prepared"
			res.Scope, res.Host, res.CA = pub.Scope, pub.Host, pub.CA
			res.State = "prepared"
		case "offer":
			if j.key != q.Key || j.phase != "prepared" || inv.key != "" {
				deny()
				return
			}
			if s.Name == "" {
				s.Name = "智能体 · " + slot[:6]
			}
			s.record(now, "收到已核对目标的智能体申请 · 等待批准", inv.id)
			if link.save(s) != nil {
				fail(w, 503, "audit_unavailable")
				return
			}
			inv.key, inv.fingerprint = q.Key, res.Fingerprint
			j.phase = "offered"
		case "watch":
			if j.phase == "prepared" && j.key == q.Key && inv.key == "" {
				res.State = "awaiting_offer"
				break
			}
			if j.phase != "offered" || q.Key != inv.key {
				deny()
				return
			}
		default:
			deny()
			return
		}
		reply(w, 200, res)
		return
	}
	if q.Op != "watch" || !s.privateSSHState(slot) || s.SSHOnly.ID != j.id || s.SSHOnly.Key != q.Key || j.key != q.Key {
		deny()
		return
	}
	if j.phase == "approving" {
		reply(w, 200, res)
		return
	}
	if j.phase != "ready" {
		deny()
		return
	}
	sub, ok := sshSubject(slot, s)
	if !ok {
		deny()
		return
	}
	res.Epoch = j.epoch
	link.mu.Unlock()
	locked = false
	// No waiting signal can revive a spent, revoked or expired generation.
	if _, e := a.gate.ApprovalFor(sub, a.scope, res.Epoch, func() bool { return p.sshCurrent(a) && r.Context().Err() == nil }); e != nil {
		deny()
		return
	}
	res.State = "ready"
	reply(w, 200, res)
}
