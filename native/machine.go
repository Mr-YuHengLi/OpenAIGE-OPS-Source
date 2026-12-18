package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const machinePath = "/machine/v1"
const machineScope = "metrics.read"
const linkTTL = 300

// One owner, one independent verifier. No browser token, client secret or metric payload on disk.
type machineLink struct {
	mu         sync.Mutex
	path       string
	slot, host string
	invite     *dotInvite
	cancel     context.CancelFunc
  sshInvalidation func(linkState)
 join *pendingAccess
}

// Invitations live only in memory. A code can propose a key, never authorize it.
type dotInvite struct {
	id, tokenHash, key, fingerprint string
	expires                         int64
	selfRequest                     bool
}
type linkEvent struct {
	At    int64  `json:"at"`
	Event string `json:"event"`
	Ref   string `json:"ref"`
}
type outstanding struct {
	Nonce, Digest string
	Until, AckBy  int64
}
type linkState struct {
 SSHOnly *pilotIdentity `json:",omitempty"`
	Policy                              *opsPolicy `json:",omitempty"`
	Task                                *opsJob    `json:",omitempty"`
	Seen                                int64      `json:",omitempty"`
	Name                                string     `json:",omitempty"`
	ID, Key                             string
	Granted, Revoked, LastAck, LastRead int64
	Receipt                             string
	Pending                             []outstanding
	Audit                               []linkEvent
	Trail                               auditTrail
	archive                             []linkEvent
	Deleted                             int64 `json:",omitempty"`
}

func (s *linkState) record(now int64, event, ref string) {
	if len(s.Audit) == 120 && (s.Trail.Seq == 0 || s.Trail.Fresh >= 120) {
		s.archive = s.Audit
		s.Trail.Fresh = 0
	}
	s.Trail.Fresh++
	s.Audit = append([]linkEvent{{now, event, ref}}, s.Audit...)
	if len(s.Audit) > 120 {
		s.Audit = s.Audit[:120]
	}
}
func (s *linkState) revoke(now int64) {
 s.SSHOnly=nil
	s.Key, s.Pending, s.Policy = "", nil, nil
	if s.ID != "" && s.Revoked == 0 {
		s.Revoked = now
	}
}

func (s linkState) view(now int64) map[string]any {
	if x:=s.SSHOnly;x!=nil {
   key,_:=hex.DecodeString(x.Key)
   return map[string]any{"id":x.ID,"name":s.Name,"state":"仅 SSH","scope":"ssh.once","fingerprint":sumHex(key),"granted":x.Registered,"revoked":0,"lastRead":0,"lastAck":0,"receipt":"","audit":s.Audit,"ttl":0}
 }
 status, scope, fp := "未授权", "", ""
	if s.Revoked != 0 {
		status = "已撤销"
	} else if s.Key != "" {
		key, _ := hex.DecodeString(s.Key)
		status, scope, fp = "连接中", machineScope, sumHex(key)
		if s.LastAck != 0 {
			status = "已连接"
		}
		if now-max(s.LastAck, s.Granted) >= linkTTL || now < max(s.LastAck, s.Granted) {
			status = "失联"
		}
	}
	return map[string]any{"id": s.ID, "name": s.Name, "state": status, "scope": scope, "fingerprint": fp,
		"granted": s.Granted, "revoked": s.Revoked, "lastAck": s.LastAck, "lastRead": s.LastRead,
		"receipt": s.Receipt, "audit": s.Audit, "ttl": linkTTL}
}
func sumHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func (l *machineLink) read() (s linkState, err error) {
	path := l.path
	fi, err := os.Lstat(path)
	profile := errors.Is(err, os.ErrNotExist)
	if profile {
		// Older releases must still see an unpaired owner after rollback.
		path += ".profile"
		fi, err = os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
	}
	if err != nil || !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0) || fi.Size() > 65536 {
		return s, errors.New("unsafe link state")
	}
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return linkState{}, errors.New("invalid link state")
	}
	if s.Deleted != 0 && (s.Key != "" || len(s.Pending) > 0 || len(s.Audit) == 0) {
		return linkState{}, errors.New("unsafe archive")
	}
	if s.SSHOnly!=nil && (!profile || !s.privateSSHState(l.slot)){return linkState{},errors.New("invalid SSH-only display profile")}
 if profile || (s.Deleted != 0 && s.ID == "") {
		if s.ID != "" || s.Key != "" || s.Granted != 0 || s.Revoked != 0 || s.LastRead != 0 || s.LastAck != 0 || len(s.Pending) != 0 || s.Receipt != "" || len(s.Audit) == 0 {
			return linkState{}, errors.New("invalid Dot profile")
		}
		return s, nil
	}
	if len(s.ID) != 32 || s.Granted == 0 ||
		(s.Revoked == 0 && !validKey(s.Key)) || (s.Revoked != 0 && s.Key != "") {
		return linkState{}, errors.New("invalid link state")
	}
	return s, nil
}

// State, replay protection, revocation and the audit entry commit together.
func (l *machineLink) save(s linkState) error {
 if s.SSHOnly!=nil && !s.privateSSHState(l.slot){return errors.New("not a standalone SSH identity")}
	dir := filepath.Dir(l.path)
	tmp, err := os.CreateTemp(dir, ".agent-link-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if len(s.archive) > 0 {
		if l.archivePage(&s) != nil {
			// An archive I/O error must never prevent revocation.
			s.Trail = auditTrail{Gap: true}
		}
	}
	if err = json.NewEncoder(tmp).Encode(s); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	path := l.path
	if s.ID == "" {
		path += ".profile"
	}
	releaseLease, err := fileWriteGrantLock(l.path)
	if err != nil {
		return err
	}
	defer releaseLease()
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func validKey(raw string) bool {
	key, err := hex.DecodeString(raw)
	return err == nil && len(key) == ed25519.PublicKeySize && !bytes.Equal(key[1:], make([]byte, 31))
}

// The owner must approve the exact key shown by the Dot signing end.
func (l *machineLink) inviting() bool {
	if !l.mu.TryLock() {
		return false
	}
	defer l.mu.Unlock()
	return l.current(time.Now().Unix()) != nil
}
func (l *machineLink) current(now int64) *dotInvite {
	if l.invite != nil && (l.invite.expires <= now || l.invite.expires > now+300) {
		l.invite = nil
	}
	return l.invite
}
func (l *machineLink) status(s linkState, now int64) map[string]any {
	data := s.view(now)
	data["auditGap"] = s.Trail.Gap
	if l.slot != "" {
		data["slot"] = l.slot
		data["operations"] = l.permissions(s, now)
		if s.Key != "" && s.LastAck > 0 && now >= s.Seen && now-s.Seen < linkTTL {
			data["state"] = "已连接"
		}
	}
	if inv := l.current(now); inv != nil && s.Key == "" {
		data["pair"] = map[string]any{"id": inv.id, "expires": inv.expires, "fingerprint": inv.fingerprint, "automatic": inv.selfRequest, "join": l.joined(inv)}
	}
	return data
}
func (l *machineLink) claimInvite(w http.ResponseWriter, q machineRequest, s linkState, now int64) {
	inv := l.current(now)
	// Installer requests carry no shared code. They can only offer a public key
	// during an owner-opened window. Only owner approval can grant access.
	valid := inv != nil && ((inv.selfRequest && l.slot != "" && q.ID == "") ||
		(!inv.selfRequest && len(q.ID) == len(l.prefix())+32 && same(inv.tokenHash, sumHex([]byte(q.ID)))))
	if s.SSHOnly!=nil || s.Key != "" || !valid || inv.key != "" || l.joined(inv) ||
		q.At < now-30 || q.At > now+30 || len(q.Nonce) != 32 || len(q.Signature) != 128 || !validKey(q.Digest) {
		fail(w, 403, "配对请求无效或已过期")
		return
	}
	key, _ := hex.DecodeString(q.Digest)
	sig, err := hex.DecodeString(q.Signature)
	if _, e := hex.DecodeString(q.Nonce); e != nil || err != nil || !ed25519.Verify(key, q.message(), sig) {
		fail(w, 403, "配对签名无效")
		return
	}
	if inv.selfRequest && s.Name == "" {
		s.Name = "Codex · " + l.slot[:6]
	}
	s.record(now, "收到配对申请 · 等待确认", inv.id)
	if l.save(s) != nil {
		fail(w, 503, "审计写入失败")
		return
	}
	inv.tokenHash, inv.key, inv.fingerprint = "", q.Digest, sumHex(key)
	reply(w, 200, map[string]any{"id": inv.id, "nonce": q.Nonce, "fingerprint": inv.fingerprint, "expires": inv.expires, "approved": false})
}

// Called only AFTER console session, origin, CSRF and forced password-change checks.
func (l *machineLink) owner(w http.ResponseWriter, op string, body []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s, err := l.read()
	if err != nil {
		fail(w, 503, "授权记录异常，已暂停接入")
		return
	}
	now := time.Now().Unix()
	if s.Deleted != 0 {
		fail(w, 404, "该记录已删除")
		return
	}
	if op == "linkstatus" {
		reply(w, 200, l.status(s, now))
		return
	}
	var q struct{ ID, PublicKey, Confirm, Name, Previous, PairID, Fingerprint string }
	if len(body) > 1024 || json.Unmarshal(body, &q) != nil || q.ID != s.visibleID() {
		fail(w, 409, "授权状态已变更，请刷新")
		return
	}
	if s.SSHOnly!=nil && op!="linkname" && op!="linkrevoke" {fail(w,403,"该试用身份仅用于一次 SSH，不授予其他能力");return}
 inv := l.current(now)
 code := ""
	switch op {
	case "linkpolicy", "linkstop":
		l.changePolicy(w, op, body, &s, now)
		return
	case "linkname":
		if q.Previous != s.Name {
			fail(w, 409, "名称已修改，请刷新")
			return
		}
		label := strings.TrimSpace(q.Name)
		if label == "" || utf8.RuneCountInString(label) > 24 || strings.IndexFunc(label, func(r rune) bool {
			return !(unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" -_·.", r))
		}) >= 0 {
			fail(w, 400, "限 1–24 个中英文字母、数字、空格或 - _ · .")
			return
		}
		s.Name = label
		event := "修改 Dot 显示名称"
		if l.slot != "" {
			event = "设置智能体名称"
		}
		s.record(now, event, newToken()[:32])
	case "linkinvite":
		if s.Key != "" || inv != nil {
			fail(w, 409, "请先撤销原授权或取消本次配对")
			return
		}
		code = l.prefix() + newToken()[:32]
		inv = &dotInvite{id: newToken()[:32], tokenHash: sumHex([]byte(code)), expires: now + 300}
		s.record(now, "生成一次性配对码", inv.id)
	case "linkcancel", "linkapprove":
		if s.Key != "" || inv == nil || q.PairID != inv.id {
			fail(w, 409, "配对已变更或到期，请刷新")
			return
		}
		if op == "linkapprove" {
			if l.joined(inv) || inv.key == "" || !same(q.Fingerprint, inv.fingerprint) || q.Confirm != "只读" {
				fail(w, 409, "请核对完整指纹，确认只读权限")
				return
			}
			s = linkState{Name: s.Name, ID: inv.id, Key: inv.key, Granted: now, Audit: s.Audit, Trail: s.Trail}
			s.record(now, "配对通过 · 只读指标", s.ID)
		} else {
			s.record(now, "取消配对", inv.id)
		}
		inv = nil
	case "linkgrant":
		if inv != nil || s.Key != "" || q.Confirm != "只读" || len(q.PublicKey) != 71 || q.PublicKey[:7] != "oa1pub_" || !validKey(q.PublicKey[7:]) {
			fail(w, 400, "请核对机器公钥及只读授权；换钥前须先撤销")
			return
		}
		s = linkState{Name: s.Name, ID: newToken()[:32], Key: q.PublicKey[7:], Granted: now, Audit: s.Audit, Trail: s.Trail}
		s.record(now, "授权 · 只读指标", s.ID)
	case "linkrevoke":
		if (s.Key == "" && s.SSHOnly==nil) || q.Confirm != "撤销" {
			fail(w, 409, "请核对撤销操作")
			return
		}
		revokeID:=s.visibleID()
		l.stopRun()
		if l.sshInvalidation!=nil {l.sshInvalidation(s);l.sshInvalidation=nil}
		s.revoke(now)
		s.record(now, "撤销授权", revokeID)
		inv = nil
	default:
		fail(w, 400, "操作无效")
		return
	}
	if l.save(s) != nil {
		fail(w, 503, "未能确认授权记录，请刷新")
		return
	}
	l.invite = inv
	resp := l.status(s, now)
	if code != "" {
		resp["code"] = code
	}
	reply(w, 200, resp)
}

func (l *machineLink) prefix() string {
	if l.slot == "" {
		return "DOT-"
	}
	return "OPS-" + l.slot + "-"
}
func (l *machineLink) address() (string, string) {
	if l.slot == "" {
		return domain, machinePath
	}
	return l.host, agentPrefix + l.slot
}

type machineRequest struct {
	audience  string
	ID        string `json:"id"`
	Op        string `json:"op"`
	At        int64  `json:"at"`
	Nonce     string `json:"nonce"`
	Digest    string `json:"digest"`
	Signature string `json:"signature"`
}

func (q machineRequest) message() []byte {
	endpoint := q.audience
	if endpoint == "" {
		endpoint = "https://" + domain + machinePath
	}
	return []byte("OA-MCP/1\n" + endpoint + "\n" + q.ID + "\n" + q.Op + "\n" +
		strconv.FormatInt(q.At, 10) + "\n" + q.Nonce + "\n" + q.Digest)
}
func (q machineRequest) valid(s linkState) bool {
	if s.SSHOnly!=nil || s.Key == "" || s.Revoked != 0 || q.ID != s.ID || len(q.Nonce) != 32 || len(q.Signature) != 128 ||
		(q.Op != machineScope && q.Op != "receipt" && !validOperation(q)) || (q.Op == machineScope && q.Digest != "") || (q.Op == "receipt" && len(q.Digest) != 64) {
		return false
	}
	if _, err := hex.DecodeString(q.Nonce + q.Digest); err != nil {
		return false
	}
	pub, err := hex.DecodeString(s.Key)
	sig, e := hex.DecodeString(q.Signature)
	return e == nil && err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, q.message(), sig)
}
func sampleHost(parent context.Context) (json.RawMessage, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", filepath.Join(filepath.Dir(exe), "ops.py"), "sample").Output()
	if err != nil || !json.Valid(b) || len(b) > 4096 {
		return nil, errors.New("sample failed")
	}
	return b, nil
}

func (l *machineLink) serve(w http.ResponseWriter, r *http.Request) {
	host, path := l.address()
	if !direct(r) || r.Host != host || r.Method != "POST" || r.URL.RequestURI() != path ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cookie") != "" ||
		r.Header.Get("Origin") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Ops-CSRF") != "" {
		fail(w, 403, "入口无效")
		return
	}
	var q machineRequest
	q.audience = "https://" + host + path
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
		fail(w, 400, "请求格式错误")
		return
	}
	if !l.mu.TryLock() {
		fail(w, 429, "稍后重试")
		return
	}
	defer l.mu.Unlock()
	s, err := l.read()
	if err != nil {
		fail(w, 503, "接入暂停")
		return
	}
	now := time.Now().Unix()
	if s.Deleted != 0 {
		http.NotFound(w, r)
		return
	}
	if s.SSHOnly!=nil{http.NotFound(w,r);return}
 if q.Op == "pair" {
		l.claimInvite(w, q, s, now)
		return
	}
	if s.ID == "" && l.current(now) == nil {
		http.NotFound(w, r)
		return
	}
	if (l.slot == "" && validOperation(q)) || !q.valid(s) {
		fail(w, 403, "未获授权")
		return
	}
	reject := func(code int, reason string) {
		// Aggregate identical rejections: only signed requests may append to this file.
		if len(s.Audit) == 0 || s.Audit[0].Event != reason || now-s.Audit[0].At >= 60 {
			s.record(now, reason, q.Nonce)
			if l.save(s) != nil {
				fail(w, 503, "审计写入失败")
				return
			}
		}
		fail(w, code, reason)
	}
	if q.At < now-30 || q.At > now+30 {
		reject(401, "时钟偏差过大")
		return
	}
	active := s.Pending[:0]
	for _, p := range s.Pending {
		if p.Until >= now {
			active = append(active, p)
		}
	}
	s.Pending = active
	for i, p := range s.Pending {
		if p.Nonce != q.Nonce {
			continue
		}
		if q.Op != "receipt" || now > p.AckBy || !same(p.Digest, q.Digest) {
			reject(409, "重复或无效回执")
			return
		}
		s.Pending[i].Digest = ""
		s.LastAck, s.Receipt = now, q.Digest
		s.record(now, "收到指标回执", q.Nonce)
		if l.save(s) != nil {
			fail(w, 503, "审计写入失败")
			return
		}
		reply(w, 200, map[string]any{"id": s.ID, "nonce": q.Nonce, "digest": s.Receipt, "ackAt": now})
		return
	}
	if validOperation(q) {
		l.executeOperation(w, q, &s, now, reject)
		return
	}
	if q.Op != "metrics.read" {
		reject(409, "回执已失效")
		return
	}
	if now-s.LastRead < 3 || pendingLaneCount(s.Pending, false) >= 24 {
		fail(w, 429, "采样间隔至少 3 秒")
		return
	}
	data, err := sampleHost(r.Context())
	if err != nil {
		reject(503, "指标采样失败")
		return
	}
	// Only a client that received this fresh challenge and the exact response can acknowledge it.
	body, err := json.Marshal(map[string]any{"id": s.ID, "nonce": q.Nonce, "challenge": newToken(), "metrics": data})
	if err != nil {
		reject(503, "采样结果无效")
		return
	}
	s.Pending = append(s.Pending, outstanding{q.Nonce, sumHex(body), now + 65, now + 45})
	s.LastRead = now
	s.record(now, "读取主机指标", q.Nonce)
	if l.save(s) != nil {
		fail(w, 503, "审计写入失败")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(body)
}
