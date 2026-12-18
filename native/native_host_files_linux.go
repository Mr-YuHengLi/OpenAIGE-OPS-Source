package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const fileOwnerPath = "/api/host-files"
const fileAgentSuffix = "/host-files"
const fileSocket = "/run/oa-host-files-broker/files.sock"
const filePeer = "oa-host-files-broker"
const filesWireLimit = 450000
const filesContentMax = 65536

var fileDoc = regexp.MustCompile("^(?:note|runbook|checklist|handoff)-[a-z0-9][a-z0-9-]{0,35}\\.(?:txt|md)$")
var fileDecodeLane = make(chan struct{}, 4)
var fileDeadlineSetWarn, fileDeadlineResetWarn sync.Once

func localHostFiles() *hostBridge {
	u, e := user.Lookup(filePeer)
	if e != nil {
		return nil
	}
	id, e := strconv.ParseUint(u.Uid, 10, 32)
	if e != nil || id == 0 || id == uint64(os.Geteuid()) {
		return nil
	}
	return &hostBridge{fileSocket, uint32(id)}
}
func fileSlot(p string) string {
	if !strings.HasPrefix(p, agentPrefix) || !strings.HasSuffix(p, fileAgentSuffix) {
		return ""
	}
	slot := strings.TrimSuffix(strings.TrimPrefix(p, agentPrefix), fileAgentSuffix)
	if !slotPattern.MatchString(slot) {
		return ""
	}
	return slot
}

type filesOwner struct {
	Op          string         `json:"op"`
	Slot        string         `json:"slot"`
	Prior       string         `json:"prior,omitempty"`
	Workspace   string         `json:"workspace,omitempty"`
	Permissions []string       `json:"permissions,omitempty"`
	Term        map[string]any `json:"term,omitempty"`
}

func (p *nativePortal) ownerFiles(w http.ResponseWriter, r *http.Request) {
	owner, ok := p.cloudOwner(r)
	if !ok || r.Method != "POST" {
		fail(w, 403, "仅允许已登录所有者")
		return
	}
	var q filesOwner
	if !decodeHostBody(w, r, &q, 3072) || !slotPattern.MatchString(q.Slot) || q.Prior != "" && !installerDigest.MatchString(q.Prior) {
		fail(w, 400, "运维目录授权参数无效")
		return
	}
	switch q.Op {
	case "view":
		if q.Prior != "" || q.Workspace != "" || q.Permissions != nil || q.Term != nil {
			fail(w, 400, "请求参数无效")
			return
		}
	case "grant":
		if !serviceID.MatchString(q.Workspace) || len(q.Permissions) < 1 || len(q.Permissions) > 4 || len(q.Term) < 1 {
			fail(w, 400, "请选择运维目录和操作")
			return
		}
	case "revoke":
		if q.Prior == "" || q.Workspace != "" || q.Permissions != nil || q.Term != nil {
			fail(w, 400, "现有授权不存在")
			return
		}
	default:
		fail(w, 404, "不支持该授权方式")
		return
	}
	l, registryErr := p.account.agents.activeHostLink(q.Slot)
	if registryErr != nil {
		fail(w, 503, "agent registry unavailable")
		return
	}
	if l == nil {
		fail(w, 403, "agent not paired")
		return
	}
	if !l.mu.TryLock() {
		fail(w, 429, "连接正在处理，请刷新")
		return
	}
	defer l.mu.Unlock()
	s, e := l.read()
	id, bound := hostIdentity(q.Slot, s)
	if o, ok := p.cloudOwner(r); !ok || o != owner {
		fail(w, 403, "所有者会话已失效")
		return
	}
	if e != nil || !bound {
		fail(w, 403, "仅限已配对连接")
		return
	}
	if p.fileOps == nil {
		if q.Op == "view" {
			reply(w, 200, map[string]any{"ready": false, "workspaces": []any{}, "grant": nil})
			return
		}
		fail(w, 503, "未登记运维目录")
		return
	}
	req := map[string]any{"action": q.Op, "slot": q.Slot, "fingerprint": id}
	if q.Op != "view" {
		req["prior"] = q.Prior
	}
	if q.Op == "grant" {
		req["workspace"], req["permissions"], req["term"] = q.Workspace, q.Permissions, q.Term
	}
	result, e := p.fileOps.sendBound(r.Context(), req, filesWireLimit)
	if e != nil && q.Op == "view" {
		reply(w, 200, map[string]any{"ready": false, "workspaces": []any{}, "grant": nil, "phase": "unavailable"})
		return
	}
	hostReturn(w, result, e, "")
}

type filesFrame struct {
	ID        string `json:"id"`
	Op        string `json:"op"`
	At        int64  `json:"at"`
	Nonce     string `json:"nonce"`
	Digest    string `json:"digest"`
	Signature string `json:"signature"`
	Host      string `json:"host"`
	Epoch     string `json:"epoch"`
	Workspace string `json:"workspace"`
	Name      string `json:"name"`
	ETag      string `json:"etag"`
	Content   string `json:"content"`
	Confirmed bool   `json:"confirmed"`
}

func (q filesFrame) decoded() (string, bool) {
	if !hostID.MatchString(q.ID) || !hostID.MatchString(q.Nonce) || !installerDigest.MatchString(q.Digest) || len(q.Signature) != 128 ||
		len(q.Content) > filesContentMax || !utf8.ValidString(q.Content) || !strings.HasPrefix(q.Op, "host.files.") {
		return "", false
	}
	kind := strings.TrimPrefix(q.Op, "host.files.")
	if q.Digest != sumHex([]byte("OA-HOST-FILES/1\n"+q.Host+"\n"+q.Epoch+"\n"+q.Workspace+"\n"+q.Name+"\n"+q.ETag+"\n"+sumHex([]byte(q.Content))+"\n"+strconv.FormatBool(q.Confirmed))) {
		return "", false
	}
	if kind == "info" {
		return kind, q.Host == "" && q.Epoch == "" && q.Workspace == "" && q.Name == "" && q.ETag == "" && q.Content == "" && !q.Confirmed
	}
	if !hostID.MatchString(q.Host) || !installerDigest.MatchString(q.Epoch) || !serviceID.MatchString(q.Workspace) {
		return "", false
	}
	if kind == "list" {
		return kind, q.Name == "" && q.ETag == "" && q.Content == "" && !q.Confirmed
	}
	if !fileDoc.MatchString(q.Name) {
		return "", false
	}
	if kind == "read" {
		return kind, q.ETag == "" && q.Content == "" && !q.Confirmed
	}
	if !installerDigest.MatchString(q.ETag) || !q.Confirmed {
		return "", false
	}
	if kind == "restore" {
		return kind, q.Content == ""
	}
	return kind, kind == "write"
}
func (p *nativePortal) agentFiles(w http.ResponseWriter, r *http.Request, slot string) {
	h := r.Header
	if r.Method != "POST" || r.ContentLength < 1 || r.ContentLength > filesWireLimit ||
		len(h.Values("Content-Type")) != 1 || h.Get("Content-Type") != "application/json" || len(h.Values("Origin"))+len(h.Values("Cookie"))+
		len(h.Values("Authorization"))+len(h.Values("X-Ops-CSRF")) != 0 {
		http.NotFound(w, r)
		return
	}
	select {
	case fileDecodeLane <- struct{}{}:
	default:
		fail(w, 429, "运维目录请求繁忙")
		return
	}
	defer func() { <-fileDecodeLane }()
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		fileDeadlineSetWarn.Do(func() { log.Print("host_files read_deadline_setup_unavailable") })
		fail(w, 503, "运维目录读取时限不可用")
		return
	}
	var q filesFrame
	valid := decodeHostBody(w, r, &q, filesWireLimit)
	if err := rc.SetReadDeadline(time.Time{}); err != nil {
		fileDeadlineResetWarn.Do(func() { log.Print("host_files read_deadline_reset_unavailable") })
		fail(w, 503, "运维目录读取时限不可用")
		return
	}
	if !valid {
		fail(w, 400, "运维目录签名格式无效")
		return
	}
	kind, valid := q.decoded()
	if !valid {
		fail(w, 403, "运维目录签名内容不匹配")
		return
	}
	l, registryErr := p.account.agents.activeHostLink(slot)
	if registryErr != nil {
		fail(w, 503, "agent registry unavailable")
		return
	}
	if l == nil {
		fail(w, 403, "agent not paired")
		return
	}
	if !l.mu.TryLock() {
		fail(w, 429, "连接正在处理")
		return
	}
	defer l.mu.Unlock()
	s, e := l.read()
	id, bound := hostIdentity(slot, s)
	now := time.Now().Unix()
	if e != nil || !bound || s.ID != q.ID || q.At < now-30 || q.At > now+30 || !p.enabled() {
		fail(w, 403, "运维目录连接身份无效")
		return
	}
	pub, ep := hex.DecodeString(s.Key)
	sig, es := hex.DecodeString(q.Signature)
	frame := machineRequest{audience: "https://" + p.host + r.URL.Path, ID: q.ID, Op: q.Op, At: q.At, Nonce: q.Nonce, Digest: q.Digest, Signature: q.Signature}
	if ep != nil || len(pub) != ed25519.PublicKeySize || es != nil || !ed25519.Verify(ed25519.PublicKey(pub), frame.message(), sig) {
		fail(w, 403, "运维目录签名无效")
		return
	}
	kept := s.Pending[:0]
	for _, pending := range s.Pending {
		if pending.Until >= now {
			if pending.Nonce == q.Nonce {
				fail(w, 409, "请求已用过")
				return
			}
			kept = append(kept, pending)
		}
	}
	if pendingLaneCount(kept, false) >= 24 {
		fail(w, 429, "连接请求繁忙")
		return
	}
	if p.fileOps == nil {
		if kind == "info" {
			reply(w, 200, map[string]any{"nonce": q.Nonce, "data": map[string]any{"host": "", "workspace": "", "epoch": "", "term": nil, "permissions": []any{}}})
			return
		}
		fail(w, 503, "运维目录未登记")
		return
	}
	s.Pending = append(kept, outstanding{Nonce: q.Nonce, Until: now + 65})
	if l.save(s) != nil {
		fail(w, 503, "请求状态不可用")
		return
	}
	req := map[string]any{"action": kind, "slot": slot, "fingerprint": id}
	if kind != "info" {
		req["host"], req["epoch"], req["workspace"] = q.Host, q.Epoch, q.Workspace
	}
	if kind == "read" || kind == "write" || kind == "restore" {
		req["name"] = q.Name
	}
	if kind == "write" || kind == "restore" {
		req["etag"], req["confirmed"], req["ref"] = q.ETag, q.Confirmed, q.Nonce
	}
	if kind == "write" {
		req["content"] = q.Content
	}
	result, e := p.fileOps.sendBound(r.Context(), req, filesWireLimit)
	hostReturn(w, result, e, q.Nonce)
}
