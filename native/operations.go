package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// One revocable capability per client. Only the owner can choose a resource.
// Epoch changes invalidate already signed requests, even if the same grant is restored.
type opsPolicy struct {
	Actions          []string `json:"grants,omitempty"`
	Name             string   `json:"name"`
	Mode             string   `json:"mode"`
	Release          string   `json:"release"`
	Stage            string   `json:"stage"`
	Identity         string   `json:"identity"`
	Epoch            string   `json:"epoch"`
	Expires          int64    `json:"expires"`
	Back             string   `json:"back"`
	StaticGeneration string   `json:"staticGeneration,omitempty"`
	SiteAvailability bool `json:"siteAvailability,omitempty"`
	SitePauseVersion string `json:"sitePauseVersion,omitempty"`
}
type opsJob struct {
	Ref    string `json:"ref"`
	Action string `json:"action"`
	State  string `json:"state"`
	At     int64  `json:"at"`
	Name   string `json:"name"`
}

func validOperation(q machineRequest) bool {
	switch q.Op {
	case "ops.info":
		return q.Digest == ""
	case "app.status", "app.logs", "app.restart", "site.publish", "site.rollback", sitePause, siteResume:
		return len(q.Digest) == 64
	}
	return false
}
func validGrants(mode string, a []string) bool {
	if mode != "custom" {
		return len(a) == 0 && (mode == "inspect" || mode == "restart" || mode == "publish" || mode == "operate")
	}
	if len(a) < 1 || len(a) > 6 {
		return false
	}
	seen := map[string]bool{}
	for _, k := range a {
		if seen[k] || (k != "read" && k != "restart" && k != "publish" && k != "rollback" && k != fileWriteGrant && k != fileOrganizeGrant) {
			return false
		}
		seen[k] = true
	}
	return !seen["rollback"] || seen["publish"]
}
func releaseGrant(mode string, actions []string) bool {
	return mode == "publish" || mode == "operate" || mode == "custom" && slices.Contains(actions, "publish")
}
func (p *opsPolicy) live(now int64) bool {
	return p != nil && p.Expires > now && len(p.Epoch) == 64 && handle.MatchString(p.Name) && revision.MatchString(p.Release) && len(p.Identity) == 64 && validGrants(p.Mode, p.Actions)
}
func (p *opsPolicy) allows(op string) bool {
	if !validGrants(p.Mode, p.Actions) {
		return false
	}
	custom := p.Mode == "custom"
 if availabilityOp(op) {
  if !custom||!p.SiteAvailability||!slices.Contains(p.Actions,"read"){return false}
  if op==sitePause{return p.SitePauseVersion==""}
  return revision.MatchString(p.SitePauseVersion)
 }
 if p.SitePauseVersion!=""&&op!="app.status"&&op!="app.logs"{return false}
 switch op {
	case "app.status", "app.logs":
		return !custom || slices.Contains(p.Actions, "read")
	case "app.restart":
		return p.Mode == "restart" || p.Mode == "operate" || custom && slices.Contains(p.Actions, "restart")
	case "site.publish":
		return releaseGrant(p.Mode, p.Actions) && p.Back == "" && revision.MatchString(p.Stage)
	case "site.rollback":
		return releaseGrant(p.Mode, p.Actions) && (!custom || slices.Contains(p.Actions, "rollback")) && revision.MatchString(p.Back)
	}
	return false
}

// The owner UI and the mutation endpoint use the same server clock.
// declaredGrants reports the capabilities the owner approved, not the
// operations remaining after a one-time publish or rollback.
func declaredGrants(p opsPolicy) []string {
	if p.Mode == "custom" {
		return p.Actions
	}
	grants := []string{"read"}
	if p.Mode == "restart" || p.Mode == "operate" {
		grants = append(grants, "restart")
	}
	if p.Mode == "publish" || p.Mode == "operate" {
		grants = append(grants, "publish", "rollback")
	}
	return grants
}

func freshOperationsProof(s linkState, now int64) bool {
	return s.LastAck > 0 && s.LastAck <= now && now-s.LastAck < linkTTL &&
		s.Seen > 0 && s.Seen <= now && now-s.Seen < linkTTL
}

func editGrants(prior opsPolicy, grants []string, stage string) (updated, verify opsPolicy, extra bool, err error) {
	if !validGrants("custom", grants) {
		return updated, verify, false, errors.New("invalid permissions")
	}
	updated = prior
	updated.Mode, updated.Actions, updated.Epoch = "custom", slices.Clone(grants), newToken()
	old := declaredGrants(prior)
	var added []string
	for _, g := range grants {
		if !slices.Contains(old, g) {
			added = append(added, g)
		}
	}
	newPublish := slices.Contains(added, "publish")
	if (newPublish && !revision.MatchString(stage)) || (!newPublish && stage != "") {
		return updated, verify, false, errors.New("invalid release selection")
	}
	if newPublish {
		updated.Stage, updated.Back = stage, ""
	}
	if !slices.Contains(grants, "publish") {
		updated.Stage, updated.Back = "", ""
	}
	if len(added) == 0 {
		return updated, verify, false, nil
	}
	// Recheck current target identity and new operations; never replay a
	// previously consumed publishing approval.
	verify = updated
	verify.Actions, verify.Stage, verify.Back = []string{"read"}, "", ""
	if slices.Contains(added, "restart") {
		verify.Actions = append(verify.Actions, "restart")
	}
	if newPublish {
		verify.Actions = append(verify.Actions, "publish")
		verify.Stage = stage
	}
	return updated, verify, true, nil
}

func (l *machineLink) readiness(s linkState, now int64) string {
	switch {
	case l.slot == "" || s.Key == "" || s.Deleted != 0 || s.Revoked != 0:
		return "inactive"
	case l.cancel != nil:
		return "busy"
	case s.Policy.live(now) && !l.uncertain(s):
		return "granted"
	case s.LastAck <= 0 || s.LastAck > now || now-s.LastAck >= linkTTL:
		return "receipt"
	case s.Seen <= 0:
		return "unverified"
	case s.Seen > now || now-s.Seen >= linkTTL:
		return "expired"
	default:
		return "ready"
	}
}

func (l *machineLink) permissions(s linkState, now int64) map[string]any {
	m := map[string]any{"staticFileWrite": l.slot != "" && staticControls(filepath.Dir(l.path)).current().Enabled, "seen": s.Seen, "readiness": l.readiness(s, now), "editReady": freshOperationsProof(s, now)}
	if m["readiness"] == "ready" {
		m["validUntil"] = min(s.Seen, s.LastAck) + linkTTL
	}
	if s.Task != nil {
		t := *s.Task
		if t.State == "running" && l.cancel == nil {
			t.State = "interrupted"
		}
		m["task"] = t
	}
	if s.Policy.live(now) && s.Key != "" && !l.uncertain(s) {
		m["policy"] = s.Policy
		m["staticGrantActive"] = l.staticPolicyAllowed(*s.Policy)
		if m["staticGrantActive"] == true {
			m["staticTextWrite"] = slices.Contains(s.Policy.Actions, fileWriteGrant)
			m["staticTextOrganize"] = slices.Contains(s.Policy.Actions, fileOrganizeGrant)
		}
		var actions []string
		for _, op := range []string{"app.status", "app.logs", "app.restart", "site.publish", "site.rollback",sitePause,siteResume} {
			if s.Policy.allows(op) {
				actions = append(actions, op)
			}
		}
		m["actions"] = actions
	}
	return m
}

func (l *machineLink) uncertain(s linkState) bool {
	return s.Task != nil && s.Task.State == "running" && l.cancel == nil
}
func (l *machineLink) stopRun() {
	if l.cancel != nil {
		l.cancel()
	}
}
func (l *machineLink) changePolicy(w http.ResponseWriter, op string, body []byte, s *linkState, now int64) {
	var q struct {
		Name, Mode, Release, Stage, Previous, Confirm, Ref, Slot string
		StaticGeneration                                         *string
		SiteAvailability                                         *bool
		Hours                                                    int
		Grants                                                   []string
	}
	if l.slot == "" || s.Key == "" || s.Revoked != 0 || json.Unmarshal(body, &q) != nil || q.Slot != l.slot {
		fail(w, 403, "需要独立有效授权")
		return
	}
	previous := ""
	if s.Policy.live(now) && !l.uncertain(*s) {
		previous = s.Policy.Epoch
	}
	if q.Previous != previous {
		fail(w, 409, "权限已变更，请刷新")
		return
	}
	ref := newToken()[:32]
	hasRelease := releaseGrant(q.Mode, q.Grants)
	generation := ""
	if slices.Contains(q.Grants, fileWriteGrant) || slices.Contains(q.Grants, fileOrganizeGrant) {
		select {
		case operationLane <- struct{}{}:
			defer func() { <-operationLane }()
		default:
			fail(w, 429, "operation pending")
			return
		}
		v := staticControls(filepath.Dir(l.path)).current()
		if !v.Enabled {
			fail(w, 403, "static file write unavailable")
			return
		}
		generation = v.Generation
		if q.StaticGeneration != nil && (!installerDigest.MatchString(*q.StaticGeneration) || !same(*q.StaticGeneration, generation)) {
			fail(w, 409, "static controls changed; review before granting")
			return
		}
		// A former grant is never silently revived by saving unchanged checkboxes.
		if s.Policy != nil && hasStaticGrants(s.Policy.Actions) && !staticGrantAllowed(v, s.Policy.StaticGeneration) {
			fail(w, 409, "remove prior static checkboxes before granting again")
			return
		}
	}

	switch {
	case op == "linkstop":
		if s.Task == nil || l.cancel == nil || q.Ref != s.Task.Ref || q.Confirm != "中止" {
			fail(w, 409, "运行状态变化")
			return
		}
		l.stopRun()
		s.record(now, "所有者申请中止 · 已提交的变更需复核", q.Ref)
	case q.Mode == "off" && q.Confirm == "收回" && previous != "":
		l.stopRun()
		s.record(now, "收回运维权限 · "+s.Policy.Name, ref)
		s.Policy = nil
	case q.Confirm == "保存修改":
		if previous == "" || l.cancel != nil || l.uncertain(*s) || q.Mode != "custom" || q.Hours != 0 ||
			q.Name != s.Policy.Name || q.Release != s.Policy.Release {
			fail(w, 409, "权限或任务已变化，请刷新")
			return
		}
		p, verify, extra, err := editGrants(*s.Policy, q.Grants, q.Stage)
		if err != nil {
			fail(w, 400, "请核对勾选范围及发布版本")
			return
		}
		if q.SiteAvailability!=nil {
    if *q.SiteAvailability&&!slices.Contains(p.Actions,"read"){fail(w,400,"暂停或恢复需要同时授予读取");return}
    if *q.SiteAvailability&&!p.SiteAvailability{
      p.SiteAvailability=true;verify.SiteAvailability=true;extra=true
      if len(verify.Actions)==0{verify=p;verify.Actions=[]string{"read"};verify.Stage,verify.Back="",""}
    }else if !*q.SiteAvailability {
      p.SiteAvailability=false;p.SitePauseVersion=""
    }
   }
   if !slices.Contains(p.Actions,"read"){p.SiteAvailability=false;p.SitePauseVersion=""}
   if extra {
     if !freshOperationsProof(*s, now) {
				fail(w, 409, "新增权限前，请让该智能体更新指标回执并查询当前能力")
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result, e := runScoped(ctx, "plan", verify, l.slot, ref)
			if e != nil || !same(result.Identity, p.Identity) {
				fail(w, 409, "站点状态已变化，原权限未修改")
				return
			}
		}
		p.StaticGeneration = generation
		s.Policy = &p
		s.record(now, "修改运维权限 · "+p.Name+" · "+strings.Join(p.Actions, ",")+availabilityAudit(p), ref)
	default:
		if l.readiness(*s, now) != "ready" || q.Confirm != "限时授权" || (q.Hours != 1 && q.Hours != 24) ||
			!handle.MatchString(q.Name) || !revision.MatchString(q.Release) || (hasRelease && !revision.MatchString(q.Stage)) || (!hasRelease && q.Stage != "") ||
			!validGrants(q.Mode, q.Grants) {
			fail(w, 409, "请先验证回执和能力，核对站点、版本及授权范围")
			return
		}
		wants:=q.SiteAvailability!=nil&&*q.SiteAvailability
   if wants&&(q.Mode!="custom"||!slices.Contains(q.Grants,"read")){fail(w,400,"暂停或恢复需要同时授予读取");return}
   p := opsPolicy{Actions:q.Grants,Name:q.Name,Mode:q.Mode,Release:q.Release,Stage:q.Stage,Epoch:newToken(),Expires:now+int64(q.Hours)*3600,SiteAvailability:wants}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		result, e := runScoped(ctx, "plan", p, l.slot, ref)
		if e != nil || len(result.Identity) != 64 {
			fail(w, 409, "站点或版本不再适用，未授予权限")
			return
		}
		p.Identity = result.Identity
		p.StaticGeneration = generation
		if l.uncertain(*s) {
			s.Task.State = "interrupted"
		}
		s.Policy = &p
		scope := p.Mode
		if len(p.Actions) > 0 {
			scope += ":" + strings.Join(p.Actions, ",")+availabilityAudit(p)
		}
		s.record(now, "限时授权 · "+p.Name+" · "+scope+" · "+p.Release+" "+p.Stage, ref)
	}
	if l.save(*s) != nil {
		fail(w, 503, "授权记录写入失败，请刷新")
		return
	}
	log.Printf("owner policy agent=%s event=%s ref=%s", l.slot, s.Audit[0].Event, ref)
	reply(w, 200, l.status(*s, now))
}

type opsResult struct {
	Identity, Release, Back, PauseVersion string
	Data                    map[string]any
}

var operationLane = make(chan struct{}, 1)
var inspectionLanes = make(chan struct{}, 2)

func runScoped(ctx context.Context, op string, p opsPolicy, slot, ref string) (result opsResult, err error) {
	exe, e := os.Executable()
	if e != nil {
		return result, e
	}
	b, _ := json.Marshal(map[string]any{"action": op, "policy": p, "slot": slot, "ref": ref})
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", filepath.Join(filepath.Dir(exe), "ops.py"), "scoped")
	cmd.Stdin = bytes.NewReader(b)
	cmd.WaitDelay = time.Second
	raw, err := runWorkerStdout(cmd, 5400)
	if err != nil || len(raw) > 5400 || json.Unmarshal(raw, &result) != nil || !revision.MatchString(result.Release) {
		return result, errors.New("未能核对目标与执行结果")
	}
	return result, nil
}

func (l *machineLink) executeOperation(w http.ResponseWriter, q machineRequest, s *linkState, now int64, reject func(int, string)) {
	if l.slot == "" || s.Revoked != 0 {
		reject(403, "仅通用客户端")
		return
	}
	if pendingLaneCount(s.Pending, false) >= 24 {
		fail(w, 429, "请稍后重试")
		return
	}
	s.Pending = append(s.Pending, outstanding{Nonce: q.Nonce, Until: now + 65})
	response := map[string]any{"id": s.ID, "nonce": q.Nonce, "action": q.Op}
	if q.Op == "ops.info" {
		if s.Seen == 0 || s.Seen > now || now-s.Seen >= linkTTL {
			s.record(now, "已核验客户端能力", q.Nonce)
		}
		s.Seen = now
	} else {
		if l.uncertain(*s) || !s.Policy.live(now) || !same(q.Digest, s.Policy.Epoch) || !s.Policy.allows(q.Op) {
			reject(403, "未获授权 · "+q.Op)
			return
		}
		p := *s.Policy
		if q.Op == "app.status" || q.Op == "app.logs" {
			select {
			case inspectionLanes <- struct{}{}:
				defer func() { <-inspectionLanes }()
			default:
				fail(w, 429, "查询繁忙")
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result, e := runScoped(ctx, q.Op, p, l.slot, q.Nonce)
			if e != nil || !p.live(time.Now().Unix()) {
				reject(409, "资源变化或读取失败，请复核")
				return
			}
			response["data"] = result.Data
			s.record(now, "读取 · "+p.Name+" · "+q.Op, q.Nonce)
		} else {
			if l.cancel != nil || p.Expires-now < 30 || s.Task != nil && now-s.Task.At < 5 {
				reject(409, "任务运行中、操作过快或授权即将结束")
				return
			}
			select {
			case operationLane <- struct{}{}:
			default:
				reject(409, "其他变更进行中，本次未排队")
				return
			}
			s.Task = &opsJob{Ref: q.Nonce, Action: q.Op, State: "running", At: now, Name: p.Name}
			s.record(now, "开始 · "+p.Name+" · "+q.Op, q.Nonce)
			if l.save(*s) != nil {
				<-operationLane
				fail(w, 503, "审计写入失败")
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			l.cancel = cancel
			log.Printf("agent=%s action=%s site=%s task=%s start", l.slot, q.Op, p.Name, q.Nonce)
			go l.finishOperation(ctx, cancel, q, p, s.Key)
			response["operations"] = l.permissions(*s, now)
			reply(w, 200, response)
			return
		}
	}
	if l.save(*s) != nil {
		fail(w, 503, "审计写入失败")
		return
	}
	response["operations"] = l.permissions(*s, now)
	reply(w, 200, response)
}

func (l *machineLink) finishOperation(ctx context.Context, cancel context.CancelFunc, q machineRequest, p opsPolicy, key string) {
 defer func(){cancel();<-operationLane}()
 var result opsResult
 var err error
 if availabilityOp(q.Op){result,err=runSiteAvailability(ctx,q,p,l.slot,key)}else{result,err=runScoped(ctx,q.Op,p,l.slot,q.Nonce)}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cancel = nil
	state := "review"
	if err == nil {
		state = "done"
	}
	log.Printf("agent=%s action=%s site=%s task=%s result=%s", l.slot, q.Op, p.Name, q.Nonce, state)
	s, e := l.read()
	if e != nil || s.Deleted != 0 || s.ID != q.ID || s.Task == nil || s.Task.Ref != q.Nonce {
		return
	}
	s.Task.State = state
	if s.Policy != nil && s.Policy.Epoch == p.Epoch {
		// On an ambiguous timeout never replay a write. Operator must check the live release.
		if err!=nil {
    if availabilityOp(q.Op){
     // Keep pre-existing grants. The old site identity still fails closed
     // if mutation succeeded but its acknowledgement was lost.
     s.Policy.SiteAvailability=false;s.Policy.SitePauseVersion="";s.Policy.Epoch=newToken()
    }else{s.Policy=nil}
   }else{
    if availabilityOp(q.Op){
     s.Policy.Identity=result.Identity;s.Policy.SitePauseVersion=result.PauseVersion
    }
    s.Policy.Release = result.Release
			s.Policy.Back = result.Back
			s.Policy.Epoch = newToken()
		}
	}
	s.record(time.Now().Unix(), "结果 · "+p.Name+" · "+q.Op+" · "+state, q.Nonce)
	if l.save(s) != nil {
		log.Printf("operation state uncertain, reconcile task=%s", q.Nonce)
	}
}
