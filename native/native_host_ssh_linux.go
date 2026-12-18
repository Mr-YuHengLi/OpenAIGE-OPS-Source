//go:build linux

package main

import (
 "crypto/ed25519"
 "encoding/hex"
 "errors"
 "net/http"
 "strings"
 "time"

 sshlease "openaige.dev/ops/sshlease"
)
const sshOwnerPath="/api/host-ssh"
const sshSuffix="/host-ssh"
const sshFrameMax=6144
var sshLane=make(chan struct{},4)
var sshDenied=errors.New("invalid current SSH subject")

func sshAgentSlot(path string)string{
 if !strings.HasPrefix(path,agentPrefix)||!strings.HasSuffix(path,sshSuffix){return ""}
 slot:=strings.TrimSuffix(strings.TrimPrefix(path,agentPrefix),sshSuffix)
 if !slotPattern.MatchString(slot){return ""}
 return slot
}
func sshSubject(slot string,s linkState)(sshlease.Subject,bool){
 if s.SSHOnly!=nil{
  if !s.privateSSHState(slot){return sshlease.Subject{},false}
  // Stack-local projection for this SSH subject only; never saved.
  s.ID,s.Key=s.SSHOnly.ID,s.SSHOnly.Key
  s.SSHOnly=nil
 }
 fp,ok:=hostIdentity(slot,s)
 key,e:=hex.DecodeString(s.Key)
 if !ok||e!=nil||len(key)!=ed25519.PublicKeySize{return sshlease.Subject{},false}
 var pair [32]byte
 copy(pair[:],key)
 return sshlease.Subject{Slot:slot,ID:s.ID,Fingerprint:fp,PairKey:pair},true
}
type sshCurrent struct{registry *agentRegistry}
func(c sshCurrent) Within(expected sshlease.Subject,run func()error)error{
 link,e:=c.registry.activeHostLink(expected.Slot)
 if e!=nil||link==nil||!link.mu.TryLock(){return sshDenied}
 defer link.mu.Unlock()
 s,e:=link.read();got,ok:=sshSubject(expected.Slot,s)
 if e!=nil||!ok||got!=expected{return sshDenied}
 return run()
}
type ownerSSHForm struct {
 PairID string
 Fingerprint string
 Operation string
 Slot string
 Prior string
 Confirm string
 Seconds int
}
func (p *nativePortal) ownerSSH(w http.ResponseWriter,r *http.Request){
 owner,ok:=p.cloudOwner(r)
 if !ok||r.Method!="POST"{fail(w,403,"仅允许已登录所有者");return}
 var q ownerSSHForm
 if !decodeHostBody(w,r,&q,2048){fail(w,400,"授权请求无效");return}
 if q.Operation=="grant"{fail(w,403,"本次试用只允许由接入邀请核对一次身份");return}
 a:=p.sshAdmission()
 if q.Operation=="status"&&q.Slot==""&&q.Prior==""&&q.Confirm==""&&q.Seconds==0{
  reply(w,200,map[string]any{"ready":p.sshCurrent(a),"scope":"本机隔离 SSH","shell":"非 root","lease_seconds_cap":90})
  return
 }
 if !slotPattern.MatchString(q.Slot)||q.Prior!=""&&!installerDigest.MatchString(q.Prior){fail(w,400,"请选择已配对智能体");return}
 view:=q.Operation=="view"&&q.Prior==""&&q.Confirm==""&&q.Seconds==0
 approval:=q.Operation=="approval"&&q.Prior!=""&&q.Confirm==""&&q.Seconds==0
 oldBoots:=p.sshHistory()
 if (a.gate==nil||!hostID.MatchString(a.scope))&&len(oldBoots)==0{
  if view{reply(w,200,map[string]any{"ready":false,"state":"unavailable"});return}
  fail(w,503,"短租 SSH 未部署");return
 }
 if q.Operation=="grant"&&(q.Confirm!="授权短时终端"||q.Seconds<30||q.Seconds>300)||
    q.Operation=="revoke"&&(q.Confirm!="收回短时终端"||q.Prior==""||q.Seconds!=0)||
    q.Operation!="grant"&&q.Operation!="revoke"&&!view&&!approval{fail(w,400,"请确认授权动作和有效期");return}
 link,e:=p.account.agents.activeHostLink(q.Slot)
 if e!=nil||link==nil||!link.mu.TryLock(){fail(w,409,"连接已变化，请刷新");return}
 state,e:=link.read();subject,bound:=sshSubject(q.Slot,state)
 if o,fresh:=p.cloudOwner(r);e!=nil||!bound||!fresh||o!=owner{
  link.mu.Unlock();fail(w,403,"所有者或配对身份失效");return
 }
 if (q.Operation=="grant"||approval)&&(q.PairID!=subject.ID||q.Fingerprint!=sumHex(subject.PairKey[:])){
  link.mu.Unlock();fail(w,409,"配对身份已变化，请重新打开权限窗口核对");return
 }
 if approval{
  link.mu.Unlock()
  if !p.sshCurrent(a){fail(w,503,"短时终端未就绪");return}
  profile,err:=a.gate.ApprovalFor(subject,a.scope,q.Prior,func()bool{
   fresh,ok:=p.cloudOwner(r)
   return r.Context().Err()==nil&&ok&&fresh==owner&&p.sshCurrent(a)
  })
  if err!=nil{fail(w,409,"授权已变化或过期，请刷新核对");return}
  w.Header().Set("Cache-Control","private, no-store")
  reply(w,200,profile)
  return
 }
 if view{
  link.mu.Unlock()
  state:=sshlease.View{State:"unavailable"}
  var e error
  visibleNow:=p.sshCurrent(a)
  if a.gate!=nil {state,e=a.gate.ViewCurrent(subject)}
  // Read through the canonical slot. An old instance with a pending close
  // takes precedence over a new empty generation, but never enables it.
  for i:=len(oldBoots)-1;i>=0;i--{
   prior,err:=oldBoots[i].gate.ViewCurrent(subject)
   if err!=nil {e=err;break}
   if prior.State=="closing"||state.State=="unavailable"&&prior.State!="none"{
    state=prior;visibleNow=false;break
   }
  }
  s:=state
  if fresh,ok:=p.cloudOwner(r);e!=nil||!ok||fresh!=owner||r.Context().Err()!=nil{fail(w,403,"所有者或配对身份已变化");return}
  var expiry any
  if !s.Deadline.IsZero(){expiry=s.Deadline.Unix()}
  reply(w,200,map[string]any{"ready":visibleNow&&p.sshCurrent(a),"state":s.State,"epoch":s.Epoch,"expires":expiry,
    "closed_verified":s.Closed,"closure_reason":s.Reason,"admission_claimed":s.AdmissionClaimed,"connected":nil})
  return
 }
 if !p.sshCurrent(a)&&q.Operation=="grant"{link.mu.Unlock();fail(w,503,"短租 SSH 监督器不可用");return}
 if q.Operation=="revoke"{
  try:=make([]*sshlease.Gate,0,len(oldBoots)+1)
  if a.gate!=nil {try=append(try,a.gate)}
  for i:=len(oldBoots)-1;i>=0;i--{try=append(try,oldBoots[i].gate)}
  var receipt func()(bool,error)
  var e error=sshDenied
  for _,candidate:=range try{
   receipt,e=candidate.MarkWithdrawal(subject,q.Prior)
   if e==nil {break}
  }
  audit:=false
  if e==nil {
   state.record(time.Now().Unix(),"短租 SSH · 收回授权请求",newToken()[:32])
   audit=link.save(state)==nil
  }
  link.mu.Unlock()
  if e!=nil{fail(w,409,"授权已变更，请刷新");return}
  if done,e:=receipt();e!=nil||!done{
   reply(w,202,map[string]any{"authorized":false,"closed":false,"audit_saved":audit,"state":"收回中，尚未核实断开"})
   return
  }
  reply(w,200,map[string]any{"authorized":false,"closed":true,"audit_saved":audit})
  return
 }
 link.mu.Unlock()
 fail(w,403,"本次试用无法另行授权")
}
type agentSSHInput struct{
 ID string
 Op string
 At int64
 Nonce string
 Digest string
 Signature string
 Scope string
 Epoch string
 Ref string
 Key string
}
func sshInputDigest(q agentSSHInput)string{
 return sumHex([]byte("OA-LOCAL-SSH/1\n"+q.Op+"\n"+q.Scope+"\n"+q.Epoch+"\n"+q.Ref+"\n"+sumHex([]byte(q.Key))))
}
func (q agentSSHInput) valid()bool{
 if !hostID.MatchString(q.ID)||!hostID.MatchString(q.Nonce)||!installerDigest.MatchString(q.Epoch)||
  len(q.Signature)!=128||q.Digest!=sshInputDigest(q){return false}
 // Profile discovery has no caller-supplied origin or scope. The canonical
 // live approval and signed subject decide whether any public pins are returned.
 if q.Op=="host.ssh.profile"{return q.Scope==""&&q.Ref==""&&q.Key==""}
 if !hostID.MatchString(q.Scope){return false}
 switch q.Op{
 case "host.ssh.begin":return q.Ref==""&&len(q.Key)>0&&len(q.Key)<257
 case "host.ssh.attach","host.ssh.stream":return hostID.MatchString(q.Ref)&&q.Key==""
 }
 return false
}
func (p *nativePortal)agentSSH(w http.ResponseWriter,r *http.Request,slot string){
 a:=p.sshAdmission()
 if !p.sshCurrent(a){http.NotFound(w,r);return}
 h:=r.Header
 if r.Method!="POST"||r.ContentLength<1||r.ContentLength>sshFrameMax||
  len(h.Values("Content-Type"))!=1||h.Get("Content-Type")!="application/json"||len(h.Values("Origin"))+len(h.Values("Cookie"))+
  len(h.Values("Authorization"))+len(h.Values("X-Ops-CSRF"))!=0{http.NotFound(w,r);return}
 select{case sshLane<-struct{}{}:defer func(){<-sshLane}();default:fail(w,429,"SSH 入口繁忙");return}
 rc:=http.NewResponseController(w)
 _=rc.SetReadDeadline(time.Now().Add(3*time.Second))
 var q agentSSHInput
 valid:=decodeHostBody(w,r,&q,sshFrameMax)
 _=rc.SetReadDeadline(time.Time{})
 if !valid||!q.valid()||q.Op!="host.ssh.profile"&&q.Scope!=a.scope||q.Op=="host.ssh.stream"||
  q.Op=="host.ssh.attach"&&a.remote{fail(w,403,"SSH 请求无效");return}
 subject,ok:=p.authenticateSSH(w,r,slot,q)
 if !ok{return}
 if !p.sshCurrent(a){http.NotFound(w,r);return}
 if q.Op=="host.ssh.profile"{
  profile,e:=a.gate.ApprovalFor(subject,a.scope,q.Epoch,func()bool{
   return r.Context().Err()==nil&&p.sshCurrent(a)
  })
  if e!=nil{fail(w,403,"SSH 公钥配置未授权或已失效");return}
  w.Header().Set("Cache-Control","private, no-store")
  reply(w,200,struct{
   Nonce string `json:"nonce"`
   Epoch string `json:"epoch"`
   sshlease.Approval
  }{q.Nonce,q.Epoch,profile})
  return
 }
 if q.Op=="host.ssh.attach"{
  if a.gate.Attach(subject,q.Scope,q.Epoch,q.Ref)!=nil{fail(w,403,"SSH 会话未获授权或已失效");return}
  reply(w,200,map[string]any{"nonce":q.Nonce,"admission_received":true,"transport_connected":false})
  return
 }
 issued,e:=a.gate.Begin(sshlease.Request{Bound:subject,Scope:q.Scope,Epoch:q.Epoch,RequestID:q.Nonce,Key:[]byte(q.Key)})
 if e!=nil{fail(w,403,"SSH 会话未获授权或已失效");return}
 reply(w,200,map[string]any{"nonce":q.Nonce,"ref":issued.Ref,"principal":issued.Principal,
  "certificate":string(issued.Certificate),"host_fingerprint":issued.HostFingerprint,"expires":issued.Deadline.Unix()})
}
func (p *nativePortal)authenticateSSH(w http.ResponseWriter,r *http.Request,slot string,q agentSSHInput)(sshlease.Subject,bool){
 link,e:=p.account.agents.activeHostLink(slot)
 if e!=nil||link==nil||!link.mu.TryLock(){fail(w,403,"SSH 连接不可用");return sshlease.Subject{},false}
 state,e:=link.read();subject,ok:=sshSubject(slot,state);now:=time.Now().Unix()
 if e!=nil||!ok||!state.privateSSHState(slot)||q.ID!=subject.ID||q.At<now-30||q.At>now+30||!p.enabled(){
  link.mu.Unlock();fail(w,403,"SSH 配对身份不可用");return sshlease.Subject{},false
 }
 sign,err:=hex.DecodeString(q.Signature)
 frame:=machineRequest{audience:"https://"+p.host+r.URL.Path,ID:q.ID,Op:q.Op,At:q.At,Nonce:q.Nonce,Digest:q.Digest,Signature:q.Signature}
 if err!=nil||!ed25519.Verify(ed25519.PublicKey(subject.PairKey[:]),frame.message(),sign){
  link.mu.Unlock();fail(w,403,"SSH 配对签名无效");return sshlease.Subject{},false
 }
 keep:=state.SSHOnly.Pending[:0]
 for _,item:=range state.SSHOnly.Pending{
  if item.Until>=now{
   if item.Nonce==q.Nonce{link.mu.Unlock();fail(w,409,"请求已使用");return sshlease.Subject{},false}
   keep=append(keep,item)
  }
 }
 if len(keep)>=24{link.mu.Unlock();fail(w,429,"SSH 入口繁忙");return sshlease.Subject{},false}
 state.SSHOnly.Pending=append(keep,outstanding{Nonce:q.Nonce,Until:now+65})
 if link.save(state)!=nil{link.mu.Unlock();fail(w,503,"SSH 请求状态不可用");return sshlease.Subject{},false}
 link.mu.Unlock()
 return subject,true
}
