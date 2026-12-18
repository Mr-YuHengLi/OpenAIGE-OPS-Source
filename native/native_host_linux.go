package main

// Typed local-service route. No root process, D-Bus or systemctl in the panel.
import (
 "bufio"
 "context"
 "crypto/ed25519"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "os"
 "os/user"
 "path/filepath"
 "regexp"
 "strconv"
 "strings"
 "syscall"
 "time"
)

const hostOwnerPath = "/api/host-agent"
const hostAgentSuffix = "/host-service"
const hostSocketPath = "/run/oa-host-service-broker/host.sock"
const hostPeerName = "oa-host-service-broker"
const hostLimit = 16384
var hostID = regexp.MustCompile("^[0-9a-f]{32}$")
var serviceID = regexp.MustCompile("^[a-z][a-z0-9-]{0,30}$")

type hostBridge struct{ socket string; peer uint32 }
type hostReply struct {
 Status string `json:"status"`
 Data json.RawMessage `json:"data"`
}
func localHostBroker() *hostBridge {
 me,e:=user.Lookup(hostPeerName);if e!=nil{return nil}
 n,e:=strconv.ParseUint(me.Uid,10,32)
 if e!=nil||n==0||n==uint64(os.Geteuid()){return nil}
 return &hostBridge{hostSocketPath,uint32(n)}
}
func (b *hostBridge) send(ctx context.Context, req map[string]any) (hostReply,error) {
 return b.sendBound(ctx,req,hostLimit)
}
func (b *hostBridge) sendBound(ctx context.Context, req map[string]any, limit int) (hostReply,error) {
 var out hostReply
 if b==nil{return out,errors.New("host broker absent")}
 st,e:=os.Lstat(b.socket)
 if e!=nil||st.Mode()&os.ModeSocket==0||st.Mode().Perm()!=0660||st.Sys().(*syscall.Stat_t).Uid!=b.peer{return out,errors.New("host broker untrusted")}
 root,e:=filepath.EvalSymlinks(filepath.Dir(b.socket))
 if e!=nil||root!=filepath.Dir(b.socket){return out,errors.New("host broker path")}
 d:=net.Dialer{Timeout:time.Second}
 raw,e:=d.DialContext(ctx,"unix",b.socket)
 if e!=nil{return out,e}
 defer raw.Close()
 uc,ok:=raw.(*net.UnixConn);if !ok{return out,errors.New("non-Unix broker")}
 sc,e:=uc.SyscallConn();if e!=nil{return out,e}
 var peer *syscall.Ucred
 var credErr error
 e=sc.Control(func(fd uintptr){peer,credErr=syscall.GetsockoptUcred(int(fd),syscall.SOL_SOCKET,syscall.SO_PEERCRED)})
 if e!=nil||credErr!=nil||peer==nil||peer.Uid!=b.peer||peer.Pid<=1{return out,errors.New("wrong broker peer")}
 deadline:=time.Now().Add(8*time.Second)
 if t,ok:=ctx.Deadline();ok&&t.Before(deadline){deadline=t}
 if raw.SetDeadline(deadline)!=nil{return out,errors.New("broker deadline")}
 if e:=json.NewEncoder(raw).Encode(req);e!=nil{return out,e}
 line,e:=bufio.NewReaderSize(raw,limit).ReadSlice('\n')
 if e!=nil||len(line)>=limit||json.Unmarshal(line,&out)!=nil||
  (out.Status!="ok"&&out.Status!="review"&&out.Status!="denied"&&out.Status!="unavailable")||
  out.Status=="ok"&&(!json.Valid(out.Data)||len(out.Data)==0||out.Data[0]!='{'){return hostReply{},errors.New("invalid broker receipt")}
 return out,nil
}
type hostOwnerIntent struct {
 Slot string `json:"slot"`
 Op string `json:"op"`
 Prior string `json:"prior,omitempty"`
 Permissions map[string][]string `json:"permissions,omitempty"`
 Term map[string]any `json:"term,omitempty"`
}
type hostAgentIntent struct {
 ID string `json:"id"`
 Op string `json:"op"`
 At int64 `json:"at"`
 Nonce string `json:"nonce"`
 Digest string `json:"digest"`
 Signature string `json:"signature"`
 Host string `json:"host"`
 Epoch string `json:"epoch"`
 Service string `json:"service"`
 ETag string `json:"etag"`
 Confirmed bool `json:"confirmed"`
}
func decodeHostBody(w http.ResponseWriter,r *http.Request,v any,cap int64) bool {
 d:=json.NewDecoder(http.MaxBytesReader(w,r.Body,cap));d.DisallowUnknownFields()
 return d.Decode(v)==nil&&d.Decode(new(any))==io.EOF
}
func hostIdentity(slot string,s linkState) (string,bool) {
 if !slotPattern.MatchString(slot)||s.Revoked!=0||s.Deleted!=0||!hostID.MatchString(s.ID)||!installerDigest.MatchString(s.Key){return "",false}
 return sumHex([]byte("openaige/host-agent-v1\x00"+slot+"\x00"+s.ID+"\x00"+s.Key)),true
}
func hostSlot(path string) string {
 if !strings.HasPrefix(path,agentPrefix)||!strings.HasSuffix(path,hostAgentSuffix){return ""}
 slot:=strings.TrimSuffix(strings.TrimPrefix(path,agentPrefix),hostAgentSuffix)
 if !slotPattern.MatchString(slot){return ""}
 return slot
}
func hostReturn(w http.ResponseWriter,result hostReply,e error,nonce string) {
 if e!=nil||result.Status=="unavailable"{fail(w,503,"主机服务不可用，未确认的操作不要重试");return}
 switch result.Status {
 case "denied":fail(w,403,"未授权、范围已变化或服务不符合条件");return
 case "review":fail(w,409,"已提交状态不明，请先读取真实服务状态，不要重复提交");return
 case "ok":
  if nonce!="" {reply(w,200,map[string]any{"nonce":nonce,"data":result.Data});return}
  w.Header().Set("Content-Type","application/json")
  w.Write(result.Data)
 default:fail(w,503,"主机服务不可用")
 }
}
// Host-side handlers must share the exact machineLink instance used by the
// original registry routes. Looking up a slot must never create an agent or a
// second mutex. Release the registry lock before trying to enter the slot.
func (a *agentRegistry) activeHostLink(slot string) (*machineLink, error) {
 if a==nil || !slotPattern.MatchString(slot) {
  return nil,nil
 }
 a.mu.Lock()
 defer a.mu.Unlock()
 if err:=a.load();err!=nil{return nil,err}
 return a.slots[slot],nil
}

func (p *nativePortal) ownerHost(w http.ResponseWriter,r *http.Request) {
 if _,ok:=p.cloudOwner(r);!ok||r.Method!="POST"{fail(w,403,"仅允许已登录所有者");return}
 var q hostOwnerIntent
 if !decodeHostBody(w,r,&q,4096)||!slotPattern.MatchString(q.Slot)||q.Prior!=""&&!installerDigest.MatchString(q.Prior)||
  !(q.Op=="view"&&q.Prior==""&&q.Permissions==nil&&q.Term==nil||q.Op=="grant"&&len(q.Permissions)>0&&len(q.Permissions)<=15&&len(q.Term)>0||
    q.Op=="revoke"&&q.Prior!=""&&q.Permissions==nil&&q.Term==nil){fail(w,400,"主机授权参数无效");return}
 l,registryErr:=p.account.agents.activeHostLink(q.Slot)
 if registryErr!=nil{fail(w,503,"agent registry unavailable");return}
 if l==nil{fail(w,403,"agent not paired");return}
 if !l.mu.TryLock(){fail(w,429,"连接正在处理，请刷新");return}
 defer l.mu.Unlock()
 s,e:=l.read();id,ok:=hostIdentity(q.Slot,s)
 if _,owner:=p.cloudOwner(r);!owner{fail(w,403,"所有者会话已失效");return}
 if e!=nil||!ok{fail(w,403,"客户端尚未完成配对");return}
 if p.hostOps==nil {
  if q.Op=="view"{reply(w,200,map[string]any{"ready":false,"phase":"unregistered","services":[]any{},"grant":nil});return}
  fail(w,503,"主机服务未连接");return
 }
 req:=map[string]any{"action":q.Op,"slot":q.Slot,"fingerprint":id}
 if q.Op=="grant"||q.Op=="revoke" {req["prior"]=q.Prior}
 if q.Op=="grant" {req["permissions"],req["term"]=q.Permissions,q.Term}
 out,e:=p.hostOps.send(r.Context(),req)
 if q.Op=="view"&&(e!=nil||out.Status=="unavailable"){reply(w,200,map[string]any{"ready":false,"phase":"unavailable","services":[]any{},"grant":nil});return}
 hostReturn(w,out,e,"")
}
func (q hostAgentIntent) operation() (kind,verb string,ok bool) {
 if !hostID.MatchString(q.ID)||!hostID.MatchString(q.Nonce)||!installerDigest.MatchString(q.Digest)||
  len(q.Signature)!=ed25519.SignatureSize*2{return}
 if sumHex([]byte("OA-HOST/1\n"+q.Host+"\n"+q.Epoch+"\n"+q.Service+"\n"+q.ETag+"\n"+strconv.FormatBool(q.Confirmed)))!=q.Digest{return}
 if q.Op=="host.info"{
  if q.Host==""&&q.Epoch==""&&q.Service==""&&q.ETag==""&&!q.Confirmed{return "info","",true};return
 }
 if !hostID.MatchString(q.Host)||!installerDigest.MatchString(q.Epoch)||!serviceID.MatchString(q.Service){return}
 if q.Op=="host.read"&&q.ETag==""&&!q.Confirmed{return "read","",true}
 if (q.Op=="host.start"||q.Op=="host.stop"||q.Op=="host.restart")&&q.Confirmed&&installerDigest.MatchString(q.ETag){
  return "write",strings.TrimPrefix(q.Op,"host."),true
 }
 return
}
func (p *nativePortal) agentHost(w http.ResponseWriter,r *http.Request,slot string) {
 h:=r.Header
 if r.Method!="POST"||len(h.Values("Content-Type"))!=1||h.Get("Content-Type")!="application/json"||
  len(h.Values("Origin"))!=0||len(h.Values("Cookie"))!=0||len(h.Values("Authorization"))!=0||len(h.Values("X-Ops-CSRF"))!=0{
  http.NotFound(w,r);return
 }
 var q hostAgentIntent
 if !decodeHostBody(w,r,&q,1620){fail(w,400,"invalid host frame");return}
 kind,verb,good:=q.operation()
 if !good{fail(w,403,"invalid host intent");return}
 l,registryErr:=p.account.agents.activeHostLink(slot)
 if registryErr!=nil{fail(w,503,"agent registry unavailable");return}
 if l==nil{fail(w,403,"agent not paired");return}
 if !l.mu.TryLock(){fail(w,429,"agent busy");return}
 defer l.mu.Unlock()
 s,e:=l.read()
 id,ok:=hostIdentity(slot,s);now:=time.Now().Unix()
 if e!=nil||!ok||s.ID!=q.ID||q.At<now-30||q.At>now+30||!p.enabled(){fail(w,403,"invalid host identity");return}
 pub,pe:=hex.DecodeString(s.Key);sig,se:=hex.DecodeString(q.Signature)
 frame:=machineRequest{audience:"https://"+p.host+r.URL.Path,ID:q.ID,Op:q.Op,At:q.At,Nonce:q.Nonce,Digest:q.Digest,Signature:q.Signature}
 if pe!=nil||se!=nil||!ed25519.Verify(ed25519.PublicKey(pub),frame.message(),sig){fail(w,403,"invalid host signature");return}
 active:=s.Pending[:0]
 for _,entry:=range s.Pending{
  if entry.Until>=now {
   if entry.Nonce==q.Nonce{fail(w,409,"host frame already used");return}
   active=append(active,entry)
  }
 }
 if pendingLaneCount(active, false)>=24||kind=="write"&&l.cancel!=nil{fail(w,429,"agent busy");return}
 if p.hostOps==nil{
  if kind=="info"{reply(w,200,map[string]any{"nonce":q.Nonce,"data":map[string]any{"host":"","epoch":"","term":nil,"permissions":map[string]any{}}});return}
  fail(w,503,"host broker unavailable");return
 }
 s.Pending=append(active,outstanding{Nonce:q.Nonce,Until:now+65})
 if l.save(s)!=nil{fail(w,503,"host frame state unavailable");return}
 req:=map[string]any{"action":kind,"slot":slot,"fingerprint":id}
 if kind!="info"{req["host"],req["epoch"],req["service"]=q.Host,q.Epoch,q.Service}
 if kind=="write"{req["verb"],req["etag"],req["ref"],req["confirmed"]=verb,q.ETag,q.Nonce,q.Confirmed}
 result,e:=p.hostOps.send(r.Context(),req)
 hostReturn(w,result,e,q.Nonce)
}
