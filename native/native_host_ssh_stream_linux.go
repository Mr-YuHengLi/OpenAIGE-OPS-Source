//go:build linux

package main

import(
 "bytes"
 "context"
 "crypto/tls"
 "encoding/base64"
 "encoding/json"
 "io"
 "net/http"
 "strings"
 "time"

 "github.com/coder/websocket"
 sshlease "openaige.dev/ops/sshlease"
)
const sshStreamSuffix="/host-ssh-stream"
const sshStreamProtocol="oa-ssh-v1"
const sshStreamHeader="X-OA-SSH-Intent"
func sshStreamSlot(path string)string{
 if !strings.HasPrefix(path,agentPrefix)||!strings.HasSuffix(path,sshStreamSuffix){return ""}
 slot:=strings.TrimSuffix(strings.TrimPrefix(path,agentPrefix),sshStreamSuffix)
 if !slotPattern.MatchString(slot){return ""}
 return slot
}

// installSSHStream is called only with an independently verified supervisor
// and its loss signal. Nothing in the original owner, site or system broker is
// repurposed. The release cannot self-enable a relay in nativePanel.
func(p *nativePortal)installSSHStream(gate *sshlease.Gate,scope string,loss <-chan struct{},permit ...func()bool)func(){
 if gate==nil||loss==nil||!hostID.MatchString(scope)||!p.enabled()||len(permit)>1{return nil}
 if len(permit)==1{if permit[0]==nil||!permit[0](){return nil};p.sshPermit=permit[0]}
 watch,cancel:=context.WithCancel(context.Background())
 p.sshGate,p.sshScope=gate,scope
 p.sshStreamRequired=true
 p.sshStreamLive.Store(true)
 go func(){
  beat:=time.NewTicker(250*time.Millisecond)
  defer beat.Stop()
  defer func(){p.sshStreamLive.Store(false);gate.Retire()}()
  for{
   select{
   case <-watch.Done():return
   case <-loss:return
   case <-beat.C:if !p.enabled()||!p.sshProfilePermitted(){return}
   }
  }
 }()
 return cancel
}
func (p *nativePortal) serveSSHStream(w http.ResponseWriter,r *http.Request,slot string){
 nativeHeaders(w)
 a:=p.sshAdmission()
 if !a.remote||!p.sshCurrent(a){http.NotFound(w,r);return}
 h:=r.Header
 if !direct(r)||r.Method!="GET"||r.ContentLength!=0||len(r.TransferEncoding)!=0||
  r.TLS==nil||r.TLS.Version<tls.VersionTLS12||r.TLS.ServerName!=p.host||r.Host!=p.host||
  r.URL.Path!=agentPrefix+slot+sshStreamSuffix||r.URL.RawQuery!=""||r.URL.IsAbs()||
  r.URL.Host!=""||r.URL.RawPath!=""||r.URL.ForceQuery||r.URL.Opaque!=""||strings.Contains(r.RequestURI,"#")||
  len(h.Values("Origin"))+len(h.Values("Cookie"))+len(h.Values("Authorization"))+len(h.Values("X-Ops-CSRF"))+
  len(h.Values("Sec-WebSocket-Extensions"))!=0||
  len(h.Values("Connection"))!=1||!strings.EqualFold(h.Get("Connection"),"Upgrade")||
  len(h.Values("Upgrade"))!=1||!strings.EqualFold(h.Get("Upgrade"),"websocket")||
  len(h.Values("Sec-WebSocket-Version"))!=1||h.Get("Sec-WebSocket-Version")!="13"||
  len(h.Values("Sec-WebSocket-Protocol"))!=1||h.Get("Sec-WebSocket-Protocol")!=sshStreamProtocol||
  len(h.Values("Sec-WebSocket-Key"))!=1||len(h.Values(sshStreamHeader))!=1{http.NotFound(w,r);return}
 sec,e:=base64.StdEncoding.Strict().DecodeString(h.Get("Sec-WebSocket-Key"))
 if e!=nil||len(sec)!=16{http.NotFound(w,r);return}
 capsule:=h.Get(sshStreamHeader)
 if len(capsule)<1||len(capsule)>4000{http.NotFound(w,r);return}
 wire,e:=base64.RawURLEncoding.Strict().DecodeString(capsule)
 if e!=nil||len(wire)<1||len(wire)>3000{http.NotFound(w,r);return}
 dec:=json.NewDecoder(bytes.NewReader(wire));dec.DisallowUnknownFields()
 var q agentSSHInput
 if dec.Decode(&q)!=nil||dec.Decode(new(any))!=io.EOF||q.Op!="host.ssh.stream"||!q.valid()||q.Scope!=a.scope{
  fail(w,403,"SSH 流签名无效");return
 }
 subject,ok:=p.authenticateSSH(w,r,slot,q)
 if !ok{return}
 if !p.sshCurrent(a){http.NotFound(w,r);return}
 claim,e:=a.gate.AttachStream(subject,q.Scope,q.Epoch,q.Ref)
 if e!=nil||claim.Target==nil{fail(w,403,"SSH 租约不存在、用过或已收回");return}
 defer a.gate.Finish(subject,q.Scope,q.Epoch,q.Ref)
 ctx,cancel:=context.WithDeadline(r.Context(),claim.Deadline)
 defer cancel()
 in,e:=claim.Target.ConnectFixed(ctx)
 if e!=nil||in==nil{fail(w,503,"固定本机短租终端不可用");return}
 defer in.Close()
 if !p.sshCurrent(a){http.NotFound(w,r);return}
 ws,e:=websocket.Accept(w,r,&websocket.AcceptOptions{Subprotocols:[]string{sshStreamProtocol},CompressionMode:websocket.CompressionDisabled})
 if e!=nil{return}
 defer ws.CloseNow()
 ws.SetReadLimit(32*1024)
 gone:=make(chan struct{},2)
 go func(){
  defer func(){gone<-struct{}{}}()
  for{
   mode,buf,e:=ws.Read(ctx)
   if e!=nil||mode!=websocket.MessageBinary||len(buf)==0{return}
   for len(buf)>0 {
    n,e:=in.Write(buf)
    if e!=nil||n<=0||n>len(buf){return}
    buf=buf[n:]
   }
  }
 }()
 go func(){
  defer func(){gone<-struct{}{}}()
  scratch:=make([]byte,16384)
  for{
   n,e:=in.Read(scratch)
   if n>0{if ws.Write(ctx,websocket.MessageBinary,scratch[:n])!=nil{return}}
   if e!=nil||n<=0{return}
  }
 }()
 select{case <-ctx.Done():case <-gone:}
}
