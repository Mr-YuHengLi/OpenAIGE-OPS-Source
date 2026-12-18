//go:build linux

package main

import (
 "bytes"
 "context"
 "encoding/json"
 "io"
 "os"
 "os/user"
 "path/filepath"
 "strconv"
 "syscall"
 "time"
 sshlease "openaige.dev/ops/sshlease"
)
const sshPanelRoot="/etc/openaige-short-ssh-panel"
const sshMarker="Openaige secure short SSH v1\n"
type sshPanelProfile struct{
 Schema string
 Scope string
 HostSHA256 string
 CAKeySHA256 string
}
func(p *nativePortal)sshProfilePermitted()bool{
 return p.sshPermit==nil||p.sshPermit()
}
func readSSHPanelPublic(name string,limit int64)([]byte,bool){
 switch name{case "active","binding.json","pilot.json","host.pub","ca.pub":default:return nil,false}
 d,e:=os.Lstat(sshPanelRoot)
 if e!=nil||!d.IsDir()||d.Mode().Perm()&0022!=0||d.Sys().(*syscall.Stat_t).Uid!=0{return nil,false}
 canonical,e:=filepath.EvalSymlinks(sshPanelRoot)
 if e!=nil||canonical!=sshPanelRoot{return nil,false}
 fd,e:=syscall.Open(filepath.Join(sshPanelRoot,name),syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0)
 if e!=nil{return nil,false}
 f:=os.NewFile(uintptr(fd),"opaque signed SSH public profile")
 defer f.Close()
 st,e:=f.Stat()
 if e!=nil||!st.Mode().IsRegular()||st.Mode().Perm()&0022!=0||st.Sys().(*syscall.Stat_t).Uid!=0||
  st.Sys().(*syscall.Stat_t).Nlink!=1||st.Size()<1||st.Size()>limit{return nil,false}
 b,e:=io.ReadAll(io.LimitReader(f,limit+1))
 return b,e==nil&&int64(len(b))==st.Size()
}
func allowSSHProfile()bool{
 b,ok:=readSSHPanelPublic("active",128)
 return ok&&string(b)==sshMarker
}
type liveSSHBoot struct {
 gate *sshlease.Gate
 scope string
 revision string
 lost <-chan struct{}
 shutdown func()
 retiredAt time.Time
}
type sshAdmission struct{
 boot *liveSSHBoot
 gate *sshlease.Gate
 scope string
 remote bool
}
func(p *nativePortal) sshAdmission() sshAdmission {
 if live:=p.sshBoot.Load();live!=nil{return sshAdmission{live,live.gate,live.scope,true}}
 // Legacy fixture injection is initialized before serving traffic only.
 return sshAdmission{nil,p.sshGate,p.sshScope,p.sshStreamRequired}
}
func(p *nativePortal) sshCurrent(a sshAdmission)bool{
 if a.gate==nil||!hostID.MatchString(a.scope)||!p.enabled(){return false}
 if a.boot==nil{
  return p.sshBoot.Load()==nil&&p.sshProfilePermitted()&&(!a.remote||p.sshStreamLive.Load())
 }
 if p.sshBoot.Load()!=a.boot||!allowSSHProfile()||!pilotLive(a.boot){return false}
 select {case <-a.boot.lost:return false;default:return true}
}
// Keep exact previous generations as non-authorizing sources for the owner.
// Unverified old processes hold their place; never discard them as complete
// on broker EOF. No grant survives a process restart or renewed broker.
const sshHistoryCap=4
func(p *nativePortal) sshHistory() []*liveSSHBoot {
 p.sshHistoryLock.Lock();defer p.sshHistoryLock.Unlock()
 now:=time.Now()
 keep:=p.sshRetired[:0]
 for _,b:=range p.sshRetired{
  if now.Before(b.retiredAt.Add(10*time.Minute))||b.gate.Undrained(nil){keep=append(keep,b)}
 }
 p.sshRetired=keep
 return append([]*liveSSHBoot(nil),keep...)
}
func(p *nativePortal) dropSSHBoot(expected *liveSSHBoot){
 p.sshHistoryLock.Lock()
 if expected==nil {expected=p.sshBoot.Load()}
 if expected==nil||!p.sshBoot.CompareAndSwap(expected,nil){p.sshHistoryLock.Unlock();return}
 expected.retiredAt=time.Now()
 p.sshRetired=append(p.sshRetired,expected)
 p.sshHistoryLock.Unlock()
 expected.gate.Retire()
 // A healthy broker is allowed a small opportunity to positively report
 // controller shutdown after marker withdrawal, without new admissions.
 // If it is lost, Stream.Close remains independent from this readback.
 select {
 case <-expected.lost:expected.shutdown()
 default:time.AfterFunc(750*time.Millisecond,expected.shutdown)
 }
}
func(p *nativePortal) openSSHBoot() *liveSSHBoot {
 if !allowSSHProfile()||!p.enabled(){return nil}
 bind,ok:=readSSHPanelPublic("binding.json",4096);if !ok{return nil}
 j:=json.NewDecoder(bytes.NewReader(bind));j.DisallowUnknownFields()
 var profile sshPanelProfile
 if j.Decode(&profile)!=nil||j.Decode(new(any))!=io.EOF||profile.Schema!="oa-ssh-panel-v1"||!hostID.MatchString(profile.Scope){return nil}
 host,h:=readSSHPanelPublic("host.pub",1024);ca,c:=readSSHPanelPublic("ca.pub",1024)
 if !h||!c||sumHex(host)!=profile.HostSHA256||sumHex(ca)!=profile.CAKeySHA256{return nil}
 if !pilotLive(&liveSSHBoot{scope:profile.Scope,revision:sumHex(bind)}){return nil}
 peer,e:=user.Lookup("oa-ssh-broker");if e!=nil{return nil}
 uid,e:=strconv.ParseUint(peer.Uid,10,32);if e!=nil||uid==0||uid==uint64(os.Geteuid()){return nil}
 ctx,cancel:=context.WithTimeout(context.Background(),700*time.Millisecond);defer cancel()
 supervisor,e:=sshlease.OpenBootBroker(ctx,uint32(uid),profile.Scope)
 if e!=nil{return nil}
 g,e:=sshlease.NewLocal(profile.Scope,host,ca,supervisor,sshCurrent{p.account.agents})
 if e!=nil{supervisor.Close();return nil}
 return &liveSSHBoot{gate:g,scope:profile.Scope,revision:sumHex(bind),lost:supervisor.Lost(),shutdown:supervisor.Close}
}
func(p *nativePortal) startApprovedSSH(){
 // Disabled environments do not repeatedly inspect the signer or attempt
 // connection. A staged installed profile allows OS startup in either order.
 if _,ok:=readSSHPanelPublic("binding.json",4096);!ok{return}
 p.watchSSHBoot(p.openSSHBoot,func(b *liveSSHBoot)bool{
  if !allowSSHProfile()||!p.enabled(){return false}
  bind,ok:=readSSHPanelPublic("binding.json",4096)
  return ok&&sumHex(bind)==b.revision&&pilotLive(b)
 },250*time.Millisecond,nil)
}
func(p *nativePortal) watchSSHBoot(open func()*liveSSHBoot, keep func(*liveSSHBoot)bool, speed time.Duration,stop <-chan struct{}){
 go func(){
  tick:=time.NewTicker(speed);defer tick.Stop()
  var b *liveSSHBoot
  defer func(){if b!=nil{p.dropSSHBoot(b)}}()
  next:=time.Time{}
  for {
   var lost <-chan struct{}
   if b!=nil{lost=b.lost}
   select {
   case <-stop:return
   case <-lost:
    p.dropSSHBoot(b);b=nil
    next=time.Now().Add(speed*2)
   case <-tick.C:
    if b!=nil {
     if p.sshBoot.Load()!=b||!keep(b){p.dropSSHBoot(b);b=nil;next=time.Now().Add(speed*2)}
     continue
    }
    if time.Now().Before(next)||len(p.sshHistory())>=sshHistoryCap{continue}
    next=time.Now().Add(speed*4)
    candidate:=open()
    if candidate==nil{continue}
    if keep(candidate)&&p.sshBoot.CompareAndSwap(nil,candidate){b=candidate;continue}
    candidate.gate.Retire()
    candidate.shutdown()
   }
  }
 }()
}
