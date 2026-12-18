//go:build linux

package main

import (
 "bytes"
 "encoding/json"
 "io"
 "os"
 "path/filepath"
 "strconv"
 "syscall"
 "time"
)

// A deliberately single-use release. The public profile and empty, root-owned
// journal are provisioned independently by the operator, never by this process.
// There is no HTTP route for arming it, refreshing it, or clearing its record.
const admissionPath = "/var/lib/oa-ssh-admission"
const admissionFile = admissionPath + "/receipt"
const pilotSchema = "oa-single-identity-443-v1"

type pilotWindow struct {
 Schema string
 Binding string
 Scope string
 From int64
 Until int64
 ReceiptDevice uint64
 ReceiptInode uint64
 InitialChangeNS int64
 WriterGID uint32
}
func pilotShape(cfg pilotWindow, b *liveSSHBoot, ts int64) bool {
 return b!=nil && cfg.Schema==pilotSchema && cfg.Scope==b.scope && cfg.Binding==b.revision &&
  hostID.MatchString(cfg.Scope) && installerDigest.MatchString(cfg.Binding) &&
  cfg.From>0 && cfg.From<=ts && ts<cfg.Until && cfg.Until-cfg.From<=1800 &&
  cfg.ReceiptDevice!=0 && cfg.ReceiptInode!=0 && cfg.InitialChangeNS>0 && cfg.WriterGID!=0
}
func pilotRead(b *liveSSHBoot) (pilotWindow,bool) {
 var cfg pilotWindow
 body,ok:=readSSHPanelPublic("pilot.json",2048)
 if !ok{return cfg,false}
 decoder:=json.NewDecoder(bytes.NewReader(body));decoder.DisallowUnknownFields()
 if decoder.Decode(&cfg)!=nil || decoder.Decode(new(any))!=io.EOF || !pilotShape(cfg,b,time.Now().Unix()) {return cfg,false}
 return cfg,true
}
func pilotLive(b *liveSSHBoot) bool {
 cfg,ok:=pilotRead(b)
 if !ok{return false}
 raw,ok:=readSSHPanelPublic("binding.json",4096)
 return ok && sumHex(raw)==cfg.Binding
}
func pilotEmpty(meta os.FileInfo,cfg pilotWindow)bool{
 if meta==nil||!meta.Mode().IsRegular()||meta.Size()!=0{return false}
 t,ok:=meta.Sys().(*syscall.Stat_t)
 return ok&&t.Nlink==1&&t.Uid==0&&t.Gid==cfg.WriterGID&&(t.Mode&07777)==0620&&
  t.Dev==cfg.ReceiptDevice&&t.Ino==cfg.ReceiptInode&&t.Ctim.Nano()==cfg.InitialChangeNS
}
// Dry checks do not grant access. The exclusive flock and *fresh* fstat
// after lock make simultaneous requests across processes mutually exclusive.
// The journal is intentionally spent BEFORE pairing or lease issuance on any
// ambiguous/partial write. A matching claim is never a transferable token.
func pilotClaim(b *liveSSHBoot, slot,id,fp string) bool {
 cfg,ok:=pilotRead(b)
 if !ok||cfg.Until-time.Now().Unix()<joinClaimSeconds+5||os.Geteuid()==0{return false}
 inspect:=slot==""&&id==""&&fp==""
 if !inspect && (!slotPattern.MatchString(slot)||!accessHexNonce.MatchString(id)||!accessHexKey.MatchString(fp)){return false}
 real,e:=filepath.EvalSymlinks(admissionPath)
 if e!=nil||real!=admissionPath{return false}
 dir,e:=os.Lstat(admissionPath)
 if e!=nil||!dir.IsDir()||dir.Mode().Perm()!=0750{return false}
 d,ok:=dir.Sys().(*syscall.Stat_t)
 if !ok||d.Uid!=0||d.Gid!=cfg.WriterGID||d.Mode&07777!=0750{return false}
 meta,e:=os.Lstat(admissionFile)
 if e!=nil||!pilotEmpty(meta,cfg){return false}
 fd,e:=syscall.Open(admissionFile,syscall.O_WRONLY|syscall.O_APPEND|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,0)
 if e!=nil{return false}
 f:=os.NewFile(uintptr(fd),"pilot receipt")
 defer f.Close()
 if syscall.Flock(fd,syscall.LOCK_EX|syscall.LOCK_NB)!=nil{return false}
 meta,e=f.Stat()
 if e!=nil||!pilotEmpty(meta,cfg){return false}
 again,ok:=pilotRead(b)
 if !ok||again!=cfg||!pilotLive(b)||cfg.Until-time.Now().Unix()<joinClaimSeconds+5{return false}
 if inspect{return true}
 // Bind all fields into a non-replayable audit commitment; no private
 // material, terminal data or invitation secret is stored in this file.
 key:=sumHex([]byte(cfg.Binding+"\n"+cfg.Scope+"\n"+slot+"\n"+id+"\n"+fp))
 record:="reserved-v1 "+strconv.FormatInt(time.Now().Unix(),10)+" "+key+"\n"
 n,e:=io.WriteString(f,record)
 if e!=nil||n!=len(record)||f.Sync()!=nil{return false}
 final,e:=f.Stat()
 if e!=nil||!os.SameFile(final,meta)||final.Size()!=int64(len(record)){return false}
 seen,e:=os.Lstat(admissionFile)
 if e!=nil||!os.SameFile(final,seen){return false}
 again,ok=pilotRead(b)
 return ok&&again==cfg&&pilotLive(b)
}
