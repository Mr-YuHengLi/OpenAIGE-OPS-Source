//go:build linux

package main

// Serialized only as an extension to the non-authorizing .profile. Standard
// ID, Key, Granted, Pending and Policy remain empty. v23 treats it as an
// unbound display record. No reuse of this SSH identity in general routes.
type pilotIdentity struct {
 ID string
 Key string
 Registered int64
 Pending []outstanding
}
func (s linkState) visibleID() string {
 if s.SSHOnly!=nil{return s.SSHOnly.ID}
 return s.ID
}
func (s linkState) privateSSHState(slot string) bool {
 x:=s.SSHOnly
 if x==nil || !slotPattern.MatchString(slot) || !hostID.MatchString(x.ID) ||
  !validKey(x.Key)||x.Registered<=0 || len(x.Pending)>24 ||
  s.ID!="" || s.Key!="" || s.Granted!=0 || s.Revoked!=0 || s.Deleted!=0 ||
  s.Policy!=nil || s.Task!=nil || s.Seen!=0 || s.Receipt!="" ||
  s.LastRead!=0 || s.LastAck!=0 || len(s.Pending)!=0 {return false}
 for _,v:=range x.Pending{
  if !hostID.MatchString(v.Nonce)||v.Digest!=""||v.Until<=0||v.AckBy!=0{return false}
 }
 return true
}
