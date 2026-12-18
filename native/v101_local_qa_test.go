package main

import (
    "os"
    "path/filepath"
    "testing"
    "time"
)

func TestV101OwnerActivity(t *testing.T) {
    now:=time.Now()
    s:=session{csrf:"fixture-owner-session",last:now.Add(-2*time.Minute),until:now.Add(10*time.Minute)}
    c:=console{sessions:map[string]session{"fixture":s}}
    if !c.validTerminalOwner("fixture",s.csrf) || c.sessions["fixture"]!=s {
        t.Fatal("passive owner checks must not touch session")
    }
    if !c.terminalOwnerActivity("fixture",s.csrf,true) {t.Fatal("active owner session should remain allowed")}
    current:=c.sessions["fixture"]
    if !current.last.After(s.last)|| !current.until.Equal(s.until) {t.Fatal("must refresh idle deadline only")}
    if !c.terminalOwnerActivity("fixture",s.csrf,true)||c.sessions["fixture"]!=current{t.Fatal("activity throttle failed")}
    expired:=current;expired.last=now.Add(-31*time.Minute);c.sessions["fixture"]=expired
    if c.terminalOwnerActivity("fixture",s.csrf,true)||c.sessions["fixture"]!=expired{t.Fatal("inactive session not kept closed")}
    expired=current;expired.until=now.Add(-time.Second);c.sessions["fixture"]=expired
    if c.terminalOwnerActivity("fixture",s.csrf,true){t.Fatal("fixed deadline not enforced")}
}
func TestV101AgentArchive(t *testing.T) {
    root:=t.TempDir();src:=filepath.Join(root,"agent");dst:=filepath.Join(root,"removed")
    for _,s:=range []string{"",".profile"}{if err:=os.WriteFile(src+s,[]byte("test-only revoked audit record"),0600);err!=nil{t.Fatal(err)}}
    var moves []string
    rename:=func(from,to string) error { moves=append(moves,filepath.Base(from));return os.Rename(from,to) }
    if !archiveRevokedAgent(src,dst,true,rename){t.Fatal("did not preserve revoked record")}
    if len(moves)!=2||moves[0]!="agent"||moves[1]!="agent.profile"{t.Fatal("wrong archive order")}
    if b,err:=os.ReadFile(dst);err!=nil||string(b)!="test-only revoked audit record"{t.Fatal("archived content missing")}
}
