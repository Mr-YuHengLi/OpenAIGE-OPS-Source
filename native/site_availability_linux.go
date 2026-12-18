package main

// An agent can change one explicitly approved static site's enabled bit.
// This will never run a caller-supplied host, command, path or payload.
import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "os"
 "os/exec"
 "path/filepath"
 "time"
)

const sitePause = "site.pause"
const siteResume = "site.resume"

func availabilityOp(op string) bool { return op == sitePause || op == siteResume }
func availabilityAudit(p opsPolicy) string { if p.SiteAvailability{return ",暂停及恢复"};return "" }

func runSiteAvailability(ctx context.Context, q machineRequest, p opsPolicy, slot, key string) (opsResult,error) {
 var out opsResult
 if !availabilityOp(q.Op) || !p.allows(q.Op) || !p.live(time.Now().Unix()) ||
   !slotPattern.MatchString(slot) || len(q.ID)!=32 || len(key)!=64 || len(q.Nonce)!=32 {
  return out,errors.New("invalid availability intent")
 }
 bin,e:=os.Executable()
 if e!=nil{return out,e}
 b,e:=json.Marshal(map[string]any{"action":q.Op,"policy":p,"slot":slot,"id":q.ID,"key":key,"ref":q.Nonce})
 if e!=nil{return out,e}
 cmd:=exec.CommandContext(ctx,"/usr/bin/python3","-I","-B",filepath.Join(filepath.Dir(bin),"ops.py"),"scoped-site-availability")
 cmd.Stdin=bytes.NewReader(b);cmd.WaitDelay=time.Second
 raw,e:=runWorkerStdout(cmd,1024)
 if e!=nil||len(raw)>1024||json.Unmarshal(raw,&out)!=nil||
    out.Release!=p.Release||!installerDigest.MatchString(out.Identity)||out.Identity==p.Identity||!revision.MatchString(out.PauseVersion) && q.Op==sitePause ||
    out.PauseVersion!="" && q.Op==siteResume {
  return opsResult{},errors.New("availability result must be reviewed")
 }
 enabled,ok:=out.Data["enabled"].(bool)
 if !ok||enabled!=(q.Op==siteResume){return opsResult{},errors.New("availability value not read back")}
 return out,nil
}
