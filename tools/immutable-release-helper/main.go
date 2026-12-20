package main
import("io";"net/url";"encoding/json";"fmt";"net/http";"os";"regexp";"strings";"time";
"github.com/golang/snappy";
"github.com/cli/cli/v2/pkg/cmd/attestation/api";
"github.com/cli/cli/v2/pkg/cmd/attestation/artifact";
"github.com/cli/cli/v2/pkg/cmd/release/shared";
"github.com/cli/cli/v2/pkg/iostreams")
type publicDotcom struct{api.Client}
func(publicDotcom) GetTrustDomain()(string,error){return "",nil}
const project="Mr-YuHengLi/OpenAIGE-OPS-Source"
const projectID="1500764529"
const manifest="openaige-release-manifest.json"
func get(h *http.Client,u string,limit int64)([]byte,error){
 r,e:=h.Get(u);if e!=nil{return nil,e};defer r.Body.Close()
 if r.StatusCode!=http.StatusOK{return nil,fmt.Errorf("public attestation HTTP %d",r.StatusCode)}
 b,e:=io.ReadAll(io.LimitReader(r.Body,limit+1));if e!=nil||int64(len(b))>limit{return nil,fmt.Errorf("public response too large")}
 return b,nil
}
func verify()error{
 if len(os.Args)!=4{return fmt.Errorf("expected exact tag, source commit, manifest SHA-256")}
 tag,commit,digest:=os.Args[1],os.Args[2],os.Args[3]
 if !regexp.MustCompile("^v[0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4}(-[A-Za-z0-9][A-Za-z0-9.-]{0,29})?$").MatchString(tag)||
    !regexp.MustCompile("^[a-f0-9]{40}$").MatchString(commit)||!regexp.MustCompile("^[a-f0-9]{64}$").MatchString(digest){return fmt.Errorf("invalid exact release pins")}
 h:=&http.Client{Timeout:20*time.Second,CheckRedirect:func(r *http.Request,via []*http.Request)error{return http.ErrUseLastResponse}}
 apiBytes,e:=get(h,"https://api.github.com/repos/"+project+"/attestations/sha1:"+commit+"?per_page=50",512<<10)
 if e!=nil{return e}
 var list struct{Attestations []struct{Initiator string; RepositoryID int64 `json:"repository_id"`; BundleURL string `json:"bundle_url"`; Bundle json.RawMessage}}
 if e=json.Unmarshal(apiBytes,&list);e!=nil||len(list.Attestations)==0||len(list.Attestations)>50{return fmt.Errorf("invalid release attestation index")}
 for _,entry:=range list.Attestations{
   if entry.Initiator!="github"||entry.RepositoryID!=1500764529{continue}
   raw:=[]byte(entry.Bundle)
   if len(raw)==0||string(raw)=="null"{
    u,err:=url.Parse(entry.BundleURL);if err!=nil||u.Scheme!="https"||u.Host!="tmaproduction.blob.core.windows.net"||u.User!=nil||u.Fragment!=""||!strings.HasPrefix(u.Path,"/attestations/"+projectID+"/"){continue}
    b,err:=get(h,u.String(),64<<10);if err!=nil{continue}
    n,err:=snappy.DecodedLen(b);if err!=nil||n>256<<10{continue}
    raw,err=snappy.Decode(nil,b);if err!=nil{continue}
   }
   if len(raw)<=256<<10&&verifyBundle(raw,tag,commit,digest)==nil{return nil}
 }
 return fmt.Errorf("no matching signed manifest proof")
}
func verifyBundle(raw []byte,tag,commit,digest string)error{
 var att api.Attestation
 wrapper:=append(append([]byte(`{"bundle":`),raw...),'}')
 if e:=json.Unmarshal(wrapper,&att);e!=nil||att.Bundle==nil{return fmt.Errorf("bundle parse: %v",e)}
 v:=shared.AttestationVerifier{AttClient:publicDotcom{},ExternalHttpClient:&http.Client{Timeout:25*time.Second},IO:iostreams.System()}
 verified,e:=v.VerifyAttestation(artifact.NewDigestedArtifactForRelease(commit,"sha1"),&att);if e!=nil{return e}
 s:=verified.VerificationResult.Statement
 p:=s.GetPredicate().GetFields()
 purl:="pkg:github/"+strings.ToLower(project)+"@"+tag
 if s.GetPredicateType()!="https://in-toto.io/attestation/release/v0.2"||!strings.EqualFold(p["repository"].GetStringValue(),project)||p["repositoryId"].GetStringValue()!=projectID||p["tag"].GetStringValue()!=tag||p["purl"].GetStringValue()!=purl{return fmt.Errorf("signed predicate doesn't match repository and tag")}
 ac,cc:=false,false
 for _,sub:=range s.GetSubject(){d:=sub.GetDigest();if sub.GetUri()==purl&&d["sha1"]==commit{cc=true};if sub.GetName()==manifest&&d["sha256"]==digest{ac=true}}
 if !ac||!cc{return fmt.Errorf("missing matching signed asset or commit subject")}
 return nil
}
func main(){if e:=verify();e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}}
