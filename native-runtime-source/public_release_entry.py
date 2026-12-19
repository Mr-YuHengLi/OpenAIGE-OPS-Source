#!/usr/bin/env python3
"""Verify an independently trusted OpenAIGE release before any root action."""
import argparse
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

PROJECT="Mr-YuHengLi/OpenAIGE-OPS-Source"
PROFILE="ubuntu-24.04-amd64-ipv4-fresh"
IDENTITY="OpenAIGE-OPS-Release"
NAMESPACE="openaige-ops-managed-release-v1"
MANIFEST="openaige-release-manifest.json"
SIGNATURE=MANIFEST+".sig"
BOOTSTRAP="openaige-public-managed-install.py"
STAGE="openaige-public-managed-prepare.py"
RUNTIME="openaige-public-managed-runtime.zip"
SOURCE="openaige-public-managed-source.tar.gz"
NOTICES="openaige-third-party-corresponding-source.zip"
FILES={BOOTSTRAP:256<<10,STAGE:256<<10,RUNTIME:64<<20,SOURCE:24<<20,NOTICES:28<<20}
HEX=re.compile(r"[a-f0-9]{64}\Z")
COMMIT=re.compile(r"[a-f0-9]{40}\Z")
TAG=re.compile(r"v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-[A-Za-z0-9][A-Za-z0-9.-]{0,29})?\Z")
FINGERPRINT=re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
LABEL=r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST=re.compile(rf"{LABEL}(?:\.{LABEL})+\Z")
HOSTS={"github.com","release-assets.githubusercontent.com","objects.githubusercontent.com"}
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8"}


class Refused(RuntimeError):
    pass


def require(ok,message):
    if not ok:
        raise Refused(message)


def records(entries):
    out={}
    for name,value in entries:
        require(name not in out,"Duplicate release manifest field.")
        out[name]=value
    return out


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()+b"\n"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=limit,
                "Expected a bounded ordinary release file.")
        value=f.read(limit+1)
    require(len(value)==s.st_size,"Release file moved or exceeded its only accepted size.")
    return value


def safe_url(url):
    origin=urllib.parse.urlsplit(url)
    require(origin.scheme=="https" and origin.hostname in HOSTS and origin.port in (None,443) and
            origin.username is None and origin.password is None and not origin.fragment,
            "Refusing non-HTTPS or non-GitHub release redirect.")
    return url


class HTTPSReleaseRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections=5
    max_repeats=1

    def redirect_request(self,req,fp,code,msg,headers,newurl):
        safe_url(newurl)
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def fetch(tag,name,limit):
    require(TAG.fullmatch(tag) and name in {*FILES,MANIFEST,SIGNATURE},"Expected exact pinned release tag and asset.")
    url=safe_url(f"https://github.com/{PROJECT}/releases/download/{tag}/{name}")
    requester=urllib.request.build_opener(urllib.request.ProxyHandler({}),HTTPSReleaseRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    end=time.monotonic()+150
    value=bytearray()
    with requester.open(url,timeout=15) as response:
        safe_url(response.geturl())
        while not response.closed and len(value)<=limit:
            require(time.monotonic()<end,"Release download exceeded its time budget.")
            piece=response.read(min(1<<20,limit+1-len(value)))
            if not piece:
                break
            value.extend(piece)
    value=bytes(value)
    require(0<len(value)<=limit,"Release asset exceeded its allowed maximum size.")
    return value


def program(command,*,input=None,timeout=20):
    return subprocess.run(command,input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          env=ENV,timeout=timeout,check=False)


def verify_signature(data,sig,trust_path,expected,tmp):
    require(FINGERPRINT.fullmatch(expected),"Provide an independently trusted release signer fingerprint.")
    key=file(trust_path,16384).strip()
    require(not any(c in key for c in (b"\n",b"\r",b"\0")),"Only one trusted release public key is accepted.")
    fields=key.split()
    require(len(fields)>=2 and fields[0]==b"ssh-ed25519" and re.fullmatch(rb"[A-Za-z0-9+/]{50,100}={0,2}",fields[1]),
            "Use an independently published OpenAIGE Ed25519 release key, not an SSH login key.")
    canonical_key=b" ".join(fields[:2])+b"\n"
    pub=tmp/"trusted-release.pub"
    pub.write_bytes(canonical_key)
    signers=tmp/"allowed-signers"
    signers.write_bytes(IDENTITY.encode()+b' namespaces="'+NAMESPACE.encode()+b'" '+canonical_key)
    signer=tmp/"manifest.sig"
    signer.write_bytes(sig)
    measured=program(("/usr/bin/ssh-keygen","-l","-E","sha256","-f",str(pub)))
    words=measured.stdout.decode("ascii",errors="replace").split()
    require(measured.returncode==0 and len(words)>=2 and hmac.compare_digest(words[1],expected),
            "Release key fingerprint did not match the independently trusted value.")
    checked=program(("/usr/bin/ssh-keygen","-Y","verify","-f",str(signers),"-I",IDENTITY,
                     "-n",NAMESPACE,"-s",str(signer)),input=data)
    require(checked.returncode==0,"Release signature was missing, invalid or from a different signer.")


def validate_manifest(data,tag,commit,verify_only):
    doc=json.loads(data,object_pairs_hook=records)
    require(type(doc) is dict and data==canonical(doc) and doc.keys()==
            {"schema","project","tag","profile","source_commit","source_tree","channel","build","artifacts"},
            "Release manifest is not the canonical supported format.")
    require((doc["schema"],doc["project"],doc["tag"],doc["profile"],doc["source_commit"])==
            (1,PROJECT,tag,PROFILE,commit) and type(doc["schema"]) is int and COMMIT.fullmatch(doc["source_tree"]),
            "Signed source, tag, project or installation profile differs from your request.")
    require(doc["channel"]=="public-release" or (verify_only and doc["channel"]=="qualification-only"),
            "This artifact is not authorized for public installation.")
    b=doc["build"]
    require(type(b) is dict and b.keys()=={"go_version","compiler_archive_sha256","elf_sha256"}
            and re.fullmatch(r"go[1-9][0-9]*\.[0-9]+\.[0-9]+",b["go_version"])
            and HEX.fullmatch(b["compiler_archive_sha256"]) and HEX.fullmatch(b["elf_sha256"]),
            "Signed build provenance is missing.")
    files=doc["artifacts"]
    require(type(files) is dict and files.keys()==FILES.keys(),"Release omitted an installer, source, runtime or notices asset.")
    for name,entry in files.items():
        require(type(entry) is dict and entry.keys()=={"sha256","bytes"} and
                isinstance(entry["sha256"],str) and HEX.fullmatch(entry["sha256"]) and
                type(entry["bytes"]) is int and 0<entry["bytes"]<=FILES[name],
                "Signed asset metadata failed release bounds.")
    return doc


def verify_immutable(data,args,tmp):
    require(os.getuid()!=0 and os.getuid()==os.geteuid(),"Run immutable verification as a normal user before sudo.")
    require(sys.platform=="linux" and all((args.github_helper,args.github_helper_sha256,args.github_manifest_sha256)),
            "Immutable verification requires Linux and independently pinned helper and manifest digests.")
    require(not args.local_directory,"Immutable verification uses the fixed public release API.")
    require(HEX.fullmatch(args.github_helper_sha256) and HEX.fullmatch(args.github_manifest_sha256),
            "Invalid immutable release SHA-256 pins.")
    require(hmac.compare_digest(sha(data),args.github_manifest_sha256),
            "Release manifest does not match the independently published pin.")
    helper=file(args.github_helper,64<<20)
    require(hmac.compare_digest(sha(helper),args.github_helper_sha256),"Unexpected immutable verifier bytes.")
    fd=os.memfd_create("oa-release-verifier",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(fd),"wb") as f:
            f.write(helper)
        os.fchmod(fd,0o500)
        fcntl.fcntl(fd,getattr(fcntl,"F_ADD_SEALS",1033),15)  # Linux UAPI: SEAL|SHRINK|GROW|WRITE
        clean=tmp/"isolated-home";clean.mkdir(mode=0o700)
        result=subprocess.run((f"/proc/self/fd/{fd}",args.tag,args.source_commit,args.github_manifest_sha256),
            pass_fds=(fd,),env={**ENV,"HOME":str(clean)},stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=100,check=False)
        require(result.returncode==0,"GitHub immutable release proof did not verify.")
    finally:
        os.close(fd)


def verified_release(args,tmp):
    read=(lambda name,limit:file(args.local_directory/name,limit)) if args.local_directory else (
        lambda name,limit:fetch(args.tag,name,limit))
    raw=read(MANIFEST,64<<10)
    if args.github_helper:
        require(not (args.trusted_key or args.fingerprint),"Pick exactly one release trust path.")
        verify_immutable(raw,args,tmp)
    else:
        require(args.trusted_key and args.fingerprint and not (args.github_helper_sha256 or args.github_manifest_sha256),
                "Supply the existing trusted key and fingerprint or a complete immutable release pin set.")
        verify_signature(raw,read(SIGNATURE,16<<10),args.trusted_key,args.fingerprint,tmp)
    doc=validate_manifest(raw,args.tag,args.source_commit,args.verify_only)
    for name,entry in doc["artifacts"].items():
        body=file(Path(__file__).resolve(),entry["bytes"]) if name==BOOTSTRAP else read(name,entry["bytes"])
        require(len(body)==entry["bytes"] and hmac.compare_digest(sha(body),entry["sha256"]),
                "A signed release asset failed its exact byte count or SHA-256 check.")
        if name in (STAGE,RUNTIME):
            (tmp/name).write_bytes(body)
    return doc


def name_ok(value):
    q=value.lower().removesuffix(".")
    require(len(q)<=244 and HOST.fullmatch(q) and not q.rsplit(".",1)[1].isdigit() and
            not q.endswith((".test",".example",".localhost",".local",".internal",".invalid",".home.arpa")) and
            not any(q==d or q.endswith("."+d) for d in ("example.com","example.org","example.net")),
            "Give your actual public DNS name, not a URL, IP, wildcard or example.")
    return q


def target(args):
    if not (args.domain or args.panel_host):
        require(sys.stdin.isatty(),"Supply --domain or --panel-host in unattended use.")
        args.domain=input("你的域名（例如填写你自己的主域名；面板默认 ops.<你的域名>）：").strip()
    host=name_ok(args.panel_host if args.panel_host else "ops."+name_ok(args.domain))
    if not args.ipv4:
        require(sys.stdin.isatty(),"Supply --ipv4 in unattended use.")
        args.ipv4=input("这台 Ubuntu 服务器的公网 IPv4：").strip()
    v4=ipaddress.IPv4Address(args.ipv4)
    require(v4.is_global and not v4.is_multicast,"Give this server's public IPv4 address, not a LAN or IPv6 address.")
    return host,str(v4)


# The root process authenticates the bytes again BEFORE executing any downloaded
# Python. No use of user-writable paths after the root-owned copy is sealed.
ROOT_VERIFIER=r"""
import hashlib,io,json,os,stat,subprocess,sys,tempfile,zipfile
from pathlib import Path
stage,stage_sha,runtime,runtime_sha,host,ip,mode=sys.argv[1:]
def verified(path,dig,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0<st.st_size<=limit or st.st_nlink!=1:
            raise SystemExit("Invalid staged release input.")
        b=f.read(limit+1)
    if len(b)!=st.st_size or hashlib.sha256(b).hexdigest()!=dig:
        raise SystemExit("Refusing changed release bytes before root execution.")
    return b
if os.getuid()!=0 or os.geteuid()!=0 or mode not in ("install","status"):
    raise SystemExit("Expected the verified root stage.")
stage=verified(stage,stage_sha,256<<10)
bundle=verified(runtime,runtime_sha,64<<20)
modules=("deployment.py","public_native_units.py","public-onboarding.py")
with tempfile.TemporaryDirectory(prefix="oa-root-verified-release-",dir="/var/tmp") as name:
    p=Path(name)
    (p/"public_fresh_stage.py").write_bytes(stage)
    (p/"managed-runtime.zip").write_bytes(bundle)
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        contents=archive.namelist()
        if len(contents)!=len(set(contents)) or "manifest.json" not in contents:
            raise SystemExit("Unqualified release archive.")
        if archive.getinfo("manifest.json").file_size>8192:
            raise SystemExit("Unqualified release archive.")
        m=json.loads(archive.read("manifest.json"))
        for module in modules:
            if module not in contents or archive.getinfo(module).file_size>256<<10:
                raise SystemExit("Unqualified support module.")
            source=archive.read(module)
            if hashlib.sha256(source).hexdigest()!=m["entries"].get(module):
                raise SystemExit("Unqualified support module.")
            (p/module).write_bytes(source)
    cmd=["/usr/bin/python3","-I","-B",str(p/"public_fresh_stage.py"),mode,
         "--panel-host",host,"--ipv4",ip,"--bundle",str(p/"managed-runtime.zip"),"--sha256",runtime_sha]
    exact_env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8","TERM":os.environ.get("TERM","dumb")}
    raise SystemExit(subprocess.run(cmd,env=exact_env,check=False).returncode)
"""


def main(argv=None):
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--tag",required=True,help="Exact immutable release tag, not latest.")
    cli.add_argument("--source-commit",required=True,help="Independently pinned exact 40-hex source commit.")
    cli.add_argument("--trusted-key",type=Path,help="Previously trusted publisher release public key.")
    cli.add_argument("--fingerprint",help="Independently verified publisher SHA256 fingerprint.")
    cli.add_argument("--github-helper",type=Path,help="Previously trusted immutable-release helper.")
    cli.add_argument("--github-helper-sha256",help="Independently verified executable SHA-256.")
    cli.add_argument("--github-manifest-sha256",help="Independently published release-manifest SHA-256.")
    cli.add_argument("--local-directory",type=Path,help="Offline, already-downloaded release directory.")
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument("--verify-only",action="store_true")
    mode.add_argument("--status",action="store_true")
    names=cli.add_mutually_exclusive_group()
    names.add_argument("--domain",help="Your base domain; panel uses ops.<domain>.")
    names.add_argument("--panel-host",help="Exact panel DNS hostname.")
    cli.add_argument("--ipv4")
    a=cli.parse_args(argv)
    try:
        require(TAG.fullmatch(a.tag) and COMMIT.fullmatch(a.source_commit),"Invalid exact tag or source commit.")
        with tempfile.TemporaryDirectory(prefix="openaige-verified-release-") as d:
            tmp=Path(d)
            signed=verified_release(a,tmp)
            if a.verify_only:
                print(json.dumps({"tag":a.tag,"source":a.source_commit,"verified_assets":len(FILES),
                                  "publisher_fingerprint":a.fingerprint,"immutable_release":bool(a.github_helper),"root_executed":False},sort_keys=True))
                return 0
            require(os.getuid()!=0 and os.getuid()==os.geteuid(),"Start the verifier as your normal user; it will call sudo only after verification.")
            host,ipv4=target(a)
            if not a.status:
                print(f"DNS 添加：A  {host}  →  {ipv4}（直连 IPv4；首版无 AAAA、不开代理）")
                print("首次改密须通过已验证 SSH 的本机 443 转发，用同一域名访问。改密完成前不会开放公网管理入口。")
                print("DNS 或首次改密尚未就绪时，可以原样再次运行安装命令。",flush=True)
            f=signed["artifacts"]
            call=("/usr/bin/sudo","--","/usr/bin/python3","-I","-B","-c",ROOT_VERIFIER,
                  str(tmp/STAGE),f[STAGE]["sha256"],str(tmp/RUNTIME),f[RUNTIME]["sha256"],
                  host,ipv4,"status" if a.status else "install")
            return subprocess.run(call,check=False,env={**ENV,"TERM":os.environ.get("TERM","dumb")}).returncode
    except (Refused,OSError,ValueError,TypeError,EOFError,urllib.error.URLError,subprocess.SubprocessError) as e:
        message=str(e) if isinstance(e,Refused) else type(e).__name__
        print("OpenAIGE installation stopped before an unverified action: "+message,file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
