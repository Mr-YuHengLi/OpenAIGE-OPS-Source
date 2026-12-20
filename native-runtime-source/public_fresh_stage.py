#!/usr/bin/env python3
"""Private first-install preparer. This stages but does not activate the panel."""
import argparse
from contextlib import contextmanager
import fcntl
import getpass
import grp
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import platform
import pwd
import re
from secrets import token_hex
import stat
import subprocess
import sys
import tempfile
import zipfile
from importlib.util import module_from_spec, spec_from_file_location

SRC=Path(__file__).resolve().parent
sys.path.insert(0,str(SRC))
import deployment
import public_native_units

def loader(name,path):
    spec=spec_from_file_location(name,path)
    mod=module_from_spec(spec)
    sys.modules[name]=mod
    spec.loader.exec_module(mod)
    return mod

onboarding=loader("oa_public_onboarding",SRC/"public-onboarding.py")
APP=Path("/opt/oa-ops")
ACME=Path("/opt/openaige-acme")
ROOT=Path("/var/lib/oa-ops")
LOGIN=Path("/var/lib/oa-login")
CERT=Path("/var/lib/oa-tls")
CA=Path("/var/lib/oa-ca")
ETC=Path("/etc/oa-ops")
EDGE=Path("/var/lib/oa-ops-edge")
UI=Path("/etc/oa-ops-native-ui")
UNITS=Path("/etc/systemd/system")
LOCK=Path("/run/oa-ops-public-stage.lock")
BOOT=APP/"public-stage.json"
NAME="native-linux-amd64-public-stage"
ROLES=("oa-panel","oa-gate","oa-certs","oa-edge","oa-proof")
SCOPE={"state":1,"site_tls":2,"public_rollback":"unqualified","edge_dependencies":"signed-noble-data-v1"}
EDGE_ELF={
    "nginx-bin":"9272e18d294fa4ed4d6124765d59a1b08f1f4171d46c86be9cff6f2daafa6073",
    "haproxy-bin":"c95bbeef9fd6d4fe5f5ae927c347dbbd9c72dcdef894bb9f9196542c1801454b",
    "liblua5.4.so.0":"4b7546b6feee8838bda664963fb00d5c8bcdbd6d6de9fc3286b06cb33ca6d594",
}
FILE_MAX=32<<20
ARCHIVE_MAX=64<<20
ELF_X86_64=b"\x7fELF\x02\x01"
RUNTIME=frozenset("""
native-panel acme.sh nginx-bin haproxy-bin liblua5.4.so.0 edge-dependencies.json deployment.py ops.py certs.py health.py auditlog.py jobplan.py
site_edit_intent.py vault.py engines.py runner.py public_proof.py public_tls_edge.py
public_edge_authority.py public_edge_reconcile.py public_proof_expiry.py public_challenge_dirs.py
public_activation_guard.py oa-ops-edge-expiry.service public_native_units.py
public_edge_systemd.py public_edge_activate.py public_edge_recovery.py public_install_controller.py public-onboarding.py
""".split())
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8"}
READ=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC


class StageRefused(RuntimeError):
    pass


def require(ok,message):
    if not ok:
        raise StageRefused(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value,sort_keys=True,separators=(",",":")).encode()+b"\n"


def read_regular(path,max_size,*,uid=None,mode=None):
    if uid==0:
        deployment.root_tree(path)
    with os.fdopen(os.open(path,READ),"rb") as stream:
        s=os.fstat(stream.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=max_size and
                (uid is None or (s.st_uid==uid and not s.st_mode&0o022)) and
                (mode is None or stat.S_IMODE(s.st_mode)==mode),"Unexpected file ownership, type or size.")
        raw=stream.read(max_size+1)
        require(s.st_size==len(raw),"File changed during bounded read.")
        return raw


def qualify_bundle(path,expected):
    require(deployment.SHA.fullmatch(expected),"Provide a package SHA-256 from an independent trusted source.")
    raw=read_regular(path,ARCHIVE_MAX)
    require(hmac.compare_digest(digest(raw),expected),"Package digest differs from the qualified digest.")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries=archive.infolist()
        require(len(entries)==len(RUNTIME)+1 and {x.filename for x in entries}==RUNTIME|{"manifest.json"},
                "Bundle has unexpected, missing or duplicate paths.")
        require(sum(x.file_size for x in entries)<=ARCHIVE_MAX and all(
            x.file_size<=(8192 if x.filename=="manifest.json" else FILE_MAX) and
            not x.is_dir() and not x.flag_bits&1 and
            (x.external_attr>>16)&0o170000 in (0,stat.S_IFREG)
            for x in entries),"Bundle has oversized, encrypted or nonregular members.")
        manifest=json.loads(archive.read("manifest.json"),object_pairs_hook=deployment.pairs)
        require(type(manifest) is dict and manifest.keys()=={"scope","source","abi","entries"} and
                manifest["scope"]==NAME and manifest["abi"]==SCOPE and
                isinstance(manifest["source"],str) and re.fullmatch(r"[a-f0-9]{40}",manifest["source"]) and
                type(manifest["entries"]) is dict and set(manifest["entries"])==RUNTIME,
                "Bundle is not the private first-stage profile; do not use the local preview or old updater.")
        files={name:archive.read(name) for name in RUNTIME}
        require(all(manifest["entries"][name]==digest(body) for name,body in files.items()),
                "Bundle member failed exact manifest checks.")
        exe=files["native-panel"]
        require(exe.startswith(ELF_X86_64) and exe[18:20]==b"\x3e\0","Expected native x86-64 ELF.")
        require(files["acme.sh"].split(b"\n",1)[0] in (b"#!/bin/sh",b"#!/usr/bin/env sh"),"Expected the separately reviewed ACME client.")
        metadata=json.loads(files["edge-dependencies.json"],object_pairs_hook=deployment.pairs)
        require(type(metadata) is dict and metadata.keys()==EDGE_ELF.keys() and
                all(type(metadata[n]) is dict and metadata[n].get("elf_sha256")==h==digest(files[n])
                    for n,h in EDGE_ELF.items()),"Unexpected managed edge dependency or provenance.")
        return manifest,files


def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_dir(path,mode=0o755,uid=0,gid=0):
    require(path.parent.resolve()==path.parent,"Unexpected path ancestor.")
    try:
        # A crash after mkdir but before ownership/mode is intentionally
        # not auto-adopted: preserve foreign paths and fail closed.
        path.mkdir(mode=0o700)
    except FileExistsError:
        z=path.lstat()
        require(stat.S_ISDIR(z.st_mode) and (z.st_uid,z.st_gid,stat.S_IMODE(z.st_mode))==(uid,gid,mode),
                "Existing directory does not match the recorded stage.")
        return
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        os.fchown(fd,uid,gid)
        os.fchmod(fd,mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    syncdir(path.parent)


def write_exact(path,data,mode=0o644):
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    except FileExistsError:
        require(read_regular(path,len(data),uid=0,mode=mode)==data,
                "Different file already exists; manual recovery needed.")
        return
    with os.fdopen(fd,"wb") as out:
        os.fchmod(out.fileno(),mode)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    syncdir(path.parent)


def replace_record(path,value):
    fd,name=tempfile.mkstemp(prefix=".stage-record-",dir=path.parent)
    tmp=Path(name)
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(encode(value))
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp,path)
        syncdir(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


@contextmanager
def stage_lock():
    fd=os.open(LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600,
                "Stage lock is not root-controlled.")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def cmd(*argv,input=None,env=ENV,timeout=45):
    r=subprocess.run(list(map(str,argv)),stdin=subprocess.DEVNULL if input is None else None,input=input,
                     env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    require(r.returncode==0,f"Stage command {Path(argv[0]).name} failed.")
    return r.stdout


def exists(path):
    return os.path.lexists(path)


def existing(lookup,key):
    try:
        return lookup(key)
    except KeyError:
        return None


def stage_identity(name,value,comment):
    if existing(grp.getgrnam,name) is None:
        g=existing(grp.getgrgid,value)
        require(g is None,"Reserved group identifier now in use.")
        cmd("/usr/sbin/groupadd","--system","--gid",value,name)
    group=grp.getgrnam(name)
    require(group.gr_gid==value and not group.gr_mem and
            all(u.pw_gid!=value or u.pw_name==name for u in pwd.getpwall()),"Reserved group changed.")
    if existing(pwd.getpwnam,name) is None:
        require(existing(pwd.getpwuid,value) is None,"Reserved user identifier now in use.")
        cmd("/usr/sbin/useradd","--system","--uid",value,"--gid",name,"--home-dir","/nonexistent",
            "--no-create-home","--shell","/usr/sbin/nologin","--comment",comment,name)
    u=pwd.getpwnam(name)
    require((u.pw_uid,u.pw_gid,u.pw_dir,u.pw_shell,u.pw_gecos)==
            (value,value,"/nonexistent","/usr/sbin/nologin",comment) and
            not any(name in g.gr_mem for g in grp.getgrall()),"Reserved service identity changed.")
    return value


def package_dir(which,manifest,files):
    d=APP/"releases"/which
    create_dir(d)
    for n,data in sorted(files.items()):
        write_exact(d/n,data,0o755 if n in ("native-panel","nginx-bin","haproxy-bin") else 0o644)
    write_exact(d/"manifest.json",encode(manifest))
    require({x.name for x in d.iterdir()}==set(RUNTIME)|{"manifest.json"},"Unexpected stage files.")
    return d


def current_link(which):
    p=APP/"current"
    actual="releases/"+which
    if not exists(p):
        p.symlink_to(actual)
        syncdir(p.parent)
    require(p.is_symlink() and os.readlink(p)==actual,"Existing program pointer is outside this stage.")


def port_issue(ports):
    if ports[1]=="PORTS_OCCUPIED":
        return "PORTS_OCCUPIED · 待激活：本机 TCP "+"/".join(map(str,ports[2]))+" 已占用。未停止现有服务，请核对入口后重试。"
    return "PORTS_INDETERMINATE · 待激活：未能确认本机 TCP 80/443 的监听状态。"


def activation_note(host,ip,lifecycle):
    stage=lifecycle.get("stage")
    if stage=="waiting-for-direct-ipv4":
        prefix="已检测到监听，DNS 待复核" if lifecycle.get("public_https") else "待激活"
        return f"{prefix}：请将 {host} 的 A 记录直接指向 {ip}，核对多余的 A、AAAA 和代理设置。"
    if stage=="proof-ready-certificate-pending":
        return "待激活：证书尚未就绪。请核对公网 TCP 80 的域名验证路径及 443 入口，稍后复查。"
    if stage=="prepared-certificate-or-owner-pending":
        return "待激活：请核对可信证书、TCP 80/443 和首次改密状态。"
    if stage=="localhost-owner-ready":
        return "待激活：管理入口限本机，请通过已核验的 SSH 转发完成首次改密后再检查状态。"
    if stage in ("public","public-listener-observed"):
        return f"已检测到本机监听，公网尚未实测。请从外网核对 https://{host}/ 的可信证书和登录页。"
    return "尚未确认激活，请先检查安装状态；不要重复覆盖安装。"


def check_fresh(target,*,require_dig=True):
    osr=Path("/etc/os-release").read_text().splitlines()
    require(os.geteuid()==os.getuid()==0 and platform.machine()=="x86_64" and
            any(x in ('ID=ubuntu','ID="ubuntu"') for x in osr) and 'VERSION_ID="24.04"' in osr and
            Path("/proc/1/comm").read_text().strip()=="systemd","Requires a qualified Ubuntu 24.04 amd64 systemd host.")
    require(target.ipv6 is None,"This qualification is limited to direct IPv4 DNS.")
    ports=onboarding.check_ports()
    if not ports[0]:
        raise StageRefused(port_issue(ports))
    programs=("/usr/bin/openssl","/usr/bin/setpriv","/usr/bin/ss")
    if require_dig:
        programs+=("/usr/bin/dig",)
    for program in programs:
        require(os.path.isfile(program) and os.access(program,os.X_OK),"The qualified Ubuntu baseline prerequisites are incomplete.")
    return onboarding.check_dns(target) if require_dig else (False,"DNS_CLIENT_NOT_YET_CHECKED",[])


def ensure_dns_client():
    dig=Path("/usr/bin/dig")
    if dig.is_file() and os.access(dig,os.X_OK):
        return
    # DNS is required for both preflight and normal ACME. Do not pull the
    # BIND daemon or update unrelated packages. The trusted OS vendor supplies
    # this CLI; do not bundle ambiguously licensed DNS binary data.
    for tool in (Path("/usr/bin/apt-get"),Path("/usr/bin/apt-config"),
                 Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")):
        with deployment.root_regular(tool,64<<20):
            pass
    expected={"bind9-dnsutils","bind9-host","bind9-libs",
              "libedit2","libidn2-0","libkrb5-3","libgssapi-krb5-2","libkrb5support0","libk5crypto3",
              "libkeyutils1","libjson-c5","liblmdb0","libmaxminddb0","libnghttp2-14","libuv1t64",
              "libxml2","libicu74","libbsd0","libmd0","libfstrm0","libprotobuf-c1","liburcu8t64"}
    with tempfile.TemporaryDirectory(prefix="oa-ubuntu-dns-",dir="/var/tmp") as name:
        outer=Path(name)
        outer.chmod(0o755)  # APT's dedicated downloader can traverse the temp cache.
        source=outer/"sources.list"
        source.write_text(
            "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu noble main\n"
            "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu noble-updates main\n"
            "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://security.ubuntu.com/ubuntu noble-security main\n",
            encoding="ascii")
        source.chmod(0o644)
        for d in ("lists","archives"):
            (outer/d).mkdir(0o755)
        # APT_CONFIG is processed before Ubuntu's global apt.conf.d. CLI
        # -o flags alone are too late to prevent host-wide pre/post hooks.
        parts=outer/"empty-config-parts"
        sourceparts=outer/"empty-source-parts"
        parts.mkdir(0o755);sourceparts.mkdir(0o755)
        main=outer/"empty-main.conf"
        main.touch(mode=0o600)
        config=outer/"initial-apt.conf"
        settings={
            "Dir::Etc::main":str(main),
            "Dir::Etc::parts":str(parts),
            "Dir::Etc::sourcelist":str(source),
            "Dir::Etc::sourceparts":str(sourceparts),
            "Dir::Etc::netrc":str(main),
            "Dir::Etc::netrcparts":str(parts),
            "Dir::Etc::preferences":str(main),
            "Dir::Etc::preferencesparts":str(parts),
            "Dir::Etc::trusted":"/usr/share/keyrings/ubuntu-archive-keyring.gpg",
            "Dir::Etc::trustedparts":str(parts),
            "Dir::State::Lists":str(outer/"lists"),
            "Dir::Cache::Archives":str(outer/"archives"),
            "Dir::Cache::pkgcache":"",
            "Dir::Cache::srcpkgcache":"",
            "Acquire::Languages":"none",
            "Acquire::AllowInsecureRepositories":"false",
            "Acquire::Check-Valid-Until":"true",
            "Acquire::https::Verify-Peer":"true",
            "Acquire::https::Verify-Host":"true",
            "APT::Get::AllowUnauthenticated":"false",
            "APT::Update::Error-Mode":"any",
            "Acquire::Retries":"1"
        }
        config.write_text(chr(10).join(f'{key} "{value}";' for key,value in settings.items())+chr(10),encoding="ascii")
        config.chmod(0o600)
        env={**ENV,"DEBIAN_FRONTEND":"noninteractive","APT_CONFIG":str(config)}
        probe=subprocess.run(("/usr/bin/apt-config","dump"),env=env,stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
        require(probe.returncode==0 and len(probe.stdout)<=262144,"Could not verify the isolated Ubuntu APT configuration.")
        settings_seen={}
        forbidden=("pre-invoke","post-invoke","pre-install-pkgs","proxy-auto-detect")
        for row in probe.stdout.decode("utf-8",errors="strict").splitlines():
            key,sep,value=row.partition(" ")
            folded=key.casefold()
            require(not any(item in folded for item in forbidden),"Host-wide APT actions are not allowed in setup.")
            if sep:
                settings_seen[folded]=value
        # Ubuntu APT serializes Languages as a normalized list. Its parsed
        # list may be empty; all authentication and input-path keys are exact.
        require(all(settings_seen.get(key.casefold())==f'"{value}";' for key,value in settings.items()
                    if key!="Acquire::Languages"),
                "Initial APT policy differs from the required isolated vendor settings.")
        def apt(*mode):
            result=subprocess.run(["/usr/bin/apt-get",*mode],env=env,
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=360)
            require(result.returncode==0,"Could not prepare the signed Canonical Ubuntu DNS client.")
            return result.stdout.decode("utf-8",errors="replace")
        apt("update")
        plan=apt("-s","--no-install-recommends","--no-remove","--no-upgrade","install","bind9-dnsutils")
        programs={m.group(1).split(":",1)[0] for m in re.finditer(r"(?m)^Inst ([^\s]+)",plan)}
        require("bind9-dnsutils" in programs and programs<=expected and
                not re.search(r"(?m)^(?:Remv|Inst\s+[^\s]+\s+\[[^\]]+\]\s+\()",plan),
                "DNS prerequisite would change unrelated installed Ubuntu packages.")
        apt("--assume-yes","--no-install-recommends","--no-remove","--no-upgrade","install","bind9-dnsutils")
    require(dig.is_file() and os.access(dig,os.X_OK),"The signed Ubuntu DNS client is not ready.")


def first_password():
    prefix="Initial owner password (private first launch), 20–512 UTF-8 bytes: "
    require(sys.stdin.isatty(),"Initial owner password requires an interactive terminal.")
    p=getpass.getpass(prefix)
    require(p==getpass.getpass("Repeat initial owner password: "),"Passwords do not match.")
    b=p.encode("utf-8")
    require(20<=len(b)<=512 and not any(c in b for c in (b"\n",b"\r",b"\0")),"Unsafe password.")
    return b+b"\n"


def identity_command(name):
    return ("/usr/bin/setpriv","--reuid",name,"--regid",name,"--init-groups","--no-new-privs",
            "--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all")


def initialize(target,which,manifest,files):
    unit_set=set(public_native_units.render(target.host,1,which,managed_dependencies=True))|{"oa-ops-edge-expiry.service"}
    roots=(APP,ACME,ROOT,LOGIN,CERT,CA,ETC,EDGE,UI)
    with stage_lock():
        if not exists(BOOT):
            require(not any(exists(p) for p in roots) and
                    not any(exists(UNITS/name) for name in unit_set) and
                    all(existing(pwd.getpwnam,name) is None and existing(grp.getgrnam,name) is None for name in ROLES),
                    "Existing layout, identities or services are not a first installation; do not overwrite.")
            used={p.pw_uid for p in pwd.getpwall()}|{g.gr_gid for g in grp.getgrall()}
            choices=[i for i in range(700,950) if i not in used]
            require(len(choices)>=len(ROLES),"Not enough dedicated service identities.")
            password=first_password()
            create_dir(APP)
            j={"schema":1,"host":target.host,"ipv4":target.ipv4,"package":which,
               "token":token_hex(16),"ids":dict(zip(ROLES,choices)),"phase":"staging"}
            write_exact(BOOT,encode(j),0o600)
        else:
            j=json.loads(read_regular(BOOT,8192,uid=0,mode=0o600),object_pairs_hook=deployment.pairs)
            require(type(j) is dict and j.keys()=={"schema","host","ipv4","package","token","ids","phase"}
                    and (j["schema"],j["host"],j["ipv4"],j["package"])==(1,target.host,target.ipv4,which)
                    and j["phase"] in ("staging","prepared")
                    and isinstance(j["token"],str) and re.fullmatch(r"[a-f0-9]{32}",j["token"])
                    and type(j["ids"]) is dict and set(j["ids"])==set(ROLES) and
                    len(set(j["ids"].values()))==len(ROLES)
                    and all(type(i) is int and 700<=i<950 for i in j["ids"].values()),
                    "Interrupted prepare does not match this exact package and hostname.")
            password=None
        ids={n:stage_identity(n,j["ids"][n],"OpenAIGE public "+j["token"]) for n in ROLES}
        panel,gate,cert=(ids[n] for n in ("oa-panel","oa-gate","oa-certs"))
        for p in (APP/"releases",ACME,ROOT,ETC,EDGE,EDGE/"generations",UI):
            create_dir(p)
        create_dir(LOGIN,0o700,panel,panel)
        create_dir(ROOT/"data",0o700,panel,panel)
        create_dir(ROOT/"web",0o2750,panel,gate)
        create_dir(CERT,0o755,cert,cert)
        create_dir(CERT/"http",0o750,0,ids["oa-proof"])
        create_dir(CERT/"panel",0o750,cert,panel)
        create_dir(CERT/"sites",0o750,cert,gate)
        create_dir(CA,0o700,cert,cert)
        d=package_dir(which,manifest,files)
        cmd(*identity_command("oa-proof"),d/"nginx-bin","-v")
        cmd(*identity_command("oa-edge"),d/"haproxy-bin","-v",env={**ENV,"LD_LIBRARY_PATH":str(d)})
        current_link(which)
        write_exact(ACME/"acme.sh",files["acme.sh"],0o755)
        write_exact(ETC/"activate-from",b"127.0.0.1\n")
        write_exact(ETC/"upstreams.json",b"{}\n")
        write_exact(ETC/"site-cert.lock",b"")
        write_exact(ETC/"issuance.json",encode(target.policy_draft(digest(files["acme.sh"]))))
        write_exact(UI/"active",b"openaige-ops-native-ui-v1\n")
        account=LOGIN/"account.json"
        if not exists(account):
            cmd(*identity_command("oa-panel"),d/"native-panel","init-owner",input=password or first_password())
        else:
            data=json.loads(read_regular(account,1024,uid=panel,mode=0o600),object_pairs_hook=deployment.pairs)
            require(type(data) is dict and data.keys()=={"User","Salt","Digest","First"} and data["User"]=="open"
                    and type(data["First"]) is bool and account.lstat().st_gid==panel and
                    isinstance(data["Digest"],str) and deployment.SHA.fullmatch(data["Digest"]) and
                    isinstance(data["Salt"],str) and re.fullmatch(r"[a-f0-9]{48}",data["Salt"]),
                    "Existing owner file does not match this first stage.")
        if j["phase"]=="staging":
            cmd(*identity_command("oa-panel"),"/usr/bin/python3","-I","-B",d/"ops.py","init",
                env={**ENV,"OPS_PANEL_HOST":target.host})
        proposed=public_native_units.render(target.host,ids["oa-edge"],which,managed_dependencies=True)
        watchdog=files["oa-ops-edge-expiry.service"].decode("ascii")
        original="ExecStart=/usr/bin/python3 -I -B /opt/oa-ops/current/public_proof_expiry.py\n"
        require(watchdog.count(original)==1,"Unexpected proof watchdog artifact.")
        proposed["oa-ops-edge-expiry.service"]=watchdog.replace(original,
                    f"ExecStart=/usr/bin/python3 -I -B {d}/public_proof_expiry.py\n")
        for name,value in sorted(proposed.items()):
            write_exact(UNITS/name,value.encode())
        if j["phase"]!="prepared":
            replace_record(BOOT,{**j,"phase":"prepared"})
    return {"stage":"prepared-inactive","hostname":target.host,"program_sha256":which,
            "data_layout_separate":True,"services_started":False,"public_tls_enabled":False}


def prepared_release(target,which):
    if not exists(BOOT):
        return None
    require(os.getuid()==os.geteuid()==0,"Inspect installed state from a root terminal.")
    j=json.loads(read_regular(BOOT,8192,uid=0,mode=0o600),object_pairs_hook=deployment.pairs)
    require(type(j) is dict and (j.get("schema"),j.get("host"),j.get("ipv4"),j.get("package"))==
            (1,target.host,target.ipv4,which),"Existing prepare belongs to another hostname, address or package.")
    require(j.get("phase") in ("staging","prepared"),"Unexpected prepared record.")
    if j["phase"]=="staging":
        return None
    release=APP/"releases"/which
    deployment.root_tree(release/"public_install_controller.py")
    require((APP/"current").is_symlink() and os.readlink(APP/"current")=="releases/"+which,
            "Existing release is not the independently qualified current program.")
    return release


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",nargs="?",default="install",choices=("verify","prepare","install","status"))
    p.add_argument("--status",action="store_true",help="Observe the matched current stage without starting a service.")
    source=p.add_mutually_exclusive_group(required=True)
    source.add_argument("--domain")
    source.add_argument("--panel-host")
    p.add_argument("--ipv4",required=True)
    p.add_argument("--bundle",type=Path,required=True)
    p.add_argument("--sha256",required=True)
    a=p.parse_args(argv)
    try:
        target=onboarding.Target.from_inputs(a.domain,a.panel_host,a.ipv4)
        manifest,files=qualify_bundle(a.bundle,a.sha256)
        action="status" if a.status else a.action
        if action in ("install","status"):
            runtime=prepared_release(target,a.sha256)
            if runtime is None and action=="status":
                result={"stage":"not-yet-prepared","hostname":target.host,"services_started":False}
            else:
                if runtime is None:
                    check_fresh(target,require_dig=False)
                    require(not any(exists(p) for p in (APP,ACME,ROOT,LOGIN,CERT,CA,ETC,EDGE,UI)) or exists(BOOT),
                            "Foreign OPS paths exist; not provisioning dependencies or overwriting data.")
                    ensure_dns_client()
                    d=check_fresh(target)
                    result=initialize(target,a.sha256,manifest,files)
                    result.update(dns_ready=d[0],dns_reason=d[1])
                    runtime=prepared_release(target,a.sha256)
                else:
                    result={"stage":"matching-prepared-scope","hostname":target.host}
                require(runtime is not None,"No exact prepared runtime was found.")
                controller=runtime/"public_install_controller.py"
                require(all(digest(read_regular(runtime/name,FILE_MAX,uid=0))==sha
                            for name,sha in manifest["entries"].items()),
                        "Installed managed program differs from independently verified archive.")
                response=cmd("/usr/bin/python3","-I","-B",controller,"enroll" if action=="install" else "status",timeout=220)
                result["lifecycle"]=json.loads(response)
                result["activation_note"]=activation_note(target.host,target.ipv4,result["lifecycle"])
                result["public_reachability_verified"]=False
        elif action=="prepare":
            d=check_fresh(target)
            result=initialize(target,a.sha256,manifest,files)
            result.update(dns_ready=d[0],dns_reason=d[1])
        else:
            result={"stage":"bundle-matches-requested-digest","hostname":target.host,"program_sha256":a.sha256,
                    "services_started":False,"public_tls_enabled":False}
        print(json.dumps(result,sort_keys=True,ensure_ascii=False))
        return 0
    except (StageRefused,onboarding.PreflightError,deployment.DeploymentError,OSError,ValueError,
            zipfile.BadZipFile,subprocess.SubprocessError) as error:
        # Do not print subprocess stderr, installer input, or account metadata.
        print(json.dumps({"stage":"refused","reason":str(error) if isinstance(error,(StageRefused,onboarding.PreflightError))
             else type(error).__name__},ensure_ascii=False),file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
