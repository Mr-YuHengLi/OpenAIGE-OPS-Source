#!/usr/bin/env python3
"""Private public-managed onboarding controller, pre-distribution candidate.

Exact prepared installation only. Root may prime proof, open localhost for
first owner, then explicitly request public transition. Subsequent boot
requalification repeats those checks; a durable intent cannot open raw 443.
"""
import argparse
from contextlib import contextmanager
import fcntl
import grp
import hashlib
import json
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import re
import pwd
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import deployment
import public_activation_guard as guard
import public_challenge_dirs as challenge
import public_edge_activate
import public_edge_authority as authority
import public_edge_reconcile as edge
import public_edge_recovery as recovery
import public_edge_systemd as systemd
import public_native_units

APP=Path("/opt/oa-ops")
STATE=Path("/var/lib/oa-ops-edge")
RUN=Path("/run/oa-ops-edge")
TLS=Path("/var/lib/oa-tls")
INV=Path("/var/lib/oa-ops/web/live.json")
UNITS=Path("/etc/systemd/system")
CERT_UNIT="oa-ops-public-certs.service"
SITES=("oa-ops-public-sites.service","oa-ops-public-sites-tls.service")
LOOP_TIMER="oa-ops-public-lifecycle.timer"
INTENT=STATE/"approved-public.json"
ONBOARD=STATE/"start-public-after-owner.json"
PREFLIGHT=Path(__file__).resolve().parent/"public-onboarding.py"
PREFSPEC=spec_from_file_location("oa_installed_preflight",PREFLIGHT)
preflight=module_from_spec(PREFSPEC)
sys.modules[PREFSPEC.name]=preflight
PREFSPEC.loader.exec_module(preflight)


class LifecycleRefused(edge.EdgePending):
    pass


def require(ok,code):
    if not ok:
        raise LifecycleRefused(code)


def file(path,limit):
    with deployment.root_regular(path,limit) as f:
        data=f.read(limit+1)
    require(len(data)<=limit,"EDGE_INSTALL_RECORD_LIMIT")
    return data


def protected_json(path,limit=8192):
    return json.loads(file(path,limit),object_pairs_hook=deployment.pairs)


def digested(data):
    return hashlib.sha256(data).hexdigest()


def inventory():
    fd=os.open(INV,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=16<<20 and
                s.st_uid==pwd.getpwnam("oa-panel").pw_uid and s.st_gid==grp.getgrnam("oa-gate").gr_gid
                and not s.st_mode&0o027,"EDGE_INSTALL_LIVE_INVENTORY_UNSAFE")
        value=f.read((16<<20)+1)
    require(len(value)==s.st_size,"EDGE_INSTALL_LIVE_INVENTORY_CHANGED")
    return json.loads(value,object_pairs_hook=deployment.pairs)


@contextmanager
def lock():
    fd=os.open(STATE/"orchestration.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==0 and
                stat.S_IMODE(s.st_mode)==0o600,"EDGE_INSTALL_LOCK_UNSAFE")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


class ManagedBootstrap:
    def __init__(self):
        require(os.geteuid()==os.getuid()==0,"EDGE_INSTALL_ROOT_REQUIRED")
        j=protected_json(APP/"public-stage.json")
        require(type(j) is dict and j.get("schema")==1 and j.get("phase")=="prepared" and
                isinstance(j.get("package"),str) and deployment.SHA.fullmatch(j["package"]) and
                deployment.hostname(j.get("host")) and not deployment.private_name(j["host"]) and
                type(j.get("ids")) is dict and set(j["ids"])=={"oa-panel","oa-gate","oa-certs","oa-edge","oa-proof"} and
                isinstance(j.get("token"),str) and len(j["token"])==32,
                "EDGE_INSTALL_PREPARED_REQUIRED")
        self.host=j["host"]
        self.ipv4=j["ipv4"]
        self.package=j["package"]
        self.release=APP/"releases"/self.package
        deployment.root_tree(self.release)
        require(Path(__file__).resolve().parent==self.release and
                os.readlink(APP/"current")=="releases/"+self.package,"EDGE_INSTALL_NOT_EXACT_CURRENT")
        pkg=protected_json(self.release/"manifest.json")
        require(pkg.get("scope")=="native-linux-amd64-public-stage" and
                pkg.get("abi")=={"state":1,"site_tls":2,"public_rollback":"unqualified",
                                 "edge_dependencies":"signed-noble-data-v1"} and
                type(pkg.get("entries")) is dict,"EDGE_INSTALL_ABI_UNQUALIFIED")
        self.manifest=pkg["entries"]
        require(20<=len(self.manifest)<=64 and
                all(name not in ("",".","..","manifest.json") and "/" not in name and "\\" not in name
                    and isinstance(pin,str) and deployment.SHA.fullmatch(pin)
                    for name,pin in self.manifest.items()),"EDGE_INSTALL_MANIFEST_UNQUALIFIED")
        # Validate all staged files before starting any owned service.
        for name,pin in self.manifest.items():
            require(digested(file(self.release/name,32<<20))==pin,"EDGE_INSTALL_RELEASE_MEMBER_CHANGED")
        for name,expected in j["ids"].items():
            u=pwd.getpwnam(name)
            require((u.pw_uid,u.pw_gid,grp.getgrnam(name).gr_gid)==(expected,expected,expected) and
                    u.pw_gecos=="OpenAIGE public "+j["token"] and
                    not any(name in g.gr_mem for g in grp.getgrall()),"EDGE_INSTALL_IDENTITY_CHANGED")
        self.units=public_native_units.render(self.host,j["ids"]["oa-edge"],self.package,managed_dependencies=True)
        raw=file(self.release/"oa-ops-edge-expiry.service",16384).decode("ascii")
        trigger="ExecStart=/usr/bin/python3 -I -B /opt/oa-ops/current/public_proof_expiry.py\n"
        require(raw.count(trigger)==1,"EDGE_INSTALL_EXPIRY_UNIT_UNQUALIFIED")
        self.units[systemd.EXPIRY]=raw.replace(trigger,
            f"ExecStart=/usr/bin/python3 -I -B {self.release}/public_proof_expiry.py\n")
        self.proof_gid=j["ids"]["oa-proof"]
        self.issuer=j["ids"]["oa-certs"]
        self.pins=tuple(guard.UnitPin(unit,user,self.release/leaf,self.manifest[leaf])
            for unit,user,leaf in (("oa-ops-public-panel.service","oa-panel","native-panel"),
                                   (systemd.PROXY,"oa-edge","haproxy-bin")))
        self.callbacks=systemd.SystemdEdge(self.release/"nginx-bin",self.release/"haproxy-bin",self.host,
                                     authorize_public=self.qualify,tls_health=self.tls_health)

    def qualify(self):
        return guard.qualify(self.host,*self.pins)

    def shell_units(self):
        for name,data in self.units.items():
            require(file(UNITS/name,16384)==data.encode(),"EDGE_INSTALL_SYSTEMD_UNIT_CHANGED")
        systemd.ctl("daemon-reload")
        for name in self.units:
            p=systemd.ctl("show","--value","--property=FragmentPath",name,output=True).decode().strip()
            require(p==str(UNITS/name),"EDGE_INSTALL_SYSTEMD_UNIT_SUBSTITUTED")
            require(not systemd.ctl("show","--value","--property=DropInPaths",name,output=True).strip(),
                    "EDGE_INSTALL_SYSTEMD_OVERRIDE_UNQUALIFIED")
            need=systemd.ctl("show","--value","--property=NeedDaemonReload",name,output=True).decode().strip()
            require(need=="no","EDGE_INSTALL_SYSTEMD_DEFINITION_NOT_LOADED")
        loaded=systemd.ctl("show","--value","--property=ExecCondition",systemd.PROXY,output=True).decode()
        expected="/usr/bin/python3 -I -B "+str(self.release/"public_edge_systemd.py")+" check-start "+self.host
        require(loaded.count("path=/usr/bin/python3 ; argv[]="+expected+" ; ignore_errors=no")==1 and
                loaded.count("argv[]=")==1,"EDGE_INSTALL_LOCAL_START_GUARD_NOT_LOADED")

    def snapshot(self):
        data=inventory()
        policy=deployment.issuance()
        require(policy.schema==2 and policy.provider=="letsencrypt-http01" and policy.ipv4==self.ipv4 and
                policy.acme_sha256==self.manifest["acme.sh"],"EDGE_INSTALL_ISSUANCE_POLICY_CHANGED")
        return data,authority.snapshot(self.host,policy,data)

    def cert_ready(self,host):
        which="panel" if host==self.host else "sites"
        group=grp.getgrnam("oa-panel" if which=="panel" else "oa-gate").gr_gid
        pem=TLS/which/(host+".pem")
        try:
            fd=os.open(pem,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
            with os.fdopen(fd,"rb") as f:
                s=os.fstat(f.fileno())
                if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid not in (0,self.issuer) or
                        stat.S_IMODE(s.st_mode)!=0o640 or s.st_gid!=group or s.st_size>131072):
                    return False
                data=f.read(131073)
            if len(data)!=s.st_size:
                return False
            with tempfile.TemporaryDirectory(prefix=".ops-verify-cert-",dir=STATE) as tmp:
                leaf=Path(tmp)/"bundle.pem"
                leaf.write_bytes(data);leaf.chmod(0o600)
                x=subprocess.run(("/usr/bin/openssl","x509","-in",leaf,"-noout","-checkend","3600",
                                  "-ext","subjectAltName"),check=True,capture_output=True,timeout=6)
                sans=x.stdout.decode("ascii",errors="ignore").splitlines()
                if not any("DNS:"+host in {san.strip() for san in ln.split(",")} for ln in sans):
                    return False
                subprocess.run(("/usr/bin/openssl","verify","-purpose","sslserver","-CApath","/etc/ssl/certs",
                                "-verify_hostname",host,"-untrusted",leaf,leaf),check=True,capture_output=True,timeout=6)
            return True
        except (OSError,subprocess.SubprocessError):
            return False

    def tls_health(self,mode,generation):
        guard.trusted_loopback(self.host)
        if mode=="public":
            expected=self.view("public")
            context=ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            for host in expected.tls_sites:
                with socket.create_connection(("127.0.0.1",443),timeout=5) as raw:
                    with context.wrap_socket(raw,server_hostname=host) as peer:
                        require(("DNS",host) in peer.getpeercert().get("subjectAltName",()),
                                "EDGE_INSTALL_SITE_CERT_SCOPE_CHANGED")

    def view(self,mode):
        with deployment.site_cert_lock():
            data,auth=self.snapshot()
        return edge.project(self.host,data,authority=auth.digest,phase=mode,panel_http=True,
                            method=auth.method,ready=self.cert_ready)

    def preprovision(self):
        with deployment.site_cert_lock():
            _,auth=self.snapshot()
            challenge.provision(auth,self.issuer,self.proof_gid)

    def probe(self,host):
        return edge.probe_active_http01(host,self.host,self.proof_gid)

    def apply(self,store,mode):
        return edge.apply(store,desired=lambda:self.view(mode),validate=self.callbacks.validate,
                          reload_all=self.callbacks.reload_all,probe_proof=self.probe)

    def runtime(self):
        self.shell_units()
        systemd.ctl("start",systemd.EXPIRY)
        require(systemd.active(systemd.EXPIRY),"EDGE_INSTALL_WATCHDOG_INACTIVE")
        return edge.EdgeStore(STATE,RUN)

    def target(self):
        return preflight.Target.from_inputs(None,self.host,self.ipv4)

    def dns(self):
        ok,reason,_=preflight.check_dns(self.target())
        return ok,reason

    def request_value(self,scope):
        return {"schema":1,"scope":scope,"package":self.package,
                "host":self.host,"ipv4":self.ipv4}

    def approved(self,path,scope):
        if not os.path.lexists(path):
            return False
        j=protected_json(path)
        require(j==self.request_value(scope) and stat.S_IMODE(path.lstat().st_mode)==0o600,
                "EDGE_INSTALL_PUBLIC_INTENT_MISMATCH")
        return True

    def has_public_intent(self):
        return self.approved(INTENT,"owner-approved-public")

    def conditional_enrollment(self):
        return self.approved(ONBOARD,"start-public-only-after-local-owner-verification")

    def remember(self,dest,scope):
        if self.approved(dest,scope):
            return
        f,p=tempfile.mkstemp(prefix=".approve-public-",dir=STATE)
        path=Path(p);created=False
        try:
            with os.fdopen(f,"wb") as out:
                os.fchmod(out.fileno(),0o600)
                out.write(json.dumps(self.request_value(scope),sort_keys=True,separators=(",",":")).encode())
                out.flush();os.fsync(out.fileno())
            os.link(path,dest);created=True
            path.unlink();edge._sync(STATE)
        except BaseException:
            if created:
                dest.unlink(missing_ok=True)
                edge._sync(STATE)
            raise
        finally:
            path.unlink(missing_ok=True)

    def witness_public(self,store):
        result=public_edge_activate.activate_public(store,self.callbacks,current_private=lambda:self.view("local"),
                   intended_public=lambda:self.view("public"),qualify=self.qualify,probe_proof=self.probe)
        try:
            self.remember(INTENT,"owner-approved-public")
        except BaseException:
            try:
                self.apply(store,"local")
            except BaseException:
                systemd.ctl("stop",systemd.PROXY)
                systemd.await_ready(lambda:not systemd.active(systemd.PROXY) and systemd.no_listener(443),
                                    "EDGE_INSTALL_PUBLIC_STOP_NOT_WITNESSED")
            raise
        return result

    def status(self):
        # No state transition, start/enable/stop, or signing action here.
        visible=systemd.listens(443,"00000000",pwd.getpwnam("oa-edge").pw_uid)
        local=systemd.listens(443,"0100007F",pwd.getpwnam("oa-edge").pw_uid)
        dns,reason=self.dns()
        blocked=recovery.has_interruption(STATE)
        if blocked:
            phase="recovery-required"
        elif visible and self.has_public_intent():
            phase="public-listener-observed"
        elif local:
            phase="localhost-owner-ready"
        elif not dns:
            phase="waiting-for-direct-ipv4"
        else:
            phase="prepared-certificate-or-owner-pending"
        return {**self.report(phase),"public_https":bool(visible and not blocked and self.has_public_intent()),
                "public_listener_observed":visible,
                "dns_reason":reason,"public_reachability_verified":False}

    def recover(self):
        if not recovery.has_interruption(STATE):
            return self.report("no-interrupted-edge-transaction")
        # Exact installed units and the sole orchestration lease are already
        # prerequisites. The recovery helper only parks; never activate in
        # this call, even when administrator and DNS would otherwise qualify.
        store=self.runtime()
        result=recovery.recover_private(store,self.callbacks,panel=self.host)
        require(result.changed,"EDGE_INSTALL_RECOVERY_NOT_WITNESSED")
        return {**self.report("recovered-private"),"parked":result.parked,
                "next":"A later invocation will recheck DNS and trusted localhost before exposing management."}

    def initial_or_refresh(self):
        if recovery.has_interruption(STATE):
            return self.recover()
        ok,reason=self.dns()
        if not ok:
            # The first boot never exposes management or even starts the
            # challenge listener with uncertain DNS. An already-verified
            # running public service is not torn down just for DNS lag.
            visible=systemd.listens(443,"00000000",pwd.getpwnam("oa-edge").pw_uid)
            return {**self.report("waiting-for-direct-ipv4"),"public_https":visible,"dns_reason":reason,
                    "dns_record":{"type":"A","name":self.host,"value":self.ipv4}}
        require(not recovery.has_interruption(STATE),
                "EDGE_INSTALL_RECOVERY_REQUIRED")
        store=self.runtime()
        self.preprovision()
        allowed=self.has_public_intent()
        if not self.cert_ready(self.host):
            require(not systemd.active(systemd.PROXY),"EDGE_INSTALL_TRUSTED_PANEL_CERT_REQUIRED")
            self.apply(store,"pending")
            systemd.ctl("start","--no-block",CERT_UNIT)
            return self.report("proof-ready-certificate-pending")
        systemd.ctl("start",*SITES)
        if systemd.active(systemd.PROXY) and systemd.listens(443,"00000000",pwd.getpwnam("oa-edge").pw_uid):
            require(allowed,"EDGE_INSTALL_OWNER_PUBLIC_INTENT_REQUIRED")
            try:
                self.qualify()
            except guard.ActivationRefused:
                systemd.ctl("stop",systemd.PROXY)
                systemd.await_ready(lambda:not systemd.active(systemd.PROXY) and systemd.no_listener(443),
                                    "EDGE_INSTALL_UNQUALIFIED_PUBLIC_STOP_NOT_WITNESSED")
                raise
            desired=self.view("public")
            ack=edge._json_file(store.ack,0)
            near=(not edge._fresh(ack) or ack["deadline"]-edge._clock_ns() < 8*60*10**9)
            if near or store.stage(desired)!=store.current() or not all(
                    store.matches(host=h,authority=desired.authority) for h in desired.proof_hosts):
                self.apply(store,"public")
            systemd.ctl("start","--no-block",CERT_UNIT)
            return self.report("public")
        # Direct start cannot use a previously committed wildcard pointer.
        # Rebuild trusted loopback first every time the owned service is down.
        self.apply(store,"local")
        if not allowed:
            if not self.conditional_enrollment():
                return {**self.report("localhost-owner-ready"),"automatic_publication_requested":False}
            try:
                self.qualify()
            except guard.ActivationRefused:
                # No owner hash or session is exposed; a true first owner has
                # not yet completed the verified localhost ceremony.
                return {**self.report("localhost-owner-ready"),"automatic_publication_requested":True,
                        "next":"Finish owner password change through a verified SSH localhost forward."}
        result=self.witness_public(store)
        systemd.ctl("start","--no-block",CERT_UNIT)
        return {**self.report("public"),"generation":result.generation,"public_requalified":allowed,
                "public_after_owner_completion":bool(not allowed)}

    def report(self,phase):
        return {"stage":phase,"domain":self.host,"ipv4":self.ipv4, "public_https":phase=="public"}

    def run(self,step):
        if step=="status":
            return self.status()
        if step=="recover":
            return self.recover()
        if step in ("enroll","resume"):
            if step=="enroll":
                self.shell_units()
                self.remember(ONBOARD,"start-public-only-after-local-owner-verification")
                systemd.ctl("enable","--now",LOOP_TIMER)
            return self.initial_or_refresh()
        # Do not maintain public services while an unreviewed interrupted
        # transaction is open. Old program/data remain intact for recovery.
        require(not recovery.has_interruption(STATE),
                "EDGE_INSTALL_RECOVERY_REQUIRED")
        store=self.runtime()
        self.preprovision()
        if step=="prime":
            require(not systemd.active(systemd.PROXY),"EDGE_INSTALL_USE_EXISTING_PHASE_NOT_PRIME")
            self.apply(store,"pending")
            # Actual CA worker runs as dedicated identity. Start asynchronously;
            # rerun the installer after proof/CA complete, not after a blind sleep.
            systemd.ctl("start","--no-block",CERT_UNIT)
            return self.report("proof-ready-certificate-pending")
        require(self.cert_ready(self.host),"EDGE_INSTALL_PANEL_CERT_PENDING")
        if step=="owner":
            require(not systemd.active(systemd.PROXY) or systemd.listens(443,"0100007F",pwd.getpwnam("oa-edge").pw_uid),
                    "EDGE_INSTALL_EXISTING_PUBLIC_REQUIRES_REQUALIFICATION")
            systemd.ctl("start",*SITES)
            self.apply(store,"local")
            return self.report("localhost-owner-ready")
        if step=="activate":
            ok,reason=self.dns()
            require(ok,reason)
            systemd.ctl("start",*SITES)
            # Timer enrollment must finish before any new wildcard bind.
            # Even if it wakes now it cannot become a second root writer.
            systemd.ctl("enable","--now",LOOP_TIMER)
            result=self.witness_public(store)
            return {**self.report("public"),"generation":result.generation,"persistent_public_boot":True}
        raise LifecycleRefused("EDGE_INSTALL_STEP_UNKNOWN")


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("step",choices=("prime","owner","activate","enroll","resume","status","recover"))
    a=p.parse_args(argv)
    try:
        with lock():
            result=ManagedBootstrap().run(a.step)
        print(json.dumps(result,sort_keys=True))
        return 0
    except BlockingIOError:
        # A re-run or timer racing the current operator cannot become a second
        # root writer. The already-running actor remains authoritative.
        print(json.dumps({"stage":"busy"}))
        return 0
    except (OSError,ValueError,KeyError,subprocess.SubprocessError,
            deployment.DeploymentError,edge.EdgePending,guard.ActivationRefused,challenge.ProofRootRefused) as exc:
        status=str(exc) if isinstance(exc,edge.EdgePending) else type(exc).__name__
        print(json.dumps({"stage":"refused","reason":status}),file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
