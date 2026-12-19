"""Root-side dynamic projection and transactional proxy-reload orchestration.

No executable entry point. A dedicated fresh-install service provides trusted
snapshot, validation/reload/probe hooks and runs with its own edge transaction
lock. No authority lock is held around validation, reload, or health probes.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

import public_proof
import public_tls_edge

_TOKEN = re.compile(r"[a-f0-9]{64}\Z")
_BOOT=Path('/proc/sys/kernel/random/boot_id')
_PROOF_TTL=600
TRANSACTION_RECORDS=("pending.json","finishing.json","recovering.json")
_REVISION = re.compile(r"[a-f0-9]{24}\Z")


class EdgePending(RuntimeError):
    pass


@dataclass(frozen=True)
class EdgeView:
    authority: str
    panel: str
    proof_sites: tuple
    tls_sites: tuple
    phase: str

    @property
    def proof_hosts(self):
        return frozenset((self.panel, *self.proof_sites))

    def configs(self):
        return (
            public_proof.render_guarded(self.panel, self.proof_sites),
            public_tls_edge.render_local_activation(self.panel) if self.phase == "local" else
            public_tls_edge.render(self.panel, self.tls_sites, panel_ready=self.phase == "public"),
        )


def project(panel, inventory, *, authority, phase, panel_http, method, ready):
    """Build a bounded exact-name snapshot.

    Caller has read current inventory from the known owner-controlled config,
    and snapshots policy / inventory / panel activation facts into authority.
    method(site, host) is the effective exact owner authorization; ready(host)
    verifies the actual, currently trusted PEM, not the latest attempt status.
    An imported cert can remain live. A local/self-signed cert cannot go public.
    """
    public_proof._name(panel)
    if not isinstance(authority, str) or not _TOKEN.fullmatch(authority):
        raise EdgePending("EDGE_AUTHORITY_INVALID")
    if phase not in ("pending", "local", "public") or panel_http is not True:
        raise EdgePending("EDGE_PANEL_NOT_AUTHORIZED")
    if phase in ("local", "public") and not ready(panel):
        raise EdgePending("EDGE_PANEL_CERT_NOT_READY")
    if type(inventory) is not dict or type(inventory.get("sites")) is not dict or len(inventory["sites"]) > 384:
        raise EdgePending("EDGE_INVENTORY_INVALID")
    seen = set()
    proof = []
    tls = []
    for site in inventory["sites"].values():
        if type(site) is not dict or type(site.get("enabled")) is not bool:
            raise EdgePending("EDGE_INVENTORY_INVALID")
        if not site["enabled"]:
            continue
        domains = site.get("domains")
        release = site.get("release")
        if type(domains) is not list or not isinstance(release, str) or not _REVISION.fullmatch(release):
            raise EdgePending("EDGE_INVENTORY_INVALID")
        for host in domains:
            if not isinstance(host, str):
                raise EdgePending("EDGE_INVENTORY_INVALID")
            try:
                public_proof._name(host)
            except ValueError:
                continue  # private/non-public names cannot enter either edge
            if host == panel or host in seen or len(seen) >= 384:
                raise EdgePending("EDGE_INVENTORY_DUPLICATE_OR_FULL")
            seen.add(host)
            mode = method(site, host)
            if mode == "http":
                proof.append(host)
            if ready(host):
                tls.append(host)
    return EdgeView(authority, panel, tuple(sorted(proof)), tuple(sorted(tls)), phase)


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _dir(path, owner=None):
    owner = os.geteuid() if owner is None else owner
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
        raise EdgePending("EDGE_STATE_DIRECTORY_UNSAFE")


def _atomic(path, data, mode=0o600):
    tmp = path.with_name(".edge-" + secrets.token_hex(12))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(),mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _sync(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def _json_file(path, owner):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022 or st.st_nlink != 1:
            raise EdgePending("EDGE_STATE_FILE_UNSAFE")
        raw = f.read(131073)
    if len(raw) > 131072:
        raise EdgePending("EDGE_STATE_FILE_OVERSIZED")
    obj = json.loads(raw)
    if type(obj) is not dict:
        raise EdgePending("EDGE_STATE_FILE_INVALID")
    return obj


class EdgeStore:
    """Durable generations under state; proof authorization is volatile under run."""

    def __init__(self, state, run):
        self.state = Path(state)
        self.run = Path(run)
        self.generations = self.state / "generations"
        self.allowed = self.run / "allow"
        self.ack = self.run / "proof-ack.json"
        self.lease = self.state / "pending.json"
        self.finishing = self.state / "finishing.json"
        for d in (self.state, self.run, self.generations, self.allowed):
            _dir(d)

    def current(self):
        p = self.state / "current"
        try:
            name = os.readlink(p)
        except FileNotFoundError:
            return None
        if not name.startswith("generations/") or not _TOKEN.fullmatch(name[12:]):
            raise EdgePending("EDGE_STATE_POINTER_UNSAFE")
        _dir(self.state / name)
        return name[12:]

    def stage(self, view):
        configs = tuple(t.encode() for t in view.configs())
        payload = b"\0".join(configs)
        digest = hashlib.sha256(payload).hexdigest()
        dir = self.generations / digest
        if dir.exists():
            _dir(dir)
            if any((dir / name).read_bytes() != data for name, data in zip(("nginx.conf","haproxy.cfg"),configs)):
                raise EdgePending("EDGE_GENERATION_CONTENT_CHANGED")
            return digest
        tmp = self.generations / (".stage-" + secrets.token_hex(12))
        tmp.mkdir(mode=0o755)
        tmp.chmod(0o755)
        for name,data in zip(("nginx.conf","haproxy.cfg"),configs):
            _atomic(tmp / name, data, 0o644)
        tmp.rename(dir)
        _sync(self.generations)
        return digest

    @contextmanager
    def _state_lock(self):
        import fcntl
        fd=os.open(self.state/"state.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            meta=os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.geteuid() or meta.st_nlink!=1 or meta.st_mode&0o077:
                raise EdgePending("EDGE_TRANSACTION_LOCK_UNSAFE")
            fcntl.flock(fd,fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def pending(self):
        return any(os.path.lexists(self.state/n) for n in TRANSACTION_RECORDS)

    def begin(self, old, new):
        # O_EXCL plus the short state lock serialize only journal changes. No authority lock is
        # held around probes or reloads. A crash leaves the lease pending;
        # restart must perform the separately reviewed explicit recovery.
        with self._state_lock():
            if self.pending():
                raise EdgePending("EDGE_TRANSACTION_RECOVERY_REQUIRED")
            buf = json.dumps({"old":old,"new":new},sort_keys=True).encode()
            try:
                fd = os.open(self.lease, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError as e:
                raise EdgePending("EDGE_TRANSACTION_RECOVERY_REQUIRED") from e
            try:
                with os.fdopen(fd,"wb") as f:
                    f.write(buf)
                    f.flush()
                    os.fsync(f.fileno())
                _sync(self.state)
            except BaseException:
                raise EdgePending("EDGE_TRANSACTION_STATE_UNSAFE")

    def finish(self):
        # Persist a second blocker before removing the first blocker. If the
        # directory sync after unlink fails, finishing remains and any later
        # failed failback cannot expose an acknowledged proof. The last unlink
        # occurs only after all persisted work is confirmed; it is deliberately
        # not followed by a failing operation. A crash may resurrect the last
        # blocker, which causes a safe false-positive need for re-verification.
        with self._state_lock():
            if not os.path.lexists(self.finishing):
                value = _json_file(self.lease, os.geteuid())
                if not value or value.keys() != {"old","new"}:
                    raise EdgePending("EDGE_TRANSACTION_JOURNAL_MISSING")
                _atomic(self.finishing,json.dumps(value,sort_keys=True).encode())
            self.lease.unlink(missing_ok=True)
            _sync(self.state)
            self.finishing.unlink()

    def point(self, digest):
        p = self.state / "current"
        if digest is None:
            p.unlink(missing_ok=True)
        else:
            if not _TOKEN.fullmatch(digest):
                raise EdgePending("EDGE_GENERATION_ID_INVALID")
            target = "generations/" + digest
            _dir(self.state / target)
            link = self.state / (".point-" + secrets.token_hex(12))
            link.symlink_to(target)
            try:
                os.replace(link, p)
            finally:
                link.unlink(missing_ok=True)
        _sync(self.state)

    def disarm(self, keep):
        self.ack.unlink(missing_ok=True)
        _sync(self.run)
        for p in self.allowed.iterdir():
            if p.name not in keep:
                p.unlink()
        _sync(self.allowed)

    def arm(self, names, digest):
        expiry=_expiry(digest)
        for host in sorted(names):
            public_proof._name(host)
            _atomic(self.allowed / host,_mark_bytes(expiry),0o644)
        _sync(self.allowed)
        return expiry

    def publish(self, view, expiry):
        if not _fresh(expiry):
            raise EdgePending("EDGE_PROOF_WITNESS_EXPIRED")
        _atomic(self.ack,json.dumps({
            "authority":view.authority,"hosts":sorted(view.proof_hosts),**expiry,
        },sort_keys=True).encode(),0o644)

    def matches(self, *, host, authority):
        return _ack_matches(self.state,self.run,host,authority,owner=os.geteuid())


def proof_authorized(host, authority):
    """Read-only worker gate on production paths. No lease/ACK from before reboot."""
    return _ack_matches(Path("/var/lib/oa-ops-edge"),Path("/run/oa-ops-edge"),host,authority,owner=0)


def _clock_ns():
    # Includes Linux suspend while boot identity prevents replay after reboot.
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _expiry(digest):
    return {"generation":digest,"boot":_BOOT.read_text().strip(),"deadline":_clock_ns() + _PROOF_TTL*10**9}


def _mark_bytes(value):
    return json.dumps(value,sort_keys=True,separators=(",",":")).encode()


def _fresh(value):
    now=_clock_ns()
    return bool(value and type(value.get("deadline")) is int
                and now < value["deadline"] <= now + _PROOF_TTL*10**9
                and value.get("boot") == _BOOT.read_text().strip()
                and isinstance(value.get("generation"),str) and _TOKEN.fullmatch(value["generation"]))


def remove_expired_markers(run):
    """Called repeatedly by the independent systemd-watched expiry service."""
    run=Path(run)
    allow=run/"allow"
    for p in (run,allow):
        _dir(p,0)
    for p in allow.iterdir():
        if p.name.startswith(".edge-"):
            continue # safely ignore the coordinator's uncommitted atomic temp
        try:
            record=_json_file(p,0)
            fresh=_fresh(record) and record.keys() == {"generation","boot","deadline"}
        except (OSError,ValueError,EdgePending):
            fresh=False
        if not fresh:
            # A concurrent renewal may lose this marker and require a fresh
            # reconcile, but this cannot leave an expired proof accessible.
            p.unlink(missing_ok=True)


def probe_active_http01(host, panel, proof_gid):
    """Exercise the installed *active* exact localhost vhost, no redirects.

    Provisioned challenge dirs must already exist. Temporary witness random
    and independent from issuer tokens. This is local readiness, not evidence
    that the public internet is able to reach the server.
    """
    public_proof._name(host)
    public_proof._name(panel)
    if type(proof_gid) is not int or proof_gid<=0:
        return False
    dir_parts=("var","lib","oa-tls","http")+(() if host==panel else (host,))+(".well-known","acme-challenge")
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    dfd=os.open("/",flags)
    written=False
    token=secrets.token_urlsafe(32)
    expected=secrets.token_urlsafe(32).encode()
    conn=None
    try:
        for part in dir_parts:
            nxt=os.open(part,flags,dir_fd=dfd)
            os.close(dfd)
            dfd=nxt
        fd=os.open(token,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dfd)
        written=True
        with os.fdopen(fd,"wb") as f:
            f.write(expected)
            f.flush()
            os.fchown(f.fileno(),-1,proof_gid)
            os.fchmod(f.fileno(),0o640)
        conn=http.client.HTTPConnection("127.0.0.1",80,timeout=3)
        conn.request("GET","/.well-known/acme-challenge/"+token,headers={"Host":host,"Connection":"close"})
        res=conn.getresponse()
        return res.status==200 and res.read(len(expected)+1)==expected
    except (OSError,http.client.HTTPException):
        return False
    finally:
        if conn:
            conn.close()
        if written:
            os.unlink(token,dir_fd=dfd)
        os.close(dfd)


def _ack_matches(state, run, host, authority, *, owner):
    try:
        public_proof._name(host)
        if not isinstance(authority, str) or not _TOKEN.fullmatch(authority):
            return False
        for path in (state, run, run/"allow"):
            _dir(path,owner)
        if any(os.path.lexists(state/name) for name in TRANSACTION_RECORDS):
            return False
        ack = _json_file(run/"proof-ack.json",owner)
        if not _fresh(ack) or ack.keys() != {"authority","generation","hosts","boot","deadline"}:
            return False
        digest=ack["generation"]
        marker = _json_file(run/"allow"/host,owner)
        return bool(ack["authority"] == authority and os.readlink(state/"current") == "generations/" + digest
            and marker == {k:ack[k] for k in ("generation","boot","deadline")}
            and type(ack["hosts"]) is list and host in ack["hosts"]
            and not any(os.path.lexists(state/name) for name in TRANSACTION_RECORDS))
    except (OSError, ValueError, EdgePending):
        return False


def apply(store, *, desired, validate, reload_all, probe_proof):
    """Apply a transaction. Callback protocols must be verified in assembly.

    desired() returns a new typed snapshot of live authority (not an old cached
    object), validate(generation_path) checks both exact configs before replace,
    reload_all(generation_path_or_None) reloads both own units (None stops only
    these fresh ownership units), and probe_proof(host) witnesses the *active*
    listener on 80 with an unpredictable file token. Failure never acknowledges
    a new proof scope. Existing unrelated TLS remains on last validated pair.
    """
    view = desired()
    if not isinstance(view,EdgeView):
        raise EdgePending("EDGE_NO_CURRENT_AUTHORITY")
    if store.pending():
        raise EdgePending("EDGE_TRANSACTION_RECOVERY_REQUIRED")
    old = store.current()
    new = store.stage(view)
    store.begin(old,new)
    if store.current() != old:
        store.finish()
        raise EdgePending("EDGE_GENERATION_CHANGED_BEFORE_LEASE")
    switch_attempted = reload_attempted = False
    try:
        # Stale/retired hosts never remain armed, even if validation/reload
        # eventually fails. Valid old hosts stay live while new config stages.
        store.disarm(view.proof_hosts)
        validate(store.generations / new)
        if desired() != view:
            raise EdgePending("EDGE_AUTHORITY_CHANGED")
        if new != old:
            switch_attempted = True
            store.point(new)
        reload_attempted = True
        reload_all(store.generations / new)
        expiry = store.arm(view.proof_hosts,new)
        for host in sorted(view.proof_hosts):
            if not probe_proof(host):
                raise EdgePending("EDGE_PROOF_NOT_LIVE")
        if desired() != view:
            raise EdgePending("EDGE_AUTHORITY_CHANGED")
        store.publish(view,expiry)
        store.finish()
        return view
    except BaseException:
        try:
            store.disarm(frozenset())  # default closed until future verified reconcile
            if switch_attempted or reload_attempted or store.current() != old:
                store.point(old)
                reload_all(store.generations / old if old else None)
                if store.current()!=old:
                    raise EdgePending("EDGE_ROLLBACK_POINTER_CHANGED")
        except BaseException:
            # Pending lease remains so no proof order can use this state.
            raise EdgePending("EDGE_RELOAD_ROLLBACK_NOT_VERIFIED")
        store.finish()
        raise
