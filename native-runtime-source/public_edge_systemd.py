"""Private, first-install systemd actuator for the dedicated OPS edge.

The root installer owns package pins, unit files, supervisor and state.
This module neither enables units at boot nor handles existing installations.
"""
import http.client
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

import deployment
import public_activation_guard as activation
import public_edge_reconcile as reconcile
import public_proof
import public_tls_edge


PROOF = "oa-ops-public-proof.service"
PROXY = "oa-ops-public-edge.service"
PANEL = "oa-ops-public-panel.socket"
EXPIRY = "oa-ops-edge-expiry.service"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
HOSTS = "    acl known_site req.ssl_sni -i "
MAX_CONFIG = 512 << 10
# 385 exact names of up to 244 bytes render to under 640 KiB. Keep the TLS
# limit unchanged. Both templates still require a byte-for-byte match.
MAX_PROOF_CONFIG = 640 << 10
PROTECTED = frozenset(("-/var/lib/oa-tls/panel", "-/var/lib/oa-tls/sites",
                       "-/var/lib/oa-login", "-/var/lib/oa-ca", "-/var/lib/oa-ops", "-/run/oa-console"))
GEN = re.compile(r"[a-f0-9]{64}\Z")
CHILD = re.compile(r"[1-9][0-9]{0,8}\Z")


class UnitRefused(reconcile.EdgePending):
    pass


def require(ok, code):
    if not ok:
        raise UnitRefused(code)


def command(args, *, output=False, timeout=25, status=False):
    """No worker/config dump or private path is placed in the CLI receipt."""
    try:
        p = subprocess.run(tuple(map(str, args)), stdin=subprocess.DEVNULL, env=ENV, cwd="/",
                           stdout=subprocess.PIPE if output else subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        raise UnitRefused("EDGE_OWNED_COMMAND_FAILED") from None
    if status:
        return p.returncode == 0
    require(p.returncode == 0, "EDGE_OWNED_COMMAND_FAILED")
    require(not output or len(p.stdout) <= 16384, "EDGE_UNIT_RESPONSE_TOO_LARGE")
    return p.stdout if output else None


def ctl(*args, **kw):
    return command(("/usr/bin/systemctl", "--no-pager", *args), **kw)


def service_check(unit, user, exe, start_line, condition=None):
    import grp
    import pwd
    """Refuse unmanaged units, drop-ins, root users and wrong ExecStart."""
    path = Path("/etc/systemd/system") / unit
    with deployment.root_regular(path, 16384) as f:
        body = f.read(16385).decode("ascii")
    require(len(body) <= 16384 and str(exe).startswith("/") and
            body.splitlines().count("User=" + user) == 1 and
            body.splitlines().count("Group=" + user) == 1 and
            not any(line.startswith("SupplementaryGroups=") for line in body.splitlines()) and
            [l for l in body.splitlines() if l.startswith("ExecStart=")] == [start_line] and
            [l for l in body.splitlines() if l.startswith("ExecCondition=")] == ([] if condition is None else [condition]),
            "EDGE_UNIT_OWNERSHIP_MISMATCH")
    path_sets = [l.split("=", 1)[1].split() for l in body.splitlines() if l.startswith("InaccessiblePaths=")]
    require(len(path_sets) == 1 and PROTECTED.issubset(path_sets[0]), "EDGE_RUNTIME_ACCESS_ISOLATION_REQUIRED")
    loaded = ctl("show", "--value", "--property=InaccessiblePaths", unit, output=True, timeout=5)
    require(PROTECTED.issubset(loaded.decode("ascii").split()), "EDGE_RUNTIME_ACCESS_ISOLATION_NOT_LOADED")
    uid, gid = pwd.getpwnam(user).pw_uid, grp.getgrnam(user).gr_gid
    require(uid > 0 and gid > 0 and set(os.getgrouplist(user, gid)) == {gid}, "EDGE_SERVICE_ROLE_GROUP_UNSAFE")
    for prop, expected in (("FragmentPath", str(path)), ("DropInPaths", ""), ("User", user),
                           ("Group", user), ("SupplementaryGroups", "")):
        raw = ctl("show", "--value", "--property=" + prop, unit, output=True, timeout=5)
        require(raw.decode("ascii").strip() == expected, "EDGE_UNIT_OWNERSHIP_MISMATCH")


def root_config(path):
    limit = MAX_PROOF_CONFIG if path.name == "nginx.conf" else MAX_CONFIG
    with deployment.root_regular(path, limit) as f:
        raw = f.read(limit + 1)
    require(len(raw) <= limit, "EDGE_CONFIGURATION_TOO_LARGE")
    return raw


def exact_proof(raw, panel):
    """No imports, extra listeners or file paths in an auxiliary validation."""
    names = re.findall(r"(?m)^        server_name ([a-z0-9.-]+);$", raw.decode("ascii"))
    require(names.count(panel) == 1, "EDGE_PROOF_CONFIGURATION_NOT_EXACT_TEMPLATE")
    current = public_proof.render_guarded(panel, [h for h in names if h != panel]).encode("ascii")
    # Already staged generations can have the old exact template. Accept no
    # other difference, so recovery/rollback need not adopt a new config.
    require(raw == current or raw == current.replace(public_proof.LONG_NAME_HASH.encode("ascii"), b"", 1),
            "EDGE_PROOF_CONFIGURATION_NOT_EXACT_TEMPLATE")


def local_exec_condition(panel):
    public_proof._name(panel)
    return f"ExecCondition=/usr/bin/python3 -I -B {Path(__file__).resolve()} check-start {panel}"


def check_local_start(panel):
    """Raw unit start cannot load an existing wildcard pointer, including boot."""
    import pwd

    role = pwd.getpwnam("oa-edge")
    require(os.getuid() == os.geteuid() == role.pw_uid and role.pw_uid != 0,
            "EDGE_START_ROLE_REQUIRED")
    state = Path("/var/lib/oa-ops-edge")
    reconcile._dir(state, 0)
    pointer = os.readlink(state / "current")
    require(pointer.startswith("generations/") and GEN.fullmatch(pointer[12:]),
            "EDGE_START_POINTER_UNSAFE")
    for path in (state / "generations", state / pointer):
        reconcile._dir(path, 0)
    config = root_config(state / pointer / "haproxy.cfg")
    require(generation_mode(config, panel) == "local", "EDGE_RAW_START_MUST_BE_PRIVATE")


def generation_mode(raw, panel):
    """Accept only exact, deterministic renderer output under the stage pin."""
    local = public_tls_edge.render_local_activation(panel).encode("ascii")
    if raw == local:
        return "local"
    rules = raw.decode("ascii").splitlines()
    sites = tuple(h for l in rules if l.startswith(HOSTS) for h in l[len(HOSTS):].split())
    for phase in ("pending", "public"):
        if raw == public_tls_edge.render(panel, sites, panel_ready=(phase == "public")).encode("ascii"):
            return phase
    raise UnitRefused("EDGE_CONFIGURATION_NOT_EXACT_TEMPLATE")


def active(unit):
    return ctl("is-active", "--quiet", unit, timeout=5, status=True)


def workers(unit, user):
    if not active(unit):
        return frozenset()
    try:
        fields = activation.systemd_status(unit)
    except (activation.ActivationRefused, OSError, subprocess.SubprocessError):
        return frozenset()
    require(fields["User"] == user, "EDGE_RUNNING_SERVICE_USER_MISMATCH")
    pid = int(fields["MainPID"])
    proc = Path("/proc") / str(pid)
    try:
        children = (proc / "task" / str(pid) / "children").read_text("ascii").split()
        require(len(children) <= 64 and all(CHILD.fullmatch(c) for c in children), "EDGE_WORKER_LIST_INVALID")
        results = set()
        for child in children:
            try:
                # stat comm allows whitespace; starttime is field 22.
                data = (Path("/proc") / child / "stat").read_text("ascii")
                fields_after_name = data.rsplit(")", 1)[1].split()
                if fields_after_name[0] not in ("Z", "X") and fields_after_name[1] == str(pid):
                    results.add((int(fields["MainPID"]), int(child), int(fields_after_name[19])))
            except FileNotFoundError:
                continue
        return frozenset(results)
    except FileNotFoundError:
        return frozenset()


def listens(port, ip4, uid):
    """Require a single IPv4-only listener owned by the dedicated service UID."""
    want = ip4 + ":" + f"{port:04X}"
    found = []
    for name in ("tcp", "tcp6"):
        with (Path("/proc/net") / name).open(encoding="ascii") as f:
            for row in f:
                cols = row.split()
                if len(cols) >= 10 and cols[3] == "0A" and cols[1].endswith(":" + f"{port:04X}"):
                    found.append((name, cols[1], int(cols[7])))
    return found == [("tcp", want, uid)]


def no_listener(port):
    suffix = ":" + f"{port:04X}"
    for name in ("tcp", "tcp6"):
        with (Path("/proc/net") / name).open(encoding="ascii") as f:
            for row in f:
                cols = row.split()
                if len(cols) >= 10 and cols[3] == "0A" and cols[1].endswith(suffix):
                    return False
    return True


def await_ready(check, code, *, budget=8):
    end = time.monotonic() + budget
    while time.monotonic() < end:
        if check():
            return
        time.sleep(.1)
    raise UnitRefused(code)


def owned_listener(unit, user, old, port, ip4):
    import pwd
    return bool(workers(unit, user).difference(old)) and listens(port, ip4, pwd.getpwnam(user).pw_uid)


def validate_role(user, group, args, *, tmp=None, proxy_ld=None):
    """Use a transient restricted mount/network namespace, not bare setpriv."""
    properties = [
        "User=" + user, "Group=" + group, "NoNewPrivileges=yes", "ProtectSystem=strict",
        "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "PrivateNetwork=yes",
        "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes",
        "RestrictSUIDSGID=yes", "LockPersonality=yes", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
        "AmbientCapabilities=CAP_NET_BIND_SERVICE", "RuntimeMaxSec=15s",
        "InaccessiblePaths=" + " ".join(sorted(PROTECTED)),
    ]
    if tmp is not None:
        properties.append("ReadWritePaths=" + str(tmp))
    flags = tuple(x for p in properties for x in ("--property", p))
    env = () if proxy_ld is None else ("--setenv", "LD_LIBRARY_PATH=" + str(proxy_ld))
    return command(("/usr/bin/systemd-run", "--quiet", "--wait", "--collect", "--service-type=exec",
                    "--unit", "oa-ops-validate-" + secrets.token_hex(12), *flags, *env, "--", *args))


def deny_other_http():
    """Static readiness, not the active random per-host proof in V3 apply()."""
    h = http.client.HTTPConnection("127.0.0.1", 80, timeout=2)
    try:
        h.request("GET", "/", headers={"Host": "unknown.invalid", "Connection": "close"})
        return h.getresponse().status == 404
    except (OSError, http.client.HTTPException):
        return False
    finally:
        h.close()


class SystemdEdge:
    def __init__(self, nginx, haproxy, panel, *, authorize_public, tls_health,
                 state=Path("/var/lib/oa-ops-edge")):
        self.nginx, self.haproxy = Path(nginx), Path(haproxy)
        self.panel, self.state = panel, Path(state)
        self.proxy_ld = self.haproxy.parent if self.haproxy.name == "haproxy-bin" else None
        self.authorize_public, self.tls_health = authorize_public, tls_health
        require(os.geteuid() == os.getuid() == 0, "EDGE_ROOT_REQUIRED")
        for exe in (self.nginx, self.haproxy):
            require(exe.is_absolute() and exe.resolve() == exe, "EDGE_EXECUTABLE_PATH_NOT_EXACT")
            with deployment.root_regular(exe, 64 << 20) as f:
                require(os.fstat(f.fileno()).st_mode & 0o111, "EDGE_EXECUTABLE_NOT_EXECUTABLE")

    def check_units(self):
        # Installer owns root-staged exact file hashes and normal boot gating;
        # verify critical path/role again before any owned daemon is signalled.
        active_config = str(self.state / "current")
        service_check(PROOF, "oa-proof", self.nginx,
                      f'ExecStart={self.nginx} -c {active_config}/nginx.conf -g "daemon off;"')
        service_check(PROXY, "oa-edge", self.haproxy,
                      f"ExecStart={self.haproxy} -W -db -f {active_config}/haproxy.cfg",
                      condition=local_exec_condition(self.panel))

    def bind_generation(self, path):
        p = Path(path)
        require(p.parent == self.state / "generations" and GEN.fullmatch(p.name)
                and p.resolve() == p, "EDGE_GENERATION_PATH_NOT_EXACT")
        return p

    def validate(self, generation):
        import grp
        import pwd

        p = self.bind_generation(generation)
        self.check_units()
        raw = root_config(p / "nginx.conf")
        exact_proof(raw, self.panel)
        generation_mode(root_config(p / "haproxy.cfg"), self.panel)
        # nginx validation writes PID/temp state. Never let an auxiliary
        # command touch the live PID or import distributor's global config.
        with tempfile.TemporaryDirectory(prefix="oa-proof-check-", dir="/run") as loc:
            tmp = Path(loc)
            cfg = tmp / "nginx.conf"
            cfg.write_bytes(raw.replace(b"/run/oa-ops-proof/", os.fsencode(loc) + b"/"))
            cfg.chmod(0o644)
            os.chown(tmp, pwd.getpwnam("oa-proof").pw_uid, grp.getgrnam("oa-proof").gr_gid)
            validate_role("oa-proof", "oa-proof", (self.nginx, "-t", "-e", "stderr", "-c", cfg), tmp=tmp)
        if self.proxy_ld is not None:
            with deployment.root_regular(self.proxy_ld / "liblua5.4.so.0", 4 << 20):
                pass
        validate_role("oa-edge", "oa-edge", (self.haproxy, "-c", "-f", p / "haproxy.cfg"), proxy_ld=self.proxy_ld)

    def reload_all(self, generation):
        """Signals target only installed units, with verified successor and bind."""
        self.check_units()
        if generation is None:
            ctl("stop", PROXY, PROOF)
            await_ready(lambda: not active(PROXY) and not active(PROOF) and
                        no_listener(443) and no_listener(80), "EDGE_ROLLBACK_STOP_NOT_WITNESSED")
            return
        p = self.bind_generation(generation)
        require(os.readlink(self.state / "current") == "generations/" + p.name,
                "EDGE_CURRENT_CONFIG_NOT_GENERATION")
        phase = generation_mode(root_config(p / "haproxy.cfg"), self.panel)
        require(active(EXPIRY), "EDGE_PROOF_WATCHDOG_REQUIRED")
        if phase == "public":
            self.authorize_public()  # require current exact local trust, never a persisted receipt

        before = workers(PROOF, "oa-proof")
        if active(PROOF):
            ctl("kill", "--kill-whom=main", "--signal=HUP", PROOF, timeout=5)
        else:
            ctl("start", PROOF)
        await_ready(lambda: owned_listener(PROOF, "oa-proof", before, 80, "00000000")
                    and deny_other_http(), "EDGE_PROOF_RELOAD_NOT_WITNESSED")

        if phase == "pending":
            if active(PROXY):
                ctl("stop", PROXY)
            await_ready(lambda: not active(PROXY) and no_listener(443), "EDGE_PENDING_HTTPS_STILL_ACTIVE")
            return
        ctl("start", PANEL)
        before = workers(PROXY, "oa-edge")
        if active(PROXY):
            ctl("kill", "--kill-whom=main", "--signal=USR2", PROXY, timeout=5)
        else:
            require(phase == "local", "EDGE_NO_DIRECT_PUBLIC_START")
            ctl("start", PROXY)
        addr = "00000000" if phase == "public" else "0100007F"
        await_ready(lambda: owned_listener(PROXY, "oa-edge", before, 443, addr),
                    "EDGE_HTTPS_RELOAD_NOT_WITNESSED")
        self.tls_health(phase, p)

if __name__ == "__main__":
    try:
        require(len(sys.argv) == 3 and sys.argv[1] == "check-start", "EDGE_START_COMMAND_INVALID")
        check_local_start(sys.argv[2])
    except (OSError, ValueError, KeyError, reconcile.EdgePending, deployment.DeploymentError):
        # A systemd ExecCondition 1 means fail closed without auto-restart.
        sys.exit(1)
