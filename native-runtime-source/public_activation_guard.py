"""Read-only public management activation witness for the reviewed installer.

Never flips listeners, writes a ready flag, moves credentials, or asserts that a
public route works. Execute on every activation/reload transaction; the caller
must not reuse a prior boot or PID's witness.
"""
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import time

from deployment import hostname, pairs, private_name, root_regular

ACCOUNT = Path("/var/lib/oa-login/account.json")
TRUST_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
BOOT = Path("/proc/sys/kernel/random/boot_id")
MAX_PAGE = 65536
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
HASH = re.compile(r"[a-f0-9]{64}\Z")
UID = re.compile(r"[a-z][a-z0-9-]{0,39}\Z")
UNIT = re.compile(r"[a-z][a-z0-9-]{0,80}\.service\Z")
INV = re.compile(r"[a-f0-9]{32}\Z")
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")


class ActivationRefused(RuntimeError):
    pass


def require(value, message):
    if not value:
        raise ActivationRefused(message)


@dataclass(frozen=True)
class UnitPin:
    unit: str
    user: str
    executable: Path
    sha256: str


@dataclass(frozen=True)
class UnitEvidence:
    unit: str
    invocation: str
    pid: int
    uid: int
    exe_device: int
    exe_inode: int


@dataclass(frozen=True)
class ActivationEvidence:
    host: str
    boot: str
    certificate_sha256: str
    panel: UnitEvidence
    edge: UnitEvidence
    checked_at: int


def boot_identity():
    boot = BOOT.read_text("ascii").strip()
    require(UUID.fullmatch(boot), "Cannot verify boot identity.")
    return boot


def owner_data(raw: bytes) -> bool:
    if len(raw) > 1024:
        return False
    try:
        account = json.loads(raw, object_pairs_hook=pairs)
    except (ValueError, UnicodeError, RuntimeError):
        return False
    return (type(account) is dict and set(account) == {"User", "Salt", "Digest", "First"}
            and account["User"] == "open" and account["First"] is False
            and type(account["Salt"]) is str and re.fullmatch(r"[a-f0-9]{48}", account["Salt"]) is not None
            and type(account["Digest"]) is str and HASH.fullmatch(account["Digest"]) is not None)


def completed_owner(uid: int, path: Path = ACCOUNT):
    require(uid > 0 and path.is_absolute() and path.resolve() == path,
            "Account must be in the protected installation path.")
    for parent in path.parent.parents:
        p = parent.lstat()
        require(stat.S_ISDIR(p.st_mode) and p.st_uid == 0 and not p.st_mode & 0o022,
                "Account has an unsafe parent path.")
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        parent = os.fstat(dfd)
        require(parent.st_uid in (0, uid) and not parent.st_mode & 0o077,
                "Account directory is not private.")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        with os.fdopen(fd, "rb") as file:
            before = os.fstat(file.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_uid == uid and before.st_nlink == 1
                    and stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= 1024,
                    "Account has unexpected owner or permissions.")
            raw = file.read(1025)
            after = os.fstat(file.fileno())
        live = os.stat(path.name, dir_fd=dfd, follow_symlinks=False)
        witness = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
        require(witness(before) == witness(after) == witness(live) and len(raw) == before.st_size,
                "Account changed during the readiness check. Retry after rotation completes.")
        require(owner_data(raw), "Trusted local owner setup/password change is incomplete.")
        # The account password hash and salt never leave this function.
        return witness(live)
    finally:
        os.close(dfd)


def systemd_status(name):
    keys = ("Id", "LoadState", "ActiveState", "SubState", "User", "InvocationID", "MainPID")
    r = subprocess.run(["/usr/bin/systemctl", "show", "--no-pager",
                        "--property=" + ",".join(keys), name],
                       check=True, capture_output=True, timeout=5, env=ENV)
    require(len(r.stdout) < 1024, "Unit evidence is oversized.")
    rows = [line.split("=", 1) for line in r.stdout.decode("ascii").splitlines()]
    require(all(len(row) == 2 for row in rows) and len(rows) == len(keys),
            "Unit evidence has missing or duplicate fields.")
    fields = dict(rows)
    require(fields.keys() == set(keys), "Unit evidence has unexpected fields.")
    require((fields["Id"], fields["LoadState"], fields["ActiveState"], fields["SubState"])
            == (name, "loaded", "active", "running"), "Expected service is not running.")
    require(INV.fullmatch(fields["InvocationID"]) and fields["InvocationID"] != "0" * 32
            and re.fullmatch(r"[1-9][0-9]{0,8}", fields["MainPID"]), "No qualified running process.")
    return fields


def running_unit(pin: UnitPin) -> UnitEvidence:
    import pwd

    require(UNIT.fullmatch(pin.unit) and UID.fullmatch(pin.user) and HASH.fullmatch(pin.sha256),
            "Unit must have explicit trusted release and service pins.")
    uid = pwd.getpwnam(pin.user).pw_uid
    require(uid != 0, "Expected dedicated non-root service identity.")
    status = systemd_status(pin.unit)
    require(status["User"] == pin.user, "Systemd reports a different service account.")
    pid = int(status["MainPID"])
    proc = Path("/proc") / str(pid)
    observed = re.findall(r"(?m)^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$",
                          (proc / "status").read_text("ascii"))
    require(observed == [tuple(str(uid) for _ in range(4))], "Running UID does not match unit pin.")
    # The executable is opened from kernel process metadata and compared to the
    # trusted immutable installed descriptor, not to a process argv string.
    with root_regular(pin.executable, 64 << 20) as trusted:
        with (proc / "exe").open("rb") as current:
            a = os.fstat(trusted.fileno())
            b = os.fstat(current.fileno())
            require((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
                    and b.st_mode & 0o111 and hashlib.file_digest(current, "sha256").hexdigest() == pin.sha256,
                    "Running program is not the expected verified package.")
    require(systemd_status(pin.unit) == status, "Unit changed during qualification.")
    return UnitEvidence(pin.unit, status["InvocationID"], pid, uid, b.st_dev, b.st_ino)


class ExactLoopbackTLS(http.client.HTTPSConnection):
    def connect(self):
        raw = socket.create_connection(("127.0.0.1", 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def trusted_loopback(host):
    ca = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=TRUST_BUNDLE)
    ca.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = ExactLoopbackTLS(host, 443, context=ca, timeout=8)
    try:
        connection.connect()
        facts = connection.sock.getpeercert()
        require(("DNS", host) in facts.get("subjectAltName", ())
                and ssl.cert_time_to_seconds(facts["notAfter"]) > time.time() + 3600,
                "Local activation does not present a trusted unexpired certificate for the exact hostname.")
        fp = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
        connection.request("GET", "/", headers={"Host": host, "Connection": "close"})
        response = connection.getresponse()
        data = response.read(MAX_PAGE + 1)
        require(response.status == 200 and len(data) <= MAX_PAGE and b"/native-control.js" in data
                and b"data-rescue" not in data, "Trusted direct activation UI is not available.")
        return fp
    finally:
        connection.close()


def qualify(host: str, panel: UnitPin, edge: UnitPin) -> ActivationEvidence:
    """Return this boot's evidence without enabling public management.

    Use chosen trusted unit pins from a root-controlled, signed/qualified
    installation definition. The separate actuator must serialize transition,
    retain prior config, and immediately revalidate after restart or rollback.
    """
    require(os.getuid() == os.geteuid() == 0, "A root-owned activation controller must supply the pins.")
    require(hostname(host) and not private_name(host), "Use the exact configured public panel host.")
    require(panel.unit != edge.unit and panel.user != edge.user, "Panel and edge require independent identities.")
    before = boot_identity()
    p = running_unit(panel)
    e = running_unit(edge)
    owner = completed_owner(p.uid)
    cert = trusted_loopback(host)
    require(boot_identity() == before and running_unit(panel) == p and running_unit(edge) == e
            and completed_owner(p.uid) == owner,
            "Services or owner state moved before qualification; retry without exposing the panel.")
    return ActivationEvidence(host, before, cert, p, e, int(time.time()))
