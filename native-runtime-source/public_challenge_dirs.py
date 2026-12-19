"""Private candidate helper: provision only exact current HTTP-01 challenge roots.

Never creates TLS/key or account paths, adopts foreign directories, recursively
changes ownership, or removes user data. The edge caller invokes this while
holding the R3 root-owned site enrollment lock before arming proof markers.
"""
import os
from pathlib import Path
import stat

import deployment
from public_edge_authority import ProofAuthority

HTTP_ROOT = Path("/var/lib/oa-tls/http")
D_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


class ProofRootRefused(RuntimeError):
    pass


def _safe_name(name):
    if not deployment.hostname(name) or deployment.private_name(name):
        raise ProofRootRefused("Proof host is not an exact public DNS name.")


def _verify_dir(fd, uid, gid):
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid or
            stat.S_IMODE(info.st_mode) != 0o750):
        raise ProofRootRefused("Unexpected challenge directory ownership or permissions.")


def _step(fd, name, uid, gid):
    if "/" in name or name in ("", ".", ".."):
        raise ProofRootRefused("Invalid path component.")
    created = False
    try:
        # No writable group window. This helper never fixes an existing
        # directory: a foreign empty directory may still be intentional.
        os.mkdir(name, 0o700, dir_fd=fd)
        created = True
    except FileExistsError:
        pass
    child = os.open(name, D_FLAGS, dir_fd=fd)
    try:
        if created:
            initial = os.fstat(child)
            if stat.S_IMODE(initial.st_mode) != 0o700 or initial.st_uid != 0 or not stat.S_ISDIR(initial.st_mode):
                raise ProofRootRefused("New challenge path changed before provisioning.")
            os.fchown(child, uid, gid)
            os.fchmod(child, 0o750)
            os.fsync(child)
            os.fsync(fd)
        _verify_dir(child, uid, gid)
        pinned = os.fstat(child)
        live = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (pinned.st_dev, pinned.st_ino) != (live.st_dev, live.st_ino):
            raise ProofRootRefused("Challenge directory replaced during setup.")
        return child
    except BaseException:
        os.close(child)
        raise


def _challenge(fd, uid, gid):
    well = _step(fd, ".well-known", 0, gid)
    try:
        tokens = _step(well, "acme-challenge", uid, gid)
        os.close(tokens)
    finally:
        os.close(well)


def _open_http_root(uid, gid):
    parts = HTTP_ROOT.parts
    if parts != ("/", "var", "lib", "oa-tls", "http"):
        raise ProofRootRefused("Unsupported challenge root.")
    p = os.open("/", D_FLAGS)
    try:
        top = os.fstat(p)
        if top.st_uid != 0 or top.st_mode & 0o022:
            raise ProofRootRefused("Unexpected root ownership.")
        for name in parts[1:]:
            q = os.open(name, D_FLAGS, dir_fd=p)
            os.close(p)
            p = q
            s = os.fstat(p)
            if name == "http":
                _verify_dir(p, 0, gid)
            elif s.st_uid not in ((0, uid) if name == "oa-tls" else (0,)) or s.st_mode & 0o022:
                raise ProofRootRefused("Challenge root has an unsafe parent.")
        out = os.dup(p)
        return out
    finally:
        os.close(p)


def provision(authority: ProofAuthority, issuer_uid: int, proof_gid: int):
    """Provision through one descriptor walk while caller holds enrollment lock.

    The installer created HTTP_ROOT root:proof_gid 0750 beforehand; only the token leaf is issuer-writable.
    Removed hosts are not deleted by this function; withdrawing their edge
    lease is enough to refuse all inbound requests to that hostname.
    """
    if (os.getuid() != 0 or os.geteuid() != 0 or
            type(authority) is not ProofAuthority or
            type(issuer_uid) is not int or type(proof_gid) is not int or
            issuer_uid <= 0 or proof_gid <= 0):
        raise ProofRootRefused("Only the root setup role with validated proof authority may provision.")
    _safe_name(authority.panel)
    if len(authority.sites) > 384 or len(set(authority.sites)) != len(authority.sites) or authority.panel in authority.sites:
        raise ProofRootRefused("Unexpected enrolled domains.")
    for host in authority.sites:
        _safe_name(host)
    p = _open_http_root(issuer_uid, proof_gid)
    try:
        _challenge(p, issuer_uid, proof_gid)
        for host in authority.sites:
            h = _step(p, host, 0, proof_gid)
            try:
                _challenge(h, issuer_uid, proof_gid)
            finally:
                os.close(h)
    finally:
        os.close(p)
