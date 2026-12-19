"""Verified offline parking of an interrupted managed edge transition.

This is intentionally not rollback to public service: no route is reloaded,
no proof is armed, and no issuer is invoked. The pinned root caller holds the
installation orchestration lock and runs a separate, normal resume afterward.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat

import deployment
import public_activation_guard as activation
import public_edge_reconcile as edge
import public_edge_systemd as systemd
import public_proof


RECOVERY = "recovering.json"
_NAMES = ("pending.json", "finishing.json", RECOVERY)
_JOURNAL = frozenset(("old", "new"))
_PLAN = frozenset(("schema", "host", "old", "new", "park"))
_MAX = 4096


class RecoveryRefused(edge.EdgePending):
    pass


def require(value, tag):
    if not value:
        raise RecoveryRefused(tag)


@dataclass(frozen=True)
class RecoveredPrivate:
    changed: bool
    parked: str
    boot: str | None


def has_interruption(state):
    return any(os.path.lexists(Path(state) / name) for name in _NAMES)


def _protected_json(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as src:
        before = os.fstat(src.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1 and
                stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= _MAX,
                "EDGE_RECOVERY_RECORD_UNSAFE")
        raw = src.read(_MAX + 1)
        after = os.fstat(src.fileno())
    current = path.lstat()
    key = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    require(key(before) == key(after) == key(current) and len(raw) == before.st_size,
            "EDGE_RECOVERY_RECORD_CHANGED")
    try:
        value = json.loads(raw, object_pairs_hook=deployment.pairs)
    except (ValueError, deployment.DeploymentError):
        raise RecoveryRefused("EDGE_RECOVERY_RECORD_INVALID") from None
    require(type(value) is dict, "EDGE_RECOVERY_RECORD_INVALID")
    return value


def _digest(value):
    return type(value) is str and systemd.GEN.fullmatch(value) is not None


def _journals(store):
    original = [_protected_json(p) for p in (store.lease, store.finishing)]
    for row in original:
        if row is not None:
            require(row.keys() == _JOURNAL and (row["old"] is None or _digest(row["old"])) and
                    _digest(row["new"]), "EDGE_RECOVERY_JOURNAL_INVALID")
    values = [row for row in original if row is not None]
    require(not values or all(v == values[0] for v in values), "EDGE_RECOVERY_JOURNALS_DISAGREE")
    return values[0] if values else None


def _config(store, generation, panel):
    require(_digest(generation), "EDGE_RECOVERY_GENERATION_INVALID")
    d = store.generations / generation
    edge._dir(d, 0)
    proof, tls = (systemd.root_config(d / n) for n in ("nginx.conf", "haproxy.cfg"))
    require(hashlib.sha256(proof + b"\0" + tls).hexdigest() == generation,
            "EDGE_RECOVERY_GENERATION_DIGEST_MISMATCH")
    systemd.exact_proof(proof, panel)
    phase = systemd.generation_mode(tls, panel)
    return phase


def _offline(store):
    require(not os.path.lexists(store.ack) and not any(store.allowed.iterdir()) and
            not systemd.active(systemd.PROOF) and not systemd.active(systemd.PROXY) and
            systemd.no_listener(80) and systemd.no_listener(443),
            "EDGE_RECOVERY_INACTIVE_NOT_WITNESSED")


def _plan(store, panel):
    marker = _protected_json(store.state / RECOVERY)
    journal = _journals(store)
    if marker is not None:
        require(marker.keys() == _PLAN and type(marker["schema"]) is int and marker["schema"] == 1 and
                marker["host"] == panel and (marker["old"] is None or _digest(marker["old"])) and
                _digest(marker["new"]) and (marker["park"] is None or _digest(marker["park"])),
                "EDGE_RECOVERY_PLAN_INVALID")
        associated = {k: marker[k] for k in _JOURNAL}
        require(journal is None or journal == associated, "EDGE_RECOVERY_PLAN_DOES_NOT_MATCH_JOURNAL")
        source = associated
    else:
        require(journal is not None, "EDGE_RECOVERY_JOURNAL_MISSING")
        source = journal
    old, new = source["old"], source["new"]
    previous = _config(store, old, panel) if old is not None else None
    if old != new:
        _config(store, new, panel)
    park = old if previous in ("local", "pending") else None
    expected = {"schema": 1, "host": panel, "old": old, "new": new, "park": park}
    if marker is not None:
        require(marker == expected, "EDGE_RECOVERY_PLAN_PARK_CHANGED")
    current = store.current()
    # Parked state is a permitted repeat only after the durable plan existed;
    # an unexplained missing or replaced pointer remains a disk-drift blocker.
    accepted = {old, new}
    if marker is not None:
        accepted.add(park)
    require(current in accepted and (journal is not None or current == park),
            "EDGE_RECOVERY_POINTER_DRIFT")
    return journal, marker, expected, current, previous


def recover_private(store, callbacks, *, panel):
    """Clear only this verified obsolete transaction and leave ports closed.

    Caller is the exact prepared root controller with canonical loaded units
    and durable orchestration lease. The state lock protects only short disk
    writes; no readiness, network, or service operation holds it.
    """
    require(os.getuid() == os.geteuid() == 0, "EDGE_RECOVERY_ROOT_REQUIRED")
    require(callbacks.panel == panel, "EDGE_RECOVERY_PANEL_MISMATCH")
    public_proof._name(panel)
    if not has_interruption(store.state):
        return RecoveredPrivate(False, "unchanged", None)

    boot = activation.boot_identity()
    # Even when the read-only journal inspection later detects corruption,
    # independently stop the exact owned 80/443 units, not any tenant daemons.
    try:
        store.disarm(frozenset())
    finally:
        callbacks.reload_all(None)
    _offline(store)
    first = _plan(store, panel)
    _, marker, expected, _, previous = first
    park = expected["park"]
    if park is not None:
        callbacks.validate(store.generations / park)  # read-only, no route starts
    with store._state_lock():
        require(_plan(store, panel) == first, "EDGE_RECOVERY_STATE_CHANGED")
        if marker is None:
            edge._atomic(store.state / RECOVERY,
                         json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("ascii"))
        store.point(park)
    # An interrupted point()/fsync above leaves both original and recovery
    # markers. A repeated call cannot mistake a partial write for success.
    _offline(store)
    require(activation.boot_identity() == boot, "EDGE_RECOVERY_BOOT_CHANGED")
    journal, marker, check, now, again = _plan(store, panel)
    require(marker == check == expected and now == park and again == previous,
            "EDGE_RECOVERY_PARK_NOT_WITNESSED")
    if journal is not None:
        store.finish()
    # A failure or power loss during original finish leaves this last blocker.
    # It can be reverified even after both original journal files disappear.
    with store._state_lock():
        require(_journals(store) is None and _protected_json(store.state / RECOVERY) == expected and
                store.current() == park, "EDGE_RECOVERY_FINISH_CHANGED")
        # No further fallible persisted operation after removing last blocker.
        # If it reappears following a crash, only a verified safe repeat occurs.
        (store.state / RECOVERY).unlink()
    return RecoveredPrivate(True, previous if park is not None else "no-config", boot)
