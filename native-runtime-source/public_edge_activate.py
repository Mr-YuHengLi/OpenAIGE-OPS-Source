"""Private first activation only; no boot controller or upgrade support."""

from dataclasses import dataclass

import public_activation_guard as guards
import public_edge_reconcile as reconcile
import public_edge_systemd as systemd


@dataclass(frozen=True)
class ActivationReceipt:
    host: str
    generation: str
    certificate_sha256: str
    boot: str


def activate_public(store, callbacks, *, current_private, intended_public, qualify, probe_proof):
    """Activate only after the native loopback owner has finished password setup.

    The caller holds the root orchestration lock used by all normal edge
    writers, and supplies new snapshots from live authority on every call.
    The receipt is returned only after lane witness and journal commit; it is
    not persisted or a substitute for checking owner state on boot.
    """
    systemd.require(not store.pending(), "EDGE_ACTIVATION_RECOVERY_REQUIRED")
    local = current_private()
    before = store.current()
    systemd.require(isinstance(local, reconcile.EdgeView) and local.phase == "local"
                    and local.panel == callbacks.panel and before is not None
                    and store.stage(local) == before, "EDGE_LOCAL_GENERATION_NOT_COMMITTED")
    import pwd
    systemd.require(systemd.listens(443, "0100007F", pwd.getpwnam("oa-edge").pw_uid),
                    "EDGE_BOOTSTRAP_LISTENER_NOT_PRIVATE")
    qualified = qualify()
    systemd.require(isinstance(qualified, guards.ActivationEvidence) and qualified.host == local.panel,
                    "EDGE_LOCAL_OWNER_EVIDENCE_REQUIRED")

    def check_owner():
        e = qualify()
        systemd.require(isinstance(e, guards.ActivationEvidence) and
                        (e.host, e.boot, e.certificate_sha256) ==
                        (qualified.host, qualified.boot, qualified.certificate_sha256),
                        "EDGE_OWNER_OR_CERT_CHANGED_DURING_ACTIVATION")
        return e

    def public():
        check_owner()
        desired = intended_public()
        systemd.require(isinstance(desired, reconcile.EdgeView) and desired.phase == "public" and
                        desired.panel == local.panel and desired.authority == local.authority,
                        "EDGE_PUBLIC_SNAPSHOT_CHANGED")
        return desired

    # Guard both the staging/probe validations inside V3 and the actual
    # wildcard switch. Never pass authority only as an unused parameter.
    def reload(generation):
        if generation is not None:
            mode = systemd.generation_mode(systemd.root_config(generation / 'haproxy.cfg'), local.panel)
            if mode == 'public':
                check_owner()
        callbacks.reload_all(generation)

    committed = False
    try:
        reconcile.apply(store, desired=public, validate=callbacks.validate,
                        reload_all=reload, probe_proof=probe_proof)
        committed = True
        p = check_owner()
        gen = store.current()
        systemd.require(gen is not None and not store.pending(), "EDGE_ACTIVATION_COMMIT_NOT_WITNESSED")
        return ActivationReceipt(p.host, gen, p.certificate_sha256, p.boot)
    except BaseException:
        if store.pending():
            # V3 could not verify failback. No fresh-install public listener
            # remains accepted while a durable recovery blocker is present.
            systemd.ctl("stop", systemd.PROXY)
            systemd.await_ready(lambda: not systemd.active(systemd.PROXY) and systemd.no_listener(443),
                                "EDGE_PUBLIC_FAILBACK_STOP_NOT_WITNESSED")
        if committed and not store.pending():
            # The active check failed after a validated commit. Public is not
            # a success: return to the already checked loopback generation.
            # If that verification fails, stop only the dedicated 443 unit
            # so it cannot be left exposed due to a reporting failure.
            try:
                reconcile.apply(store, desired=current_private, validate=callbacks.validate,
                                reload_all=reload, probe_proof=probe_proof)
                systemd.require(store.current() == before, "EDGE_PRIVATE_FAILBACK_NOT_EXACT")
            except BaseException:
                systemd.ctl("stop", systemd.PROXY)
                systemd.await_ready(lambda: not systemd.active(systemd.PROXY) and systemd.no_listener(443),
                                    "EDGE_PUBLIC_FAILBACK_STOP_NOT_WITNESSED")
                raise systemd.UnitRefused("EDGE_ACTIVATION_FAILBACK_STOPPED_HTTPS") from None
        raise
