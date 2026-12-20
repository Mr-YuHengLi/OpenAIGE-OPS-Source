import os
from pathlib import Path
import tempfile
import unittest

from public_edge_reconcile import EdgePending, EdgeStore, apply, project, remove_expired_markers
from unittest.mock import patch


PANEL="ops.isolated-internal-check.org"
FIRST="one.isolated-internal-check.org"
SECOND="two.isolated-internal-check.org"
IMPORTED="manual.isolated-internal-check.org"
PRIVATE="test.example.test"


def snapshot(stamp, hosts, *, ready=None, phase="public", disabled=()):
    ready = set(hosts) | {PANEL} if ready is None else ready
    inv={"sites":{f"x{i}": {"enabled": h not in disabled, "release": "c"*24, "domains": [h]}
                  for i,h in enumerate(hosts)}}
    return project(PANEL,inv,authority=stamp*64,phase=phase,panel_http=True,
        method=lambda _,h:"import" if h==IMPORTED else "http",ready=lambda h:h in ready)


class ProjectTest(unittest.TestCase):
    def test_active_only_and_never_enroll_explicit_import(self):
        v=snapshot("a",(FIRST, SECOND, IMPORTED, PRIVATE),disabled=(SECOND,))
        self.assertEqual(v.proof_hosts,{PANEL,FIRST})
        self.assertEqual(v.tls_sites,(IMPORTED,FIRST))
        a,b=v.configs()
        self.assertIn(f"if (!-f /run/oa-ops-edge/allow/{FIRST})",a)
        self.assertNotIn(IMPORTED,a)
        self.assertNotIn(SECOND,b)

    def test_pending_omits_panel_443_and_missing_site_tls(self):
        v=snapshot("a",(FIRST,),ready=set(),phase="pending")
        self.assertIn(FIRST,v.proof_sites)
        self.assertEqual(v.tls_sites,())
        self.assertNotIn("use_backend ops_panel",v.configs()[1])

    def test_existing_verified_pem_is_kept_without_attempt_state(self):
        v=snapshot("a",(FIRST,),ready={PANEL,FIRST})
        self.assertIn(FIRST,v.tls_sites)
        with self.assertRaisesRegex(EdgePending, "EDGE_PANEL_CERT_NOT_READY"):
            snapshot("a",(FIRST,),ready={FIRST})


@unittest.skipUnless(os.name=="posix","Linux durable state and symlinks")
class TransactionTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name)
        for frag in ("state","state/generations","run","run/allow"):
            (root/frag).mkdir()
        self.store=EdgeStore(root/"state",root/"run")
        self.view=snapshot("a",(FIRST,))
        self.events=[]

    def runapply(self, *, validator=lambda p:None, reloader=lambda p:None, witness=lambda p:True):
        def validate(p):
            self.assertTrue((p/"nginx.conf").is_file())
            self.assertTrue((p/"haproxy.cfg").is_file())
            self.assertFalse(self.store.matches(host=FIRST,authority=self.view.authority))
            self.events.append(("validate",p.name))
            validator(p)
        def reload(p):
            self.events.append(("reload",p.name if p else None))
            reloader(p)
        def probe(h):
            self.assertTrue((self.store.allowed/h).is_file())
            self.assertFalse(self.store.matches(host=h,authority=self.view.authority))
            self.events.append(("probe",h))
            return witness(h)
        return apply(self.store,desired=lambda:self.view,validate=validate,reload_all=reload,probe_proof=probe)

    def test_validates_then_reloads_and_probes_before_ack(self):
        self.runapply()
        self.assertEqual([e[0] for e in self.events],["validate","reload","probe","probe"])
        self.assertTrue(self.store.matches(host=FIRST,authority="a"*64))
        self.assertFalse(self.store.matches(host=FIRST,authority="b"*64))
        self.assertFalse(self.store.matches(host=SECOND,authority="a"*64))

    def test_retirement_withdrawn_even_when_validation_fails(self):
        self.runapply()
        old=self.store.current()
        self.view=snapshot("b",(SECOND,))
        def fail(_):
            self.assertFalse((self.store.allowed/FIRST).exists())
            raise EdgePending("rejected config")
        with self.assertRaisesRegex(EdgePending, "rejected config"):
            self.runapply(validator=fail)
        self.assertEqual(old,self.store.current())
        self.assertFalse(self.store.matches(host=FIRST,authority="a"*64))
        self.assertFalse(self.store.matches(host=SECOND,authority="b"*64))

    def test_authority_change_after_probe_reverts_reload(self):
        self.runapply()
        old=self.store.current()
        self.view=snapshot("b",(SECOND,))
        def changed(h):
            if h==SECOND:
                self.view=snapshot("c",())
            return True
        with self.assertRaisesRegex(EdgePending, "EDGE_AUTHORITY_CHANGED"):
            self.runapply(witness=changed)
        self.assertEqual(old,self.store.current())
        self.assertEqual(self.events[-1],("reload",old))
        self.assertFalse(self.store.matches(host=SECOND,authority="b"*64))

    def test_reload_rollback_failure_is_recovery_required(self):
        self.runapply()
        self.view=snapshot("b",(SECOND,))
        def fail(_):raise EdgePending("broken reload")
        with self.assertRaisesRegex(EdgePending, "EDGE_RELOAD_ROLLBACK_NOT_VERIFIED"):
            self.runapply(reloader=fail)
        self.assertTrue(self.store.lease.exists())
        self.assertFalse(self.store.matches(host=SECOND,authority="b"*64))
        with self.assertRaisesRegex(EdgePending, "EDGE_TRANSACTION_RECOVERY_REQUIRED"):
            self.runapply()

    def test_pointer_fsync_failure_after_replace_rolls_back(self):
        self.runapply()
        old=self.store.current()
        self.view=snapshot("b",(SECOND,))
        original=self.store.point
        attempts=[]
        def half_point(target):
            attempts.append(target)
            original(target)
            if target!=old:
                raise OSError("fsync failed after replace")
        self.store.point=half_point
        with self.assertRaisesRegex(OSError,"fsync failed after replace"):
            self.runapply()
        self.assertEqual(len(attempts),2)
        self.assertEqual(self.store.current(),old)
        self.assertEqual(self.events[-1],("reload",old))
        self.assertFalse(self.store.lease.exists())

    def test_same_generation_failure_revalidates_previous_reload(self):
        self.runapply()
        old=self.store.current()
        attempts=[]
        def fail_once(path):
            attempts.append(path.name)
            if len(attempts)==1:
                raise OSError("first reload failed")
        with self.assertRaisesRegex(OSError,"first reload failed"):
            self.runapply(reloader=fail_once)
        self.assertEqual(attempts,[old,old])
        self.assertEqual(self.store.current(),old)
        self.assertFalse(self.store.lease.exists())
        self.assertFalse(self.store.matches(host=FIRST,authority="a"*64))

    @unittest.skipUnless(hasattr(os,"geteuid") and os.geteuid()==0,"watchdog checks root ownership")
    def test_expiry_deactivates_marker_without_reconciliation(self):
        with patch("public_edge_reconcile._clock_ns",return_value=100):
            self.runapply()
            self.assertTrue(self.store.matches(host=FIRST,authority="a"*64))
        with patch("public_edge_reconcile._clock_ns",return_value=601*10**9):
            self.assertFalse(self.store.matches(host=FIRST,authority="a"*64))
            remove_expired_markers(self.store.run)
            self.assertFalse((self.store.allowed/FIRST).exists())

    def test_post_finish_fsync_then_failed_failback_still_blocks(self):
        from public_edge_reconcile import _sync
        self.runapply()
        old=self.store.current()
        self.view=snapshot("b",(SECOND,))
        def failed_finish(p):
            if p==self.store.state and self.store.finishing.exists() and not self.store.lease.exists():
                raise OSError("finish fsync failed after unlink")
            _sync(p)
        def failed_rollback(path):
            if path.name==old:
                raise OSError("could not restore old proxy state")
        with patch("public_edge_reconcile._sync",side_effect=failed_finish):
            with self.assertRaisesRegex(EdgePending,"EDGE_RELOAD_ROLLBACK_NOT_VERIFIED"):
                self.runapply(reloader=failed_rollback)
        self.assertFalse(self.store.lease.exists())
        self.assertTrue(self.store.pending())
        self.assertTrue(self.store.finishing.is_file())
        self.assertFalse(self.store.matches(host=FIRST,authority="a"*64))
        self.assertFalse(self.store.matches(host=SECOND,authority="b"*64))
