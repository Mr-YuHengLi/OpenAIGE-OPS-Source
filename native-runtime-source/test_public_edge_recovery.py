"""Ordinary managed-edge interruptions on a dedicated disposable Linux fixture."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import public_edge_reconcile as edge
import public_edge_recovery as recovery
import public_edge_systemd as systemd

PANEL="ops.recovery-fixture.org"
SITE="site.recovery-fixture.org"
BOOT="11111111-2222-3333-4444-555555555555"
AUTH="e"*64


class Callback:
    panel=PANEL
    def __init__(self):
        self.calls=[]
        self.fail_stop=False
        self.fail_validation=False
    def reload_all(self,generation):
        self.calls.append(("reload",generation))
        if generation is not None:
            raise AssertionError("offline recovery attempted to load a route")
        if self.fail_stop:
            raise OSError("ordinary managed stop timeout")
    def validate(self,generation):
        self.calls.append(("validate",generation))
        if self.fail_validation:
            raise OSError("ordinary config validator unavailable")


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        root=Path(os.environ["OA_RECOVERY_FIXTURE_ROOT"])
        self.tmp=tempfile.TemporaryDirectory(dir=root)
        self.addCleanup(self.tmp.cleanup)
        p=Path(self.tmp.name)
        s,r=p/"state",p/"run"
        for d in (s,s/"generations",r,r/"allow"):d.mkdir()
        self.store=edge.EdgeStore(s,r)
        self.public=self.gen("public")
        self.local=self.gen("local")
        self.pending=self.gen("pending")
        self.callback=Callback()
        self.marker=s/recovery.RECOVERY
        self.sentinel=p/"sitedata-not-operated"
        self.sentinel.write_text("keep")
        for target,ret in (("active",False),("no_listener",True)):
            q=mock.patch.object(systemd,target,return_value=ret);q.start();self.addCleanup(q.stop)
        q=mock.patch.object(recovery.activation,"boot_identity",return_value=BOOT);q.start();self.addCleanup(q.stop)

    def gen(self,phase,sites=(SITE,)):
        view=edge.EdgeView(AUTH,PANEL,sites,sites,phase)
        return self.store.stage(view)

    def journal(self,old,new,*,point="old"):
        if point!="missing":self.store.point(old if point=="old" else new)
        self.store.begin(old,new)

    def call(self):
        v=recovery.recover_private(self.store,self.callback,panel=PANEL)
        self.assertEqual(self.sentinel.read_text(),"keep")
        self.assertFalse(self.store.pending())
        self.assertFalse(recovery.has_interruption(self.store.state))
        return v

    def test_no_interruption_does_not_signal_units(self):
        self.assertEqual(self.call(),recovery.RecoveredPrivate(False,"unchanged",None))
        self.assertEqual(self.callback.calls,[])

    def test_interrupted_previous_public_parks_none_and_never_reloads(self):
        self.journal(self.public,self.local)  # fixture crash before point switch
        v=self.call()
        self.assertEqual(v,recovery.RecoveredPrivate(True,"no-config",BOOT))
        self.assertIsNone(self.store.current())
        self.assertEqual(self.callback.calls,[("reload",None)])

    def test_partially_selected_public_parks_exact_prior_local(self):
        self.journal(self.local,self.public,point="new")
        self.assertEqual(self.call().parked,"local")
        self.assertEqual(self.store.current(),self.local)
        self.assertEqual(self.callback.calls,[("reload",None),("validate",self.store.generations/self.local)])

    def test_first_transition_has_no_committed_previous_generation(self):
        self.journal(None,self.pending,point="new")
        self.assertEqual(self.call().parked,"no-config")
        self.assertIsNone(self.store.current())

    def test_prior_pending_proof_stays_unarmed(self):
        self.journal(self.pending,self.local)
        self.assertEqual(self.call().parked,"pending")
        self.assertEqual(self.store.current(),self.pending)
        self.assertFalse(self.store.matches(host=PANEL,authority=AUTH))

    def test_unexplained_missing_pointer_is_drift_not_retry(self):
        self.journal(self.public,self.local,point="missing")
        with self.assertRaisesRegex(recovery.RecoveryRefused,"POINTER_DRIFT"):
            self.call()
        self.assertTrue(self.store.lease.is_file())
        self.assertFalse(self.marker.exists())

    def test_generation_modified_blocks_even_without_binding(self):
        self.journal(self.public,self.local)
        p=self.store.generations/self.local/"haproxy.cfg"
        p.write_bytes(p.read_bytes()+b"\n")
        with self.assertRaisesRegex(recovery.RecoveryRefused,"GENERATION_DIGEST_MISMATCH"):
            self.call()
        self.assertTrue(self.store.lease.is_file())

    def test_inconsistent_two_root_journals_block(self):
        self.journal(self.local,self.public)
        edge._atomic(self.store.finishing,json.dumps({"old":self.public,"new":self.local}).encode())
        with self.assertRaisesRegex(recovery.RecoveryRefused,"JOURNALS_DISAGREE"):
            self.call()
        self.assertTrue(self.store.lease.is_file() and self.store.finishing.is_file())

    def test_root_journal_requires_private_exact_mode_and_no_duplicate(self):
        self.journal(self.public,self.local)
        self.store.lease.chmod(0o644)
        with self.assertRaisesRegex(recovery.RecoveryRefused,"RECORD_UNSAFE"):
            self.call()
        self.store.lease.chmod(0o600)
        self.store.lease.write_text('{"old":null,"old":null,"new":"'+self.local+'"}')
        with self.assertRaisesRegex(recovery.RecoveryRefused,"RECORD_INVALID"):
            self.call()
        self.assertTrue(self.store.pending())

    def test_owned_stop_failure_or_unrelated_80_remains_blocked(self):
        self.journal(self.local,self.public)
        self.callback.fail_stop=True
        with self.assertRaisesRegex(OSError,"stop timeout"):
            self.call()
        self.callback.fail_stop=False
        with mock.patch.object(systemd,"no_listener",side_effect=lambda port:port!=80):
            with self.assertRaisesRegex(recovery.RecoveryRefused,"INACTIVE_NOT_WITNESSED"):
                self.call()
        self.assertTrue(self.store.pending())
        self.assertEqual(self.store.current(),self.local)

    def test_known_private_config_validation_failure_clears_nothing(self):
        self.journal(self.local,self.public)
        self.callback.fail_validation=True
        with self.assertRaisesRegex(OSError,"validator unavailable"):
            self.call()
        self.assertTrue(self.store.pending())
        self.assertFalse(self.marker.exists())

    def test_real_abrupt_process_exit_after_parking_retries_same_plan(self):
        self.journal(self.public,self.local)
        pid=os.fork()
        if pid==0:
            real=self.store.point
            def abrupt(target):
                real(target)
                os._exit(86)
            self.store.point=abrupt
            recovery.recover_private(self.store,self.callback,panel=PANEL)
            os._exit(1)
        _,status=os.waitpid(pid,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),86)
        self.assertTrue(self.store.lease.is_file() and self.marker.is_file())
        self.assertIsNone(self.store.current())
        self.assertEqual(self.call().parked,"no-config")

    def test_error_after_original_finish_rechecks_marker_only(self):
        self.journal(self.local,self.public,point="new")
        finish=self.store.finish
        def error():
            finish()
            raise OSError("ordinary shutdown after original finish")
        with mock.patch.object(self.store,"finish",side_effect=error):
            with self.assertRaisesRegex(OSError,"after original finish"):
                self.call()
        self.assertTrue(self.marker.is_file())
        self.assertFalse(self.store.lease.exists() or self.store.finishing.exists())
        self.assertEqual(self.call().parked,"local")

    def test_boot_change_blocks_after_parking_before_finish(self):
        self.journal(self.public,self.local)
        with mock.patch.object(recovery.activation,"boot_identity",side_effect=[BOOT,"different"]):
            with self.assertRaisesRegex(recovery.RecoveryRefused,"BOOT_CHANGED"):
                self.call()
        self.assertTrue(self.store.pending())
        self.assertEqual(self.call().parked,"no-config")

    def test_worker_denies_proof_if_sole_recovery_marker_and_stale_ack(self):
        self.store.point(self.local)
        view=edge.EdgeView(AUTH,PANEL,(SITE,),(SITE,),"local")
        self.store.publish(view,self.store.arm(view.proof_hosts,self.local))
        self.assertTrue(self.store.matches(host=PANEL,authority=AUTH))
        edge._atomic(self.marker,json.dumps({"schema":1,"host":PANEL,"old":self.local,"new":self.public,"park":self.local}).encode())
        self.assertTrue(self.store.pending())
        self.assertFalse(self.store.matches(host=PANEL,authority=AUTH))
        with self.assertRaisesRegex(edge.EdgePending,"RECOVERY_REQUIRED"):
            self.store.begin(self.local,self.public)
        self.assertEqual(self.call().parked,"local")
        self.assertFalse(self.store.matches(host=PANEL,authority=AUTH))


if __name__=="__main__":
    unittest.main()
