import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import public_activation_guard as g


A = {"User": "open", "Salt": "a" * 48, "Digest": "b" * 64, "First": False}
P = g.UnitPin("oa-panel-lab.service", "oa-panel", Path("/root/exec1"), "a" * 64)
E = g.UnitPin("oa-edge-lab.service", "oa-edge", Path("/root/exec2"), "b" * 64)
PE = g.UnitEvidence(P.unit, "a" * 32, 11, 101, 150, 1001)
EE = g.UnitEvidence(E.unit, "b" * 32, 12, 102, 150, 1002)
HOST = "ops.mydomain.dev"


class ActivationTests(unittest.TestCase):
    def test_only_native_completed_account_is_accepted(self):
        self.assertTrue(g.owner_data(json.dumps(A).encode()))
        choices = [{**A, "First": True}, {**A, "First": 0}, {**A, "First": "false"}, {**A, "First": None},
                   {k: v for k, v in A.items() if k != "First"}, {**A, "Digest": "Q" * 64}]
        for choice in choices:
            with self.subTest(choice=choice):
                self.assertFalse(g.owner_data(json.dumps(choice).encode()))

    def test_duplicate_account_fields_fail(self):
        self.assertFalse(g.owner_data(json.dumps(A).encode().replace(b'"First": false', b'"First": true, "First": false')))

    def root_checks(self):
        return patch.multiple(g.os, getuid=Mock(return_value=0),
                              geteuid=Mock(return_value=0), create=True)

    def test_complete_qualification_rechecks_both_processes_and_owner(self):
        with self.root_checks(), patch.object(g, "boot_identity", return_value="test-boot"), \
                patch.object(g, "running_unit", side_effect=[PE, EE, PE, EE]) as u, \
                patch.object(g, "completed_owner", return_value=(1, 2, 3, 4, 5)) as owner, \
                patch.object(g, "trusted_loopback", return_value="c" * 64) as tls:
            evidence = g.qualify(HOST, P, E)
        self.assertEqual([c.args for c in u.call_args_list], [(P,), (E,), (P,), (E,)])
        self.assertEqual([c.args for c in owner.call_args_list], [(101,), (101,)])
        tls.assert_called_once_with(HOST)
        self.assertEqual(evidence.panel, PE)
        self.assertEqual(evidence.edge, EE)

    def test_account_not_complete_never_probes_tls(self):
        with self.root_checks(), patch.object(g, "boot_identity", return_value="test-boot"), \
                patch.object(g, "running_unit", side_effect=[PE, EE]), \
                patch.object(g, "completed_owner", side_effect=g.ActivationRefused("first")), \
                patch.object(g, "trusted_loopback") as tls:
            with self.assertRaises(g.ActivationRefused):
                g.qualify(HOST, P, E)
        tls.assert_not_called()

    def test_restarted_pid_cannot_inherit_readiness(self):
        restarted = g.UnitEvidence(P.unit, "d" * 32, 13, 101, 150, 1001)
        with self.root_checks(), patch.object(g, "boot_identity", return_value="test-boot"), \
                patch.object(g, "running_unit", side_effect=[PE, EE, restarted, EE]), \
                patch.object(g, "completed_owner", return_value=(1, 2, 3, 4, 5)), \
                patch.object(g, "trusted_loopback", return_value="c" * 64):
            with self.assertRaises(g.ActivationRefused):
                g.qualify(HOST, P, E)

    def test_identical_privilege_principal_fails_before_probes(self):
        e = g.UnitPin(E.unit, P.user, E.executable, E.sha256)
        with self.root_checks(), patch.object(g, "running_unit") as run:
            with self.assertRaises(g.ActivationRefused):
                g.qualify(HOST, P, e)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
