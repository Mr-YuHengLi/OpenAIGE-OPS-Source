import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "managed_pair",
    Path(__file__).with_name("install-native-managed-pair.py"),
)
managed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(managed)


class ManagedPairPolicyTests(unittest.TestCase):
    def test_update_and_rollback_keep_qualified_gateway(self):
        a = managed.FIRST_QUALIFIED_DEPLOYMENT
        b = managed.SECOND_QUALIFIED_DEPLOYMENT
        with patch.object(managed, "verify_installed") as verify:
            managed.require_managed_transition({"current": a, "gateway": a}, b)
            managed.require_managed_transition({"current": b, "gateway": a}, a, rollback=True)
            self.assertEqual([c.args for c in verify.call_args_list], [(a,), (a,)])

    def test_downgrade_requires_explicit_rollback(self):
        a = managed.FIRST_QUALIFIED_DEPLOYMENT
        b = managed.SECOND_QUALIFIED_DEPLOYMENT
        with patch.object(managed, "verify_installed") as verify:
            with self.assertRaises(managed.Refusal):
                managed.require_managed_transition({"current": b, "gateway": a}, a)
            verify.assert_not_called()

    def test_other_gateway_is_not_adopted(self):
        a = managed.FIRST_QUALIFIED_DEPLOYMENT
        b = managed.SECOND_QUALIFIED_DEPLOYMENT
        with patch.object(managed, "verify_installed") as verify:
            with self.assertRaises(managed.Refusal):
                managed.require_managed_transition({"current": a, "gateway": b}, b)
            verify.assert_not_called()
