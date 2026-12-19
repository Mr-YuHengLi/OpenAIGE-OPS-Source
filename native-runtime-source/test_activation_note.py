import unittest
import public_fresh_stage as stage


class TestActivationNote(unittest.TestCase):
    def note(self, phase, **kwargs):
        return stage.activation_note("ops.qa.test", "192.0.2.1", dict(stage=phase, **kwargs))

    def test_no_claim_from_listener(self):
        for phase in ("public", "public-listener-observed"):
            self.assertIn("公网尚未实测", self.note(phase, public_https=True))

    def test_dns(self):
        text = self.note("waiting-for-direct-ipv4")
        for x in ("待激活", "ops.qa.test", "192.0.2.1", "A 记录"):
            self.assertIn(x, text)
        self.assertIn("待复核", self.note("waiting-for-direct-ipv4", public_https=True))

    def test_pending(self):
        self.assertIn("首次改密", self.note("localhost-owner-ready"))
        self.assertIn("80", self.note("proof-ready-certificate-pending"))
        self.assertIn("443", self.note("proof-ready-certificate-pending"))
        self.assertIn("尚未确认", self.note("busy"))

    def test_port_conflict(self):
        taken = stage.onboarding.check_ports(lambda _: "LISTEN 0 10 127.0.0.1:443 0.0.0.0:*\n")
        self.assertIn("443 已占用", stage.port_issue(taken))
        self.assertIn("待激活", stage.port_issue((False, "PORTS_INDETERMINATE", [])))
