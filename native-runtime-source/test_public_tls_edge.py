import unittest

import public_tls_edge


class PublicTLSEdgeTest(unittest.TestCase):
    panel = "ops.isolated-internal-check.org"
    site = "site.isolated-internal-check.org"

    def test_no_admin_backend_when_not_ready(self):
        conf = public_tls_edge.render(self.panel, [self.site], panel_ready=False)
        self.assertIn("backend ops_sites", conf)
        self.assertNotIn(self.panel, conf)
        self.assertNotIn("backend ops_panel", conf)
        self.assertNotIn("accept-proxy", conf)
        self.assertNotIn("default_backend", conf)

    def test_tls_pass_through_and_peer_separation(self):
        conf = public_tls_edge.render(self.panel, [self.site], panel_ready=True)
        self.assertIn("acl known_panel req.ssl_sni -i "+self.panel, conf)
        self.assertIn("server native unix@/run/oa-admin-edge/ops-admin.sock send-proxy", conf)
        self.assertIn("server native 127.0.0.1:9343", conf)
        self.assertNotIn("ssl crt", conf)

    def test_refuses_duplicate_and_wildcard(self):
        for invalid in (self.panel, "*.mydomain.org", "ops.example.test"):
            with self.assertRaises(ValueError):
                public_tls_edge.render(self.panel, [invalid], panel_ready=True)

    def test_bootstrap_has_no_public_binding(self):
        conf = public_tls_edge.render_local_activation(self.panel)
        self.assertIn("bind 127.0.0.1:443", conf)
        self.assertNotIn("0.0.0.0", conf)
        self.assertNotIn("backend ops_sites", conf)