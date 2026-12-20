import unittest

import public_native_units as u


class UnitTemplates(unittest.TestCase):
    def test_distinct_roles_and_sockets(self):
        typed=u.render("ops.valid-domain.dev", 1234, "a" * 64)
        self.assertIn("ListenStream=/run/oa-admin-edge/ops-admin.sock", typed["oa-ops-public-panel.socket"])
        self.assertIn("SocketGroup=oa-edge", typed["oa-ops-public-panel.socket"])
        self.assertIn("OA_EDGE_EXPECTED_UID=1234", typed["oa-ops-public-panel.service"])
        self.assertIn("/opt/oa-ops/releases/" + "a" * 64 + "/native-panel", typed["oa-ops-public-panel.service"])
        for unit in typed.values(): self.assertNotIn("/opt/oa-ops/current/", unit)
        self.assertIn("User=oa-panel", typed["oa-ops-public-panel.service"])
        self.assertIn("User=oa-edge", typed["oa-ops-public-edge.service"])
        self.assertIn("/native-panel sites-local\n", typed["oa-ops-public-sites.service"])
        self.assertIn("/native-panel sites-tls-edge\n", typed["oa-ops-public-sites-tls.service"])
        self.assertIn("ExecReload=/bin/kill -HUP $MAINPID\n", typed["oa-ops-public-proof.service"])
        self.assertIn("User=oa-certs", typed["oa-ops-public-certs.service"])
        self.assertIn("BindsTo=oa-ops-edge-expiry.service", typed["oa-ops-public-proof.service"])
        for unit in typed.values():
            self.assertNotIn("User=root", unit)
            self.assertNotIn("ExecStart=+", unit)
        for name in ("oa-ops-public-proof.service", "oa-ops-public-edge.service"):
            self.assertIn("AmbientCapabilities=CAP_NET_BIND_SERVICE", typed[name])
        self.assertNotIn("CAP_NET_BIND_SERVICE", typed["oa-ops-public-certs.service"])

    def test_managed_dependencies_do_not_use_global_proxy_install(self):
        typed=u.render("ops.valid-domain.dev", 1234, "a" * 64, managed_dependencies=True)
        root="/opt/oa-ops/releases/"+"a"*64
        proof=typed["oa-ops-public-proof.service"]
        tls=typed["oa-ops-public-edge.service"]
        self.assertIn("ExecStart="+root+"/nginx-bin",proof)
        self.assertIn("ExecStart="+root+"/haproxy-bin",tls)
        self.assertIn("Environment=LD_LIBRARY_PATH="+root+"\n",tls)
        self.assertIn(f"ExecCondition=/usr/bin/python3 -I -B {root}/public_edge_systemd.py check-start ops.valid-domain.dev\n",tls)
        self.assertNotIn("/usr/sbin/nginx",proof)
        self.assertNotIn("/usr/sbin/haproxy",tls)
        self.assertIn("User=oa-proof\nGroup=oa-proof\n",proof)
        cert=typed["oa-ops-public-certs.service"]
        self.assertIn("SupplementaryGroups=oa-panel oa-gate oa-proof\n",cert)
        self.assertIn("Environment=OA_ACME_PROOF_GROUP=oa-proof\n",cert)
        for unit in (proof,tls):
            paths=next(x for x in unit.splitlines() if x.startswith("InaccessiblePaths="))
            for item in ("-/var/lib/oa-tls/panel","-/var/lib/oa-tls/sites",
                         "-/var/lib/oa-login","-/var/lib/oa-ca","-/var/lib/oa-ops","-/run/oa-console"):
                self.assertIn(item,paths)

    def test_invalid_host_and_root_edge_refused(self):
        for host,uid in (("ops.test", 42), ("ops.good.dev\nUser=root",42), ("ops.good.dev",0), ("ops.good.dev",True)):
            with self.subTest(host=host,uid=uid), self.assertRaises(ValueError):
                u.render(host, uid, "a" * 64)


if __name__ == "__main__":
    unittest.main()
