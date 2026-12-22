"""Stock Nginx and exact-generation compatibility for supported DNS names."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import public_edge_systemd as systemd
import public_proof as proof


PANEL = "ops.ingress-fixture.net"


def long_name(i):
    # 244 allowed bytes, no label over 63 bytes.
    return ".".join(["a" * 60, "b" * 60, "c" * 60, "d" * 56 + f"{i:03d}", "v"])


class LongNames(unittest.TestCase):
    def test_short_config_stays_unchanged_and_long_panel_or_site_fits(self):
        fixed = proof.LONG_NAME_HASH.encode("ascii")
        for n in (46, 47):
            site = "a" * (n - len(".demo.net")) + ".demo.net"
            for panel, sites in ((PANEL, [site]), (site, [PANEL])):
                cfg = proof.render_guarded(panel, sites).encode("ascii")
                self.assertEqual(cfg.count(fixed), int(n > 46))
                systemd.exact_proof(cfg, panel)
                systemd.exact_proof(cfg.replace(fixed, b""), panel)
                with self.assertRaises(systemd.UnitRefused):
                    systemd.exact_proof(cfg + b"# changed", panel)

    def test_full_declared_inventory_fits_only_its_own_bounded_reader(self):
        names = [long_name(i) for i in range(385)]
        self.assertTrue(all(len(n) == 244 for n in names))
        raw = proof.render_guarded(names[0], names[1:]).encode("ascii")
        self.assertGreater(len(raw), systemd.MAX_CONFIG)
        self.assertLessEqual(len(raw), systemd.MAX_PROOF_CONFIG)
        systemd.exact_proof(raw, names[0])
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "nginx.conf"
            conf.write_bytes(raw)
            with mock.patch.object(systemd.deployment, "root_regular", side_effect=lambda p, lim: p.open("rb")) as reader:
                self.assertEqual(systemd.root_config(conf), raw)
                reader.assert_called_with(conf, systemd.MAX_PROOF_CONFIG)
                tls = conf.with_name("haproxy.cfg")
                tls.write_bytes(raw)
                with self.assertRaises(systemd.UnitRefused):
                    systemd.root_config(tls)
                reader.assert_called_with(tls, systemd.MAX_CONFIG)

    @unittest.skipUnless(shutil.which("nginx"), "stock Nginx not installed")
    def test_stock_nginx_accepts_full_inventory(self):
        names = [long_name(i) for i in range(385)]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "nginx.conf"
            cfg.write_text(proof._render(names[0], names[1:], "127.0.0.1:18080", tmp,
                                         str(root / "nginx.pid"), tmp, False, armed=tmp))
            args = [shutil.which("nginx"), "-t", "-e", "stderr", "-p", tmp, "-c", cfg]
            # Syntax test only: no worker is started. A root-only user namespace
            # cannot chown Nginx's temporary directories to the host nobody ID.
            if os.geteuid() == 0:
                args.extend(["-g", "user root;"])
            tested = subprocess.run(args, capture_output=True, timeout=15)
            self.assertEqual(tested.returncode, 0, tested.stderr.decode())
            self.assertNotIn(b"could not build optimal server_names_hash", tested.stderr)


if __name__ == "__main__":
    unittest.main()
