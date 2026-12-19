import unittest

import public_proof


class PublicProofTest(unittest.TestCase):
    def test_exact_hosts_and_different_roots(self):
        out = public_proof.render("ops.isolated-internal-check.org", ["site.isolated-internal-check.org"])
        self.assertIn("listen 0.0.0.0:80 default_server;", out)
        self.assertIn("server_name ops.isolated-internal-check.org;", out)
        self.assertIn("alias /var/lib/oa-tls/http/.well-known/acme-challenge/$oa_token;", out)
        self.assertIn("alias /var/lib/oa-tls/http/site.isolated-internal-check.org/.well-known/acme-challenge/$oa_token;", out)
        self.assertIn("disable_symlinks on;", out)
        self.assertNotIn("proxy_pass", out)
        self.assertNotIn(" 301 ", out)
        self.assertNotIn("ssl_certificate_key", out)

    def test_rejects_outside_policy_shape(self):
        main = "ops.isolated-internal-check.org"
        for invalid in ["*.example.org", "ops.example.test", "quote.bad.1", "ops.example.org;", main]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                public_proof.render(main, [invalid])
        with self.assertRaises(ValueError):
            public_proof.render(main, ["a.isolated-internal-check.org"] * 2)
        with self.assertRaises(ValueError):
            public_proof.render(main, [f"s{i}.isolated-internal-check.org" for i in range(385)])

    def test_deterministic_order(self):
        main = "ops.isolated-internal-check.org"
        values = ["b.isolated-internal-check.org", "a.isolated-internal-check.org"]
        self.assertEqual(public_proof.render(main, values), public_proof.render(main, values[::-1]))


if __name__ == "__main__":
    unittest.main()
