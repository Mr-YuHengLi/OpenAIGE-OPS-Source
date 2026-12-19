import copy
import json
import unittest

import deployment
import public_edge_authority as e


PANEL = "ops.customer-demo-domain.com"
SITE = "site.customer-demo-domain.com"
ALT = "alt.customer-demo-domain.com"
GRANT = "a" * 24
release = "b" * 24
policy = {"schema": 2, "provider": "letsencrypt-http01", "public_ipv4": "93.184.216.34",
          "acme_sha256": "b" * 64, "domains": {PANEL: "http"}, "auto_new_site_domains": True}


def p(raw=policy):
    out = deployment.parse_policy(json.dumps(raw).encode())
    assert out.provider == "letsencrypt-http01"
    return out


def site(**fields):
    return dict(enabled=True, domains=[SITE], release=release, autoTLS={SITE: GRANT}) | fields


def state(val=None):
    return {"v": "unrelated", "sites": {"one": site() if val is None else val}}


class ProofAuthorityTests(unittest.TestCase):
    def test_current_exact_grant_and_panel(self):
        result = e.snapshot(PANEL, p(), state())
        self.assertEqual(result.sites, (SITE,))
        self.assertEqual(result.method(None, SITE), "http")
        self.assertEqual(result.method(None, ALT), "disabled")
        self.assertRegex(result.digest, r"^[a-f0-9]{64}$")

    def test_unrelated_state_and_release_do_not_invalidate_grant(self):
        current = state()
        wanted = e.snapshot(PANEL, p(), current)
        current["v"] = "different-version"
        current["sites"]["one"].update(release="d" * 24, note="change")
        self.assertEqual(e.snapshot(PANEL, p(), current), wanted)

    def test_rebind_or_disable_invalidate_stale_edge(self):
        wanted = e.snapshot(PANEL, p(), state())
        disabled = e.snapshot(PANEL, p(), state(site(enabled=False)))
        again = e.snapshot(PANEL, p(), state(site(autoTLS={SITE: "c" * 24})))
        self.assertNotEqual(wanted.digest, again.digest)
        self.assertNotEqual(wanted.digest, disabled.digest)
        self.assertEqual(disabled.sites, ())

    def test_manual_rule_changes_invalidate_edge(self):
        old = e.snapshot(PANEL, p(), state())
        raw = copy.deepcopy(policy)
        raw["domains"][SITE] = "import"
        new = e.snapshot(PANEL, p(raw), state())
        self.assertNotEqual(old.digest, new.digest)
        self.assertEqual(new.sites, ())

    def test_explicit_http_dns_is_not_a_grant_for_disabled_route(self):
        raw = copy.deepcopy(policy)
        raw["domains"][SITE] = "http"
        result = e.snapshot(PANEL, p(raw), state(site(enabled=False, autoTLS={})))
        self.assertEqual(result.sites, ())

    def test_duplicate_panel_or_site_and_invalid_release_fail_closed(self):
        for content in (state(site(domains=[PANEL], autoTLS={})), state(site(release="")),
                        {"sites": {"one": site(), "two": site()}}):
            with self.subTest(content=content), self.assertRaises(deployment.DeploymentError):
                e.snapshot(PANEL, p(), content)

    def test_missing_panel_http_optin_refuses_even_with_site_grant(self):
        raw = copy.deepcopy(policy)
        raw["domains"].clear()
        with self.assertRaises(deployment.DeploymentError):
            e.snapshot(PANEL, p(raw), state())

    def test_root_helper_digest_changes_invalidate_edge(self):
        old = e.snapshot(PANEL, p(), state())
        raw = copy.deepcopy(policy)
        raw["acme_sha256"] = "9" * 64
        self.assertNotEqual(old.digest, e.snapshot(PANEL, p(raw), state()).digest)


if __name__ == "__main__":
    unittest.main()
