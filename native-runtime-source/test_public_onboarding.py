import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "public_onboarding", Path(__file__).with_name("public-onboarding.py"))
o = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = o
spec.loader.exec_module(o)

HOST = "ops.my-own-domain.dev"
PUBLIC = "93.184.216.34"
V6 = "2001:4860::1234"
END = ";; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0"


def dns_lines(*lines, code="NOERROR", flags=END):
    return "\n".join((";; ->>HEADER<<- opcode: QUERY, status: " + code + ", id: 42", flags, "", *lines))


def row(kind, addr):
    return f"{HOST}. 300 IN {kind} {addr}"


class PublicOnboardingTests(unittest.TestCase):
    def target(self, ipv6=None):
        return o.Target.from_inputs("My-Own-Domain.dev.", None, PUBLIC, ipv6)

    def test_default_ops_name_from_domain_plan_offline(self):
        target = self.target()
        self.assertEqual(target.host, HOST)
        self.assertEqual(target.guidance()["dns"], {"type": "A", "name": HOST, "value": PUBLIC})
        self.assertTrue(target.guidance()["preflight_only"])

    def test_explicit_hostname(self):
        self.assertEqual(o.Target.from_inputs(None, "admin.my-own-domain.dev", PUBLIC).host,
                         "admin.my-own-domain.dev")

    def test_reject_unusable_names(self):
        for name in ("*.my-own-domain.dev", "http://my-own-domain.dev", "my-own-domain.dev:443", "0.0.0.5",
                     "local.test", "example.com", "link\r\nbad.net", "other.invalid", "-h.site.net"):
            with self.subTest(name=name), self.assertRaises(o.PreflightError):
                o.Target.from_inputs(None, name, PUBLIC)

    def test_reject_nonpublic_ipv4_including_multicast(self):
        for addr in ("127.0.0.1", "::1", "192.168.1.100", "100.64.0.0", "224.0.0.1", "169.254.1.1"):
            with self.subTest(addr=addr), self.assertRaises(o.PreflightError):
                o.Target.from_inputs(None, HOST, addr)

    def test_explicit_v6_blocks_new_orders_without_dns_checks(self):
        def unexpected(_): self.fail("IPv6 path attempted a DNS probe")
        self.assertEqual(o.check_dns(self.target(V6), unexpected), (False, "IPV6_UNQUALIFIED", []))
        with self.assertRaises(o.PreflightError):
            self.target(V6).policy_draft("2" * 64)

    def test_plain_matching_snapshot(self):
        def probe(cmd):
            return dns_lines(row("A", PUBLIC)) if cmd[-1] == "A" else dns_lines()
        self.assertEqual(o.check_dns(self.target(), probe, ("192.168.2.1",)),
                         (True, "DNS_LOCAL_VIEWS_MATCH", [{"a": [PUBLIC], "aaaa": []}]))

    def test_stale_a(self):
        def probe(cmd):
            return dns_lines(row("A", "1.1.1.1")) if cmd[-1] == "A" else dns_lines()
        self.assertEqual(o.check_dns(self.target(), probe, ("192.168.2.1",))[1],
                         "A_MUST_POINT_DIRECTLY_AT_SERVER")

    def test_nxdomain_requires_correct_record(self):
        self.assertEqual(o.check_dns(self.target(), lambda _: dns_lines(code="NXDOMAIN"), ("",))[1],
                         "A_MUST_POINT_DIRECTLY_AT_SERVER")

    def test_any_aaaa_is_not_supported(self):
        def probe(cmd):
            return dns_lines(row("A", PUBLIC)) if cmd[-1] == "A" else dns_lines(row("AAAA", V6))
        self.assertEqual(o.check_dns(self.target(), probe, ("",))[1], "AAAA_UNSUPPORTED")

    def test_recursive_views_disagree(self):
        def probe(cmd):
            if cmd[-1] == "AAAA":
                return dns_lines()
            return dns_lines(row("A", PUBLIC if cmd[2] == "@192.168.2.1" else "1.1.1.1"))
        self.assertEqual(o.check_dns(self.target(), probe, ("192.168.2.1", "192.168.2.2"))[1],
                         "DNS_VIEWS_DIFFER")

    def test_cname_is_not_accepted(self):
        def probe(cmd):
            return dns_lines(row("CNAME", "elsewhere.my-own-domain.dev."), row("A", PUBLIC))
        self.assertEqual(o.check_dns(self.target(), probe, ("",))[1], "DNS_INDETERMINATE")

    def test_timeout_and_servfail_not_readiness(self):
        def probe(_): raise subprocess.TimeoutExpired("dig", 5)
        self.assertEqual(o.check_dns(self.target(), probe, ("",))[1], "DNS_INDETERMINATE")
        self.assertEqual(o.check_dns(self.target(), lambda _: dns_lines(code="SERVFAIL"), ("",))[1],
                         "DNS_INDETERMINATE")

    def test_truncated_dns_is_not_readiness(self):
        def probe(_): return dns_lines(row("A", PUBLIC), flags=END.replace("qr ", "qr tc "))
        self.assertEqual(o.check_dns(self.target(), probe, ("",))[1], "DNS_INDETERMINATE")

    def test_missing_or_invalid_listener_output(self):
        self.assertEqual(o.check_ports(lambda _: "invalid"), (False, "PORTS_INDETERMINATE", []))
        def missing(_): raise FileNotFoundError("ss")
        self.assertEqual(o.check_ports(missing), (False, "PORTS_INDETERMINATE", []))

    def test_port_conflict_ipv4_and_ipv6(self):
        self.assertEqual(o.check_ports(lambda _: "LISTEN 0 4096 127.0.0.1:443 0.0.0.0:*\nLISTEN 0 511 [::]:80 [::]:*\n"),
                         (False, "PORTS_OCCUPIED", [80, 443]))

    def test_empty_ports_does_not_claim_public_reachability(self):
        with patch.object(o, "check_dns", return_value=(True, "DNS_LOCAL_VIEWS_MATCH", [])), \
             patch.object(o, "check_ports", return_value=(True, "PORTS_CURRENTLY_FREE", [])), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(o.main(["check", "--domain", "my-own-domain.dev", "--ipv4", PUBLIC]), 0)
        body = json.loads(output.getvalue())
        self.assertEqual(body["public_reachability"], "unverified")
        self.assertEqual(body["certificate"], "not_requested")
        self.assertFalse(body["saves_or_deletes_data"])

    def test_policy_pins_entitled_exact_panel_and_explicit_sites(self):
        policy = self.target().policy_draft("0" * 64)
        self.assertEqual(policy["domains"], {HOST: "http"})
        self.assertIs(policy["auto_new_site_domains"], True)
        with self.assertRaises(o.PreflightError):
            self.target().policy_draft("X" * 64)


if __name__ == "__main__":
    unittest.main()
