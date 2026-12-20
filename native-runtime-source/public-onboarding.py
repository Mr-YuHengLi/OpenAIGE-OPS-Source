#!/usr/bin/env python3
"""Plan a fresh, public OpenAIGE OPS deployment without mutating the host.

This is the preflight for a future public installer. It never installs software,
obtains a certificate, changes DNS, activates public ingress, or upgrades data.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import re
import subprocess
from typing import Callable


DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DNS_NAME = re.compile(rf"{DNS_LABEL}(?:\.{DNS_LABEL})+\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
INPUT_MAX = 65536
SYSTEM_RESOLVERS = (Path("/run/systemd/resolve/resolv.conf"), Path("/etc/resolv.conf"))
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class PreflightError(ValueError):
    pass


def checked_name(value: str) -> str:
    name = value.lower().removesuffix(".")
    if (len(value) > 245 or not DNS_NAME.fullmatch(name)
            or name.rsplit(".", 1)[-1].isdigit()):
        raise PreflightError("Use an exact DNS hostname or ASCII IDN (no URL, port, wildcard or IP literal).")
    if (name.endswith((".test", ".example", ".localhost", ".local", ".internal", ".invalid", ".home.arpa"))
            or any(name == d or name.endswith("." + d)
                   for d in ("example.com", "example.net", "example.org"))):
        raise PreflightError("A public DNS name is required. Reserved examples cannot receive a public certificate.")
    return name


def addresses(value: str | None, ipv6: str | None) -> tuple[str, str | None]:
    if not value or len(value) > 15:
        raise PreflightError("Give the server's public IPv4 (without a port).")
    try:
        ipv4 = ipaddress.IPv4Address(value)
    except ValueError:
        raise PreflightError("Give the server's public IPv4 (without a port).") from None
    if not ipv4.is_global or ipv4.is_multicast:
        raise PreflightError("The IPv4 is not a globally routable unicast address.")
    if ipv6 is None:
        return str(ipv4), None
    try:
        if len(ipv6) > 45 or "%" in ipv6:
            raise ValueError()
        v6 = ipaddress.IPv6Address(ipv6)
        if not v6.is_global or v6.is_multicast or v6.ipv4_mapped is not None:
            raise ValueError()
    except ValueError:
        raise PreflightError("The IPv6 is not a globally routable IPv6 unicast address.") from None
    return str(ipv4), str(v6)


@dataclass(frozen=True)
class Target:
    host: str
    ipv4: str
    ipv6: str | None

    @classmethod
    def from_inputs(cls, domain: str | None, panel_host: str | None, ipv4: str,
                    ipv6: str | None = None) -> Target:
        if bool(domain) == bool(panel_host):
            raise PreflightError("Supply one domain or one exact panel hostname.")
        host = checked_name(panel_host if panel_host else "ops." + checked_name(domain))
        v4, v6 = addresses(ipv4, ipv6)
        return cls(host, v4, v6)

    def guidance(self) -> dict:
        steps = ["In the DNS zone, add an A record for the exact panel hostname.",
                 "Use direct DNS, not a CDN/proxy, during HTTP-01 setup.",
                 "Keep every existing certificate, reverse proxy and firewall rule unchanged.",
                 "Start with a verified SSH-only owner bootstrap; finish the first password change before enabling public management."]
        if self.ipv6:
            steps.append("Dual stack is not yet qualified. Do not add the supplied IPv6 as AAAA with this installer.")
        else:
            steps.append("For this IPv4-only path, no AAAA record may be present for the panel hostname.")
        return {"management_url": "https://" + self.host + "/",
                "dns": {"type": "A", "name": self.host, "value": self.ipv4},
                "ipv6_requested": self.ipv6, "dual_stack_supported": False,
                "public_tcp_ports": [80, 443], "preflight_only": True,
                "activation": "not_performed", "steps": steps}

    def policy_draft(self, helper_digest: str) -> dict:
        if self.ipv6:
            raise PreflightError("Cannot prepare a dual-stack HTTP-01 policy with this first IPv4-only profile.")
        if not SHA256.fullmatch(helper_digest):
            raise PreflightError("Use the independently verified lowercase SHA-256 of the signed-off ACME helper.")
        return {"schema": 2, "provider": "letsencrypt-http01", "public_ipv4": self.ipv4,
                "acme_sha256": helper_digest, "domains": {self.host: "http"},
                "auto_new_site_domains": True}


def resolver_addresses(paths=SYSTEM_RESOLVERS) -> tuple[str, ...]:
    # Prefer the real systemd upstream list when present; never assume a public
    # DNS provider or ask third-party ownership services for the user's IP.
    for path in paths:
        try:
            with path.open("rb") as f:
                raw = f.read(INPUT_MAX + 1)
            if len(raw) > INPUT_MAX:
                continue
            choices = []
            for line in raw.decode("ascii").splitlines():
                fields = line.split()
                if not fields or fields[0] != "nameserver" or len(fields) < 2:
                    continue
                try:
                    ip = str(ipaddress.ip_address(fields[1]))
                except ValueError:
                    continue
                if "%" not in ip and ip not in choices:
                    choices.append(ip)
            if choices:
                return tuple(choices[:2])
        except (OSError, UnicodeError):
            continue
    # dig's default resolver is authoritative for the host's local view.
    return ("",)


def system_run(command: list[str]) -> str:
    result = subprocess.run(command, check=True, capture_output=True, timeout=5, env=ENV)
    if len(result.stdout) > INPUT_MAX:
        raise PreflightError("Local probe returned too much data.")
    return result.stdout.decode("ascii")


def parse_dns_response(out: str, name: str, rr: str) -> tuple[str, ...]:
    owner = name.lower() + "."
    statuses = re.findall(r";; ->>HEADER<<-.*\bstatus: ([A-Z]+),", out, re.ASCII)
    if len(statuses) != 1 or statuses[0] not in ("NXDOMAIN", "NOERROR") or "flags:" not in out:
        raise PreflightError("DNS did not return a complete answer.")
    flaglines = [line for line in out.splitlines() if line.startswith(";; flags:")]
    if (len(flaglines) != 1 or "tc" in flaglines[0].split(";", 3)[2].split()
            or "qr" not in flaglines[0].split(";", 3)[2].split()):
        raise PreflightError("DNS answer was truncated or incomplete.")
    values = set()
    for line in out.splitlines():
        if not line or line.startswith(";"):
            continue
        cols = line.split()
        if len(cols) < 5 or cols[2] != "IN":
            raise PreflightError("Unrecognized DNS answer.")
        fqdn, _, _, kind, value, *_ = cols
        if kind in ("CNAME", "DNAME"):
            raise PreflightError("Use a direct A record for this installer, not DNS alias/proxy forwarding.")
        if kind != rr or fqdn.lower() != owner or statuses[0] != "NOERROR":
            raise PreflightError("DNS returned records for an unexpected name.")
        try:
            parser = ipaddress.IPv4Address if rr == "A" else ipaddress.IPv6Address
            ip = parser(value)
        except ValueError:
            raise PreflightError("DNS returned a malformed address.") from None
        values.add(str(ip))
    return tuple(sorted(values))


def check_dns(target: Target, run: Callable[[list[str]], str] = system_run,
              resolvers: tuple[str, ...] | None = None) -> tuple[bool, str, list[dict]]:
    if target.ipv6:
        return False, "IPV6_UNQUALIFIED", []
    records = []
    try:
        for resolver in (resolvers or resolver_addresses()):
            peer = ["@" + str(ipaddress.ip_address(resolver))] if resolver else []
            base = ["/usr/bin/dig", "-r", *peer, "+noall", "+comments", "+answer", "+time=2", "+tries=1", target.host + "."]
            found = {rr.lower(): list(parse_dns_response(run([*base, rr]), target.host, rr)) for rr in ("A", "AAAA")}
            records.append(found)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False, "DNS_INDETERMINATE", records
    if not records or any(record != records[0] for record in records[1:]):
        return False, "DNS_VIEWS_DIFFER", records
    if records[0]["aaaa"]:
        return False, "AAAA_UNSUPPORTED", records
    if records[0]["a"] != [target.ipv4]:
        return False, "A_MUST_POINT_DIRECTLY_AT_SERVER", records
    return True, "DNS_LOCAL_VIEWS_MATCH", records


def check_ports(run: Callable[[list[str]], str] = system_run) -> tuple[bool, str, list[int]]:
    try:
        out = run(["/usr/bin/ss", "-H", "-lnt", "( sport = :80 or sport = :443 )"])
        taken = set()
        for line in out.splitlines():
            if not line:
                continue
            parts = line.split()
            if len(parts) < 5 or parts[0] != "LISTEN":
                raise PreflightError("Unrecognized listener status.")
            p = int(parts[3].rsplit(":", 1)[1])
            if p not in (80, 443):
                raise PreflightError("Port probe returned an unrelated listener.")
            taken.add(p)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return False, "PORTS_INDETERMINATE", []
    return not taken, "PORTS_OCCUPIED" if taken else "PORTS_CURRENTLY_FREE", sorted(taken)


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("plan", "check", "policy-draft"))
    names = cli.add_mutually_exclusive_group(required=True)
    names.add_argument("--domain", help="Parent domain, e.g. the one you own; panel defaults to ops.<domain>.")
    names.add_argument("--panel-host", help="Exact owner-selected panel hostname.")
    cli.add_argument("--ipv4", required=True, help="Server's known public IPv4; no third-party IP lookup.")
    cli.add_argument("--ipv6", help="Optional server IPv6. Recognized for diagnostics but not activated.")
    cli.add_argument("--acme-helper-sha256", help="Independent helper digest, required for policy-draft only.")
    a = cli.parse_args(argv)
    try:
        target = Target.from_inputs(a.domain, a.panel_host, a.ipv4, a.ipv6)
        if a.action == "policy-draft":
            if not a.acme_helper_sha256:
                raise PreflightError("Provide --acme-helper-sha256 for the policy draft.")
            print(json.dumps(target.policy_draft(a.acme_helper_sha256), sort_keys=True))
            return 0
        if a.acme_helper_sha256:
            raise PreflightError("--acme-helper-sha256 is only used for policy-draft.")
    except PreflightError as exc:
        cli.error(str(exc))
    report = target.guidance()
    if a.action == "plan":
        print(json.dumps(report, sort_keys=True))
        return 0
    dns_ok, dns, views = check_dns(target)
    ports_ok, ports, occupied = check_ports()
    report.update(read_only=True, dns_state=dns, dns_views=views, occupied_ports=occupied,
                  port_state=ports, local_preconditions_ok=dns_ok and ports_ok,
                  public_reachability="unverified", certificate="not_requested",
                  saves_or_deletes_data=False)
    print(json.dumps(report, sort_keys=True))
    return 0 if dns_ok and ports_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
