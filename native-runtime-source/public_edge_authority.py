"""Canonical HTTP-01 authority shared by the root edge and non-root issuer.

This module does not read secrets, probe a domain, or perform a state transition.
An edge receipt must be freshly revalidated against this digest; successful
browser activation and trusted TLS presentation are independent gates.
"""
from dataclasses import dataclass
import hashlib
import json
import re

import deployment

REVISION = re.compile(r"[a-f0-9]{24}\Z")


@dataclass(frozen=True)
class ProofAuthority:
    panel: str
    sites: tuple[str, ...]
    digest: str

    def method(self, _site, host):
        return "http" if host in self.sites else "disabled"


def snapshot(panel, policy, inventory):
    """Summarize only facts that authorize a current exact host for HTTP-01.

    An unrelated config version bump or published site content must not revoke a
    known same grant. A disabled site, rebinding UUID, exact policy change, or
    root ACME helper change invalidates the matching proof acknowledgement.
    """
    if not (deployment.hostname(panel) and policy.allows(panel)):
        raise deployment.DeploymentError("EDGE_PANEL_HTTP01_NOT_AUTHORIZED")
    if type(inventory) is not dict or type(inventory.get("sites")) is not dict:
        raise deployment.DeploymentError("EDGE_SITE_AUTHORITY_INVALID")
    sites = inventory["sites"]
    current = deployment.site_bindings(sites)
    approved = {}
    for site in sites.values():
        if not site["enabled"]:
            continue
        rev = site.get("release")
        if not isinstance(rev, str) or not REVISION.fullmatch(rev):
            raise deployment.DeploymentError("EDGE_SITE_RELEASE_INVALID")
        for host in site["domains"]:
            if host == panel:
                raise deployment.DeploymentError("EDGE_SITE_PANEL_HOST_CONFLICT")
            if not policy.allows(host, current[host]):
                continue
            # An exact root rule uses root authority; dynamic enrollment has
            # a distinct UUID and can never be silently replaced by name.
            approved[host] = (None if host in policy.domains else current[host])
    data = {"format": 1, "panel": panel, "provider": policy.provider,
            "public_ipv4": policy.ipv4, "helper": policy.acme_sha256,
            "auto_sites": policy.auto_sites, "exact_policy": dict(policy.domains),
            "proof_sites": approved}
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return ProofAuthority(panel, tuple(sorted(approved)), hashlib.sha256(encoded).hexdigest())
