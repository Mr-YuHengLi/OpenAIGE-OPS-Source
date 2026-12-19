"""Stock HAProxy TLS passthrough for the isolated public-edge candidate.

This renderer does not install HAProxy or alter host services. Its caller must
authorize exact names, claim free public port 443, and enable panel_ready only
after a trusted certificate and local owner bootstrap are independently proved.
"""

from public_proof import _name


def render(panel, sites, *, panel_ready):
    """Render with no TLS termination or incoming PROXY headers."""
    return _render(panel, sites, panel_ready, "0.0.0.0:443",
                   "/run/oa-admin-edge/ops-admin.sock", 9343, _name)


def render_local_activation(panel):
    """Before any public 443 bind, with already trusted matching TLS material."""
    return _render(panel, (), True, "127.0.0.1:443",
                   "/run/oa-admin-edge/ops-admin.sock", 9343, _name)

def _render(panel, sites, panel_ready, listen, panel_sock, site_port, check):
    panel = check(panel)
    if type(sites) not in (tuple, list, set, frozenset) or len(sites) > 384 or type(panel_ready) is not bool:
        raise ValueError("invalid TLS route authorization")
    names = [check(s) for s in sites]
    if panel in names or len(names) != len(set(names)):
        raise ValueError("duplicate or reserved hostname")
    panel_backend = f"""
backend ops_panel
    server native unix@{panel_sock} send-proxy
""" if panel_ready else ""
    site_backend = f"""
backend ops_sites
    server native 127.0.0.1:{site_port}
""" if names else ""
    route_lines = []
    count = 0
    if panel_ready:
        route_lines += [f"    acl known_panel req.ssl_sni -i {panel}",
                        "    use_backend ops_panel if known_panel"]
        count += 1
    # Group names to keep a bounded config line under long hostnames.
    # Reuse acl name: separate definitions are logically OR in HAProxy.
    if names:
        names.sort()
        for start in range(0, len(names), 16):
            route_lines.append(f"    acl known_site req.ssl_sni -i {' '.join(names[start:start+16])}")
        route_lines.append("    use_backend ops_sites if known_site")
        count += 1
    # No default backend: a TLS handshake cannot complete for unknown names,
    # plain HTTP, or when panel approval is withheld.
    if not count:
        route_lines.append("    tcp-request content reject")
    return f"""# Dedicated OpenAIGE OPS TCP ingress. Does not own certificates.
global
    maxconn 1024

defaults
    mode tcp
    timeout connect 4s
    timeout client 15m
    timeout server 15m

frontend ops_public_https
    bind {listen}
    tcp-request inspect-delay 3s
    tcp-request content accept if {{ req.ssl_hello_type 1 }}
{chr(10).join(route_lines)}
{panel_backend}
{site_backend}
"""
