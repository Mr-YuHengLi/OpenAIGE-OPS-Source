"""Render a dedicated Nginx HTTP-01 listener (no site or management HTTP).

Internal integration contract, not a public installer. The caller supplies an
owner-authorized snapshot of exact HTTP-01 hostnames; it must install and
reload this configuration on enrollment changes. Never consume request Host
at rendering time or use this to edit a system's existing Nginx configuration.
"""
import re

from deployment import hostname, private_name

_PANEL_ROOT = "/var/lib/oa-tls/http"
_TOKEN_URI = r"^/\.well-known/acme-challenge/(?<oa_token>[A-Za-z0-9_-]{16,180})$"
_RAW_URI = r"^/\.well-known/acme-challenge/[A-Za-z0-9_-]{16,180}$"
# Preserve the exact previous configuration when the stock 64-byte bucket fits.
# On the supported amd64 profile a 47-byte name no longer fits with hash metadata.
LONG_NAME_HASH = ("    server_names_hash_bucket_size 512;\n"
                  "    server_names_hash_max_size 1024;\n")


def _name(name):
    if not hostname(name) or private_name(name):
        raise ValueError("expected an exact eligible public hostname")
    return name


def _vhost(host, base, listen, armed):
    gate = f"            if (!-f {armed}/{host}) {{ return 404; }}\n" if armed else ""
    return f"""
    server {{
        listen {listen};
        server_name {host};
        if ($host != {host}) {{ return 404; }}
        location ~ "{_TOKEN_URI}" {{
            if ($request_uri !~ "{_RAW_URI}") {{ return 404; }}
{gate}            limit_except GET {{ deny all; }}
            alias {base}/.well-known/acme-challenge/$oa_token;
            disable_symlinks on;
            default_type text/plain;
            add_header Cache-Control "no-store" always;
            add_header X-Content-Type-Options "nosniff" always;
        }}
        location / {{ return 404; }}
    }}"""


def render(panel, sites):
    """Use when *panel* and all *sites* were approved for exact HTTP-01.

    sites must be exact active domains selected by the certificate/policy
    worker. This function writes nothing. Pass its output only to the separate
    OPS proof Nginx instance after the preview/validation stage; no redirects.
    """
    return _render(panel, sites, "0.0.0.0:80", _PANEL_ROOT, "/run/oa-ops-proof/nginx.pid",
                   "/run/oa-ops-proof", False)


def render_guarded(panel, sites):
    """Dynamic edge; challenge vhost additionally requires a root-owned active marker."""
    return _render(panel, sites, "0.0.0.0:80", _PANEL_ROOT, "/run/oa-ops-proof/nginx.pid",
                   "/run/oa-ops-proof", False, armed="/run/oa-ops-edge/allow")


def _render(panel, sites, listen, proof_root, pid, tmp, synthetic, armed=None):
    # The private fixture only changes root/port and allows .test.
    check = (lambda n: n if hostname(n) else _name(n)) if synthetic else _name
    panel = check(panel)
    if type(sites) not in (tuple, list, set, frozenset) or len(sites) > 384:
        raise ValueError("expected at most 384 enrolled site hostnames")
    known = [check(name) for name in sites]
    if panel in known or len(known) != len(set(known)):
        raise ValueError("duplicate or reserved hostname")
    hash_line = LONG_NAME_HASH if max(map(len, (panel, *known))) > 46 else ""
    # Set in stand-alone config to avoid loading external snippets/packages.
    # No user directive: run worker and master as the service's non-root UID
    # (nginx inherits only the low-port bind capability from its service).
    return f"""# Managed by OpenAIGE OPS; challenge-only HTTP-01.
worker_processes 1;
pid {pid};
error_log stderr crit;
events {{ worker_connections 128; }}
http {{
{hash_line}    access_log off;
    server_tokens off;
    keepalive_timeout 5s;
    client_header_timeout 5s;
    client_body_timeout 5s;
    client_max_body_size 1k;
    client_body_temp_path {tmp}/client;
    proxy_temp_path {tmp}/proxy;
    fastcgi_temp_path {tmp}/fastcgi;
    uwsgi_temp_path {tmp}/uwsgi;
    scgi_temp_path {tmp}/scgi;
    types {{ }}
    default_type text/plain;
    server {{
        listen {listen} default_server;
        server_name _;
        return 404;
    }}
{_vhost(panel, proof_root, listen, armed)}
{''.join(_vhost(h, proof_root + '/' + h, listen, armed) for h in sorted(known))}
}}
"""