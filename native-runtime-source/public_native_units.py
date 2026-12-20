"""Candidate service layout, rendered only. No installation or activation.

The future root transaction installs these only on supported pristine hosts.
Its validation/reload callback must preload a qualified generation, require
fresh owner and HTTP-01 evidence, and prove failure restores prior service.
"""
import re
import deployment


def render(host, edge_uid, package_sha256, *, managed_dependencies=False):
    if (not deployment.hostname(host) or deployment.private_name(host) or
            type(edge_uid) is not int or not 0 < edge_uid < 2**32 - 1 or
            not isinstance(package_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", package_sha256)):
        raise ValueError("Expected exact public host, dedicated non-root edge UID, and qualified immutable package SHA-256.")
    release = "/opt/oa-ops/releases/" + package_sha256
    nginx = release + "/nginx-bin" if managed_dependencies else "/usr/sbin/nginx"
    haproxy = release + "/haproxy-bin" if managed_dependencies else "/usr/sbin/haproxy"
    proxy_env = "Environment=LD_LIBRARY_PATH=" + release + "\n" if managed_dependencies else ""
    condition = (f"ExecCondition=/usr/bin/python3 -I -B {release}/public_edge_systemd.py check-start {host}\n"
                 if managed_dependencies else "")
    common = """NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
RestrictSUIDSGID=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
"""
    nonpriv = common + "CapabilityBoundingSet=\nAmbientCapabilities=\n"
    low_port = common + "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"
    panel_env = "Environment=OPS_PANEL_HOST=" + host + "\n"
    no_private="InaccessiblePaths=-/var/lib/oa-tls/panel -/var/lib/oa-tls/sites -/var/lib/oa-login -/var/lib/oa-ca -/var/lib/oa-ops -/run/oa-console\n"
    proof_gid="oa-proof" if managed_dependencies else "oa-gate"
    cert_group=" oa-proof" if managed_dependencies else ""
    cert_group_env="Environment=OA_ACME_PROOF_GROUP=oa-proof\n" if managed_dependencies else ""
    result = {
        "oa-ops-public-panel.socket": """[Unit]
Description=OPS protected Unix panel listener
[Socket]
ListenStream=/run/oa-admin-edge/ops-admin.sock
SocketUser=oa-panel
SocketGroup=oa-edge
SocketMode=0660
DirectoryMode=0755
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
""",
        "oa-ops-public-panel.service": f"""[Unit]
Description=OPS management panel at the protected Unix edge
Requires=oa-ops-public-panel.socket
After=oa-ops-public-panel.socket
[Service]
User=oa-panel
Group=oa-panel
{panel_env}Environment=OA_EDGE_PEER_PROTOCOL=haproxy-v1
Environment=OA_EDGE_EXPECTED_UID={edge_uid}
RuntimeDirectory=oa-console
RuntimeDirectoryMode=0700
ReadWritePaths=/var/lib/oa-login /var/lib/oa-ops /run/oa-console
{nonpriv}ExecStart={release}/native-panel panel
""",
        "oa-ops-public-sites.service": f"""[Unit]
Description=OPS private site routing/health backend
[Service]
User=oa-gate
Group=oa-gate
{panel_env}{nonpriv}ExecStart={release}/native-panel sites-local
""",
        "oa-ops-public-sites-tls.service": f"""[Unit]
Description=OPS private HTTPS site backend for the dedicated edge
[Service]
User=oa-gate
Group=oa-gate
{panel_env}{nonpriv}ExecStart={release}/native-panel sites-tls-edge
""",
        "oa-ops-public-proof.service": f"""[Unit]
Description=OPS dedicated HTTP-01 challenge-only listener
BindsTo=oa-ops-edge-expiry.service
After=oa-ops-edge-expiry.service
[Service]
User=oa-proof
Group={proof_gid}
RuntimeDirectory=oa-ops-proof
RuntimeDirectoryMode=0750
{no_private}{low_port}ExecStartPre={nginx} -t -c /var/lib/oa-ops-edge/current/nginx.conf
ExecStart={nginx} -c /var/lib/oa-ops-edge/current/nginx.conf -g "daemon off;"
ExecReload=/bin/kill -HUP $MAINPID
""",
        "oa-ops-public-edge.service": f"""[Unit]
Description=OPS dedicated TLS passthrough (inactive until an accepted generation)
Requires=oa-ops-public-panel.socket
After=oa-ops-public-panel.socket
[Service]
User=oa-edge
Group=oa-edge
{no_private}{low_port}{proxy_env}{condition}ExecStartPre={haproxy} -c -f /var/lib/oa-ops-edge/current/haproxy.cfg
ExecStart={haproxy} -W -db -f /var/lib/oa-ops-edge/current/haproxy.cfg
""",
        "oa-ops-public-certs.service": f"""[Unit]
Description=OPS dedicated certificate issuance and renewal
After=oa-ops-public-proof.service
[Service]
Type=oneshot
User=oa-certs
Group=oa-certs
SupplementaryGroups=oa-panel oa-gate{cert_group}
{panel_env}{cert_group_env}ReadWritePaths=/var/lib/oa-ca /var/lib/oa-tls
{nonpriv}TimeoutStartSec=1500s
ExecStart=/usr/bin/python3 -I -B {release}/certs.py
""",
        "oa-ops-public-certs.timer": """[Unit]
Description=OPS retry or renew eligible certificates; no overlapping worker
[Timer]
OnBootSec=2min
OnUnitInactiveSec=2min
AccuracySec=15s
Unit=oa-ops-public-certs.service
[Install]
WantedBy=timers.target
""",
    }
    if managed_dependencies:
        result["oa-ops-public-lifecycle.service"] = f"""[Unit]
Description=OPS reconciles proof and requalifies approved public routing
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
PrivateTmp=yes
NoNewPrivileges=yes
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
TimeoutStartSec=240s
ExecStart=/usr/bin/python3 -I -B {release}/public_install_controller.py resume
"""
        result["oa-ops-public-lifecycle.timer"] = """[Unit]
Description=OPS resume installation and renew proof witness
[Timer]
OnBootSec=20s
OnUnitInactiveSec=100s
AccuracySec=5s
Unit=oa-ops-public-lifecycle.service
[Install]
WantedBy=timers.target
"""
    return result
