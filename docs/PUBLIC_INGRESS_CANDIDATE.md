# Public ingress components (engineering candidate)

These files are an integration boundary and not an installer or migration.
They make no changes by themselves. Never apply this candidate to an occupied
host or to the published loopback preview.

* Public IPv4 TCP/80 is a separate root-configured, unprivileged Nginx process,
  with ambient bind capability and no admin or site forwarding. Only the exact
  approved panel hostname and an immutable snapshot of exact approved current
  site hostnames can read their own HTTP-01 token under the existing certificate
  worker proof tree. No redirect or public login is possible over this lane.
  Use an explicit grouped/sandboxed read-only challenge mount; do not give
  the proof process access to the certificate state or keys. The site token
  worker's old group contract is not also a grant to read PEM private keys.
* Public TCP/443 uses a separate unprivileged HAProxy instance for TLS
  passthrough. It must have one dedicated kernel UID; do not enable inbound
  PROXY parsing on its public binds. The panel's existing systemd-activated
  Unix address expects that UID via `OA_EDGE_EXPECTED_UID`; this candidate
  selects HAProxy's built-in version 1 PROXY frame with
  `OA_EDGE_PEER_PROTOCOL=haproxy-v1`. Without that explicit setting, legacy
  OAP1 remains the only allowed Unix protocol. There is no trusted HTTP
  forwarding header or generic loopback proxy. Keep the Unix socket and
  parent isolated to root and the configured HAProxy account.
* The site listener runs `sites-tls-edge` with its own non-root site identity
  and is available only on loopback 9343, separate from administration
  and the pre-existing loopback HTTP site witness. The native site gateway
  verifies active site, SNI/Host agreement and the matching published
  certificate. HAProxy never sees or handles private keys.
* Activation has a deliberate two-phase gate. Use a verified first public
  certificate, render only a loopback 443 HAProxy bootstrap, and have the
  trusted client connect via SSH tunneling, exact hostname and trusted TLS.
  The same UID and peer validation apply. Keep the panel absent from the
  public config until the owner has rotated their password through this
  lane. Implied localhost proxy headers, unsafe certificate fallbacks or
  changing the authentication behavior are not substitutes for the gate.
* A coordinator, not these files, must snapshot the root-owned validated
  domain/endpoint set, construct exact configs, perform `nginx -t` and
  `haproxy -c`, stage atomically, reload only its own units, wait for a
  successful live handshake, and retain last-good service on failed reload.
  Domain removal must be reflected promptly. Refresh and retry policy,
  ACME orders and rollback/upgrade orchestration are not included here.

Real tests: isolated Ubuntu 24.04 x86-64 / WSL2 network namespace;
Ubuntu Nginx `nginx -t` and eight port-80 fixture checks; Ubuntu HAProxy
`haproxy -c` for both stages; actual native Go TLS with a lab CA verifying
login, disallowed first-login source, allowed true local bootstrap,
password rotation, eventual normal network login and separate site
content. A lab CA is not public browser trust. No public DNS, CA or
existing installations were changed.
