# Public onboarding preflight (private candidate)

This candidate does not install or expose the panel. It prepares the DNS and
local listener checks for a separately qualified public installer. Existing
server deployments and the local-only GitHub preview are not supported inputs.

## First install requirements

1. Choose a hostname in a DNS zone you manage. If you enter the parent domain,
   the suggested hostname is `ops.<your-domain>`; you can instead supply an
   exact `--panel-host`. Create a direct A record to the server's known public
   IPv4. The preflight gives you the exact name and value and does not edit DNS.
2. For this first IPv4 HTTP-01 profile, do not use an AAAA record for that
   hostname. The checker notices explicit IPv6 and existing AAAA, rather than
   ignoring them. A CDN/proxy, CNAME, IPv6 and DNS-01 need a separately validated
   profile.
3. Inbound TCP 80 must reach a dedicated challenge listener. TCP 443 is the
   separate HTTPS entry. Existing listeners are never stopped automatically.
   A locally free port and matching local DNS are not proof external traffic can
   reach this machine. Keep firewall, CDN, existing service and DNS settings
   outside the installer's automatic scope.
4. Create the first owner through trusted private bootstrap and change that
   initial password. Never use a proxy which gives public traffic the same
   source identity as the trusted local bootstrap path. Bring public 443 online
   only after a trusted certificate is safely published and owner bootstrap is
   complete. A failed first order leaves the panel private and permits retry.

## Read-only entrypoints

```bash
python3 -I -B native-runtime-source/public-onboarding.py plan --domain YOUR_DOMAIN --ipv4 YOUR_PUBLIC_IPV4
python3 -I -B native-runtime-source/public-onboarding.py check --domain YOUR_DOMAIN --ipv4 YOUR_PUBLIC_IPV4
```

Replace both uppercase placeholders. `plan` does not query the network.
`check` queries the system's configured resolvers and uses read-only `ss`
inspection; the host needs Ubuntu's `dnsutils` and `iproute2`. A nonzero
status means a visible condition still blocks local readiness. The command
does not bind sockets, order certificates, open network ports, create an
account, or admit package updates; rerunning it never overwrites data.

`policy-draft` only prints JSON for the reviewed installer, not a shell command
or authorization to write a live file. It requires the independently verified
helper digest. The actuator must install a root-owned regular
`/etc/oa-ops/site-cert.lock` (0644) before enabling the integrated schema-2
policy; it must retain prior-state and current certificate safeguards. The
draft grants the exact panel HTTP-01 rule and permits the separate site worker
to request orders only for explicitly opted-in domains of current enabled
sites. It grants no arbitrary DNS writes or third-party account use.

## Release gates left open

- Shared public HTTP-01 and HTTPS ingress with a real client identity.
  Port 80 must serve challenge bytes first for the exact bound hostname, with
  no panel auth or session route; the panel is deliberately not handled by
  the ordinary site gateway. Dashboard TLS, public site TLS and unknown SNI
  behavior must be tested on the same fresh fixture.
- Certificate worker layout and permissions, verified packaged ACME client,
  order issuance and due renewal with public-CA validation, last-good
  rollback/failure, and no private-key disclosure. A staging chain is not a
  trusted public production certificate.
- One signed/authenticated distributable baseline followed by upgrade and
  program-only rollback on the same installation; preserve all sites,
  database rows added before and after upgrade, account, certificate
  configuration and independent backup. Do not publish the loopback-only or
  private fixed-pair lab archive as a public production installer.

Official prerequisites: [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/),
[IPv6 validation](https://letsencrypt.org/docs/ipv6-support/).
