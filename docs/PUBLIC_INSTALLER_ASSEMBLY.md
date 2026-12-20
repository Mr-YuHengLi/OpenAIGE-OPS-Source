# Public installer assembly (private qualification)

The repository's published loopback preview and fixed managed A/B qualification
are distinct from this candidate. Neither is an install or migration path to
this public topology. Do not overwrite an existing panel, DNS zone, certificate
writer, nginx/HAProxy instance, firewall rule, site directory, or database.

## Installation state contract

1. **Plan and preflight.** Verify the distributor's trusted manifest, exact
   package hash and OS/architecture. Refuse existing/unknown layouts. Collect
   the exact management DNS name and known IPv4; suggest `ops.<domain>` and a
   direct A record. Don't edit DNS or a firewall. This first profile fails closed
   on any AAAA record; a different A result, local listener conflict or local
   lookup uncertainty is an actionable stop. Local checks cannot prove WAN
   forwarding, a provider firewall, CDN, or regional access.
2. **Stage without public management.** Root provisions dedicated distinct
   service identities, immutable executable paths, the shared R3 enrollment
   lock, and an empty signed-off program layout independently from durable
   data. The exact native panel and HAProxy communicate through the known Unix
   socket, with trusted kernel peer UID and the explicitly configured standard
   PROXY v1 emitted by the installed proxy. Do not accept an inbound peer
   assertion from the public. The only public HTTP path is challenge-only 80.
3. **Prepare exact proof before ordering.** Read the root issuance policy and
   live owner-enrolled domain bindings under a short shared lifecycle lock.
   The root operator prepares only authorized challenge directories before
   arming V3's exact host permit: root-owned upper paths, and dedicated issuer
   ownership only on token leaves. No cert key or application tree enters the
   proof namespace. Validate both staged proxy configurations as their actual
   service identities, particularly Nginx's independent runtime/pid paths.
   Verify an unpredictable actual loopback HTTP-01 probe before the boot-bound
   ACK; the worker must recheck the current canonical authority digest before
   requesting the CA. Revoke stale acceptance on any pending transaction,
   expired watchdog markers, host change, or reboot.
4. **Private first owner activation.** Issue and independently verify a
   trusted exact management cert. Keep first password setup on localhost
   default 443 through verified SSH or trusted local access, using the
   configured hostname so Host/SNI match. A public request may not masquerade
   as loopback. Require the real completed native account, both dedicated
   live process identities and immutable package/executable pins, and a
   trusted HTTPS check for the exact active native login page. Never persist
   a password, account digest, session or unconditional ready toggle.
5. **Publish HTTPS via reversible transition.** Revalidate the new staged
   generation, reconcile public 443 only after the previous step, verify
   actual process/listener state, and preserve last validated config/rollback
   behavior. Use TLS passthrough and exact SNI for the known management/site
   routes. Unknown or disabled names do not acquire a route; imported valid
   site certs can remain trusted without giving automatic-issuance authority.
   A failed renewal must not replace the last good certificate.
6. **Proof/renewal lifecycle.** Owner enrollment feeds current active proof
   allowlists, edge prepares/probes before the first order; verify the
   independently written PEM before activating its HTTPS route. Binding
   change or deletion invalidates old proof grants. The timer and worker use
   explicit signed pinned client, durable issuer state and a defined retry
   window. A stage interrupted by a failed reload or durability check leaves
   no unverifiable acceptance and does not touch business files.
7. **Version continuity.** Admit only independently approved exact program
   hashes with an explicitly qualified state, policy, envelope and site
   enrollment format on both upgrade and rollback sides. Store program and
   mutable data independently. Never roll schema-2 owner enrollments back
   through a legacy program that cannot preserve their semantics; do not restore
   historical site authorization during program rollback. Verify sites,
   databases, account, settings, current certs, independent backup, health,
   restart, and rollback on the same public-managed installation before the
   first external package is called supported.


## Executable private install, resume and status

The default action is install. It requires a trusted digest obtained outside
the archive and an independently trusted copy of the stage entrypoint. Use the
same command both to prepare and to resume the exact intended profile.

~~~shell
sudo python3 -I -B public_fresh_stage.py --domain YOUR_DOMAIN --ipv4 YOUR_IPV4 --bundle PRIVATE_BUNDLE --sha256 TRUSTED_DIGEST
~~~

The command verifies the exact bundle before any host mutation. A first run may
return a DNS wait (add the displayed A record and no AAAA for this profile) or
a localhost owner wait. It starts no public management while DNS is pending,
and the authenticated management listener starts on localhost when a trusted
certificate is available. Finish the first native owner password change using
an independently verified SSH localhost forward with the configured hostname
and standard local 443; never accept a bad certificate. The installed timer
resumes DNS, proof and trusted bootstrap. It exposes public 443 only after
current native owner completion and TLS/process evidence passes. Repeat the
same command to report or continue the verified phase; it does not reinitialize
account/data or require first-install ports to be free on an exact resume.

The launch command with `--status` reads the exact installed phase, first safe
block or local listener state without starting services. The `verify` action
is unprivileged archive-only. The `prepare` action prepares a strictly
inactive layout and does not enroll automatic public activation.

This is not a publicly offered install command. In particular, **prepare is not
upgrade**. The protected role stage refuses existing layouts and unrecognized
state. Retry only with the exact same independently verified package, host and
IP; it preserves the initialized owner and site/database inventory. It requires
Ubuntu 24.04 amd64 with systemd and known-good Ubuntu base libraries and
preflight clients (`dig`, `ss`, OpenSSL, and `setpriv`). Verifying host DNS only
proves the local resolver view, not WAN reachability. No host firewall or DNS
service is written. A recoverable partial stage keeps its root journal; foreign
or inconsistent paths are not overwritten.

The prepared release includes standalone, narrowly audited Nginx/HAProxy data
members and the required Lua ELF from exact signed Ubuntu Noble archive
records. It does not run Ubuntu proxy daemon maintainer scripts, install the
stock global web units, or stop existing listeners. Do not run a global
`apt install nginx` as a workaround; its default service can claim port 80.
The release-builder's `public_dependency_artifacts.py` verifies signed archive
indices against the Ubuntu archive keyring and copies only the three approved
ELF data members. Vendor version/security updates require a new authenticated
package and repeat qualification; never fetch executable bytes silently at
installation or boot. Other glibc/system libraries are an explicit Ubuntu
baseline requirement, not bundled or overwritten.

For the prepared managed layout, `oa-proof` is a separate proof-only group.
The Nginx process has read access to challenge tokens, not the site certificate
group. The issued certificate worker has only the required supplementary
groups, and its dedicated HTTP-01 token group does not change site/panel
private-key ownership. Both proof and passthrough systemd units additionally
hide certificate/account/site state paths in their mount namespace. Production
one-command distribution, safe activation/reboot and matching program-only
upgrade/rollback are still separate qualification gates.

## Current qualification

| Area | Verified in the rehearsal | Still required |
| --- | --- | --- |
| DNS/install preflight | Exact IPv4 plan, fixture port-443 conflict, negative AAAA/dual-stack cases; no external mutation | Independently reachable authorized test domain; exact public onboarding package |
| Owner readiness | Native account mode/first-use completion and trusted exact 443 login page from a disposable installed fixture; process model unit tests | Both actual proposed systemd identities and their immutable executables qualified in one activation transaction |
| Dedicated ingress | Stock Ubuntu Nginx/HAProxy, exact-host HTTP proof, real locally issued certs presented, actual client source distinguishes loopback, first-password change, local-to-wildcard and back tested in private namespace | Wire callbacks to same installer, validate reboot recovery and public route on an approved external test host |
| Site enrollment and cert worker | Combined V3 proof ACK, guarded stock Nginx, native non-root worker, and real Pebble/signed acme.sh issued two protected certificates; a real systemd timer renewed both without forcing after a synthetic ARI/due-time fixture, and missing proof preserved both previous certs | Joined same-package first owner activation and reboot, external public CA/wide ingress support; no legacy layout adoption |
| Data preservation | Old separate exact managed lab A→B→rollback retains original and new sites/SQLite rows after systemd restart | Repeat through the future signed public-managed release family, not replay the old preview updater |

No production operation, recovered account exposure, private test key, unsigned
public asset, or production deployment is authorized by this working note.
