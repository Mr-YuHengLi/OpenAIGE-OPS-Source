# Immutable release proof: private qualification

This is a private integration candidate, not a published installer. The existing
detached OpenSSH signature mode remains the default documented formal path; the
optional GitHub route cannot be used until a newly reviewed source commit is
recorded and the OPS repository has a separately authorized immutable release.

Release order:

1. Independently review the merged tree, dependency notices, and packaged sources.
   Record the new commit/tree and use that exact new commit for the lightweight
   tag; the prior review commit cannot attest these changes.
2. Build the companion with reviewed Go 1.27.5, the shipped go.sum, CGO disabled,
   and trimpath. Compare two clean builds. Publish no test proof, local fixture,
   keys, or production data. Before any release, review Ubuntu/runtime
   integration and use a separately authorized nonproduction public TLS target.
3. Attach the five exact manifest entries, the manifest, and the companion to the
   draft; use a separately approved release setting and verify the immutable
   attestation. This prototype uses v1 manifest and deliberately treats companion
   and bootstrap SHA-256 as independent trust pins.
4. Through a previously trusted channel, publish the intended tag and commit
   plus the SHA-256 of the bootstrap, helper binary, and exact manifest bytes.
   First verify the bootstrap against that independent SHA-256 before running
   it. Never execute an installer simply because it was downloaded over HTTPS.
5. The optional flags are --github-helper, --github-helper-sha256 and
   --github-manifest-sha256 alongside --tag and --source-commit. Do not combine
   these flags with --trusted-key or --fingerprint. The helper executes before
   sudo, under the invoking unprivileged UID, from a hash-checked sealed file;
   the existing root file copy and hash revalidation are unchanged.
6. Test the exact published assets in clean Ubuntu without GitHub credentials
   or TLS bypass. Authentic foreign-repository attestations, missing or
   changed assets, and pin drift must fail closed. Publishing and the legacy
   data-retaining production upgrade are separate operations.

GitHub proves publication metadata, not build provenance. Independently pinned
digests, reproducibility and operational acceptance remain separate checks.

## Qualified one-command shape (not a published command)

Set TAG, COMMIT, BOOTSTRAP_SHA, HELPER_SHA, MANIFEST_SHA from independently
verified publisher instructions for the **same** release; use your actual
DOMAIN and IPV4. This release and pins do not exist for the private candidate.
The command below is for an ordinary user on supported Ubuntu. It uses only
HTTPS and does not pipe downloaded code directly to a shell.

```sh
(
  set -eu
  : "${TAG:?}" "${COMMIT:?}" "${BOOTSTRAP_SHA:?}" "${HELPER_SHA:?}" "${MANIFEST_SHA:?}" "${DOMAIN:?}" "${IPV4:?}"
  work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
  cd "$work"
  url="https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases/download/$TAG"
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 60     "$url/openaige-public-managed-install.py" -o install.py
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 60     "$url/openaige-immutable-release-helper" -o verifier
  printf '%s  %s\n' "$BOOTSTRAP_SHA" install.py "$HELPER_SHA" verifier | sha256sum --check --strict
  /usr/bin/python3 -I -B install.py --tag "$TAG" --source-commit "$COMMIT"     --github-helper "$work/verifier" --github-helper-sha256 "$HELPER_SHA"     --github-manifest-sha256 "$MANIFEST_SHA" --domain "$DOMAIN" --ipv4 "$IPV4"
)
```

The helper and bootstrap are independently pinned before execution. The helper
then checks GitHub's signed manifest proof; the bootstrap authenticates the
manifest-listed stage and runtime before the existing isolated root handoff.
