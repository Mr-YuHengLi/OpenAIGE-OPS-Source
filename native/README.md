# Native Linux panel

This directory contains the native Linux panel source for OpenAIGE OPS 1.1.6. The public source uses an OPS wordmark, not the artwork used in some deployments. See the [build instructions](../README.md#build-the-panel).

Building does not configure supporting host services, provision an owner account, deploy a proxy, or issue a TLS certificate. Do not run this build against an existing OPS deployment. The worker and native installer implementation in the adjacent source directory is provided for review, not as the published installer or an upgrade procedure.

## Optional management HSTS

`OPS_MANAGEMENT_HSTS=1` enables a host-only five-minute HSTS policy on the direct management HTTPS listener.
Keep it off until normal browsers can verify the certificate and reach the management hostname over HTTPS.
It is not applied to the site gateway or rescue listener, and neither preload nor subdomain inheritance is used.

## Hex fields in signed protocols

Use lowercase hexadecimal when generating new messages. Verify each protocol's
existing field rules; do not normalize a nonce or digest after signing, since
the signed message includes those fields as text.

| Protocol | Existing verifier behavior |
| --- | --- |
| Fleet feed (`OA-FLEET-1`) | Public key (64 characters), signature (128), bound fingerprint (64), and receipt digest on an `ok` report (64) require lowercase hexadecimal. |
| Site-edit file frame (`OA-MCP-FILE-WRITE/1`) | The grant epoch in `digest` (64), the body SHA-256 in the signed frame (64), and the signature (128) are lowercase. The nonce (32) accepts either case; its original text is signed. |
| Host-files (`OA-HOST-FILES/1` inside `OA-MCP/1`) | The request ID and nonce (32), digest (64), and the host ID, epoch and ETag when required (32, 64, 64) require lowercase. The signature (128) is decoded case-insensitively. |
| Legacy machine (`OA-MCP/1`) | The nonce (32), signature (128), and pairing public key (64) accept either case. For operations with a digest, the hex decoder accepts either case, but receipt and grant digests must match the issued value byte-for-byte as text. Operations with an empty digest still require it to be empty. |
