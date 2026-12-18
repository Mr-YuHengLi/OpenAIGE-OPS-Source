# Native Linux panel

This directory contains the native Linux panel source for OpenAIGE OPS 1.1.1. The public source uses an OPS wordmark, not the artwork used in some deployments. See the [build instructions](../README.md#build-the-panel).

Building does not configure supporting host services, provision an owner account, deploy a proxy, or issue a TLS certificate. Do not run this build against an existing OPS deployment. The worker and native installer implementation in the adjacent source directory is provided for review, not as the published installer or an upgrade procedure.
