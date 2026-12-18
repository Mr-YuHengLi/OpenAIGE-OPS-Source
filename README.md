# 烛龙面板 · OpenAIGE OPS

[简体中文](README.zh-CN.md) · [Changelog](CHANGELOG.md)

OpenAIGE OPS is a server management panel for sites, files, certificates, and services. This snapshot contains the **1.1.1 native Linux source**. It uses a neutral OPS wordmark instead of deployment artwork and is not byte-identical to private deployment packages.

## Build the panel

From the repository root, using Go 1.27.0 on Ubuntu 24.04 x86-64:

    cd native
    CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o native-panel .

Go 1.27.0 is the toolchain used to verify this build. The `go 1.25.0` directive in each module declares its Go language baseline, not the version used for release verification.

This builds the panel only. It does not provision host services or install the product. The native-runtime-source directory provides worker and installer implementation source for inspection. No signed installer, one-command install, or supported in-place upgrade from an existing deployment is provided by this source release. Keep existing deployments on their current version until a supported update path is available.

See [LICENSE](LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.md).
