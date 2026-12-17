# Native Linux panel

This is the source of the v1.0.1 native panel with site picker and overview changes, adapted to remove the author's deployment settings. The default host is the reserved example domain ops.example.test. The optional environment variable OPS_PANEL_HOST selects the host at startup; use a domain you control and your own certificate. The source defaults to loopback. Cloud integration is disabled in this snapshot; no production services, credentials, or trusted update or installer packages are provided.

On Linux with Go 1.25 or newer:

    go test -mod=readonly ./...
    CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-X main.panelVersion=1.0.1" -o native-panel .

The native upload UI accepts a ZIP of up to 128 MB (128,000,000 bytes) when creating a site. A replacement ZIP is capped at 64 MiB. The site file and folder picker permits up to 256 MB (256,000,000 bytes) per file and per batch. These are UI limits, not a bundled backend guarantee. A compatible host worker must independently enforce the correct limits and archive expansion checks; this snapshot does not include the deployment worker.

The panel needs supporting host services, an owner account, and a TLS configuration. Building does not install them. Do not start this build on an existing OPS server.
