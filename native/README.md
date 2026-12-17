# Native Linux panel

This is the source of the v1.0.1 native panel with site picker and overview changes, adapted to remove the author's deployment settings. The default host is the reserved example domain ops.example.test. The optional environment variable OPS_PANEL_HOST selects the host at startup; use a domain you control and your own certificate. The source defaults to loopback. Cloud integration is disabled in this snapshot; no production services, credentials, or trusted update or installer packages are provided.

On Linux with Go 1.25 or newer:

    go test -mod=readonly ./...
    CGO_ENABLED=0 go build -mod=readonly -trimpath -o native-panel .

The panel needs supporting host services, an owner account, and a TLS configuration. Building does not install them. Do not start this build on an existing OPS server.
