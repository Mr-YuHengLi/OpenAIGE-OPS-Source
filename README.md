# OpenAIGE OPS

A lightweight, self-hosted server management panel with AI agent integration.

**v1.0.1 source preview.** This repository includes a portable implementation and the newer native Linux panel under [native/](native/), including the aligned overview cards, site picker and sidebar styling. See the [native build guide](native/README.md) for the native upload UI limits and required host integration. It does not include an official production installer, update package, credentials, deployment configuration, or business data. Do not use the source preview to replace an existing installation.

## Build the portable preview

Use Go 1.25 or newer. Python 3 with SQLite support is required for the local preview runtime.

    go test -mod=readonly ./...
    go build -mod=readonly -o ops ./cmd/ops
    go build -mod=readonly -o ops-agent ./cmd/ops-agent
    ./ops --help

Use an isolated test machine. Never expose the local preview to the public internet.

## License

Project source is available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Commercial use outside the scope of that license requires separate permission. Third-party components retain their own licenses; see [Third-Party Notices](THIRD_PARTY_NOTICES.md).
