# 烛龙面板 · OpenAIGE OPS

[简体中文](README.zh-CN.md) · [Changelog](CHANGELOG.md) · [Releases](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases) · [体验反馈 / Feedback](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/issues/1)

A server control panel for publishing sites, managing files and services, and automating TLS certificate renewal. Operators can connect agents through MCP where configured.

The public install candidate does not bundle a verifiable MCP client. One-click client setup is unavailable unless this deployment provides a verified client catalog. Existing authorized integrations are unchanged.

**1.1.7 candidate · native Linux source. Stable release: 1.1.6.** Ubuntu 24.04 x86-64 is the verified build environment. This release does not ship a signed installer, a one-command setup, or a supported in-place upgrade. The public tree uses an OPS wordmark instead of private deployment artwork.

- **Trying it on a clean Ubuntu host?** See the [local fresh-install preview](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases/tag/v1.1.6-local.1). It is separate from the stable source release and does not expose the panel publicly.
- **Trying it on an already configured server?** See [first login and first site](docs/GETTING_STARTED.md#english).
- **Existing deployment?** See [installation and upgrades](docs/GETTING_STARTED.md#installation-and-upgrades) before copying any files.
- **Want to contribute?** See [contribution and testing](CONTRIBUTING.md#english).

## Build the panel

From the repository root on Ubuntu 24.04 x86-64, with Go 1.27.5:

```sh
cd native
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o native-panel .
```

This builds one binary. It does not create an owner account, configure host services, install the panel, or change a running deployment. `native-runtime-source/` holds worker and installer implementation source for review. Module `go` directives specify minimum Go versions, not the toolchain used to verify this release.

## License

Source available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Commercial use requires separate permission. See [third-party notices](THIRD_PARTY_NOTICES.md).
