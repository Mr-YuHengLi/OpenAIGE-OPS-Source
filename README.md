# OpenAIGE OPS

A lightweight, self-hosted server management panel with AI agent integration.

**v1.0.1 · First public source release**

[简体中文](README.zh-CN.md) · [Release notes](RELEASE-NOTES.md) · [License](LICENSE)

This release ships the portable implementation and the [native Linux panel](native/). The source builds without production secrets. The portable implementation can be evaluated locally; the native panel requires separate host services, owner setup and TLS. An official production installer and signed update channel are not included. Do not use this release to overwrite a running OPS installation.

## Interface previews

Actual Chromium captures of the native UI, with demonstration data only.

| Desktop / 电脑端 | Mobile / 手机端 |
| --- | --- |
| [![Desktop overview](docs/previews/desktop-home.png)](docs/previews/desktop-home.png) | [![Mobile overview](docs/previews/mobile-home.png)](docs/previews/mobile-home.png) |

[View the full preview sheet](docs/previews/OpenAIGE-OPS-v1.0.1-preview.jpg) · [Website and file manager screenshots / 网站与文件管理截图](docs/previews/)

## Build from source

With Go 1.25 or newer:

```sh
go test -mod=readonly ./...
go build -mod=readonly -o ops ./cmd/ops
go build -mod=readonly -o ops-agent ./cmd/ops-agent
./ops --help
```

### Try the portable panel locally

In Bash on an isolated Linux machine with Python 3 and its SQLite module, set a unique owner password at the prompt. Open the loopback address printed by OPS and sign in as `open`.

```bash
state_dir="$(mktemp -d)/state"
read -r -s -p 'OPS owner password: ' ops_password; printf '\n'
printf '%s\n' "$ops_password" | ./ops -state "$state_dir" -initialize -owner open
unset ops_password
./ops -state "$state_dir"
```

For the native build, see [Linux panel build instructions](native/README.md). Use an isolated environment. Do not expose the local evaluation instance to the public internet.

Project source is available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Commercial use outside the scope of that license requires separate permission. See [third-party notices](THIRD_PARTY_NOTICES.md).
