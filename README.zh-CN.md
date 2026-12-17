# OpenAIGE OPS

轻量、自托管的服务器运维面板，支持接入 AI 智能体。

**v1.0.1 · 首次正式公开源码**

[English](README.md) · [版本说明](RELEASE-NOTES.md) · [许可证](LICENSE)

仓库包含便携实现和 [Linux 原生面板](native/)。便携实现可在隔离环境体验；原生版可独立编译，但运行需要另配主机服务、所有者账号和 TLS。此版本不提供生产安装器、签名更新包、线上配置、凭据或业务数据。请勿用此源码包直接覆盖现有线上安装。

## 界面预览

Linux 原生界面的真实浏览器截图，仅使用演示数据。

| Desktop / 电脑端 | Mobile / 手机端 |
| --- | --- |
| [![Desktop overview](docs/previews/desktop-home.png)](docs/previews/desktop-home.png) | [![Mobile overview](docs/previews/mobile-home.png)](docs/previews/mobile-home.png) |

[查看完整宣传长图](docs/previews/OpenAIGE-OPS-v1.0.1-preview.jpg) · [Website and file manager screenshots / 网站与文件管理截图](docs/previews/)

## 从源码构建

使用 Go 1.25 或更新版本：

```sh
go test -mod=readonly ./...
go build -mod=readonly -o ops ./cmd/ops
go build -mod=readonly -o ops-agent ./cmd/ops-agent
./ops --help
```

### 本地体验便携版

在带有 Python 3 和 SQLite 模块的独立 Linux 环境中，用 Bash 执行以下命令。输入一条单独使用的所有者密码，然后打开 OPS 打印的本地地址，用 `open` 登录。

```bash
state_dir="$(mktemp -d)/state"
read -r -s -p 'OPS owner password: ' ops_password; printf '\n'
printf '%s\n' "$ops_password" | ./ops -state "$state_dir" -initialize -owner open
unset ops_password
./ops -state "$state_dir"
```

原生版单独构建，请见 [Linux 原生面板说明](native/README.md)。本地体验实例不要暴露到公网。

项目源码采用 [PolyForm Noncommercial 1.0.0](LICENSE)。超出该许可范围的商业使用需要另行授权。第三方组件仍按各自的许可授权，见[第三方声明](THIRD_PARTY_NOTICES.md)。
