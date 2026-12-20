# 烛龙面板 · OpenAIGE OPS

[English](README.md) · [更新记录](CHANGELOG.md) · [发行页](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases) · [体验反馈](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/issues/1)

一个服务器控制面板，用来发布网站、管理文件和服务，并自动续签 TLS 证书。配置 MCP 后，可接入运维智能体。

公开新装候选不随包提供可校验的 MCP 客户端。只有部署提供已校验的客户端目录时，才可一键安装；现有接入和授权不变。

**1.1.7 候选 · Linux 原生源码，正式版仍为 1.1.6。** 源码构建已在 Ubuntu 24.04 x86-64 上验证。本版不提供签名安装包、一键安装命令或受支持的原地升级。公开源码使用中性 OPS 字标，不含私有部署素材。

- **想在干净的 Ubuntu 上试装？** 见[本机新装预览](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases/tag/v1.1.6-local.1)。它独立于正式源码版，不会开放公网入口。
- **手头已有可用的面板？** 看[首次登录与发布第一个网站](docs/GETTING_STARTED.md#简体中文)。
- **已经在用旧版？** 更换文件前先看[安装与升级](docs/GETTING_STARTED.md#安装与升级)。
- **想参与？** 看[贡献与测试指南](CONTRIBUTING.md#简体中文)。

## 构建面板

在 Ubuntu 24.04 x86-64 上使用 Go 1.27.5，从仓库根目录运行：

```sh
cd native
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o native-panel .
```

这只生成面板二进制，不会创建管理账号、配置宿主服务、安装面板或改动现有部署。`native-runtime-source/` 提供工作进程和安装器实现源码供阅读。各模块的 `go` 声明是对应模块的最低 Go 版本，不是本次发布所用的验证版本。

## 许可

源码按 [PolyForm Noncommercial License 1.0.0](LICENSE) 提供，商业使用需另行取得许可。另见[第三方声明](THIRD_PARTY_NOTICES.md)。
