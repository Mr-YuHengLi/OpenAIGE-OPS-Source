# 烛龙面板 · OpenAIGE OPS

[English](README.md) · [更新记录](CHANGELOG.md)

烛龙面板用于管理网站、文件、证书和服务。本仓库包含 **1.1.5 Linux 原生版源码**。公开源码使用中性的 OPS 字标，不包含部署用标志，因此构建结果并非私有部署包的字节级副本。

## 构建面板

在 Ubuntu 24.04 x86-64 上使用 Go 1.27.5，从仓库根目录运行：

    cd native
    CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o native-panel .

Go 1.27.5 是本次验证构建所用的工具链。各模块里的 `go` 声明的是各模块的 Go 版本基线，并非发布验证所用的工具链版本。

这只会构建面板，不会配置宿主服务，也不等于安装。native-runtime-source 目录提供工作进程和安装器的实现源码，供阅读。这次不提供已签名的安装包、一键安装或保数据的旧版原地升级。已经部署的用户请先保留现有版本，等有受支持的更新路径再升级。

## 更新网页终端后

先刷新已打开的面板标签页，再重新打开终端。1.1.2 之前加载的页面不支持新的连接票据。

## 检查改动

新写的 Go 代码用 `gofmt` 整理；无关的格式变动单独提交，不混进功能修复。检查发布版 Go 依赖时，用发布所用的工具链，在 `native`、`native/local-modules/cloud-firewall` 和 `native/local-modules/gate` 三个模块分别运行 `govulncheck ./...`。结果反映扫描当天已公开的 Go 安全公告，不覆盖 Python 工作进程、静态资源或现网配置。

Linux 上的反代配置 `/etc/oa-ops/upstreams.json` 必须是普通文件，不支持符号链接。

许可见 [LICENSE](LICENSE)；依赖声明见 [第三方声明](THIRD_PARTY_NOTICES.md)。
