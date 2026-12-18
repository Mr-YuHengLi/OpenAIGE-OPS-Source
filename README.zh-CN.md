# 烛龙面板 · OpenAIGE OPS

[English](README.md) · [更新记录](CHANGELOG.md)

烛龙面板用于管理网站、文件、证书和服务。本仓库包含 **1.1.1 Linux 原生版源码**。公开源码使用中性的 OPS 字标，不包含部署用标志，因此构建结果并非私有部署包的字节级副本。

## 构建面板

在 Ubuntu 24.04 x86-64 上使用 Go 1.27.0，从仓库根目录运行：

    cd native
    CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o native-panel .

Go 1.27.0 是本次验证构建所用的工具链。各模块里的 `go 1.25.0` 声明的是 Go 语言版本基线，并非发布验证所用的工具链版本。

这只会构建面板，不会配置宿主服务，也不等于安装。native-runtime-source 目录提供工作进程和安装器的实现源码，供阅读。这次不提供已签名的安装包、一键安装或保数据的旧版原地升级。已经部署的用户请先保留现有版本，等有受支持的更新路径再升级。

许可见 [LICENSE](LICENSE)；依赖声明见 [第三方声明](THIRD_PARTY_NOTICES.md)。
