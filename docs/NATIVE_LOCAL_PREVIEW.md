# Ubuntu 本机试装 / Ubuntu local-install preview

仅限干净的 Ubuntu 24.04 AMD64（x86-64）+ systemd。不会设置公网入口、DNS
或签发公网证书，也不能用于现有面板的升级。
For a clean Ubuntu 24.04 AMD64 systemd host only. No public ingress, DNS, public
certificate issuance, or upgrade of an existing installation.

Download **OpenAIGE-OPS-1.1.6-Ubuntu24.04-AMD64-Local-Preview.tar.gz** from the
[separate preview release](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases/tag/v1.1.6-local.1).
Before extracting, verify the published SHA-256; it is not a software signature.

```sh
printf '%s  %s\n' 48476ff500d74deb660726c126a0b0e76a6c4cce1cc58b388a80062076551b4e OpenAIGE-OPS-1.1.6-Ubuntu24.04-AMD64-Local-Preview.tar.gz | sha256sum -c -
```

Only after verification, extract in a private directory and replace the sample
hostname and TLS paths. 在 Ubuntu 交互终端执行，按提示输入所有者密码，不要把密码写在命令里。

```sh
work="$(mktemp -d)" &&
tar --no-same-owner --no-same-permissions -xzf OpenAIGE-OPS-1.1.6-Ubuntu24.04-AMD64-Local-Preview.tar.gz -C "$work" &&
"$work/install.sh" --panel-host panel.example.com --cert /absolute/path/leaf.pem --key /absolute/path/key.pem --ca /absolute/path/ca.pem
```

Management binds **127.0.0.1:443**. The certificate must match the hostname and
the key should have mode **0600**. Use the trusted hostname locally or through
a correctly configured tunnel; do not disable certificate verification.
面板仅绑定本机回环地址。证书要匹配域名，密钥权限应为 0600；不要关闭证书验证。

Fresh installation, localhost TLS login, owner password rotation, non-root
worker operation, same-package rerun and reboot were checked in an isolated
Ubuntu 24.04 AMD64 systemd guest. A separate same-guard rollback test is not a
generic upgrade path and its test guard is not included in this preview.

The packaged panel and workers are built from
[7e4926a](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/commit/7e4926a03c8827936c4f79889b38958f185f9574)
with Go 1.27.5, Linux AMD64, CGO disabled. The installer renderer, packager
and shell entry are in **native-runtime-source/**. See **build-record.json**
in the archive for component hashes and lengths.
