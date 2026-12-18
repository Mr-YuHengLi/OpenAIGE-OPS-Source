# 参与贡献 · Contributing

[简体中文](#简体中文) · [English](#english) · [Release checklist](docs/RELEASE.md)

## 简体中文

- 功能建议、使用问题或普通故障可走 GitHub 的 [Issues](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/issues/new/choose)。请写清源码版本、环境、预期和实际表现。不要贴密钥、令牌、服务器配置或生产日志。
- 安全问题遵循[私下报告指引](SECURITY.md)。请勿在公开 Issue 或 PR 描述漏洞细节。
- 从 `main` 建独立分支，尽量一项改动一个 PR。写清动机、范围、测试及未验证事项。界面变更可附不含隐私的截图；无关的格式变动另开提交。
- 测试用隔离环境和合成数据，不要对在用服务器运行源码测试。授权和网络环境变化请在测试结果中说明。
- 提交内容需符合项目[许可](LICENSE)，保留相关[第三方声明](THIRD_PARTY_NOTICES.md)。

## English

- Use [Issues](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/issues/new/choose) for feature ideas or ordinary problems. Include the source version, environment, expected result, and actual result. Do not post keys, tokens, server configuration, or production logs.
- For security concerns, follow the [private reporting guide](SECURITY.md). Do not put vulnerability details in a public issue or PR.
- Branch from `main` and keep each PR focused. Describe the motivation, scope, tests run, and checks you could not run. Sanitized screenshots help with UI changes. Keep unrelated formatting in its own commit.
- Use isolated environments and synthetic data for tests. Do not run source tests on a working server. Note authorization and networking assumptions in your result.
- Contributions must respect the [project license](LICENSE) and preserve applicable [third-party notices](THIRD_PARTY_NOTICES.md).

## Local checks

In an isolated Ubuntu 24.04 x86-64 environment with Go 1.27.5 and Python 3, run from the repository root:

```sh
(cd native && go test -mod=readonly ./... && go vet -mod=readonly ./...)
(cd native/local-modules/cloud-firewall && go test -mod=readonly ./...)
(cd native/local-modules/gate && go test -mod=readonly ./...)
(cd native-runtime-source && python3 -m unittest discover -p 'test_*.py')
```

Go 更改用 `gofmt`；准备发行时，在上述三个 Go 模块分别运行 `govulncheck ./...`。这只检查扫描当时已公开的 Go 安全公告，不覆盖 Python 工作进程、静态资源或现网配置。

Format changed Go files with `gofmt`. For release checks, run `govulncheck ./...` separately in the three Go modules above. This reports known Go advisories at scan time; it is not coverage for Python workers, static assets, or live server settings.
