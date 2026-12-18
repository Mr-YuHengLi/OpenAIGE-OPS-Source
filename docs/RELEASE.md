# 发布清单 · Release checklist

[更新记录 / Changelog](../CHANGELOG.md) · [首次使用 / Getting started](GETTING_STARTED.md)

## 源码版 / Source release

1. 锁定公开提交与版本。核对双语 README、面板版本、更新记录和标签一致；保留许可和第三方声明。只发布公开树，不混入私服配置、凭据、用户数据、私人素材或现网兼容组件。

   Pin the public commit and version. Check both READMEs, panel version, changelog, tag, license, and third-party notices. Do not include private deployment settings, credentials, user data, private artwork, or live compatibility overlays.
2. 在对应系统和工具链运行普通构建、模块测试及[依赖检查](../CONTRIBUTING.md#local-checks)。记录提交、验证环境、通过项和未验证项。

   Run the build, module tests, and [dependency checks](../CONTRIBUTING.md#local-checks) on the named OS and toolchain. Record the exact commit, environment, results, and gaps.
3. 发布说明写清「仅源码」。没有签名安装包时不附安装资产，更不把 GitHub 自动生成的源码归档叫“一键安装包”。发布后匿名确认发行页可访问、标签指向预期提交。

   Label the release “source only.” If no signed installer exists, attach no installer assets and do not describe GitHub's generated source archives as a one-command installer. After publication, verify the public release page and exact tag anonymously.

## 安装和数据升级 / Installation and data migration

只有实际验证后才写安装或升级命令。新装须在干净的目标系统验证签名、依赖、首次登录和发布测试站。原地升级必须按起始版本独立验证：先建可恢复备份，再升级、验证旧站点及其配置和数据，最后实际演练回滚并确认仍可访问。记录支持矩阵、备份路径和停止/回滚条件；没有证据就保持「不提供」。

Publish a command only after testing it. For a clean install, verify package authenticity, dependencies, first login, and publishing a test site on a clean supported system. For in-place upgrades, validate each supported starting version: take a recoverable backup, upgrade, check old sites/configuration/data, and exercise rollback with another access check. Document the support matrix, backup location, and stop/rollback criteria. Leave unsupported paths explicitly unavailable.
