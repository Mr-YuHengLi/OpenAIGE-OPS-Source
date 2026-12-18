# 开始使用 · Getting started

[简体中文](#简体中文) · [English](#english)

## 简体中文

### 安装与升级

| 场景 | 当前可用方式 |
| --- | --- |
| 查看和构建源码 | Ubuntu 24.04 x86-64、Go 1.27.5，见[构建说明](../README.zh-CN.md#构建面板)。 |
| 在空服务器安装 | 可在干净的 Ubuntu 24.04 x86-64 上使用[本机试装预览](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases/tag/v1.1.6-local.1)。预览不开放公网、不提供通用升级；正式版仍仅发布源码。 |
| 已有面板升级 | 目前没有受支持的原地升级命令。不要用源码构建覆盖正在服务的面板、配置或数据。 |

现有安装器源码仅供阅读；它不负责接通公网入口、设置外部 DNS 或完成公共 ACME 证书签发。

后续若提供安装或升级，会在对应[发行页](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases)注明适用系统、起始版本、备份和回滚方法。没有这些说明时先保留现有部署。 同一受管安装布局的[保数据升级验收说明](MANAGED_UPDATE.md)不等于现有部署可以直接升级。

### 首次登录与发布静态站

以下步骤适用于**已配置并运行**的面板：

1. 打开部署者提供的管理 HTTPS 地址并确认浏览器信任其证书。用部署时创建的管理账号登录。如果出现「首次登录，设置新密码」，设置至少 12 个字符的全新密码，保存后重新登录。
2. 准备一个 ZIP，把 `index.html` 放在压缩包根目录，不要用外层文件夹包住。用一个指向已配置站点入口的测试域名；公开站点需要正确的 DNS 和可达的站点入口。
3. 进入「网站」→「新建网站」，填写域名（首行是主域名）与站点标识，选择「静态网站」，上传「首次发布 ZIP」，保留「启用网站」，然后点「创建网站」。
4. 打开站点域名检查页面。到「证书」页查看签发状态；保存站点不代表证书已签发，自动续签也依赖有效的签发配置。

网页终端更新后先刷新已打开的面板标签，再重新打开终端。1.1.2 之前已加载的页面不支持连接票据。Linux 反向代理的 `/etc/oa-ops/upstreams.json` 必须是普通文件，不能是符号链接。

## English

### Installation and upgrades

| Goal | What is available now |
| --- | --- |
| Inspect or build the source | Ubuntu 24.04 x86-64 and Go 1.27.5; see [build instructions](../README.md#build-the-panel). |
| Install on a clean server | The [local install preview](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases/tag/v1.1.6-local.1) is available for a clean Ubuntu 24.04 x86-64 host. It is loopback-only with no general upgrade path; the stable release remains source-only. |
| Upgrade an existing panel | No supported in-place upgrade command is available. Do not overwrite a running panel, configuration, or data with a source build. |

The installer implementation is available for review. It does not configure public ingress or external DNS, or perform public ACME issuance.

A future supported path should name the OS, supported starting versions, backup instructions, and rollback steps in its [release notes](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases). Keep existing deployments unchanged until then. See the [managed-update qualification](MANAGED_UPDATE.md) for the exact isolated test scope, not an upgrade command for existing systems.

### First login and a static site

These steps assume the panel is **already configured and running**:

1. Open the management HTTPS URL supplied by your operator and make sure the browser trusts its certificate. Sign in with the owner credentials set during deployment. If prompted to change a first-login password (「首次登录，设置新密码」), set a different password of at least 12 characters, save, and sign in again.
2. Make a ZIP with `index.html` at the archive root, not inside a wrapper directory. Choose a test hostname routed to the configured site gateway. Public domains need correct DNS and a reachable entry point.
3. Open Sites (「网站」) → New site (「新建网站」). Enter the hostname (first line is the primary domain) and a site ID. Choose Static site (「静态网站」), select the ZIP in the initial publish field, keep the site enabled, and click Create site (「创建网站」).
4. Open the hostname to check the page. Check issuance on the Certificates page (「证书」); saving a site does not mean its certificate was issued. Renewal also depends on a working issuance configuration.

After an update, refresh open panel tabs before reopening the web terminal. Tabs loaded before 1.1.2 cannot use the connection tickets. On Linux, `/etc/oa-ops/upstreams.json` must be a regular file, not a symbolic link.
