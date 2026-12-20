# 更新记录 / Changelog

## 1.1.7 · 候选 / Unreleased

- 面板会话返回 1.1.7。统一处理监听端口的文本转义。
- 新装明确区分域名解析、端口占用、证书验证、首次改密与公网实测。不会接管已有服务或手工证书。
- Session version 1.1.7 and consistent port display escaping. Fresh installs distinguish pending DNS, occupied ports, certificate proof, initial password change and unverified external reachability.
- Not an in-place upgrade for previous layouts. Public CA and distribution qualification pending.

## 1.1.6 · 兼容性维护 / Compatibility maintenance

- 部署、站点保存和数据库导入使用小回执上限，不修改上传体积、文件列表或下载数据的上限。
- 修正本地救援登录的冷却起点，网页 SSH 仅接受包含受支持字段的单条尺寸消息。
- 将长下载时限覆盖到大于 8 MiB 的已授权文件，保持原 15 分钟上限和票据规则。
- 补齐防火墙界面的文本、属性转义。各接口原有十六进制大小写约束保持不变。
- 源码换行统一为 LF，单独提交。

- Deployment, site saves, and database imports use a small receipt limit without changing upload sizes, file list, or download payload limits.
- Rescue login cooldown starts after password verification. Browser SSH resize frames accept one JSON value with supported fields only.
- The existing 15-minute write deadline now also covers authorized downloads over 8 MiB; ticket rules are unchanged.
- Firewall UI escapes additional text and attributes. Existing hexadecimal casing rules are unchanged.
- Source line endings are normalized to LF in a separate commit.

仅发布源码，不含安装包或通用原地升级。
Source only. No installer or general in-place upgrade is provided.

## 1.1.5 · 安全维护 / Security maintenance

- 文件上传写入、建目录、删除、移动和复制使用单独的小回执上限。文件列表、下载和其他大回包保留原有额度。
- 集群状态摘要验证签名长度与小写十六进制编码，兼容内置签名器；自定义发布器也须使用小写。现有智能体文件接口继续接受原有的签名大小写。
- 保留列表和布尔值等合法成功回包，顶层 `error` 仍算失败。后台回包写入失败只记录限频事件，不记录内容。

- File writes, directory creation, deletion, moves, and copies now use a small receipt limit. File lists, downloads, and other larger responses keep their existing limits.
- Fleet report verification checks signature length and lowercase hex, as emitted by the built-in signer; custom publishers must use lowercase too. Existing agent file signature encodings remain compatible.
- Valid array and boolean successes are unchanged, and top-level `error` still denotes failure. Worker response write failures are rate-limited and logged without response content.

仅发布源码，不含安装包或通用原地升级。
Source only. No installer or general in-place upgrade is provided.

## 1.1.4 · 安全维护 / Security maintenance

- 文件接口复用统一 Ed25519 验签逻辑，原有权限、签名格式和文件读取上限不变。
- 后台进程的标准输出按回包类型设上限。正常的在线下载与流式下载保持原有行为；超限时返回明确的操作失败，不把半截结果当成功。

- The file endpoint uses the shared Ed25519 verifier without changing authentication, wire format, or file read limits.
- Worker responses now use bounded output envelopes. Normal inline and streamed downloads retain their existing behavior; oversized responses fail without returning partial data as success.

仅发布源码，不含安装包或面向既有部署的通用原地升级。
Source only. No installer or general in-place upgrade is provided.

## 1.1.3 · 安全维护 / Security maintenance

- 网页 SSH 每个登录会话最多保留两张尚未使用的连接票据，并对票据发放和拒绝日志分别限频；原有的每个登录会话最多打开一个终端的规则不变。
- 强化改密和 Ed25519 输入校验，收紧后台进程输出与日志处理。
- Linux 反代配置必须是普通文件；备份归档在检查和复制时使用同一个已打开的源文件。

- Browser SSH keeps at most two unused connection tickets per panel session and limits ticket issuance and rejection logging. The existing limit of one open terminal per panel session is unchanged.
- Hardened password-change and Ed25519 input validation, worker output handling, and logging.
- Linux upstream configuration must be a regular file. Backup archiving validates and copies from the same open source file.

本次仅发布源码，不提供安装包或面向既有部署的通用原地升级。
Source only. No installer or general in-place upgrade is provided.

## 1.1.2 · 安全维护 / Security maintenance

- 更新 Go 与 SSH 等依赖；加固配对 Socket、公钥验签、改密请求、备份文件读取和日志处理。
- 网页 SSH 使用一次性连接票据，增加不含终端内容的会话审计。旧页面须刷新再打开终端。
- 为健康告警查询保留并发槽；反代配置缓存失效时停止转发。HSTS 仅支持经验证的直连管理域名，默认关闭。
- Updated Go and SSH dependencies; hardened pairing sockets, signature input checks, password changes, backup file reads, and logging.
- Browser SSH uses one-time connection tickets and session audit metadata without terminal contents. Refresh existing tabs before reopening the terminal.
- Reserved worker capacity for health alerts; invalid upstream configuration stops forwarding. HSTS is an opt-in for the verified direct management hostname only.

本次仅发布源码，不提供安装包或面向既有部署的通用原地升级。
Source only. No installer or general in-place upgrade is provided.

## 1.1.1 · 源码更新 / Source update

- 加强上传与改密的会话保护、站点配置确认及证书凭据文件权限，改进后台操作结果和云防火墙状态的处理。
- Hardened session checks for uploads and password changes, site edit validation, and certificate credential file permissions. Improved handling of worker responses and cloud firewall status.

本次仅发布源码，不提供安装包或旧版原地升级。

Source only. No installer or in-place upgrade is provided.

## 1.1.0

烛龙面板 1.1.0 Linux 原生版的公开源码，包含面板、站点与运行环境管理相关工作进程，以及配套的宿主端实现。源码版使用中性 OPS 字标。此版本不提供签名的一键安装包，也不提供受支持的原地升级。

Native Linux source release for OpenAIGE OPS 1.1.0. It includes the panel, site and runtime workers and supporting host components. The published source uses a neutral OPS wordmark. It provides neither a signed one-command installer nor a supported in-place upgrade.
