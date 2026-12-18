# 保留数据的程序升级 / Data-preserving program updates

升级替换的是面板和工作进程程序，不是业务数据。网站文件、SQLite 数据库、
站点绑定、账号、TLS 和其他配置应保留在原位置。回滚只切回经校验的上一版
程序，不把业务数据恢复到旧时间点；升级期间新建的站点和数据也应保留。

The installer stages and validates a release before switching the managed program
pointer. Website files, SQLite databases, site bindings, owner credentials, TLS
and configuration stay in their existing locations. Rollback selects the previous
verified program; it is not a database or site snapshot restore.

## 已验证范围 / What was qualified

| 情形 / Scenario | 状态 / Status |
| --- | --- |
| Ubuntu 24.04 AMD64、systemd、用同一个受管安装器新建的测试安装 / Test installation created by this same managed installer | 实测 1.1.5 → 1.1.6 → 1.1.5。仅限确切配对安装包和已验的原网关。 / Tested exact 1.1.5 → 1.1.6 → 1.1.5 packages and the pinned original gateway. |
| 已发布的本机新装预览、仅源码构建、未知安装布局或现有私有部署 / Existing local preview, source-only build, unknown layout, or private deployment | 不可用这个入口覆盖升级。 / Not eligible for this update path. |
| 其他版本、跨数据库结构迁移或公网证书自动配置 / Other versions, schema migrations, or public TLS provisioning | 尚未纳入验证。 / Not qualified. |

测试验证了新旧站点、数据库行、相同账号登录、版本报告和网关连续性。组件启动仍可能
使管理会话需要重新登录。没有用这项测试证明零停机、断电恢复、任意版本兼容或整机灾备。

The test checked old and new sites and database rows, owner login, reported
program versions and an unchanged gateway instance. It does not establish
zero downtime, power-loss recovery, arbitrary-version compatibility or disaster
recovery. In-memory admin sessions may need to sign in again after a restart.

## 使用边界 / Operational boundaries

- 尚未提供给现有用户的通用升级包。只对明确受支持的安装布局使用由发布方确认的精确包和 SHA-256；本机准入记录不是发布签名。
- Keep an independent verified backup. Program rollback is not a backup and
  must not delete or rewind business data.
- 安装器的状态操作可能恢复未完成的事务。不要把它当成对一台未知服务器的只读探测。
- The installer itself is not replaced by a program update. Unknown layouts
  and unsupported paths must be refused rather than adopted or overwritten.

## 源码 / Source

[精确受管升级实现 / exact managed-pair implementation](../native-runtime-source/install-native-managed-pair.py)
is the reviewed source for this qualification. It does not replace the existing
installer file and it does not include either of the qualification binaries.

- A / v1.1.5 source: [e317185](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/commit/e317185df0baabc0873e07a6cc30dbdd4c5127ed)
- B / v1.1.6 source: [7e4926a](https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/commit/7e4926a03c8827936c4f79889b38958f185f9574)

Direct fresh installation with B is rejected in this qualified updater. The separate
1.1.6 local preview is unaffected; it is not made upgradeable by this source publication.
