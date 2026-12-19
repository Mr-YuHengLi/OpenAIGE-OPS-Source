# 烛龙面板：公网安装发布验收（未发布）

目前这不是下载页，也没有经过授权的公开发布签名。下面是通过发布门槛后才使用的安装方式，不要把占位符当成可执行的发布链接。

## 复制一条安装命令

适用于可联网的全新 Ubuntu 24.04 amd64 主机。请从已经信任的发布渠道核对安装验证器的 SHA-256、确切标签与提交、OpenAIGE 发布公钥和公钥指纹。不要用服务器登录密钥，也不要把同一下载页面上的裸哈希当作独立信任来源。需要系统的 Python 3、OpenSSH 客户端及 sudo。无需登录 GitHub。

~~~sh
d="$(mktemp -d)" && curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' 'https://github.com/Mr-YuHengLi/OpenAIGE-OPS-Source/releases/download/<已核对的不可变标签>/openaige-public-managed-install.py' -o "$d/install.py" && printf '%s  %s\n' '<独立核验的验证器SHA256>' "$d/install.py" | sha256sum --check --status && python3 "$d/install.py" --tag '<已核对的标签>' --source-commit '<确切源码提交>' --trusted-key '<已信任的OpenAIGE发布公钥文件>' --fingerprint '<独立核验的SHA256公钥指纹>'
~~~

这不是把网络响应直接交给 shell。验证器先验证单独签名的发布清单；清单绑定确切的仓库、标签、提交、源码树、编译器、安装脚本、运行包、源码和对应第三方材料。校验匹配后才请求 sudo。提权的一侧重新校验安装脚本和运行包，随后从 root 专用目录执行，不从用户可写路径直接执行下载文件。`--verify-only` 仅校验文件，`--status` 只返回准确状态，不启动服务。`--local-directory` 可核验已经下载到本地的同一组已签名资产。无交互自动化可以传 `--domain`（或 `--panel-host`）与 `--ipv4`；它们不替代发布验签。

安装会询问你控制的域名和这台服务器的公网 IPv4，并显示要添加的 A 记录，默认 `ops.<你的域名>`。第一版仅支持直连 IPv4；不添加 AAAA，不开 CDN 代理。外网 TCP 80 只用于域名验证，正式管理 HTTPS 使用 TCP 443。安装不会替你改 DNS、防火墙或停止现有网站。缺少 Ubuntu DNS 查询工具时，只从经过 Ubuntu 签名校验的官方软件源安装必要的查询客户端，不安装 DNS 或 Nginx/HAProxy 系统守护进程。

DNS 还没生效时，公网管理入口保持关闭；可原样再运行同一条安装命令。首次改密只能通过经过核验的 SSH 本地 443 转发，浏览器打开配置的域名，并验证证书与域名匹配。不要接受证书警告。首次改密通过后，程序才自动开放公网管理入口。启用中的站点新增域名并正确解析后，自动申请并续期 HTTPS；保留已存在的可用证书，失败不覆盖。重启会重新核验本地负责人状态和 HTTPS，不会只因旧配置存在就直接开放公网管理。公开签发和外网浏览器信任仍须独立验收。

本候选只支持全新安装，不是现有面板的迁移或更新命令。不要在已装面板、公用反代或占用 80/443 的生产主机上重跑新装。重启不覆盖数据，不等于升级和回滚已经获准；公共托管布局的程序更新以及旧生产布局迁移分别验收。

If an edge refresh is interrupted, the controller parks only a verified
private generation (or no generation), stops owned ingress and revokes old
proof. A later, separate timer or install resume rechecks DNS, the local
owner and trusted TLS before public management. Unknown or inconsistent
recovery state remains blocked for operator review.

## Publisher handoff

- Verify a clean aggregate commit and deterministic Linux amd64 Go binary, with the same full source commit in `go version -m`, the runtime manifest, the source snapshot and the release envelope. Archive source and corresponding third-party materials as exact separately linked assets; do not infer license coverage from a runtime filename.
- The unsigned `qualification-only` manifest is for review, not distribution. Changing its channel alone grants nothing. Sign the exact reviewed canonical manifest only with the authorized OpenAIGE release signer; never reuse server login keys. The OpenSSH signature namespace is `openaige-ops-managed-release-v1` and release identity is `OpenAIGE-OPS-Release`. Publish the expected release key fingerprint through an existing independently trusted OpenAIGE channel.
- Optional GitHub artifact attestation must use an approved workflow and authorized permissions for the exact repository and commit. No scope escalation, mutable tag, unverified GitHub URL, unsigned manifest, or GitHub-generated source archive substitutes for that chain. After approval, check the assets and verification while signed out.
- Issue a certificate and verify ordinary browser trust on an **authorized non-production** hostname and public Ubuntu host, with real direct DNS and independent external 80/443. The current native production layout is a separate migration gate. An isolated Pebble pass, Let’s Encrypt staging certificate, or browser certificate bypass is not default-trust public validation.
