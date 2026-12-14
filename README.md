# Rekey

> **Stack note:** Focused on local credential isolation (no secret-read API) rather than multi-provider LLM routing. For an OpenAI-compatible Rust LLM gateway, start with [litellm-rs](https://github.com/majiayu000/litellm-rs).

Rekey 把 API Key 留在你的电脑上。Agent（Claude Code、Codex 等）需要调用模型或服务时，请 Rekey 代为调用；Rekey 按你签署的规则放行，把结果交回 Agent。通过 Rekey 的接口，Agent 不会直接拿到 Key；返回结果只遮蔽 Key 的原值和支持的可逆编码形式，不覆盖任意编码、哈希或隐蔽信道（AWS、EKS、GitHub App 的临时凭据入口是显式开启的例外，会交出短期凭据）。

执行前持久审计，返回时检查凭据反射：上游响应里出现 Key 的原值或支持的可逆编码形式会被遮蔽。检查只覆盖这些明确支持的表示，不能阻止所有数据外泄或授权范围内的误用；同一系统用户下的恶意程序也不在防护范围内。

> 最新公开版本是 **0.5.0-alpha.3**（预发布），以 [GitHub Releases](https://github.com/majiayu000/rekey/releases) 为准。0.5 打不开 0.4 及更早的保险库，也不提供迁移：从 0.4 升级要在新目录新建保险库、重新添加 Key，旧目录保留不动（见[安装说明](docs/installation.md)）。版本格式、保护等级等细节见[安全模型与术语](docs/security/README.md)。

## 快速开始（macOS）

1. **安装**：从 [GitHub Releases](https://github.com/majiayu000/rekey/releases) 下载签名、公证的 `.pkg` 双击安装，需要 macOS 14 及以上的 Apple Silicon。Homebrew tap 尚未上线；Linux（Ubuntu 24.04 x86_64）用发布页的归档，见[安装说明](docs/installation.md)。
2. **打开 Rekey，创建保险库**：运行 `rekey setup`，在 App 里设置密码并离线保存恢复密钥。
3. **添加 Key**：

   ```bash
   rekey add glm
   ```

   命令会打开 App：粘贴 Key、填写允许的模型，再用 Secure Enclave 签署规则。默认规则是读请求直接放行，写请求要你批准，危险写入拒绝；LLM 只允许签署的模型，并带每日预算。
4. **接入 Agent**：

   ```bash
   rekey connect claude-code
   ```

   先展示要改的配置，确认后写入（已有文件会备份）。Codex 用 `rekey connect codex`。
5. **正常使用 Agent**：直接运行 `claude` 或 `codex`。读请求直接返回结果；**要写入时**（例如创建 issue）需要你在 Rekey App 中批准一次或在一段时间内放行，拒绝则不会执行。App 运行且允许通知时会发系统通知提醒；App 没在运行时不会提醒。

## 0.5 相对 0.4 的变化

- **App 添加入口**：在 macOS 默认目录且已安装 App 时，`rekey add glm` 会打开 App；`--app` 可明确要求该路径。App 复用保险库已有的签名密钥，软件密钥不会变成 Secure Enclave 密钥。
- **基础模式（仅限测试，不安全）**：无 App、自定义目录或显式 `--stdin-secrets` 时，`rekey add` 在命令行完成：输入保险库密码、粘贴 Key，自动生成并签署规则；`rekey unlock --remember 7d`（最长 30 天）让后台服务重启后自动解锁，`rekey lock --forget-remembered` 取消。
- **fake-IP 代理下的 DoH 回退**：Clash、Surge 等 TUN 模式下，系统 DNS 会把域名解析成 198.18.0.0/15 的假地址。只有当系统 DNS 的结果全部是这类地址时，daemon 才改用固定 IP 的公共 DoH（先 223.5.5.5，再 1.1.1.1）重新解析，这会把要访问的域名发给这些解析器。为 daemon 设置 `REKEY_DOH_URL`（仅限 https、不带账号或查询参数）后只用该解析器，失败也不再回退到公共解析器。DoH 返回的地址同样必须是公网地址。没有单独的关闭开关；不想用就设置自己信任的解析器或关闭代理的 fake-IP 模式。
- **中文错误提示**：在终端里直接运行时，出错会显示中文原因和下一步；Agent 和脚本通过管道调用、或设置 `REKEY_OUTPUT=json` 时仍是 JSON。未校验服务签名时，失败 JSON 含 `warnings`，成功命令另在 stderr 输出一个 JSON 警告对象；成功结果的 stdout 不变。`init`、`serve`、`restore` 由 `rekeyd` 执行，它们的失败输出由 `rekeyd` 直接给出，不走这套格式。

> **基础模式仅限测试，不安全。** 软件签名私钥和记住解锁密钥均为同用户可读文件：同用户程序可签出放宽的规则，或结合解封文件离线解密保险库。新 CLI 记住解锁票据不能用于在线审批；旧票据须重新记住或撤销才失去原权限。保护真实密钥请使用由 Secure Enclave 密钥签名的保险库；已安装的信任根不能替换，测试与真实使用应分开。

## 四个调用入口

- CLI：`rekey list`、`rekey describe OPERATION`、`rekey call OPERATION --parameter value`、`rekey http CONNECTION GET /path`；`--dry-run` 返回判定，不访问上游。
- MCP：`rekey-mcp` 提供发现、描述、调用、HTTP、访问请求和等待工具。Claude Code 插件位于 [plugins/rekey](plugins/rekey)。
- 本机 HTTP：默认 `http://127.0.0.1:7787/c/CONNECTION/`，SDK Key 填 `rekey`；普通 HTTP 与 Git smart HTTP 显式带 `Authorization: Bearer rekey`。daemon 注入真实认证头，Agent 只得到调用结果（结果中 Key 的原值和支持的可逆编码形式会被遮蔽）。端口与地址保存在私有 `service.json`。
- SSH agent：私钥留在 Rekey，标准 OpenSSH 通过 `ssh-agent.sock` 请求签名；规则按已验证的服务器公钥授权。未知或未绑定目标需要审批。

写审批可以一次放行，也可以对精确连接、规则和调用方开放时间窗，最长 8 小时；锁定或策略变更立即失效。被明确拒绝的规则不能通过审批放行。缺连接或权限时，Agent 用 `request_access` 描述需要的操作，用户在 App 处理；错误响应包含 `next`，引导 Agent 等待或重新调用。

## 开发卫生

App 可导入 `.env`，预览只显示变量名、目标连接和位置。确认后可将支持的 LLM Base URL 改为本机服务，保留 0600 备份。

```bash
rekey scan --staged
rekey scan --stdin
rekey connect claude-code --with-hooks
```

扫描以 vault 中的真实值做完整匹配，只输出连接、路径和位置。pre-commit 命中会阻止提交；Rekey 未运行、锁定、没有生效的签名规则或扫描额度（每个系统用户每分钟 600 MiB）用完时默认提示并放行，`--strict` 阻止。每文件最多 10 MiB，每批最多 100 MiB。不带参数时只扫描 Git 跟踪和未被 ignore 的文件；显式给出的目录会递归扫描全部普通文件（包括 `.git`、`node_modules`），只跳过符号链接。扫描范围和 Claude Code 工具输出扫描示例见[用户指南](docs/user-guide.md)。

## OAuth 与临时凭据

Google、GitHub、Slack、Notion 使用用户自己的 OAuth client。授权和 refresh 在 daemon 内完成，源令牌不会交给 Agent。各供应商的 PKCE、回调、refresh 与 Notion 持久 access token 例外见 [SPEC](docs/superpowers/specs/2026-10-05-rekey-agent-call-model.md)。

AWS `credential_process`、EKS kubectl exec plugin 和 GitHub App 可以单独开启**临时凭据**：Agent 进程会收到短期有效的凭据。目标 role / cluster / installation、仓库、权限和 TTL 均在签名规则中固定，调用方不能覆盖。规则要求审批时，命令会等待本机批准（最长 120 秒）后签发一次。

```bash
rekey aws-credentials CONNECTION
rekey kubectl-credentials CONNECTION
rekey github-token CONNECTION
```

其他入口只返回调用结果；临时凭据入口在界面和审计中单独标注，详见[安全模型与术语](docs/security/README.md#调用结果与临时凭据)。

## 安装、恢复与边界

macOS 使用签名、公证的 pkg，Linux 使用归档；实际支持的发布平台见 [安装说明](docs/installation.md)。[macOS 构建说明](apps/macos/README.md)列出 Developer ID、双 provisioning profile、登录项和打包要求。

Rekey 与 Agent 运行在同一系统用户下。加密、签名规则、出站限制、响应遮蔽和审计约束的是 Rekey 自己的接口；它们不阻止同一用户下的恶意程序读取其他进程内存、冒充调用方或绕过 Rekey 直接联网。root 和恶意管理员不在保护范围内。保护等级、各版本数据格式、企业实验功能和验收边界见[安全模型与术语](docs/security/README.md)。

## 开发与验证

```bash
cargo check --workspace --all-targets
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
```

[0.4 SPEC](docs/superpowers/specs/2026-10-05-rekey-agent-call-model.md)、[实施记录](docs/superpowers/plans/2026-10-05-agent-call-implementation.md)、[功能事实矩阵](docs/product-foundation/feature-truth-matrix.md)和[威胁模型](docs/product-foundation/threat-model-v2.md)共同记录实现与验收状态。合成上游、真实供应商、真人系统认证和公开下载证据分开记录。
