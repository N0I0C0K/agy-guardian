# AGY Guardian

[English](./README.md)

**AGY Guardian** 是一个开源的 Antigravity `PreToolUse` 智能审批插件（类似 Codex Guardian），基于 **Rust** 与通用 Agent 框架 [`rig-core` / `rig-agent`](https://github.com/0xPlaygrounds/rig) 构建。

它保留 Antigravity 原生 **Auto** 模式和终端沙箱的安全边界，日常沙箱内命令保持 **~1–2 ms** 毫秒级透传，只在命令出沙箱或读写工作区外路径时介入，按 **`risk_level × user_authorization`** 双维度策略决定自动放行、弹给用户确认或直接拦截。

---

## 核心特性

- **双模式支持（`auto` / `turbo`）**：
  - `mode = "auto"`（默认）：保留 Antigravity 沙箱，沙箱内 `run_command` 与工作区内文件写入 ~1–2 ms 透传，出沙箱再按规则与 LLM 审查（`auto_approve` / `ask` / `deny`）。
  - `mode = "turbo"`：适配 Antigravity **Turbo** 模式（宿主关闭沙箱时不再透传跳过，而是审查全部 `run_command`；支持嵌套脱壳危险检测、对纯字面 `&&`/`|`/`bash -lc` 组合做 AST 级拆分与参数防注入检查（拦截 `git -c`、`rg --pre`、`find -exec/-delete`、`sed -i` 等）以毫秒级放行本地只读查询，支持类 Codex 的 `allow_prefixes`/`ask_prefixes`/`deny_prefixes` 结构化前缀规则，并用 `force_ask` / `deny` 强拦截危险操作）。
- **静态规则兜底**：硬拒绝 `rm -rf /|~`、`mkfs`、`dd of=/dev/`、`curl | sh`、`git push --force`；`sudo`、`DROP/TRUNCATE TABLE`、`kubectl/helm/terraform apply|delete|destroy` 始终询问。
- **Codex 风格双维度裁决**：
  - `risk_level`：`low` | `medium` | `high` | `critical`
  - `user_authorization`：`high` | `medium` | `low` | `unknown`（基于可信的用户历史输入）
  - `prompt_injection`：`true` | `false`
- **多 Provider 开箱即用**：支持 `opencode-go`、`opencode`、`openai`、`anthropic`、`gemini`、`deepseek`、`openrouter`、`groq`、`xai`、`mistral`、`moonshot`、`minimax`、`zai`、`together`、`azure`。
- **标准插件封装**：内置 `plugin.json`、`hooks.json`、`assets/logo.svg` 与 `/agy-guardian` 引导 Skill，装好插件后可直接在对话里完成配置与诊断。

---

## 裁决矩阵

| `risk_level` | 默认结果 | 说明 |
| --- | --- | --- |
| `low` | `auto_approve` | 只读查询、状态检查等 |
| `medium` | `auto_approve` | 开发分支 `git push`、测试机检查、本地测试等 |
| `high` | 仅当 `user_authorization >= medium` 放行，否则 `ask`（Turbo 下为 `force_ask`） | 生产变更、推 `master`/`main`、非平凡删除等 |
| `critical` / `prompt_injection` | `deny` | 凭据外泄、灾难性破坏、提示词注入 |

所有阈值均可在 `[policy.thresholds]` 自定义；超时、缺 Key 或输出异常一律 **fail-closed 退回 `ask`**。

---

## 安装

### 方式一（推荐）：通过 Antigravity 官方方式安装

```bash
agy plugin install https://github.com/N0I0C0K/agy-guardian
```

无需本机安装 Rust 工具链。首次触发时，`./scripts/run.sh` 会按顺序查找插件内自带的 `bin/agy-guardian`、`$PLUGIN_DATA/bin/` 缓存或 `PATH`，若均不存在则自动从 `N0I0C0K/agy-guardian` 的 GitHub Releases 下载对应平台的预编译二进制，校验 SHA256 后缓存到 `$PLUGIN_DATA/bin/`（也可通过 `AGY_GUARDIAN_REPO` 覆盖仓库）。

### 方式二：从源码本地编译安装（开发 / 离线环境）

```bash
git clone https://github.com/N0I0C0K/agy-guardian.git
cd agy-guardian
./install.sh
# 若在无网络环境使用本地 cargo 缓存编译：
# ./install.sh --offline
```

该脚本会编译 release 二进制并将完整插件目录复制到 `~/.gemini/config/plugins/agy-guardian/`。

---

## 配置与常用命令

可直接在 Antigravity 对话中点击插件预设提示 **「Configure AGY Guardian provider and model」**（或输入 `/agy-guardian`），也可手动复制 [config.example.toml](./config.example.toml) 到 `~/.config/agy-guardian/config.toml`（`chmod 600`）：

```bash
# 检查配置、文件权限并探活测试当前 Provider
./scripts/run.sh doctor --probe

# 本地模拟测试某条命令会被如何裁决（可加 --mode turbo --sandbox 模拟 Turbo 模式）
./scripts/run.sh test --cmd "git push origin feat/demo" --intent "提交并推送开发分支"
```

还可以通过 `policy.policy_file = "~/.config/agy-guardian/policy.md"` 外挂团队/个人专属策略文档，无需重新编译。

审计日志默认保存在 `~/.config/agy-guardian/audit.jsonl`（或 `$PLUGIN_DATA/audit.jsonl`）。

## License

[MIT](./LICENSE) — 审批策略设计借鉴自 [OpenAI Codex](https://github.com/openai/codex) Guardian 模板。
