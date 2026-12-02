# AGY Guardian

[中文文档](./README.zh-CN.md)

**AGY Guardian** is an open-source, Codex-style `PreToolUse` approval guardian packaged as an **Antigravity Plugin** and built in **Rust** on top of [`rig-core` / `rig-agent`](https://github.com/0xPlaygrounds/rig).

It keeps Antigravity's native **Auto** mode and terminal sandbox intact, adds **~1–2 ms** overhead to normal sandboxed commands, and automatically evaluates only the calls that leave the sandbox or workspace using a two-dimensional **`risk_level × user_authorization`** security policy inspired by OpenAI Codex Guardian.

---

## Why AGY Guardian?

- **Two integration modes (`auto` & `turbo`)**:
  - `mode = "auto"` (default): keeps Antigravity's terminal sandbox intact; sandboxed `run_command` and in-workspace file writes pass through in ~1–2 ms (`auto_approve` / `ask` / `deny`).
  - `mode = "turbo"`: pairs with Antigravity's **Turbo** mode (where the terminal sandbox is off) — evaluates **all** `run_command` calls, unwraps shell wrappers (`bash -lc`, `env`, `sudo`) for catastrophic command checks, splits plain `&&`/`|` chains with flag-injection guards (blocking `git -c`, `rg --pre`, `find -exec/-delete`, `sed -i`) for a fast read-only path, supports Codex-style `allow_prefixes`/`ask_prefixes`/`deny_prefixes`, and uses `allow` / `force_ask` / `deny` so risky actions still prompt.
- **Deterministic safety guardrails**: Catastrophic shell patterns (`rm -rf /|~`, `mkfs`, `dd of=/dev/`, `curl | sh`, `git push --force`) are blocked immediately; `sudo`, `DROP/TRUNCATE TABLE`, and infra apply/destroy always prompt.
- **Codex-style LLM judgment**: Ambiguous unsandboxed or external operations (e.g. SSH to dev hosts, `git push` on feature branches, read-only `SELECT` queries, container runs) are scored along two axes:
  - `risk_level`: `low` | `medium` | `high` | `critical`
  - `user_authorization`: `high` | `medium` | `low` | `unknown` (from trusted user transcript turns)
  - `prompt_injection`: `true` | `false`
- **Multi-provider out of the box**: OpenCode Go/Zen, OpenAI, Anthropic, Google Gemini, DeepSeek, OpenRouter, Groq, xAI, Mistral, Moonshot, MiniMax, Z.ai, Together, and Azure.
- **Plugin-native UX**: Ships with `plugin.json`, `hooks.json`, `assets/logo.svg`, and a built-in `/agy-guardian` skill so users configure and verify everything inside Antigravity chat.

---

## Decision Matrix

| `risk_level` | Default Outcome | Notes |
| --- | --- | --- |
| `low` | `auto_approve` | Read-only queries/inspections, status checks |
| `medium` | `auto_approve` | Feature-branch `git push`, dev host checks, local tests |
| `high` | `auto_approve` / `allow` if `user_authorization >= medium`, else `ask` / `force_ask` | Production mutations, `master`/`main` pushes, non-trivial deletes |
| `critical` / `prompt_injection` | `deny` | Secret exfiltration, catastrophic wipes, injection attacks |

All thresholds are configurable in `[policy.thresholds]`. On any network timeout, missing API key, or malformed model output, AGY Guardian **fails closed to `ask`**.

---

## Installation

### Option 1 (Recommended): Official Antigravity Plugin install

```bash
agy plugin install https://github.com/N0I0C0K/agy-guardian
```

No local Rust toolchain is needed. On first run, `./scripts/run.sh` automatically checks:
1. a bundled `bin/agy-guardian`,
2. a cached binary in `$PLUGIN_DATA/bin/`,
3. `agy-guardian` on `PATH`, or
4. downloads the matching prebuilt release archive from `N0I0C0K/agy-guardian` on GitHub Releases, verifies its SHA256 checksum, and caches it into `$PLUGIN_DATA/bin/` (overridable via `AGY_GUARDIAN_REPO`).

### Option 2: Build from source (for local development / offline builds)

```bash
git clone https://github.com/N0I0C0K/agy-guardian.git
cd agy-guardian
./install.sh
# or for offline environments with cached crates:
# ./install.sh --offline
```

This compiles the release binary and copies the plugin bundle into `~/.gemini/config/plugins/agy-guardian/`.

---

## Setup & Configuration

Once installed, open Antigravity and use the starter prompt **"Configure AGY Guardian provider and model"** (or type `/agy-guardian`), or create `~/.config/agy-guardian/config.toml` manually from [config.example.toml](./config.example.toml):

```bash
mkdir -p ~/.config/agy-guardian
cp config.example.toml ~/.config/agy-guardian/config.toml
chmod 600 ~/.config/agy-guardian/config.toml
```

### Supported Providers

| `llm.provider` | Auth / Env Var | Example `llm.model` |
| --- | --- | --- |
| `opencode-go` | `OPENCODE_API_KEY` | `deepseek-v4.1-flash` |
| `opencode` | `OPENCODE_API_KEY` | `glm-5.3` |
| `openai` | `OPENAI_API_KEY` | `gpt-5-mini` |
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-haiku-4-5` |
| `gemini` | `GEMINI_API_KEY` | `gemini-2.5-flash` |
| `deepseek` | `DEEPSEEK_API_KEY` | `deepseek-chat` |
| `openrouter` | `OPENROUTER_API_KEY` | `openai/gpt-4o-mini` |
| `groq` / `xai` / `mistral` | `GROQ_API_KEY` / `XAI_API_KEY` / `MISTRAL_API_KEY` | Provider model ID |
| `moonshot` / `minimax` / `zai` / `together` / `azure` | Provider standard env var | Provider model ID |

---

## Helper Commands

```bash
# Inspect config, permissions, and run a live provider probe
./scripts/run.sh doctor --probe

# Simulate how a command would be evaluated (add `--mode turbo --sandbox` to simulate Turbo mode)
./scripts/run.sh test --cmd "git push origin feat/demo" --intent "Push my feature branch"
```

## Privacy & Audit Log

- Only tool calls that leave the sandbox or workspace trigger an LLM review (unless matched by static rules).
- Non-passthrough decisions are logged as JSONL to `~/.config/agy-guardian/audit.jsonl` (or `$PLUGIN_DATA/audit.jsonl`).

## License

[MIT](./LICENSE) — policy design inspired by [OpenAI Codex](https://github.com/openai/codex) Guardian templates.
