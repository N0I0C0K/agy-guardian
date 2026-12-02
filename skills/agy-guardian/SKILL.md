---
name: agy-guardian
description: Configure, test, and tune the AGY Guardian PreToolUse approval plugin. Use when the user asks to set up AGY Guardian, switch its LLM provider or model, verify connectivity (`doctor`), simulate how a command is judged (`test`), tune thresholds or `policy.md`, or inspect `audit.jsonl`.
---

# AGY Guardian Setup & Operations

AGY Guardian evaluates unsandboxed `run_command` and external `write_file`/`edit_file` calls using a Codex-style `risk_level × user_authorization` policy, while passing sandboxed and in-workspace calls through in ~1–2 ms.

The helper runner lives at [run.sh](../../scripts/run.sh) (resolved relative to this `SKILL.md`).

## 1. Check Current Status

Run the diagnostic command first (if `~/.config/agy-guardian/config.toml` already exists, inspect without printing any `api_key` values):

```sh
../../scripts/run.sh doctor
```

If a provider is already configured, verify live connectivity with:

```sh
../../scripts/run.sh doctor --probe
```

## 2. Configure Provider & Model

If the user wants to set up or change their reviewer backend, help them pick a provider and write `~/.config/agy-guardian/config.toml` (`chmod 600` whenever `api_key` is stored inside the file).

Supported `llm.provider` values:
- **OpenCode**: `opencode-go` (e.g. `deepseek-v4.1-flash`), `opencode` (`OPENCODE_API_KEY`)
- **Native major providers**:
  - `openai` (e.g. `gpt-5-mini`, `OPENAI_API_KEY`)
  - `anthropic` (e.g. `claude-haiku-4-5`, `ANTHROPIC_API_KEY`)
  - `gemini` (e.g. `gemini-2.5-flash`, `GEMINI_API_KEY`)
- **Other supported cloud providers**: `deepseek`, `openrouter`, `groq`, `xai`, `mistral`, `moonshot`, `minimax`, `zai`, `together`, `azure`

Prefer advising the user to export their API key via environment variable (`AGY_GUARDIAN_API_KEY` or the provider's standard env var like `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY`), or if storing `api_key` in `~/.config/agy-guardian/config.toml`, enforce `chmod 600 ~/.config/agy-guardian/config.toml` and never echo the secret back in chat.

Reference template: [config.example.toml](../../config.example.toml).

After updating `config.toml`, verify with:

```sh
../../scripts/run.sh doctor --probe
```

## 3. Modes (`auto` vs `turbo`) & Policy Tuning

Set top-level `mode` in `~/.config/agy-guardian/config.toml` to match the user's Antigravity permission preset:
- `mode = "auto"` (default): pairs with Antigravity **Auto** mode (terminal sandbox stays on; `!BypassSandbox` passes through in ~1–2 ms; defaults to `approve_decision = "auto_approve"`, `ask_decision = "ask"`).
- `mode = "turbo"`: pairs with Antigravity **Turbo** mode (evaluates **every** `run_command` instead of passing `!BypassSandbox` through, splits plain `&&`/`|`/`bash -lc` chains with flag-injection guards to fast-approve strict local read-only commands when `policy.turbo_readonly_fast_approve = true`, and defaults to `approve_decision = "allow"`, `ask_decision = "force_ask"` so risky actions still prompt).
  - Note: If an older config has `approve_decision = "auto_approve"` set explicitly, remove or comment out `approve_decision` when switching to `mode = "turbo"`.
- **Structured prefix rules** (`[policy]`): `allow_prefixes`, `ask_prefixes`, and `deny_prefixes` accept token arrays (e.g. `[["cargo", "test"], ["gh", "pr", "view"]]`) evaluated per subcommand using most-restrictive aggregation.

Test any command or file write directly before relying on it in live sessions:

```sh
../../scripts/run.sh test --cmd "git push origin feat/my-change" --intent "Push my feature branch"
../../scripts/run.sh test --cmd "ssh user@dev-host 'git status'" --intent "Check dev branch"
../../scripts/run.sh test --mode turbo --sandbox --cmd "git status"
```

To customize rules without recompiling:
- **Thresholds** (`[policy.thresholds]` in `~/.config/agy-guardian/config.toml`):
  - `allow_low = true`
  - `allow_medium = true` (set `false` for stricter review)
  - `high_requires_user_auth = "medium"` (`"medium"`, `"high"`, or `"never"`)
- **Extra policy prose**: point `policy.policy_file = "~/.config/agy-guardian/policy.md"` to a Markdown file describing trusted internal hosts, repositories, or read-only DBs.

## 4. Inspect Recent Decisions

Read the tail of `~/.config/agy-guardian/audit.jsonl` (or `$PLUGIN_DATA/audit.jsonl`) to review recent `stage`, `decision`, `reason`, and `latencyMs` entries and adjust `hard_deny_patterns`, `always_ask_patterns`, `fast_approve_patterns`, or `policy.md` accordingly.
