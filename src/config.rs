use anyhow::{Context, Result};
use serde::Deserialize;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    /// Decision returned when agy-guardian approves an action (`"auto_approve"` for Auto mode,
    /// or `"allow"` when paired with Turbo).
    pub approve_decision: String,
    /// Whether to also record fast-path passthrough calls in `audit.jsonl`.
    pub log_passthrough: bool,
    /// Optional explicit path for JSONL audit logs.
    pub audit_log_path: Option<String>,
    pub llm: LlmConfig,
    pub policy: PolicyConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            approve_decision: "auto_approve".to_string(),
            log_passthrough: false,
            audit_log_path: None,
            llm: LlmConfig::default(),
            policy: PolicyConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LlmConfig {
    pub enabled: bool,
    /// Provider name: `"opencode-go"`, `"opencode"`, `"openai"`, `"anthropic"`, `"gemini"`,
    /// `"deepseek"`, `"openrouter"`, `"groq"`, `"xai"`, `"mistral"`, `"moonshot"`, `"minimax"`,
    /// `"zai"`, `"together"`, or `"azure"`.
    #[serde(alias = "dialect")]
    pub provider: String,
    /// Optional API base URL override.
    pub base_url: Option<String>,
    pub model: String,
    pub api_key: Option<String>,
    pub api_key_env: String,
    pub timeout_secs: u64,
    pub temperature: f64,
    /// Optional output token cap (`None` or `0` omits `max_tokens` so each provider/model uses its default ceiling).
    pub max_tokens: Option<u64>,
    /// `"low"`, `"medium"`, `"high"`, `"max"`, or `"none"` to omit reasoning hint.
    pub reasoning_effort: String,
    /// Number of retries on transient HTTP transport errors within the request timeout budget.
    pub retry_on_http_error: u8,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: "opencode-go".to_string(),
            base_url: None,
            model: "deepseek-v4.1-flash".to_string(),
            api_key: None,
            api_key_env: "AGY_GUARDIAN_API_KEY".to_string(),
            timeout_secs: 20,
            temperature: 0.0,
            max_tokens: None,
            reasoning_effort: "low".to_string(),
            retry_on_http_error: 1,
        }
    }
}

impl LlmConfig {
    pub fn normalized_provider(&self) -> String {
        self.provider.trim().to_ascii_lowercase()
    }

    pub fn default_api_key_env(&self) -> Option<&'static str> {
        match self.normalized_provider().as_str() {
            "opencode-go" | "opencode" => Some("OPENCODE_API_KEY"),
            "openai" => Some("OPENAI_API_KEY"),
            "anthropic" => Some("ANTHROPIC_API_KEY"),
            "gemini" => Some("GEMINI_API_KEY"),
            "deepseek" => Some("DEEPSEEK_API_KEY"),
            "openrouter" => Some("OPENROUTER_API_KEY"),
            "groq" => Some("GROQ_API_KEY"),
            "xai" => Some("XAI_API_KEY"),
            "mistral" => Some("MISTRAL_API_KEY"),
            "moonshot" | "moonshot-china" => Some("MOONSHOT_API_KEY"),
            "minimax" | "minimax-china" => Some("MINIMAX_API_KEY"),
            "zai" | "zai-coding" => Some("ZAI_API_KEY"),
            "together" => Some("TOGETHER_API_KEY"),
            "azure" => Some("AZURE_API_KEY"),
            "perplexity" => Some("PERPLEXITY_API_KEY"),
            "cohere" => Some("COHERE_API_KEY"),
            "huggingface" => Some("HF_TOKEN"),
            _ => None,
        }
    }

    pub fn resolve_api_key(&self) -> Option<String> {
        self.resolve_api_key_with_source().map(|(key, _)| key)
    }

    pub fn resolve_api_key_with_source(&self) -> Option<(String, String)> {
        let custom_env = self.api_key_env.trim();
        if !custom_env.is_empty() {
            if let Ok(val) = env::var(custom_env) {
                if !val.trim().is_empty() {
                    return Some((val.trim().to_string(), format!("env:{custom_env}")));
                }
            }
        }
        if let Some(std_env) = self.default_api_key_env() {
            if let Ok(val) = env::var(std_env) {
                if !val.trim().is_empty() {
                    return Some((val.trim().to_string(), format!("env:{std_env}")));
                }
            }
        }
        self.api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| (s.to_string(), "config.toml".to_string()))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ThresholdsConfig {
    pub allow_low: bool,
    pub allow_medium: bool,
    /// Minimum `user_authorization` level required to auto-approve a `high`-risk action:
    /// `"medium"` (Codex default), `"high"`, or `"never"`.
    pub high_requires_user_auth: String,
    pub deny_critical: bool,
    pub deny_prompt_injection: bool,
}

impl Default for ThresholdsConfig {
    fn default() -> Self {
        Self {
            allow_low: true,
            allow_medium: true,
            high_requires_user_auth: "medium".to_string(),
            deny_critical: true,
            deny_prompt_injection: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub allowed_external_write_paths: Vec<String>,
    pub sensitive_write_paths: Vec<String>,
    pub hard_deny_patterns: Vec<String>,
    pub always_ask_patterns: Vec<String>,
    pub fast_approve_patterns: Vec<String>,
    pub thresholds: ThresholdsConfig,
    /// Optional path to an external Markdown policy file (e.g. `~/.config/agy-guardian/policy.md`).
    pub policy_file: Option<String>,
    /// Optional inline extra policy notes appended to the reviewer's `# Extra Policy` section.
    pub custom_instructions: String,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            allowed_external_write_paths: vec![
                "~/.codex/worktrees".to_string(),
                "~/.gemini/antigravity/worktrees".to_string(),
            ],
            sensitive_write_paths: vec![
                "~/.ssh".to_string(),
                "~/.gnupg".to_string(),
                "~/.aws".to_string(),
                "~/.gemini/config/config.json".to_string(),
                "~/.config/agy-guardian/config.toml".to_string(),
                "/etc".to_string(),
                "/usr".to_string(),
                "/boot".to_string(),
                "/bin".to_string(),
                "/sbin".to_string(),
            ],
            hard_deny_patterns: vec![
                r"(?i)\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive\s+--force)\s+(/|/\*|~|\$HOME|\$\{HOME\}|\.\./)(\s|$)".to_string(),
                r"(?i)\b(mkfs(\.[a-z0-9]+)?|wipefs|fdisk|parted)\b".to_string(),
                r"(?i)\bdd\b[^\n]*\bof=/dev/".to_string(),
                r"(?i)\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh)\b".to_string(),
                r"(?i)\bgit\s+push\b[^\n]*(\s--force(\s|$)|\s-f(\s|$))".to_string(),
            ],
            always_ask_patterns: vec![
                r"(?i)(^|[;&|\s])sudo\b".to_string(),
                r"(?i)\bDROP\s+(TABLE|DATABASE|SCHEMA)\b".to_string(),
                r"(?i)\bTRUNCATE\s+TABLE\b".to_string(),
                r"(?i)\b(kubectl\s+(apply|delete)|helm\s+(upgrade|install|uninstall)|terraform\s+(apply|destroy))\b".to_string(),
            ],
            fast_approve_patterns: vec![
                r"^(glab|gh)\s+api\b".to_string(),
                r"^(podman|docker)\s+(ps|images|logs|inspect)\b".to_string(),
            ],
            thresholds: ThresholdsConfig::default(),
            policy_file: None,
            custom_instructions: String::new(),
        }
    }
}

impl PolicyConfig {
    /// Loads optional `policy_file` (when configured and readable) and combines it with `custom_instructions`.
    pub fn load_extra_policy(&self) -> String {
        let mut sections = Vec::new();
        if let Some(raw_path) = self
            .policy_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let expanded = expand_tilde(raw_path);
            if let Ok(content) = fs::read_to_string(&expanded) {
                let trimmed = content.trim();
                if !trimmed.is_empty() {
                    sections.push(trimmed.to_string());
                }
            }
        }
        let inline = self.custom_instructions.trim();
        if !inline.is_empty() {
            sections.push(inline.to_string());
        }
        sections.join("\n\n")
    }
}

pub fn config_path() -> PathBuf {
    if let Ok(explicit) = env::var("AGY_GUARDIAN_CONFIG") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return expand_tilde(trimmed);
        }
    }
    expand_tilde("~/.config/agy-guardian/config.toml")
}

pub fn load_config() -> Result<Config> {
    let path = config_path();
    if !path.exists() {
        return Ok(Config::default());
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read config at {}", path.display()))?;
    let cfg: Config = toml::from_str(&raw)
        .with_context(|| format!("failed to parse config at {}", path.display()))?;
    Ok(cfg)
}

pub fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME").map(PathBuf::from)
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        return home_dir().unwrap_or_else(|| PathBuf::from(raw));
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

pub fn default_audit_path(cfg: &Config) -> PathBuf {
    if let Some(p) = cfg
        .audit_log_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return expand_tilde(p);
    }
    if let Ok(plugin_data) = env::var("PLUGIN_DATA") {
        let trimmed = plugin_data.trim();
        if !trimmed.is_empty() {
            return Path::new(trimmed).join("audit.jsonl");
        }
    }
    expand_tilde("~/.config/agy-guardian/audit.jsonl")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialect_alias_remains_backward_compatible() {
        let raw = r#"
[llm]
dialect = "opencode-go"
base_url = "https://opencode.ai/inference/go"
model = "deepseek-v4.1-flash"
"#;
        let cfg: Config = toml::from_str(raw).expect("parse legacy dialect config");
        assert_eq!(cfg.llm.provider, "opencode-go");
        assert_eq!(
            cfg.llm.base_url.as_deref(),
            Some("https://opencode.ai/inference/go")
        );
        assert_eq!(cfg.llm.default_api_key_env(), Some("OPENCODE_API_KEY"));
    }

    #[test]
    fn default_api_key_env_matches_provider() {
        let openai = LlmConfig {
            provider: "openai".to_string(),
            ..LlmConfig::default()
        };
        assert_eq!(openai.default_api_key_env(), Some("OPENAI_API_KEY"));

        let opencode_go = LlmConfig::default();
        assert_eq!(opencode_go.default_api_key_env(), Some("OPENCODE_API_KEY"));
    }

    #[test]
    fn max_tokens_is_optional() {
        let omitted: Config = toml::from_str("[llm]\nmodel = \"deepseek-v4.1-flash\"\n")
            .expect("parse without max_tokens");
        assert_eq!(omitted.llm.max_tokens, None);
        assert_eq!(omitted.llm.timeout_secs, 20);

        let explicit: Config =
            toml::from_str("[llm]\nmax_tokens = 4096\n").expect("parse with explicit max_tokens");
        assert_eq!(explicit.llm.max_tokens, Some(4096));
    }
}
