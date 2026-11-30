use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct HookInput {
    #[serde(default)]
    pub conversation_id: String,
    #[serde(default)]
    pub workspace_paths: Vec<String>,
    #[serde(default)]
    pub transcript_path: String,
    #[serde(default)]
    pub artifact_directory_path: String,
    #[serde(default)]
    pub model_name: String,
    #[serde(default)]
    pub last_user_input: String,
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub step_idx: Option<u64>,
    pub tool_call: ToolCall,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct ToolCall {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub args: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HookOutput {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_overrides: Option<Vec<String>>,
}

impl HookOutput {
    pub fn allow() -> Self {
        Self {
            decision: "allow".to_string(),
            reason: None,
            permission_overrides: None,
        }
    }

    pub fn with_decision(decision: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            decision: decision.into(),
            reason: Some(reason.into()),
            permission_overrides: None,
        }
    }
}

impl HookInput {
    /// Returns true when `BypassSandbox` is explicitly `true` (bool or `"true"` string).
    pub fn is_bypass_sandbox(&self) -> bool {
        match self
            .tool_call
            .args
            .get("BypassSandbox")
            .or_else(|| self.tool_call.args.get("bypassSandbox"))
        {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("true"),
            _ => false,
        }
    }

    pub fn command_line(&self) -> Option<&str> {
        self.tool_call
            .args
            .get("CommandLine")
            .or_else(|| self.tool_call.args.get("commandLine"))
            .and_then(Value::as_str)
    }

    pub fn target_path(&self) -> Option<&str> {
        self.tool_call
            .args
            .get("Path")
            .or_else(|| self.tool_call.args.get("path"))
            .and_then(Value::as_str)
    }

    pub fn tool_summary(&self) -> Option<&str> {
        self.tool_call
            .args
            .get("toolSummary")
            .or_else(|| self.tool_call.args.get("ToolSummary"))
            .and_then(Value::as_str)
    }

    /// Collects trusted user messages from `transcript_path` (up to the last 4 `USER_INPUT` turns)
    /// together with `last_user_input`, giving the reviewer solid `user_authorization` evidence.
    pub fn recent_user_context(&self, max_chars: usize) -> String {
        let mut turns: Vec<String> = Vec::new();
        let trimmed_last = self.last_user_input.trim();

        if !self.transcript_path.trim().is_empty() {
            if let Some(history) =
                read_recent_user_inputs(Path::new(self.transcript_path.trim()), 4)
            {
                for entry in history {
                    if entry != trimmed_last {
                        turns.push(entry);
                    }
                }
            }
        }

        if !trimmed_last.is_empty() {
            turns.push(truncate_chars(trimmed_last, 600));
        }

        if turns.is_empty() {
            return String::new();
        }

        let formatted: Vec<String> = turns
            .into_iter()
            .enumerate()
            .map(|(idx, text)| format!("[User turn {}]\n{}", idx + 1, text))
            .collect();
        truncate_chars(&formatted.join("\n\n"), max_chars)
    }
}

fn read_recent_user_inputs(path: &Path, limit: usize) -> Option<Vec<String>> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let tail_bytes: u64 = 64 * 1024;
    if len > tail_bytes {
        file.seek(SeekFrom::End(-(tail_bytes as i64))).ok()?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);

    let mut inputs = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if val.get("type").and_then(Value::as_str) == Some("USER_INPUT") {
            if let Some(content) = val.get("content").and_then(Value::as_str) {
                let cleaned = extract_user_request(content);
                if !cleaned.is_empty() {
                    inputs.push(truncate_chars(&cleaned, 400));
                }
            }
        }
    }

    if inputs.is_empty() {
        return None;
    }
    let start = inputs.len().saturating_sub(limit);
    Some(inputs.split_off(start))
}

fn extract_user_request(content: &str) -> String {
    if let Some(start) = content.find("<USER_REQUEST>") {
        let rest = &content[start + "<USER_REQUEST>".len()..];
        if let Some(end) = rest.find("</USER_REQUEST>") {
            return rest[..end].trim().to_string();
        }
    }
    content.trim().to_string()
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}
