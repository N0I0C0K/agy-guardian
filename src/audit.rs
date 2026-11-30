use crate::config::{default_audit_path, Config};
use crate::hook::{truncate_chars, HookInput};
use chrono::Utc;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditRecord<'a> {
    ts: String,
    conversation_id: &'a str,
    tool: &'a str,
    target: String,
    stage: &'a str,
    decision: &'a str,
    reason: &'a str,
    latency_ms: u128,
}

pub fn record(
    input: &HookInput,
    config: &Config,
    stage: &str,
    decision: &str,
    reason: &str,
    latency_ms: u128,
) {
    let path = default_audit_path(config);
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) else {
        return;
    };

    let raw_target = input
        .command_line()
        .or_else(|| input.target_path())
        .unwrap_or("-");

    let entry = AuditRecord {
        ts: Utc::now().to_rfc3339(),
        conversation_id: &input.conversation_id,
        tool: &input.tool_call.name,
        target: truncate_chars(raw_target, 240),
        stage,
        decision,
        reason,
        latency_ms,
    };

    if let Ok(line) = serde_json::to_string(&entry) {
        let _ = writeln!(file, "{line}");
    }
}
