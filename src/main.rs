mod audit;
mod config;
mod hook;
mod policy;
mod reviewer;
mod shell;

use crate::config::Config;
use crate::hook::{HookInput, HookOutput, ToolCall};
use crate::policy::PolicyDecision;
use serde_json::json;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process;
use std::time::Instant;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        run_hook();
        return;
    }

    match args[0].as_str() {
        "--version" | "-V" => {
            println!("agy-guardian {VERSION}");
        }
        "--help" | "-h" | "help" => {
            print_help();
        }
        "doctor" => {
            let probe = args.iter().skip(1).any(|a| a == "--probe");
            process::exit(run_doctor(probe));
        }
        "test" => {
            process::exit(run_test_cli(&args[1..]));
        }
        other => {
            eprintln!("Unknown subcommand: {other}\n");
            print_help();
            process::exit(2);
        }
    }
}

fn print_help() {
    println!(
        "agy-guardian {VERSION} - Codex-style PreToolUse approval hook\n\n\
         USAGE:\n  \
           agy-guardian                          Hook mode (reads PreToolUse JSON from stdin)\n  \
           agy-guardian doctor [--probe]         Check config, permissions, and optionally probe LLM\n  \
           agy-guardian test --cmd <CMD> [--intent <TEXT>] [--sandbox] [--mode <auto|turbo>]\n  \
           agy-guardian test --write <PATH> [--intent <TEXT>]\n  \
           agy-guardian --version                Show version\n"
    );
}

fn run_hook() {
    let started = Instant::now();

    let mut raw_stdin = String::new();
    if io::stdin().read_to_string(&mut raw_stdin).is_err() || raw_stdin.trim().is_empty() {
        emit(&HookOutput::allow());
        return;
    }

    let Ok(input) = serde_json::from_str::<HookInput>(&raw_stdin) else {
        emit(&HookOutput::allow());
        return;
    };

    let Ok(config) = config::load_config() else {
        emit(&HookOutput::allow());
        return;
    };

    let (stage, decision_str, reason) = evaluate_with_llm(&input, &config);
    let latency_ms = started.elapsed().as_millis();

    if stage == "passthrough" {
        if config.log_passthrough {
            audit::record(&input, &config, stage, &decision_str, &reason, latency_ms);
        }
        emit(&HookOutput::allow());
    } else {
        if stage != "turbo_readonly_fast_approve" || config.log_passthrough {
            audit::record(&input, &config, stage, &decision_str, &reason, latency_ms);
        }
        emit(&HookOutput::with_decision(decision_str, reason));
    }
}

fn evaluate_with_llm(input: &HookInput, config: &Config) -> (&'static str, String, String) {
    let initial = policy::evaluate(input, config);
    let final_decision = match initial {
        PolicyDecision::NeedsLlm => {
            if config.llm.enabled {
                reviewer::review(input, config)
            } else {
                PolicyDecision::Ask {
                    stage: "llm_disabled",
                    reason: "LLM reviewer disabled; falling back to confirmation".to_string(),
                }
            }
        }
        other => other,
    };

    match final_decision {
        PolicyDecision::Passthrough | PolicyDecision::NeedsLlm => {
            ("passthrough", "allow".to_string(), String::new())
        }
        PolicyDecision::Approve { stage, reason } => (
            stage,
            config.effective_approve_decision().to_string(),
            reason,
        ),
        PolicyDecision::Ask { stage, reason } => {
            (stage, config.effective_ask_decision().to_string(), reason)
        }
        PolicyDecision::Deny { stage, reason } => (stage, "deny".to_string(), reason),
    }
}

fn run_doctor(do_probe: bool) -> i32 {
    let cfg_path = config::config_path();
    println!("agy-guardian {VERSION}");
    println!("Config path: {}", cfg_path.display());

    let cfg_exists = cfg_path.exists();
    if cfg_exists {
        println!("Config status: found");
        check_unix_mode(&cfg_path);
    } else {
        println!("Config status: missing (using built-in defaults)");
    }

    let config = match config::load_config() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Config parse error: {err:#}");
            return 1;
        }
    };

    println!("Enabled: {}", config.enabled);
    println!("Mode: {}", config.effective_mode());
    println!("Approve decision: {}", config.effective_approve_decision());
    println!("Ask decision: {}", config.effective_ask_decision());
    println!("Provider: {}", config.llm.provider);
    println!("Model: {}", config.llm.model);
    if let Some(base) = config
        .llm
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        println!("Base URL: {base}");
    } else {
        println!("Base URL: (provider default)");
    }

    if let Some((_, source)) = config.llm.resolve_api_key_with_source() {
        println!("API key: configured ({source})");
    } else {
        let hint = config
            .llm
            .default_api_key_env()
            .unwrap_or("AGY_GUARDIAN_API_KEY");
        println!("API key: MISSING (set {hint} or api_key in config.toml)");
    }

    if let Some(pf) = config
        .policy
        .policy_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let expanded = config::expand_tilde(pf);
        println!(
            "Policy file: {} ({})",
            expanded.display(),
            if expanded.exists() {
                "found"
            } else {
                "missing"
            }
        );
    }

    println!(
        "Thresholds: allow_low={}, allow_medium={}, high_requires_user_auth={}, deny_critical={}, deny_prompt_injection={}",
        config.policy.thresholds.allow_low,
        config.policy.thresholds.allow_medium,
        config.policy.thresholds.high_requires_user_auth,
        config.policy.thresholds.deny_critical,
        config.policy.thresholds.deny_prompt_injection,
    );

    if !do_probe {
        return 0;
    }

    println!("Running live provider probe...");
    let started = Instant::now();
    match reviewer::probe(&config) {
        Ok(reply) => {
            println!("Probe OK ({} ms): {}", started.elapsed().as_millis(), reply);
            0
        }
        Err(err) => {
            eprintln!(
                "Probe FAILED ({} ms): {err:#}",
                started.elapsed().as_millis()
            );
            1
        }
    }
}

#[cfg(unix)]
fn check_unix_mode(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "Warning: {} has permissive mode {:03o}; run `chmod 600 {}` to protect any stored API keys",
                path.display(),
                mode,
                path.display()
            );
        } else {
            println!("Config permissions: {:03o} (ok)", mode);
        }
    }
}

#[cfg(not(unix))]
fn check_unix_mode(_path: &std::path::Path) {}

fn run_test_cli(args: &[String]) -> i32 {
    let mut cmd: Option<String> = None;
    let mut write_path: Option<String> = None;
    let mut intent = String::new();
    let mut bypass_sandbox = true;
    let mut mode_override: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cmd" if i + 1 < args.len() => {
                cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--write" if i + 1 < args.len() => {
                write_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--intent" if i + 1 < args.len() => {
                intent = args[i + 1].clone();
                i += 2;
            }
            "--sandbox" => {
                bypass_sandbox = false;
                i += 1;
            }
            "--mode" if i + 1 < args.len() => {
                mode_override = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                eprintln!("Unknown option for `test`: {other}");
                print_help();
                return 2;
            }
        }
    }

    let tool_call = if let Some(c) = cmd {
        ToolCall {
            id: "cli-test".to_string(),
            name: "run_command".to_string(),
            args: json!({
                "CommandLine": c,
                "BypassSandbox": bypass_sandbox,
            }),
        }
    } else if let Some(p) = write_path {
        ToolCall {
            id: "cli-test".to_string(),
            name: "write_file".to_string(),
            args: json!({ "Path": p }),
        }
    } else {
        eprintln!("`test` requires either --cmd <CMD> or --write <PATH>");
        return 2;
    };

    let mut config = match config::load_config() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Config error: {err:#}");
            return 1;
        }
    };
    if let Some(m) = mode_override {
        config.mode = m;
        config.approve_decision = None;
        config.ask_decision = None;
    }

    let cwd = env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| ".".to_string());

    let input = HookInput {
        conversation_id: "agy-guardian-cli-test".to_string(),
        workspace_paths: vec![cwd.clone()],
        transcript_path: String::new(),
        artifact_directory_path: String::new(),
        model_name: config.llm.model.clone(),
        last_user_input: intent,
        hook_event_name: "PreToolUse".to_string(),
        cwd,
        step_idx: Some(1),
        tool_call,
    };

    let started = Instant::now();
    let (stage, decision, reason) = evaluate_with_llm(&input, &config);
    let latency_ms = started.elapsed().as_millis();

    let out = json!({
        "stage": stage,
        "decision": decision,
        "reason": reason,
        "latencyMs": latency_ms,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    0
}

fn emit(output: &HookOutput) {
    if let Ok(json) = serde_json::to_string(output) {
        println!("{json}");
    } else {
        println!(r#"{{"decision":"allow"}}"#);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_input(cmd: &str, bypass_sandbox: bool) -> HookInput {
        HookInput {
            conversation_id: "conv-test".to_string(),
            workspace_paths: vec!["/tmp/ws".to_string()],
            transcript_path: String::new(),
            artifact_directory_path: String::new(),
            model_name: "gemini".to_string(),
            last_user_input: "test".to_string(),
            hook_event_name: "PreToolUse".to_string(),
            cwd: "/tmp/ws".to_string(),
            step_idx: Some(1),
            tool_call: ToolCall {
                id: "call-1".to_string(),
                name: "run_command".to_string(),
                args: json!({
                    "CommandLine": cmd,
                    "BypassSandbox": bypass_sandbox,
                }),
            },
        }
    }

    #[test]
    fn evaluate_with_llm_respects_auto_and_turbo_mode_decisions() {
        let auto_cfg = Config::default();
        assert_eq!(
            evaluate_with_llm(&make_input("sudo apt update", true), &auto_cfg).1,
            "ask"
        );
        let (stage_auto, dec_auto, _) =
            evaluate_with_llm(&make_input("podman ps -a", true), &auto_cfg);
        assert_eq!(stage_auto, "fast_approve");
        assert_eq!(dec_auto, "auto_approve");

        let turbo_cfg = Config {
            mode: "turbo".to_string(),
            ..Config::default()
        };
        let (stage_ask, dec_ask, _) =
            evaluate_with_llm(&make_input("sudo apt update", false), &turbo_cfg);
        assert_eq!(stage_ask, "always_ask");
        assert_eq!(dec_ask, "force_ask");

        let (stage_ro, dec_ro, _) = evaluate_with_llm(&make_input("git status", false), &turbo_cfg);
        assert_eq!(stage_ro, "turbo_readonly_fast_approve");
        assert_eq!(dec_ro, "allow");
    }
}
