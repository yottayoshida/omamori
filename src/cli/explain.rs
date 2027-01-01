//! `omamori explain [--json] [--config PATH] -- <command...>` subcommand.
//!
//! Simulate evaluation of a command through both defense layers without executing it.
//! Shows what would happen and why — answering "why was this blocked?"
//!
//! SECURITY (DI-8): blocked in AI environments to prevent oracle attacks.

use std::ffi::OsString;

use crate::AppError;
use crate::config::{self, ConfigLoadResult, load_config};
use crate::context;
use crate::engine::guard::guard_ai_config_modification;
use crate::engine::hook::{HookCheckResult, check_command_for_hook_dry_run};
use crate::rules::{CommandInvocation, match_rule};
use crate::util::{USAGE_HINT, parse_config_flag};

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

pub(crate) fn run_explain_command(args: &[OsString]) -> Result<i32, AppError> {
    // DI-8: explain is blocked in AI environments (oracle attack prevention)
    guard_ai_config_modification("explain")?;

    let mut json = false;
    let mut config_args: Vec<OsString> = Vec::new();
    let mut command_parts: Vec<String> = Vec::new();
    let mut saw_separator = false;
    let mut index = 2usize;

    while index < args.len() {
        let arg = args[index].to_str().unwrap_or("");
        if saw_separator {
            command_parts.push(arg.to_string());
            index += 1;
            continue;
        }
        match arg {
            "--" => {
                saw_separator = true;
                index += 1;
            }
            "--json" => {
                json = true;
                index += 1;
            }
            "--config" => {
                config_args.push(args[index].clone());
                if let Some(val) = args.get(index + 1) {
                    config_args.push(val.clone());
                }
                index += 2;
            }
            _ => {
                return Err(AppError::Usage(format!(
                    "unknown explain flag: {arg}\n\nUsage: omamori explain [--json] [--config PATH] -- <command...>\n\n{}",
                    USAGE_HINT
                )));
            }
        }
    }

    if command_parts.is_empty() {
        return Err(AppError::Usage(format!(
            "explain requires a command after `--`\n\nUsage: omamori explain [--json] [--config PATH] -- <command...>\n\n{USAGE_HINT}"
        )));
    }

    let config_path = parse_config_flag(&config_args)?;
    // Preserve shell quoting for Layer 2 (hook evaluation operates on shell strings)
    let command_str = shell_words::join(&command_parts);

    // Captured once per invocation (#175): `evaluate_context`'s verdict for
    // any relative target path is relative to *this* — surfaced below so a
    // user re-running `explain` from a different directory isn't surprised
    // by a different answer without knowing why.
    // `#460`: `None` when the working directory is unresolvable. Threaded
    // through as an `Option` so the report and the JSON can say so rather
    // than printing a synthetic `/` that was never the real base.
    let base = context::process_base();

    // --- Layer 1 evaluation (shim / PATH-level) ---
    let layer1 = evaluate_layer1(&command_parts, config_path.as_deref(), base.as_deref());

    // --- Layer 2 evaluation (hook / token-level) ---
    let layer2 = evaluate_layer2(&command_str);

    // --- Verdict ---
    let blocked = layer1.blocked || layer2.blocked;
    let exit_code = if blocked { 2 } else { 0 };

    if json {
        print_json(&command_str, &layer1, &layer2, blocked, base.as_deref());
    } else {
        print_report(&command_str, &layer1, &layer2, blocked, base.as_deref());
    }

    Ok(exit_code)
}

// ---------------------------------------------------------------------------
// Layer evaluation results
// ---------------------------------------------------------------------------

struct Layer1Result {
    blocked: bool,
    matched_rule: Option<String>,
    action: String,
    context_override: Option<String>,
    detail: String,
}

struct Layer2Result {
    blocked: bool,
    phase: String,
    detail: String,
}

// ---------------------------------------------------------------------------
// Layer 1: shim evaluation (rule matching + context)
// ---------------------------------------------------------------------------

fn evaluate_layer1(
    command_parts: &[String],
    config_path: Option<&std::path::Path>,
    base: Option<&std::path::Path>,
) -> Layer1Result {
    let load_result = match load_config(config_path) {
        Ok(r) => r,
        Err(e) => {
            if config_path.is_some() {
                // Explicit --config: surface the error — don't silently use defaults
                return Layer1Result {
                    blocked: false,
                    matched_rule: None,
                    action: "error".to_string(),
                    context_override: None,
                    detail: format!("config load failed: {e} (using defaults)"),
                };
            }
            ConfigLoadResult {
                config: config::Config::default(),
                warnings: vec![],
                degraded: true,
            }
        }
    };

    if command_parts.is_empty() {
        return Layer1Result {
            blocked: false,
            matched_rule: None,
            action: "allow".to_string(),
            context_override: None,
            detail: "no command provided".to_string(),
        };
    }

    let program = &command_parts[0];
    let args: Vec<String> = command_parts[1..].to_vec();
    let invocation = CommandInvocation::new(program.clone(), args);

    let matched = match_rule(&load_result.config.rules, &invocation);

    let Some(rule) = matched else {
        return Layer1Result {
            blocked: false,
            matched_rule: None,
            action: "allow".to_string(),
            context_override: None,
            detail: "no rule matched — command would be passed through".to_string(),
        };
    };

    // Context evaluation
    let context_override = if let Some(ctx_config) = &load_result.config.context {
        let ctx = context::evaluate_context(&invocation, rule, ctx_config, base);
        ctx.action_override
            .map(|action| format!("{} ({})", action.as_str(), ctx.reason))
    } else {
        None
    };

    let effective_action = if let Some(ref ctx_str) = context_override {
        // Extract action name from "action (reason)" format
        ctx_str.split(' ').next().unwrap_or("block")
    } else {
        rule.action.as_str()
    };

    // The executor refuses a stash-then-exec git command whose global
    // options could move it somewhere the stash would not follow
    // (`ActionExecutor::execute`); say so here rather than report a stash.
    let unfollowable = if effective_action == "stash-then-exec" {
        invocation.git_global_options().unsupported
    } else {
        None
    };
    let effective_action = if unfollowable.is_some() {
        "block"
    } else {
        effective_action
    };

    let blocked = effective_action == "block";
    let detail = match &unfollowable {
        Some(option) => format!(
            "{}; omamori blocks it",
            crate::rules::unfollowable_option_reason(option)
        ),
        None => rule
            .message
            .clone()
            .unwrap_or_else(|| format!("matched rule: {}", rule.name)),
    };

    Layer1Result {
        blocked,
        matched_rule: Some(rule.name.clone()),
        action: effective_action.to_string(),
        context_override,
        detail,
    }
}

// ---------------------------------------------------------------------------
// Layer 2: hook evaluation (Phase 1B detectors + Phase 2 rules + unwrap stack)
// ---------------------------------------------------------------------------

fn evaluate_layer2(command_str: &str) -> Layer2Result {
    match check_command_for_hook_dry_run(command_str) {
        HookCheckResult::Allow => Layer2Result {
            blocked: false,
            phase: "allow".to_string(),
            detail: "no Phase 1B or rule match".to_string(),
        },
        HookCheckResult::AllowByBreakGlass {
            rule_name,
            expires_at,
        } => Layer2Result {
            blocked: false,
            phase: format!("break-glass: {rule_name}"),
            detail: format!("bypassed (expires {expires_at})"),
        },
        HookCheckResult::AllowMaterialize { staging_path, .. } => Layer2Result {
            blocked: false,
            phase: "structural (materialized)".to_string(),
            detail: match staging_path {
                Some(p) => format!("materialized — staging file: {p}"),
                None => "materialized — staging file write failed".to_string(),
            },
        },
        HookCheckResult::BlockMeta { reason, .. } => Layer2Result {
            blocked: true,
            phase: "meta-pattern".to_string(),
            detail: reason.to_string(),
        },
        HookCheckResult::BlockRule {
            rule_name,
            message,
            unwrap_chain,
            ..
        } => {
            let detail = if let Some(chain) = unwrap_chain {
                format!("{message} ({chain})")
            } else {
                message
            };
            Layer2Result {
                blocked: true,
                phase: format!("rule: {rule_name}"),
                detail,
            }
        }
        HookCheckResult::BlockStructural { message, .. } => Layer2Result {
            // `wrapper_kind` is forensic-side only (audit `detection_layer`),
            // not surfaced via `omamori explain`. v0.9.7 #181 C-1.
            blocked: true,
            phase: "structural".to_string(),
            detail: message,
        },
    }
}

// ---------------------------------------------------------------------------
// Display
// ---------------------------------------------------------------------------

fn print_report(
    command_str: &str,
    layer1: &Layer1Result,
    layer2: &Layer2Result,
    blocked: bool,
    base: Option<&std::path::Path>,
) {
    let verdict = if blocked { "BLOCK" } else { "ALLOW" };
    println!("omamori explain: {command_str}\n");
    println!("  Verdict: {verdict}\n");
    // #175: relative target paths in the command are evaluated against
    // this directory (Layer 1 context evaluation) — surfaced so re-running
    // from elsewhere doesn't produce a silently different answer.
    // `#460`: `None` is printed as such rather than as the `/` that used to
    // stand in for it. The verdict above may itself be the escalation that
    // absence caused, and a report naming `/` would send the reader looking
    // for a rule about the root directory.
    match base {
        Some(base) => println!("  evaluated relative to: {}\n", base.display()),
        None => {
            println!("  evaluated relative to: (the working directory could not be resolved)\n")
        }
    }

    // Layer 1
    println!("  Layer 1 (PATH shim):");
    if let Some(ref rule) = layer1.matched_rule {
        println!("    rule: {rule}");
        println!("    action: {}", layer1.action);
        if let Some(ref ctx) = layer1.context_override {
            println!("    context override: {ctx}");
        }
        println!("    detail: {}", layer1.detail);
    } else {
        println!("    {}", layer1.detail);
    }

    // Layer 2
    println!();
    println!("  Layer 2 (hooks):");
    if layer2.blocked {
        println!("    phase: {}", layer2.phase);
        println!("    detail: {}", layer2.detail);
    } else {
        println!("    {}", layer2.detail);
    }
    println!("    note: Layer 2 applies rule action directly (no context override)");

    // Guidance
    println!();
    if blocked {
        println!("  Guidance: run this command directly in your terminal (not via AI)");
    } else {
        println!("  Guidance: this command would be allowed through omamori");
    }
}

fn print_json(
    command_str: &str,
    layer1: &Layer1Result,
    layer2: &Layer2Result,
    blocked: bool,
    base: Option<&std::path::Path>,
) {
    let output = explain_json(command_str, layer1, layer2, blocked, base);
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}

/// The body of `--json`, split from the printing so its shape can be asserted.
/// `#460` made `evaluated_relative_to` nullable and the only test covering this
/// output checked that printing did not panic — which a field of any shape
/// satisfies (Codex review, P2).
fn explain_json(
    command_str: &str,
    layer1: &Layer1Result,
    layer2: &Layer2Result,
    blocked: bool,
    base: Option<&std::path::Path>,
) -> serde_json::Value {
    serde_json::json!({
        "command": command_str,
        "verdict": if blocked { "block" } else { "allow" },
        // `#460`: `null`, not `"/"`. A consumer that reads this field to
        // reproduce the evaluation needs to be able to tell "resolved to the
        // root" from "there was no base".
        "evaluated_relative_to": base.map(|b| b.display().to_string()),
        "layer1": {
            "blocked": layer1.blocked,
            "matched_rule": layer1.matched_rule,
            "action": layer1.action,
            "context_override": layer1.context_override,
            "detail": layer1.detail,
        },
        "layer2": {
            "blocked": layer2.blocked,
            "phase": layer2.phase,
            "detail": layer2.detail,
        },
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[serial_test::serial(home_env)] // reads the config of whatever HOME is set
    fn layer1_no_rule_match_is_allow() {
        let parts = vec!["ls".to_string(), "/tmp".to_string()];
        let result = evaluate_layer1(&parts, None, Some(std::path::Path::new("/test-base")));
        assert!(!result.blocked);
        assert!(result.matched_rule.is_none());
        assert_eq!(result.action, "allow");
    }

    #[test]
    #[serial_test::serial(home_env)] // reads the config of whatever HOME is set
    fn layer1_reports_block_for_a_git_reset_whose_global_option_the_stash_cannot_follow() {
        let parts: Vec<String> = ["git", "-c", "core.worktree=/b", "reset", "--hard"]
            .iter()
            .map(|a| a.to_string())
            .collect();
        let result = evaluate_layer1(&parts, None, Some(std::path::Path::new("/test-base")));
        assert_eq!(result.action, "block", "{}", result.detail);
        assert!(result.blocked);
        assert!(result.detail.contains("`-c`"), "{}", result.detail);

        // Control: without the option the same rule still reports a stash.
        let parts: Vec<String> = ["git", "reset", "--hard"]
            .iter()
            .map(|a| a.to_string())
            .collect();
        let result = evaluate_layer1(&parts, None, Some(std::path::Path::new("/test-base")));
        assert_eq!(result.action, "stash-then-exec", "{}", result.detail);
    }

    #[test]
    #[serial_test::serial(home_env)] // reads the config of whatever HOME is set
    fn layer1_rm_recursive_matches_rule() {
        let parts = vec!["rm".to_string(), "-rf".to_string(), "/tmp/test".to_string()];
        let result = evaluate_layer1(&parts, None, Some(std::path::Path::new("/test-base")));
        assert!(result.matched_rule.is_some());
        // Whether blocked depends on context config — the rule exists
        assert!(result.matched_rule.unwrap().contains("rm"));
    }

    #[test]
    fn layer2_safe_command_is_allow() {
        let result = evaluate_layer2("ls /tmp");
        assert!(!result.blocked);
        assert_eq!(result.phase, "allow");
    }

    #[test]
    fn layer2_phase1b_env_tampering_blocks() {
        let result = evaluate_layer2("unset CLAUDECODE");
        assert!(result.blocked);
        assert_eq!(result.phase, "meta-pattern");
    }

    #[test]
    fn layer2_phase2_rule_blocks_explain() {
        let result = evaluate_layer2("omamori explain -- rm -rf /");
        assert!(result.blocked);
    }

    #[test]
    fn layer2_phase2_rule_blocks_doctor_fix() {
        let result = evaluate_layer2("omamori doctor --fix");
        assert!(result.blocked);
    }

    /// DI-13 parity: `config add` must be caught by the same Phase 2 backstop
    /// rule as `config disable`/`enable`, not rely solely on the runtime
    /// `guard_ai_config_modification` env check (which `env -i` can defeat).
    #[test]
    fn layer2_phase2_rule_blocks_config_add() {
        let result = evaluate_layer2("omamori config add evil-rule --command rm --action log-only");
        assert!(result.blocked);
        assert!(result.phase.contains("omamori-config-modify-block"));
    }

    #[test]
    fn verdict_blocked_if_either_layer_blocks() {
        // Layer 1 allow + Layer 2 block = blocked
        let l1 = Layer1Result {
            blocked: false,
            matched_rule: None,
            action: "allow".to_string(),
            context_override: None,
            detail: "no match".to_string(),
        };
        let l2 = Layer2Result {
            blocked: true,
            phase: "meta-pattern".to_string(),
            detail: "blocked".to_string(),
        };
        assert!(l1.blocked || l2.blocked);

        // Layer 1 block + Layer 2 allow = blocked
        let l1b = Layer1Result {
            blocked: true,
            matched_rule: Some("rm-recursive".to_string()),
            action: "block".to_string(),
            context_override: None,
            detail: "blocked".to_string(),
        };
        let l2b = Layer2Result {
            blocked: false,
            phase: "allow".to_string(),
            detail: "ok".to_string(),
        };
        assert!(l1b.blocked || l2b.blocked);
    }

    #[test]
    fn json_output_is_valid() {
        let l1 = Layer1Result {
            blocked: false,
            matched_rule: None,
            action: "allow".to_string(),
            context_override: None,
            detail: "no match".to_string(),
        };
        let l2 = Layer2Result {
            blocked: false,
            phase: "allow".to_string(),
            detail: "ok".to_string(),
        };
        // Just ensure it doesn't panic
        print_json(
            "ls /tmp",
            &l1,
            &l2,
            false,
            Some(std::path::Path::new("/test-base")),
        );
    }

    /// `#460` made `evaluated_relative_to` nullable, and the test above — the
    /// only coverage this output had — passes for a field of any shape. Both
    /// arms are pinned here: a resolved base is the path as a string, an
    /// unresolved one is JSON `null` rather than `"/"`, so a consumer can tell
    /// "resolved to the root" from "there was no base" (Codex review, P2).
    #[test]
    fn explain_json_reports_an_unresolved_base_as_null_not_a_synthetic_root() {
        let l1 = Layer1Result {
            blocked: false,
            matched_rule: None,
            action: "allow".to_string(),
            context_override: None,
            detail: "no match".to_string(),
        };
        let l2 = Layer2Result {
            blocked: false,
            phase: "allow".to_string(),
            detail: "ok".to_string(),
        };

        let resolved = explain_json(
            "ls /tmp",
            &l1,
            &l2,
            false,
            Some(std::path::Path::new("/test-base")),
        );
        assert_eq!(
            resolved["evaluated_relative_to"],
            serde_json::json!("/test-base"),
            "a resolved base must still be reported as the path"
        );

        let unresolved = explain_json("ls /tmp", &l1, &l2, false, None);
        assert!(
            unresolved["evaluated_relative_to"].is_null(),
            "an unresolved base must be null — got {}",
            unresolved["evaluated_relative_to"]
        );
        assert_ne!(
            unresolved["evaluated_relative_to"],
            serde_json::json!("/"),
            "the synthetic root must not be reported as if it were the real base"
        );
    }
}
