use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::AppError;
use crate::audit::AuditConfig;
use crate::context::ContextConfig;
use crate::detector::DetectorConfig;
use crate::rules::{ActionKind, RuleConfig};

/// Upper bound on `config.toml`. #468: these reads go through
/// `atomic_file::read_to_string_capped` rather than `fs::read_to_string`
/// because a FIFO at the config path made `omamori doctor` and `omamori
/// status` hang indefinitely (measured). 1 MiB is far past any hand-written
/// config and keeps a hostile file from being pulled into memory whole.
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Resolved action for structural blocks (v0.11.2+, #299).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StructuralAction {
    #[default]
    Materialize,
    Block,
}

#[derive(Debug, Clone, Serialize)]
pub struct StructuralConfig {
    pub action: StructuralAction,
    /// Days to retain staging files. 0 = disabled (no age-based pruning).
    pub retention_days: u32,
    /// Maximum number of staging files to keep. 0 = disabled (no count limit).
    pub max_files: u32,
}

impl Default for StructuralConfig {
    fn default() -> Self {
        Self {
            action: StructuralAction::Materialize,
            retention_days: DEFAULT_STAGING_RETENTION_DAYS,
            max_files: DEFAULT_STAGING_MAX_FILES,
        }
    }
}

pub const DEFAULT_STAGING_RETENTION_DAYS: u32 = 7;
pub const DEFAULT_STAGING_MAX_FILES: u32 = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_detectors")]
    pub detectors: Vec<DetectorConfig>,
    #[serde(default = "default_rules")]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub audit: AuditConfig,
    /// Context-aware evaluation config. Enabled by default (v0.10.9+).
    /// None disables context evaluation; Some(_) activates built-in defaults.
    #[serde(default)]
    pub context: Option<ContextConfig>,
    #[serde(skip)]
    pub structural: StructuralConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            detectors: default_detectors(),
            rules: default_rules(),
            audit: AuditConfig::default(),
            context: Some(crate::context::ContextConfig::default()),
            structural: StructuralConfig::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConfigLoadResult {
    pub config: Config,
    pub warnings: Vec<String>,
    /// True when the config file existed but could not be parsed or had
    /// insecure permissions.  Callers that make security-sensitive decisions
    /// (e.g. structural block policy) should treat a degraded load as
    /// "user intent unknown" and fail-closed.
    pub degraded: bool,
}

// ---------------------------------------------------------------------------
// User config (deserialized from TOML — all rule fields optional for merge)
// ---------------------------------------------------------------------------

/// Raw deserialization for [structural] section. Action is a string to allow
/// validation with warning + fallback instead of parse failure.
#[derive(Debug, Clone, Deserialize)]
struct UserStructuralConfig {
    #[serde(default = "default_structural_action_str")]
    action: String,
    retention_days: Option<u32>,
    max_files: Option<u32>,
}

fn default_structural_action_str() -> String {
    "materialize".to_string()
}

#[derive(Debug, Clone, Deserialize)]
struct UserConfig {
    detectors: Option<Vec<DetectorConfig>>,
    #[serde(default)]
    rules: Vec<UserRule>,
    #[serde(default)]
    audit: AuditConfig,
    #[serde(default)]
    context: Option<ContextConfig>,
    #[serde(default)]
    structural: Option<UserStructuralConfig>,
    /// `[overrides]` section: `rule_name = false` allows disabling core rules.
    #[serde(default)]
    overrides: HashMap<String, bool>,
}

#[derive(Debug, Clone, Deserialize)]
struct UserRule {
    name: String,
    command: Option<String>,
    action: Option<ActionKind>,
    enabled: Option<bool>,
    destination: Option<String>,
    match_all: Option<Vec<String>>,
    match_any: Option<Vec<String>>,
    message: Option<String>,
    /// Optional subcommand position constraint (DI-13, v0.10.3+).
    /// Only honored on user-defined rules (not on overrides of built-ins;
    /// changing built-in subcommand via override would weaken DI-13).
    #[serde(default)]
    subcommand: Option<String>,
}

// ---------------------------------------------------------------------------
// Blocked system directories for move-to destination
// ---------------------------------------------------------------------------

pub const BLOCKED_DESTINATION_PREFIXES: &[&str] = &[
    "/usr", "/etc", "/System", "/Library", "/bin", "/sbin", "/var", "/private",
];

// ---------------------------------------------------------------------------
// Config loading
// ---------------------------------------------------------------------------

pub fn load_config(path: Option<&Path>) -> Result<ConfigLoadResult, AppError> {
    let path = path.map(Path::to_path_buf).or_else(default_config_path);
    let mut warnings = Vec::new();
    let mut degraded = false;

    let config = match path {
        Some(path) => {
            if !path.exists() {
                warnings.push(format!(
                    "config not found at {}\n  \
                     Built-in default rules are active (safe to use as-is).\n  \
                     To create a config for customization, run: omamori init",
                    path.display()
                ));
                Config::default()
            } else if !permissions_are_safe(&path)? {
                degraded = true;
                warnings.push(format!(
                    "config permissions are too open at {}\n  \
                     Built-in default rules are active for security.\n  \
                     To fix, run in your own terminal: chmod 600 {}",
                    path.display(),
                    path.display()
                ));
                Config::default()
            } else {
                let content =
                    crate::atomic_file::read_to_string_capped(&path, MAX_CONFIG_FILE_BYTES)?;
                match toml::from_str::<UserConfig>(&content) {
                    Ok(user_config) => build_merged_config(user_config, &mut warnings),
                    Err(error) => {
                        degraded = true;
                        warnings.push(format!(
                            "failed to parse config at {} ({error})\n  \
                             Built-in default rules are active for safety.\n  \
                             Fix the syntax error, or run `omamori init --force` directly in your terminal (not via AI).",
                            path.display()
                        ));
                        Config::default()
                    }
                }
            }
        }
        None => Config::default(),
    };

    Ok(ConfigLoadResult {
        config,
        warnings,
        degraded,
    })
}

/// Read the raw `name` field of every `[[rules]]` entry in the config file,
/// regardless of whether the entry is otherwise well-formed.
///
/// Used by `config add`'s duplicate-name check. `merge_rules` claims a name
/// the moment it sees it — even for a malformed entry (missing `command`/
/// `action`) that it then skips with only a warning, not `degraded` — so a
/// pre-existing malformed raw entry sharing a name would silently cause a
/// *newly added, well-formed* entry with that same name to be the one
/// skipped on the next load (first-name-wins), while `config add` still
/// reported success. Checking the merged rule set alone misses this because
/// the malformed entry never made it into the merged set to begin with.
pub(crate) fn raw_rule_names(path: &Path) -> Result<HashSet<String>, AppError> {
    if !path.exists() {
        return Ok(HashSet::new());
    }
    let content = crate::atomic_file::read_to_string_capped(path, MAX_CONFIG_FILE_BYTES)?;
    let Ok(value) = toml::from_str::<toml::Value>(&content) else {
        return Ok(HashSet::new());
    };
    let names = value
        .get("rules")
        .and_then(|r| r.as_array())
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("name")?.as_str())
        .map(str::to_string)
        .collect();
    Ok(names)
}

/// Raw `rules`-array state for one target name: is it present more than
/// once, and what does its (first match's) `enabled` key say.
///
/// Read generically via `toml::Value::as_array()`, which treats
/// `[[rules]]` array-of-tables and inline-array (`rules = [{...}]`) TOML
/// syntax identically — both parse to the same array structure.
/// Idempotence ("is this rule already in the requested state?") is a
/// question about *content*, answerable the same way regardless of which
/// TOML syntax wrote it; only *writing* an in-place change needs
/// `[[rules]]` array-of-tables specifically (`toml_edit`'s targeted
/// mutation requires it), and that distinction belongs solely to
/// `get_or_create_rules_array` inside `mutate_config` — the one place that
/// needs to care, and the one place whose shape-refusal message should be
/// authoritative.
pub(crate) struct RawRuleArrayState {
    /// Count of raw `rules` entries named `name` (0 if absent). An
    /// in-place `enabled` rewrite only ever touches the *first* match — if
    /// this is more than 1, `config disable`/`enable` must refuse rather
    /// than silently rewrite one and leave the rest untouched while still
    /// reporting success.
    pub count: usize,
    /// Raw `enabled` value of the first match, or `true` (the TOML-level
    /// default) if absent/no match.
    ///
    /// Deliberately independent of the *merged, validated* `ConfigLoadResult`
    /// — `validate_rules` can force a rule's *effective* `enabled` to
    /// `false` for reasons unrelated to the raw toggle (e.g. a `move-to`
    /// rule with a destination that resolves under a blocked prefix).
    /// `config disable`/`enable`'s "already disabled"/"already enabled"
    /// idempotence checks must use this raw value, not the merged one —
    /// using the merged value would report "already disabled" (and skip
    /// writing) for a rule a validation issue merely happens to be
    /// suppressing right now, silently reactivating it the moment that
    /// issue is fixed, despite the user's explicit `disable` having
    /// reported success.
    pub enabled: bool,
}

pub(crate) fn read_raw_rule_state(path: &Path, name: &str) -> Result<RawRuleArrayState, AppError> {
    if !path.exists() {
        return Ok(RawRuleArrayState {
            count: 0,
            enabled: true,
        });
    }
    let content = crate::atomic_file::read_to_string_capped(path, MAX_CONFIG_FILE_BYTES)?;
    let Ok(value) = toml::from_str::<toml::Value>(&content) else {
        return Ok(RawRuleArrayState {
            count: 0,
            enabled: true,
        });
    };
    let matches: Vec<&toml::Value> = value
        .get("rules")
        .and_then(|r| r.as_array())
        .into_iter()
        .flatten()
        .filter(|entry| entry.get("name").and_then(|v| v.as_str()) == Some(name))
        .collect();
    let enabled = matches
        .first()
        .and_then(|entry| entry.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    Ok(RawRuleArrayState {
        count: matches.len(),
        enabled,
    })
}

/// `true` if `[overrides]` explicitly sets `name = false` — the mechanism
/// `omamori override disable` actually writes to. Core-rule disablement
/// can happen two ways: a raw `rules` entry (which `apply_user_overrides`
/// ignores for `enabled` unless `[overrides]` also has an entry — core
/// `enabled` immutability) or `[overrides]` itself. `config enable` needs
/// to distinguish these to give an accurate redirect rather than silently
/// no-op'ing or falsely claiming success on a rule disabled the *other*
/// way.
pub(crate) fn raw_override_disables(path: &Path, name: &str) -> Result<bool, AppError> {
    if !path.exists() {
        return Ok(false);
    }
    let content = crate::atomic_file::read_to_string_capped(path, MAX_CONFIG_FILE_BYTES)?;
    let Ok(value) = toml::from_str::<toml::Value>(&content) else {
        return Ok(false);
    };
    Ok(value
        .get("overrides")
        .and_then(|o| o.get(name))
        .and_then(|v| v.as_bool())
        == Some(false))
}

// ---------------------------------------------------------------------------
// Merge logic
// ---------------------------------------------------------------------------

fn build_merged_config(user: UserConfig, warnings: &mut Vec<String>) -> Config {
    let detectors = user.detectors.unwrap_or_else(default_detectors);
    let mut rules = merge_rules(default_rules(), &user.rules, &user.overrides, warnings);
    validate_rules(&mut rules, warnings);

    // Validate context config if present
    if let Some(ref ctx) = user.context {
        let ctx_warnings = crate::context::validate_regenerable_paths(&ctx.regenerable_paths);
        warnings.extend(ctx_warnings);
    }

    let (validated_audit, audit_warnings) = user.audit.validate();
    warnings.extend(audit_warnings);

    let structural = validate_structural_config(user.structural.as_ref(), warnings);

    Config {
        detectors,
        rules,
        audit: validated_audit,
        context: user.context,
        structural,
    }
}

fn validate_structural_config(
    raw: Option<&UserStructuralConfig>,
    warnings: &mut Vec<String>,
) -> StructuralConfig {
    let Some(raw) = raw else {
        return StructuralConfig::default();
    };
    let action = match raw.action.as_str() {
        "materialize" => StructuralAction::Materialize,
        "block" => StructuralAction::Block,
        other => {
            warnings.push(format!(
                "[structural] action = \"{}\" is not a recognized value \
                 (expected \"materialize\" or \"block\"); falling back to \"block\" for safety",
                other
            ));
            StructuralAction::Block
        }
    };

    let retention_days = match raw.retention_days {
        None => DEFAULT_STAGING_RETENTION_DAYS,
        Some(0) => 0,
        Some(v) if v > 3650 => {
            warnings.push(format!(
                "[structural] retention_days = {} exceeds maximum 3650; clamped to 3650",
                v
            ));
            3650
        }
        Some(v) => v,
    };

    let max_files = match raw.max_files {
        None => DEFAULT_STAGING_MAX_FILES,
        Some(0) => 0,
        Some(v) if v < 10 => {
            warnings.push(format!(
                "[structural] max_files = {} is below minimum 10; clamped to 10",
                v
            ));
            10
        }
        Some(v) if v > 100_000 => {
            warnings.push(format!(
                "[structural] max_files = {} exceeds maximum 100000; clamped to 100000",
                v
            ));
            100_000
        }
        Some(v) => v,
    };

    StructuralConfig {
        action,
        retention_days,
        max_files,
    }
}

fn merge_rules(
    defaults: Vec<RuleConfig>,
    user_rules: &[UserRule],
    overrides: &HashMap<String, bool>,
    warnings: &mut Vec<String>,
) -> Vec<RuleConfig> {
    // Check for duplicate names in user config
    let mut seen_names = HashSet::new();
    for ur in user_rules {
        if !seen_names.insert(&ur.name) {
            warnings.push(format!(
                "duplicate rule name `{}` in config; only the first occurrence is used",
                ur.name
            ));
        }
    }

    let mut merged = defaults;
    let mut applied_names = HashSet::new();

    for ur in user_rules {
        if applied_names.contains(&ur.name) {
            continue; // skip duplicates
        }
        applied_names.insert(ur.name.clone());

        if let Some(existing) = merged.iter_mut().find(|r| r.name == ur.name) {
            // Override existing rule fields
            apply_user_overrides(existing, ur, overrides, warnings);
        } else {
            // New rule — must have command + action
            match (&ur.command, &ur.action) {
                (Some(command), Some(action)) => {
                    let mut rule = RuleConfig::new(
                        &ur.name,
                        command,
                        action.clone(),
                        ur.match_all.clone().unwrap_or_default(),
                        ur.match_any.clone().unwrap_or_default(),
                        ur.message.clone(),
                    );
                    if let Some(enabled) = ur.enabled {
                        rule.enabled = enabled;
                    }
                    if let Some(dest) = &ur.destination {
                        rule.destination = Some(dest.clone());
                    }
                    if let Some(sub) = &ur.subcommand {
                        rule.subcommand = Some(sub.clone());
                    }
                    merged.push(rule);
                }
                _ => {
                    warnings.push(format!(
                        "rule `{}` is not a built-in rule and is missing `command` or `action`; skipped",
                        ur.name
                    ));
                }
            }
        }
    }

    // Apply [overrides] section: disable core rules that have explicit override
    for (rule_name, &enabled) in overrides {
        if !enabled
            && let Some(rule) = merged.iter_mut().find(|r| r.name == *rule_name)
            && rule.is_builtin
        {
            rule.enabled = false;
        }
    }

    merged
}

fn apply_user_overrides(
    rule: &mut RuleConfig,
    ur: &UserRule,
    overrides: &HashMap<String, bool>,
    warnings: &mut Vec<String>,
) {
    if rule.is_builtin {
        let mut ignored = Vec::new();
        match &ur.action {
            Some(ActionKind::Block) => rule.action = ActionKind::Block,
            // Not "of the same defense level or higher": a `git reset` rule set
            // to `trash` stashes nothing, an `rm` rule set to `stash-then-exec`
            // runs the real `rm`, and one set to `move-to` has no destination
            // here and would be switched off.
            Some(action) if *action != rule.action => {
                ignored.push(format!("`action = \"{}\"`", action.as_str()));
            }
            _ => {}
        }
        for (field, is_set) in [
            ("command", ur.command.is_some()),
            ("subcommand", ur.subcommand.is_some()),
            ("match_all", ur.match_all.is_some()),
            ("match_any", ur.match_any.is_some()),
            ("destination", ur.destination.is_some()),
        ] {
            if is_set {
                ignored.push(format!("`{field}`"));
            }
        }
        if !ignored.is_empty() {
            let mut warning = format!(
                "rule `{}` is a core safety rule. Only `message` and `action = \"block\"` can be \
                 set on it; ignored: {}.",
                rule.name,
                ignored.join(", ")
            );
            if ur.action == Some(ActionKind::MoveTo) {
                warning.push_str(
                    " To move files to a directory of your own, see \"Move files to a custom \
                     directory\" in docs/configuration.md.",
                );
            }
            warnings.push(warning);
        }

        let has_overrides_entry = overrides.contains_key(&rule.name);
        if !has_overrides_entry && ur.enabled == Some(false) {
            warnings.push(format!(
                "rule `{}` is a core safety rule and cannot be disabled via config. \
                 Ignored. To override, run `omamori override disable {}` directly in your terminal (not via AI).",
                rule.name, rule.name
            ));
        }

        // Only apply message override
        if let Some(message) = &ur.message {
            rule.message = Some(message.clone());
        }

        return;
    }

    // Non-core rules: apply all overrides as before
    if let Some(command) = &ur.command {
        rule.command = command.clone();
    }
    if let Some(action) = &ur.action {
        rule.action = action.clone();
    }
    if let Some(enabled) = ur.enabled {
        rule.enabled = enabled;
    }
    if let Some(dest) = &ur.destination {
        rule.destination = Some(dest.clone());
    }
    if let Some(match_all) = &ur.match_all {
        rule.match_all = match_all.clone();
    }
    if let Some(match_any) = &ur.match_any {
        rule.match_any = match_any.clone();
    }
    if let Some(message) = &ur.message {
        rule.message = Some(message.clone());
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn validate_rules(rules: &mut [RuleConfig], warnings: &mut Vec<String>) {
    for rule in rules.iter_mut() {
        // MoveTo requires destination
        if rule.action == ActionKind::MoveTo && rule.destination.is_none() {
            warnings.push(format!(
                "rule `{}` uses action `move-to` but has no `destination`; rule disabled",
                rule.name
            ));
            rule.enabled = false;
        }

        // destination without MoveTo
        if rule.destination.is_some() && rule.action != ActionKind::MoveTo {
            warnings.push(format!(
                "rule `{}` has a `destination` but action is `{}`; destination is ignored",
                rule.name,
                rule.action.as_str()
            ));
        }

        // Validate destination path — violations disable the rule (enforcement)
        if let Some(dest) = &rule.destination.clone()
            && !validate_destination(dest, &rule.name, warnings)
        {
            rule.enabled = false;
        }
    }
}

/// Which existence guarantee `resolve_for_prefix_check` should enforce.
///
/// omamori has two callers with different authority: validate-time checks
/// (`validate_destination`, `config add`'s pre-write check) are best-effort
/// UX — they warn early but are never the last word. Runtime (`move_to_dir`)
/// is the fail-close authority and must not be weakened by the validate-time
/// leniency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathResolutionMode {
    /// Validate-time: the destination may not exist yet. Walk up to the
    /// nearest existing ancestor, canonicalize *that* (resolving any
    /// symlink in the confirmed-existing portion), then rejoin the raw
    /// (still possibly containing `..`) remainder and lexically fold the
    /// whole result. Never authoritative — a `None` result here must not
    /// be read as "safe", only as "could not be evaluated yet".
    AllowMissingTail,
    /// Runtime: the destination has already been confirmed to exist by the
    /// caller. Require the full path to canonicalize; any failure is a
    /// hard error, not a fallback.
    RequireFullExistence,
}

/// Resolve `path` to an absolute, symlink-resolved form suitable for
/// blocked-prefix comparison, per `mode` (see `PathResolutionMode`).
///
/// Lexically folding `..`/`.` in the tail (the portion past the nearest
/// existing ancestor) is sound: that ancestor is already canonical
/// (absolute, symlink-free), and everything folded past it is, by
/// construction, a path that does not exist on disk — there is no real
/// symlink in that tail to mis-resolve by folding it lexically instead of
/// asking the OS.
///
/// Returns `Err` with a human-readable reason on failure rather than a bare
/// `None` — `RequireFullExistence`'s failure is always a real
/// `canonicalize()` I/O error (e.g. EACCES, ELOOP, a TOCTOU deletion) whose
/// detail matters for diagnosing an intermittent runtime failure (Codex
/// Round 1 removed-behavior audit finding: the pre-#391 code included this
/// detail in its error message).
pub(crate) fn resolve_for_prefix_check(
    path: &Path,
    mode: PathResolutionMode,
) -> Result<PathBuf, String> {
    match path.canonicalize() {
        Ok(canonical) => return Ok(canonical),
        Err(e) if mode == PathResolutionMode::RequireFullExistence => {
            return Err(format!("cannot be verified: {e}"));
        }
        Err(_) => {} // AllowMissingTail: fall through to the ancestor walk.
    }

    let components: Vec<std::path::Component> = path.components().collect();
    for split in (1..components.len()).rev() {
        let prefix: PathBuf = components[..split].iter().collect();
        if let Ok(canonical_ancestor) = prefix.canonicalize() {
            let suffix: PathBuf = components[split..].iter().collect();
            return Ok(lexical_fold(&canonical_ancestor.join(suffix)));
        }
    }
    // Unreachable in practice — the root component always canonicalizes —
    // but not a hard invariant the type system can express, so fail closed
    // with a message rather than panicking.
    Err("no existing ancestor could be resolved".to_string())
}

/// Fold `..`/`.` components without touching the filesystem. Only safe to
/// call on a path whose non-existent tail has already been joined onto a
/// canonical (existing, symlink-resolved) ancestor — see
/// `resolve_for_prefix_check`.
fn lexical_fold(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Returns `true` if the destination is valid, `false` if it should be blocked.
///
/// `pub(crate)`: also called from `cli::config_cmd::run_config_add` to reject
/// a bad `--destination` before writing, using the same policy as post-load
/// validation (absolute path, no symlink, not under a blocked system prefix).
pub(crate) fn validate_destination(
    dest: &str,
    rule_name: &str,
    warnings: &mut Vec<String>,
) -> bool {
    let path = Path::new(dest);

    // Must be absolute
    if !path.is_absolute() {
        warnings.push(format!(
            "rule `{rule_name}`: destination `{dest}` is not an absolute path; rule disabled"
        ));
        return false;
    }

    // Check symlink on original path before canonicalize resolves it (#105)
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        warnings.push(format!(
            "rule `{rule_name}`: destination `{dest}` is a symlink; rule disabled for security"
        ));
        return false;
    }

    // Resolve via the nearest existing ancestor (catches both blocked
    // prefixes under a path that doesn't exist yet, and `..` traversal) —
    // best-effort; runtime `move_to_dir` is the fail-close authority.
    if let Ok(canonical) = resolve_for_prefix_check(path, PathResolutionMode::AllowMissingTail) {
        for prefix in BLOCKED_DESTINATION_PREFIXES {
            if canonical.starts_with(prefix) {
                warnings.push(format!(
                    "rule `{rule_name}`: destination `{dest}` resolves to system directory \
                     `{}`; rule disabled for security",
                    canonical.display()
                ));
                return false;
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Defaults
// ---------------------------------------------------------------------------

/// Returns the default config file path, respecting `XDG_CONFIG_HOME`.
/// Priority: `$XDG_CONFIG_HOME/omamori/config.toml` → `$HOME/.config/omamori/config.toml`.
/// Both branches require an absolute value (`context::home_dir` mirrors the
/// `XDG_CONFIG_HOME` absoluteness check above) — a relative or empty `HOME`
/// previously resolved this path against the current working directory,
/// letting an unrelated `.config/omamori/config.toml` in the CWD silently
/// override detector/rule configuration.
pub fn default_config_path() -> Option<PathBuf> {
    // XDG_CONFIG_HOME must be absolute if set
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let xdg_path = PathBuf::from(&xdg);
        if xdg_path.is_absolute() {
            return Some(xdg_path.join("omamori").join("config.toml"));
        }
        // Relative XDG_CONFIG_HOME is ignored (XDG spec requires absolute)
    }
    crate::context::home_dir().map(|home| home.join(".config").join("omamori").join("config.toml"))
}

pub fn default_detectors() -> Vec<DetectorConfig> {
    vec![
        DetectorConfig::env_var("claude-code", "CLAUDECODE", "1"),
        DetectorConfig::env_var("codex-cli", "CODEX_CI", "1"),
        // Verified: Cursor sets CURSOR_AGENT=1. Confirmed via E2E testing (2026-03-17).
        DetectorConfig::env_var("cursor", "CURSOR_AGENT", "1"),
        // Provisional: based on agents.md #136 reports. Verify with actual tool releases.
        DetectorConfig::env_var("gemini-cli", "GEMINI_CLI", "1"),
        DetectorConfig::env_var("cline", "CLINE_ACTIVE", "true"),
        DetectorConfig::env_var("ai-guard-fallback", "AI_GUARD", "1"),
    ]
}

pub fn default_rules() -> Vec<RuleConfig> {
    vec![
        RuleConfig::new(
            "rm-recursive-to-trash",
            "rm",
            ActionKind::Trash,
            Vec::new(),
            vec![
                "-r".to_string(),
                "-rf".to_string(),
                "-fr".to_string(),
                "--recursive".to_string(),
            ],
            Some("omamori intercepted recursive rm — targets not deleted".to_string()),
        )
        .with_builtin(true),
        RuleConfig::new(
            "git-reset-hard-stash",
            "git",
            ActionKind::StashThenExec,
            vec!["reset".to_string(), "--hard".to_string()],
            Vec::new(),
            Some("omamori intercepted git reset --hard — changes preserved".to_string()),
        )
        .with_builtin(true),
        RuleConfig::new(
            "git-push-force-block",
            "git",
            ActionKind::Block,
            vec!["push".to_string()],
            vec!["--force".to_string(), "-f".to_string()],
            Some("omamori blocked a force push".to_string()),
        )
        .with_builtin(true),
        RuleConfig::new(
            "git-clean-force-block",
            "git",
            ActionKind::Block,
            vec!["clean".to_string()],
            vec!["-f".to_string(), "--force".to_string()],
            Some("omamori blocked git clean because it would remove untracked files".to_string()),
        )
        .with_builtin(true),
        RuleConfig::new(
            "chmod-777-block",
            "chmod",
            ActionKind::Block,
            Vec::new(),
            vec!["777".to_string()],
            Some("omamori blocked chmod 777".to_string()),
        )
        .with_builtin(true),
        RuleConfig::new(
            "find-delete-block",
            "find",
            ActionKind::Block,
            Vec::new(),
            vec!["-delete".to_string(), "--delete".to_string()],
            Some("omamori blocked find with -delete flag".to_string()),
        )
        .with_builtin(true),
        RuleConfig::new(
            "rsync-delete-block",
            "rsync",
            ActionKind::Block,
            Vec::new(),
            vec![
                "--delete".to_string(),
                "--del".to_string(),
                "--delete-before".to_string(),
                "--delete-during".to_string(),
                "--delete-after".to_string(),
                "--delete-excluded".to_string(),
                "--delete-delay".to_string(),
                "--remove-source-files".to_string(),
            ],
            Some("omamori blocked rsync with destructive flags".to_string()),
        )
        .with_builtin(true),
        // omamori self-modification protection (v0.10.3, DI-13).
        // Phase 2 backstop for verb patterns moved out of Phase 1A `command.contains`
        // by the data-flag allowlist. Without these, relaxing Phase 1A would let
        // raw `omamori config disable` / `omamori uninstall` etc. through.
        //
        // Each rule uses `with_subcommand(...)` so args[0] must match exactly,
        // preventing false positives like `omamori exec -- echo disable config`.
        RuleConfig::new(
            "omamori-config-modify-block",
            "omamori",
            ActionKind::Block,
            Vec::new(),
            vec![
                "disable".to_string(),
                "enable".to_string(),
                "add".to_string(),
            ],
            Some("omamori blocked self-modification of rules".to_string()),
        )
        .with_subcommand("config")
        .with_builtin(true),
        RuleConfig::new(
            "omamori-uninstall-block",
            "omamori",
            ActionKind::Block,
            Vec::new(),
            Vec::new(),
            Some("omamori blocked uninstall via AI".to_string()),
        )
        .with_subcommand("uninstall")
        .with_builtin(true),
        RuleConfig::new(
            "omamori-init-force-block",
            "omamori",
            ActionKind::Block,
            Vec::new(),
            vec!["--force".to_string()],
            Some("omamori blocked init --force via AI".to_string()),
        )
        .with_subcommand("init")
        .with_builtin(true),
        RuleConfig::new(
            "omamori-override-block",
            "omamori",
            ActionKind::Block,
            Vec::new(),
            Vec::new(),
            Some("omamori blocked override via AI".to_string()),
        )
        .with_subcommand("override")
        .with_builtin(true),
        RuleConfig::new(
            "omamori-doctor-fix-block",
            "omamori",
            ActionKind::Block,
            Vec::new(),
            vec!["--fix".to_string()],
            Some("omamori blocked doctor --fix via AI".to_string()),
        )
        .with_subcommand("doctor")
        .with_builtin(true),
        RuleConfig::new(
            "omamori-explain-block",
            "omamori",
            ActionKind::Block,
            Vec::new(),
            Vec::new(),
            Some("omamori blocked explain via AI (oracle attack prevention)".to_string()),
        )
        .with_subcommand("explain")
        .with_builtin(true),
        RuleConfig::new(
            "omamori-break-glass-block",
            "omamori",
            ActionKind::Block,
            Vec::new(),
            Vec::new(),
            Some("omamori blocked break-glass activation via AI".to_string()),
        )
        .with_subcommand("break-glass")
        .with_builtin(true),
        // #387: `audit key rotate` already has a runtime env-var guard
        // (`guard_ai_config_modification`), but that guard is bypassed by
        // stripping the detector env vars (e.g. `env -i`). This Phase 2
        // backstop closes that gap the same way the other 7 omamori-*-block
        // rules close it for their respective verbs.
        //
        // match_all=["key","rotate"] (not match_any=["key"], not
        // match_all=["key"] alone): both tokens must appear as exact args,
        // so `audit show --rule key` or `audit show --action rotate` do not
        // false-block the AI-readable audit inspection commands. A future
        // mutating `audit key <verb>` gets its own guard+backstop pair
        // rather than being silently covered here.
        RuleConfig::new(
            "omamori-audit-key-rotate-block",
            "omamori",
            ActionKind::Block,
            vec!["key".to_string(), "rotate".to_string()],
            Vec::new(),
            Some(
                "omamori blocked audit key rotation via AI — only the user can rotate the signing key, from their own terminal"
                    .to_string(),
            ),
        )
        .with_subcommand("audit")
        .with_builtin(true),
    ]
}

/// Names of the 15 core (built-in) safety rules: 7 generic + 8 omamori-* (DI-13).
pub fn core_rule_names() -> Vec<&'static str> {
    vec![
        "rm-recursive-to-trash",
        "git-reset-hard-stash",
        "git-push-force-block",
        "git-clean-force-block",
        "chmod-777-block",
        "find-delete-block",
        "rsync-delete-block",
        "omamori-config-modify-block",
        "omamori-uninstall-block",
        "omamori-init-force-block",
        "omamori-override-block",
        "omamori-doctor-fix-block",
        "omamori-explain-block",
        "omamori-break-glass-block",
        "omamori-audit-key-rotate-block",
    ]
}

// ---------------------------------------------------------------------------
// Config file writing
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct WriteConfigResult {
    pub path: PathBuf,
    pub created: bool,
}

/// Generate the default config template as a string (all rules commented out).
pub fn config_template() -> String {
    let defaults = default_rules();
    let mut out = String::new();
    out.push_str(
        "# omamori config — only write the rules you want to change.\n\
         # Built-in rules are inherited automatically. On one of them you can set\n\
         # `message`, and `action = \"block\"` to make it stricter.\n\
         # What they catch: omamori config list\n\
         # To switch one off: omamori override disable <rule>\n\
         #\n\
         # Docs: https://github.com/yottayoshida/omamori\n\
         #\n",
    );
    for rule in &defaults {
        out.push_str("\n# [[rules]]\n");
        out.push_str(&format!("# name = \"{}\"\n", rule.name));
        out.push_str(&format!("# action = \"{}\"\n", rule.action.as_str()));
    }
    out.push_str(
        "\n# --- Custom rule example ---\n\
         # Takes effect once the built-in rule is off. Which steps, in which order:\n\
         # docs/configuration.md, \"Move files to a custom directory\"\n\
         # [[rules]]\n\
         # name = \"rm-to-backup\"\n\
         # command = \"rm\"\n\
         # action = \"move-to\"\n\
         # destination = \"/Users/you/.omamori-quarantine/\"  # under your home directory, not /tmp\n\
         # match_any = [\"-r\", \"-R\", \"--recursive\"]\n\
         # message = \"omamori moved targets to backup instead of deleting\"\n",
    );
    out.push_str(
        "\n# --- Structural block handling (v0.11.2+) ---\n\
         # Controls how materializable structural blocks are handled.\n\
         # Affects: heredocs, inline scripts, large inputs, etc.\n\
         # Does NOT affect: obfuscated expansions, dynamic generation, depth exceeded\n\
         # (those are always hard-blocked regardless of this setting).\n\
         # \"materialize\" (default): allow + audit trail + staging file\n\
         # \"block\" (legacy): hard-block as in v0.11.1 and earlier\n\
         [structural]\n\
         action = \"materialize\"\n\
         # Staging file retention (v0.11.4+, #313)\n\
         # retention_days: auto-prune staging files older than N days. 0 = disabled.\n\
         retention_days = 7\n\
         # max_files: cap on staging file count. Oldest deleted first. 0 = disabled.\n\
         max_files = 500\n",
    );
    out.push_str(
        "\n# --- Context-aware evaluation (enabled by default) ---\n\
         # Built-in defaults are active. Uncomment lines below to customize.\n\
         [context]\n\
         # regenerable_paths = [\"target/\", \"node_modules/\", \".next/\", \"dist/\", \
         \"build/\", \"__pycache__/\", \".cache/\"]\n\
         # protected_paths = [\"src/\", \"lib/\", \".git/\", \".env\", \".ssh/\"]\n\
         #\n\
         # [context.git]\n\
         # enabled = true\n\
         # timeout_ms = 100\n",
    );
    out
}

/// Write the default config template to the given path, via
/// `atomic_file::{atomic_create_new, atomic_write_with_mode}` (#307 PR2).
///
/// Safety features:
/// - Refuses to write to symlinks (`O_NOFOLLOW` + `symlink_metadata` check)
/// - `force=false`: `atomic_create_new` (TOCTOU-safe no-clobber contract)
/// - `force=true`: `atomic_write_with_mode` (temp file + rename + fsync)
/// - Sets directory permissions to 700, file permissions to 600
pub fn write_default_config(path: &Path, force: bool) -> Result<WriteConfigResult, AppError> {
    let dir = path
        .parent()
        .ok_or_else(|| AppError::Config(format!("invalid config path: {}", path.display())))?;

    // Create directory with mode 700
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    } else {
        // P2 fix: reject symlinked parent directory
        reject_symlink(dir, "config directory")?;
    }

    // Check for symlink at target path
    if path.exists() || path.symlink_metadata().is_ok() {
        reject_symlink(path, "config path")?;

        if !force {
            return Err(AppError::Config(format!(
                "config already exists at {}\n  To overwrite it, run `omamori init --force` directly in your terminal (not via AI).",
                path.display()
            )));
        }
    }

    let content = config_template();

    if force && path.exists() {
        // Replacing an existing config: rename-based, via the shared helper.
        crate::atomic_file::atomic_write_with_mode(path, content.as_bytes(), 0o600)?;
    } else {
        // Fresh file: no-clobber contract (TOCTOU-safe create_new), via the
        // shared helper's dedicated entry point for this shape (#307 PR2).
        crate::atomic_file::atomic_create_new(path, content.as_bytes(), 0o600)?;
    }

    Ok(WriteConfigResult {
        path: path.to_path_buf(),
        created: true,
    })
}

/// Public wrapper for symlink rejection (used by config enable/disable).
pub fn reject_symlink_public(path: &Path, label: &str) -> Result<(), AppError> {
    reject_symlink(path, label)
}

/// Thin adapter over `atomic_file::is_symlink` (#311): this function's
/// signature (and its `pub` re-export `reject_symlink_public`) stays fixed
/// so none of its many call sites need to change; the shared boolean check
/// moved to `atomic_file` so it isn't duplicated wherever a caller-side
/// target-symlink guard is needed.
fn reject_symlink(path: &Path, label: &str) -> Result<(), AppError> {
    if crate::atomic_file::is_symlink(path) {
        return Err(AppError::Config(format!(
            "{label} `{}` is a symlink; refusing to write for security",
            path.display()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Permissions check
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn permissions_are_safe(path: &Path) -> Result<bool, AppError> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::metadata(path)?;
    Ok(metadata.mode() & 0o777 == 0o600)
}

#[cfg(not(unix))]
fn permissions_are_safe(_path: &Path) -> Result<bool, AppError> {
    Ok(true)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn no_overrides() -> HashMap<String, bool> {
        HashMap::new()
    }

    #[test]
    fn merge_core_rule_ignores_disable_without_override() {
        // Core rule `enabled = false` in config is ignored (immutability)
        let user_rules = vec![UserRule {
            name: "git-push-force-block".to_string(),
            command: None,
            action: None,
            enabled: Some(false),
            destination: None,
            match_all: None,
            match_any: None,
            message: None,
            subcommand: None,
        }];
        let mut warnings = Vec::new();
        let merged = merge_rules(default_rules(), &user_rules, &no_overrides(), &mut warnings);

        let rule = merged
            .iter()
            .find(|r| r.name == "git-push-force-block")
            .unwrap();
        assert!(rule.enabled); // core rule stays enabled
        assert_eq!(rule.action, ActionKind::Block);
        assert!(
            warnings.iter().any(
                |w: &String| w.contains("core safety rule") && w.contains("cannot be disabled")
            ),
            "expected immutability warning, got: {warnings:?}"
        );
    }

    #[test]
    fn the_core_rule_warning_sends_the_override_to_a_terminal_without_ai() {
        let user_rules = vec![UserRule {
            name: "git-push-force-block".to_string(),
            command: None,
            action: None,
            enabled: Some(false),
            destination: None,
            match_all: None,
            match_any: None,
            message: None,
            subcommand: None,
        }];
        let mut warnings = Vec::new();
        merge_rules(default_rules(), &user_rules, &no_overrides(), &mut warnings);
        assert!(
            warnings.iter().any(|w| w.contains(
                "run `omamori override disable git-push-force-block` directly in your terminal (not via AI)"
            )),
            "{warnings:?}"
        );
    }

    #[test]
    fn an_existing_config_sends_init_force_to_a_terminal_without_ai() {
        let dir = std::env::temp_dir().join(format!("omamori-init-exists-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "").unwrap();
        let err = write_default_config(&path, false).unwrap_err().to_string();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            err.contains("run `omamori init --force` directly in your terminal (not via AI)"),
            "{err}"
        );
    }

    #[test]
    fn merge_core_rule_disabled_via_overrides_section() {
        // [overrides] section allows disabling core rules
        let user_rules = vec![UserRule {
            name: "git-push-force-block".to_string(),
            command: None,
            action: None,
            enabled: Some(false),
            destination: None,
            match_all: None,
            match_any: None,
            message: None,
            subcommand: None,
        }];
        let mut overrides = HashMap::new();
        overrides.insert("git-push-force-block".to_string(), false);
        let mut warnings = Vec::new();
        let merged = merge_rules(default_rules(), &user_rules, &overrides, &mut warnings);

        let rule = merged
            .iter()
            .find(|r| r.name == "git-push-force-block")
            .unwrap();
        assert!(!rule.enabled); // overrides section allows disable
    }

    #[test]
    fn merge_adds_new_rule() {
        let user_rules = vec![UserRule {
            name: "custom-rm".to_string(),
            command: Some("rm".to_string()),
            action: Some(ActionKind::MoveTo),
            enabled: None,
            destination: Some("/tmp/backup".to_string()),
            match_all: None,
            match_any: Some(vec!["-rf".to_string()]),
            message: Some("custom".to_string()),
            subcommand: None,
        }];
        let mut warnings = Vec::new();
        let merged = merge_rules(default_rules(), &user_rules, &no_overrides(), &mut warnings);

        let rule = merged.iter().find(|r| r.name == "custom-rm").unwrap();
        assert_eq!(rule.action, ActionKind::MoveTo);
        assert_eq!(rule.destination.as_deref(), Some("/tmp/backup"));
        assert!(rule.enabled);
    }

    #[test]
    fn merge_new_rule_without_command_warns() {
        let user_rules = vec![UserRule {
            name: "bad-rule".to_string(),
            command: None,
            action: None,
            enabled: Some(false),
            destination: None,
            match_all: None,
            match_any: None,
            message: None,
            subcommand: None,
        }];
        let mut warnings = Vec::new();
        let merged = merge_rules(default_rules(), &user_rules, &no_overrides(), &mut warnings);

        assert!(merged.iter().all(|r| r.name != "bad-rule"));
        assert!(
            warnings
                .iter()
                .any(|w: &String| w.contains("missing `command` or `action`"))
        );
    }

    #[test]
    fn merge_duplicate_name_warns() {
        let user_rules = vec![
            UserRule {
                name: "git-push-force-block".to_string(),
                command: None,
                action: None,
                enabled: Some(false),
                destination: None,
                match_all: None,
                match_any: None,
                message: None,
                subcommand: None,
            },
            UserRule {
                name: "git-push-force-block".to_string(),
                command: None,
                action: None,
                enabled: Some(true),
                destination: None,
                match_all: None,
                match_any: None,
                message: None,
                subcommand: None,
            },
        ];
        let mut warnings = Vec::new();
        let merged = merge_rules(default_rules(), &user_rules, &no_overrides(), &mut warnings);

        let rule = merged
            .iter()
            .find(|r| r.name == "git-push-force-block")
            .unwrap();
        // Core rule: enabled = false is ignored, so it stays enabled
        assert!(rule.enabled);
        assert!(
            warnings
                .iter()
                .any(|w: &String| w.contains("duplicate rule name"))
        );
    }

    /// Altitude review (PR-C2, #325): `raw_rule_names` re-derives, from the
    /// raw file, the same "name claimed" universe that `merge_rules` computes
    /// internally and then discards (`applied_names`, this file, `merge_rules`
    /// above — inserted for every `UserRule.name` seen, valid or not, before
    /// validity is checked). The two are two independent implementations of
    /// the same concept; nothing enforces they stay in sync if `merge_rules`'
    /// claim semantics ever change. This test pins today's invariant: a
    /// malformed (missing command/action) entry's name is claimed by
    /// `merge_rules` (so it does NOT appear in the merged rule set — that's
    /// the exact gap `raw_rule_names` exists to close for `config add`'s
    /// duplicate-name check) while `raw_rule_names` still reports it.
    #[test]
    fn raw_rule_names_sees_names_merge_rules_claims_but_drops() {
        let dir = std::env::temp_dir().join(format!("omamori-rawnames-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
[[rules]]
name = "well-formed"
command = "ls"
action = "block"

[[rules]]
name = "malformed-no-command"
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let raw = raw_rule_names(&path).unwrap();
        assert!(raw.contains("well-formed"));
        assert!(
            raw.contains("malformed-no-command"),
            "raw_rule_names must see a malformed entry's name"
        );

        let result = load_config(Some(&path)).unwrap();
        assert!(
            !result.degraded,
            "a malformed custom rule alone must not degrade the config"
        );
        let merged_names: std::collections::HashSet<&str> = result
            .config
            .rules
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert!(merged_names.contains("well-formed"));
        assert!(
            !merged_names.contains("malformed-no-command"),
            "the merged set must NOT contain the malformed entry — this is exactly why \
             config add's duplicate check cannot rely on the merged set alone"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_preserves_all_defaults_when_no_user_rules() {
        let mut warnings = Vec::new();
        let merged = merge_rules(default_rules(), &[], &no_overrides(), &mut warnings);
        assert_eq!(merged.len(), default_rules().len());
        assert!(warnings.is_empty());
    }

    #[test]
    fn a_built_in_rule_stays_on_with_its_own_action_unless_set_to_block() {
        for built_in in default_rules() {
            for action in [
                ActionKind::LogOnly,
                ActionKind::Trash,
                ActionKind::MoveTo,
                ActionKind::StashThenExec,
                ActionKind::Block,
            ] {
                for destination in [None, Some("/Users/you/quarantine".to_string())] {
                    let refused = action != ActionKind::Block && action != built_in.action;
                    let ignored = refused || destination.is_some();
                    let user_rules = vec![UserRule {
                        name: built_in.name.clone(),
                        command: None,
                        action: Some(action.clone()),
                        enabled: None,
                        destination,
                        match_all: None,
                        match_any: None,
                        message: None,
                        subcommand: None,
                    }];
                    let mut warnings = Vec::new();
                    let mut merged =
                        merge_rules(default_rules(), &user_rules, &no_overrides(), &mut warnings);
                    validate_rules(&mut merged, &mut warnings);

                    let rule = merged.iter().find(|r| r.name == built_in.name).unwrap();
                    let expected = match action {
                        ActionKind::Block => &ActionKind::Block,
                        _ => &built_in.action,
                    };
                    let case = format!("{} set to {action:?}: {warnings:?}", rule.name);
                    assert!(rule.enabled, "{case}");
                    assert_eq!(&rule.action, expected, "{case}");
                    assert_eq!(warnings.len(), usize::from(ignored), "{case}");
                    let warning = warnings.concat();
                    let named = format!("`action = \"{}\"`", action.as_str());
                    assert_eq!(
                        warning.contains(&format!("ignored: {named}")),
                        refused,
                        "{case}"
                    );
                    assert_eq!(
                        warning.contains("Move files to a custom directory"),
                        refused && action == ActionKind::MoveTo,
                        "{case}"
                    );
                }
            }
        }
    }

    #[test]
    fn merge_core_rule_message_override_allowed() {
        let user_rules = vec![UserRule {
            name: "git-push-force-block".to_string(),
            command: None,
            action: None,
            enabled: None,
            destination: None,
            match_all: None,
            match_any: None,
            message: Some("my custom message".to_string()),
            subcommand: None,
        }];
        let mut warnings = Vec::new();
        let merged = merge_rules(default_rules(), &user_rules, &no_overrides(), &mut warnings);

        let rule = merged
            .iter()
            .find(|r| r.name == "git-push-force-block")
            .unwrap();
        assert_eq!(rule.message.as_deref(), Some("my custom message"));
        // No warnings for message-only override
        assert!(
            warnings.is_empty(),
            "no warnings for message override: {warnings:?}"
        );
    }

    #[test]
    fn validate_move_to_without_destination_disables_rule() {
        let mut rules = vec![RuleConfig::new(
            "bad",
            "rm",
            ActionKind::MoveTo,
            Vec::new(),
            Vec::new(),
            None,
        )];
        let mut warnings = Vec::new();
        validate_rules(&mut rules, &mut warnings);
        assert!(warnings.iter().any(|w| w.contains("no `destination`")));
        assert!(!rules[0].enabled); // rule gets disabled
    }

    #[test]
    fn validate_destination_on_non_move_to_warns() {
        // NOTE: must not be `/tmp/...` (macOS: `/tmp` -> `/private/tmp`) or
        // `/home/...` (macOS: `/home` -> `/System/Volumes/Data/home`) — both
        // canonicalize under a blocked prefix (`/private`, `/System`).
        // `resolve_for_prefix_check`'s ancestor walk now correctly resolves
        // this even for a nonexistent leaf (#391), which would disable the
        // rule via the *separate* prefix-block check below — defeating this
        // test, which exists to cover the unrelated "destination is ignored"
        // warning path (action != move-to) in isolation. `target/test-scratch`
        // under the repo checkout is never under a blocked prefix.
        let scratch = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-scratch")
            .join("validate-destination-non-move-to-warns")
            .join("x");
        let mut rules = vec![
            RuleConfig::new(
                "weird",
                "rm",
                ActionKind::Trash,
                Vec::new(),
                Vec::new(),
                None,
            )
            .with_destination(scratch.display().to_string()),
        ];
        let mut warnings = Vec::new();
        validate_rules(&mut rules, &mut warnings);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("destination is ignored"))
        );
        assert!(rules[0].enabled); // rule stays enabled (just a warning)
    }

    #[test]
    fn validate_relative_destination_disables_rule() {
        let mut rules = vec![
            RuleConfig::new(
                "rel",
                "rm",
                ActionKind::MoveTo,
                Vec::new(),
                Vec::new(),
                None,
            )
            .with_destination("relative/path".to_string()),
        ];
        let mut warnings = Vec::new();
        validate_rules(&mut rules, &mut warnings);
        assert!(warnings.iter().any(|w| w.contains("not an absolute path")));
        assert!(!rules[0].enabled); // rule gets disabled
    }

    #[test]
    fn validate_symlink_destination_disables_rule() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("omamori-symdest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real_dir = dir.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let link = dir.join("link");
        symlink(&real_dir, &link).unwrap();

        let mut rules = vec![
            RuleConfig::new(
                "sym",
                "rm",
                ActionKind::MoveTo,
                Vec::new(),
                Vec::new(),
                None,
            )
            .with_destination(link.display().to_string()),
        ];
        let mut warnings = Vec::new();
        validate_rules(&mut rules, &mut warnings);
        assert!(
            warnings.iter().any(|w| w.contains("is a symlink")),
            "expected symlink warning, got: {warnings:?}"
        );
        assert!(!rules[0].enabled);

        let _ = std::fs::remove_dir_all(dir);
    }

    // -----------------------------------------------------------------------
    // #391: resolve_for_prefix_check (shape enumeration: V-002, V-012, V-016)
    // -----------------------------------------------------------------------

    #[test]
    fn resolve_for_prefix_check_blocks_nonexistent_subdir_under_blocked_prefix() {
        // The #391 bug: a nonexistent path under a blocked prefix used to
        // silently pass because `Path::canonicalize()` requires the whole
        // path to exist. Walking up to the nearest existing ancestor (`/etc`,
        // which on macOS is itself a symlink to `/private/etc`) and rejoining
        // the missing tail must still land under a blocked prefix (`/etc` on
        // Linux, `/private` on macOS — either way `BLOCKED_DESTINATION_PREFIXES`
        // catches it).
        let path = Path::new("/etc/omamori-test-made-up-name-xyz");
        let resolved = resolve_for_prefix_check(path, PathResolutionMode::AllowMissingTail)
            .expect("root always canonicalizes, so an ancestor must be found");
        assert!(
            BLOCKED_DESTINATION_PREFIXES
                .iter()
                .any(|prefix| resolved.starts_with(prefix)),
            "expected resolution under a blocked prefix, got {}",
            resolved.display()
        );
    }

    #[test]
    fn resolve_for_prefix_check_allows_segment_boundary_confusables() {
        // `str::starts_with("/etc")` would wrongly block these; `Path::starts_with`
        // is segment-aware and must not.
        for candidate in [
            "/usr-local/omamori-test-nonexistent",
            "/etcetera/omamori-test-nonexistent",
            "/vartmp/omamori-test-nonexistent",
            "/binary/omamori-test-nonexistent",
            "/private-data/omamori-test-nonexistent",
        ] {
            let resolved = resolve_for_prefix_check(
                Path::new(candidate),
                PathResolutionMode::AllowMissingTail,
            )
            .unwrap_or_else(|e| panic!("expected a resolution for {candidate}, got: {e}"));
            let blocked = BLOCKED_DESTINATION_PREFIXES
                .iter()
                .any(|prefix| resolved.starts_with(prefix));
            assert!(
                !blocked,
                "{candidate} resolved to {} and was wrongly treated as blocked",
                resolved.display()
            );
        }
    }

    /// Codex Round 1 test-adversarial finding: the test above calls
    /// `resolve_for_prefix_check` and re-implements its own `Path::starts_with`
    /// comparison inline — it does NOT exercise the production comparator in
    /// `validate_destination` itself. A regression there (e.g. reverting to
    /// `canonical.to_string_lossy().starts_with(prefix)`, the pre-#391
    /// pattern) would not be caught by that test alone. This test calls
    /// `validate_destination` directly for the same segment-boundary
    /// confusables.
    #[test]
    fn validate_destination_allows_segment_boundary_confusables() {
        for candidate in [
            "/usr-local/omamori-test-nonexistent",
            "/etcetera/omamori-test-nonexistent",
            "/vartmp/omamori-test-nonexistent",
            "/binary/omamori-test-nonexistent",
            "/private-data/omamori-test-nonexistent",
        ] {
            let mut warnings = Vec::new();
            assert!(
                validate_destination(candidate, "seg-boundary-test", &mut warnings),
                "{candidate} must be accepted by validate_destination, got warnings: {warnings:?}"
            );
            assert!(
                warnings.is_empty(),
                "{candidate} must not produce any warning: {warnings:?}"
            );
        }
    }

    #[test]
    fn resolve_for_prefix_check_folds_parent_traversal_before_prefix_test() {
        // `/tmp/<nonexistent>/../../etc/<nonexistent>` must resolve under
        // `/etc` (blocked) — proving the lexical fold runs on the full
        // ancestor-joined path, not just the raw (pre-fold) tail.
        let path = Path::new("/tmp/omamori-test-fold-a/../../etc/omamori-test-fold-b");
        let resolved = resolve_for_prefix_check(path, PathResolutionMode::AllowMissingTail)
            .expect("ancestor resolution must succeed");
        assert!(
            resolved.starts_with("/etc") || resolved.starts_with("/private"),
            "expected `..` to fold onto /etc (or macOS's /private/etc), got {}",
            resolved.display()
        );
        assert!(
            !resolved.to_string_lossy().contains(".."),
            "resolved path must not retain literal `..`: {}",
            resolved.display()
        );
    }

    #[test]
    fn resolve_for_prefix_check_resolves_symlink_ancestor() {
        use std::os::unix::fs::symlink;
        let dir =
            std::env::temp_dir().join(format!("omamori-prefix-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real_target = dir.join("real-etc-standin");
        std::fs::create_dir_all(&real_target).unwrap();
        let link = dir.join("link");
        symlink(&real_target, &link).unwrap();

        // Nonexistent leaf under a symlinked (existing) intermediate ancestor.
        let path = link.join("nonexistent-leaf");
        let resolved = resolve_for_prefix_check(&path, PathResolutionMode::AllowMissingTail)
            .expect("existing symlink ancestor must resolve");
        let expected = real_target.canonicalize().unwrap().join("nonexistent-leaf");
        assert_eq!(
            resolved, expected,
            "expected the symlink ancestor to be resolved to its real target before joining the tail"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_for_prefix_check_require_full_existence_rejects_missing_path() {
        let path = Path::new("/etc/omamori-test-require-full-nonexistent");
        let err = resolve_for_prefix_check(path, PathResolutionMode::RequireFullExistence)
            .expect_err("RequireFullExistence must not fall back to ancestor resolution");
        // Codex Round 1 removed-behavior audit finding: the underlying OS
        // error detail must survive, not just a bare failure.
        assert!(
            err.contains("cannot be verified"),
            "expected the underlying canonicalize error to be preserved, got: {err}"
        );
    }

    #[test]
    fn default_rules_all_enabled() {
        for rule in default_rules() {
            assert!(
                rule.enabled,
                "rule {} should be enabled by default",
                rule.name
            );
        }
    }

    /// /code-review finding: `core_rule_names()` (config.rs:770) is a
    /// hand-maintained literal list, separate from `default_rules()`'s
    /// `.with_builtin(true)` markers — nothing enforces they stay in sync.
    /// If a future builtin rule is added to `default_rules()` without also
    /// adding its name here, `config_cmd::is_core_rule()` (which is what
    /// `config add`'s DI-13 shadow-rejection relies on) would silently miss
    /// it: `config add <that-name> ...` would pass the shadow check, get
    /// merged into the existing builtin rule via `apply_user_overrides`'s
    /// `is_builtin` branch (which only honors `message` and `action = "block"`),
    /// and `config add` would report
    /// success for a rule that never actually takes effect. A type-level fix
    /// (deriving `core_rule_names()` from `default_rules()`) would require
    /// changing its `Vec<&'static str>` return type, which touches
    /// `break_glass.rs`/`break_glass_cmd.rs`'s DI-13 non-bypassable-rule
    /// validation — well outside this PR's diff. Pin the invariant instead.
    #[test]
    fn core_rule_names_matches_default_rules_builtin_set() {
        let mut from_core_rule_names: Vec<&str> = core_rule_names();
        from_core_rule_names.sort_unstable();

        let defaults = default_rules();
        let mut from_default_rules: Vec<String> = defaults
            .iter()
            .filter(|r| r.is_builtin)
            .map(|r| r.name.clone())
            .collect();
        from_default_rules.sort();

        assert_eq!(
            from_core_rule_names, from_default_rules,
            "core_rule_names() and default_rules()'s is_builtin set have drifted apart — \
             update core_rule_names() to match"
        );
        assert!(
            defaults.iter().all(|r| r.is_builtin),
            "default_rules() must contain only builtin rules"
        );
    }

    /// DI-13: omamori self-protect rules must exist in `default_rules()`.
    /// PR1c will relax Phase 1A verb-pattern substring match for `omamori`
    /// subcommands; without these Phase 2 builtin rules a real `omamori
    /// config disable` invocation would not be caught.
    #[test]
    fn default_rules_includes_omamori_self_protect_eight_rules() {
        let rules = default_rules();
        let required: &[&str] = &[
            "omamori-config-modify-block",
            "omamori-uninstall-block",
            "omamori-init-force-block",
            "omamori-override-block",
            "omamori-doctor-fix-block",
            "omamori-explain-block",
            "omamori-break-glass-block",
            "omamori-audit-key-rotate-block",
        ];
        for name in required {
            let rule = rules
                .iter()
                .find(|r| r.name == *name)
                .unwrap_or_else(|| panic!("default_rules() must include {}", name));
            assert_eq!(
                rule.command, "omamori",
                "{} must target program 'omamori'",
                name
            );
            assert!(
                matches!(rule.action, ActionKind::Block),
                "{} must use Block action",
                name
            );
            assert!(rule.is_builtin, "{} must be marked as builtin", name);
            assert!(rule.enabled, "{} must be enabled by default", name);
        }
    }

    /// DI-13 parity (PR-C2, #325): pin the exact `match_any`/`subcommand` of
    /// `omamori-config-modify-block`, not just that the rule exists. A test
    /// that only checks presence would not catch someone re-adding "disable"
    /// and "enable" without "add" (or dropping the `subcommand` gate, which
    /// would turn this into a much broader — and false-positive-prone —
    /// match against any argument anywhere).
    #[test]
    fn omamori_config_modify_block_match_any_covers_add() {
        let rules = default_rules();
        let rule = rules
            .iter()
            .find(|r| r.name == "omamori-config-modify-block")
            .expect("omamori-config-modify-block must exist");
        assert_eq!(
            rule.subcommand.as_deref(),
            Some("config"),
            "must gate on args[0] == \"config\""
        );
        let mut match_any = rule.match_any.clone();
        match_any.sort();
        assert_eq!(
            match_any,
            vec![
                "add".to_string(),
                "disable".to_string(),
                "enable".to_string(),
            ],
            "match_any must be exactly {{add, disable, enable}}, not a superset or subset"
        );
    }

    /// #387 DI-13 parity: pin the exact `subcommand`/`match_all`/`match_any`/
    /// `message` of `omamori-audit-key-rotate-block`, not just that the rule
    /// exists (Codex adversarial test review, R1). A presence-only check
    /// would not catch someone broadening `match_all` to `match_any`
    /// (which would false-block `audit show --rule key`), or narrowing it
    /// to `match_all=["key"]` alone (which would over-broadly cover every
    /// future `audit key <verb>`), or dropping the `subcommand` gate.
    #[test]
    fn omamori_audit_key_rotate_block_has_exact_shape() {
        let rules = default_rules();
        let rule = rules
            .iter()
            .find(|r| r.name == "omamori-audit-key-rotate-block")
            .expect("omamori-audit-key-rotate-block must exist");
        assert_eq!(
            rule.subcommand.as_deref(),
            Some("audit"),
            "must gate on args[0] == \"audit\""
        );
        assert_eq!(
            rule.match_all,
            vec!["key".to_string(), "rotate".to_string()],
            "match_all must be exactly [key, rotate] — match_any would false-block \
             read commands like `audit show --rule key`; match_all=[\"key\"] alone \
             would over-broadly cover future non-mutating `audit key <verb>` commands"
        );
        assert!(
            rule.match_any.is_empty(),
            "match_any must stay empty — this rule is expressed entirely via match_all"
        );
        assert_eq!(
            rule.message.as_deref(),
            Some(
                "omamori blocked audit key rotation via AI — only the user can rotate the \
                 signing key, from their own terminal"
            ),
            "the reason is read first by the agent, so it must not tell its reader to run \
             the rotation (#393)"
        );
    }

    /// #387: `match_all` is position-independent by construction
    /// (`rule_matches` checks token presence via `.any()`, not adjacency) —
    /// pin that this is the intended contract for the new rule, not an
    /// accident of the current implementation. `match_all=["key","rotate"]`
    /// was chosen specifically because match_all's order-independence makes
    /// a positional-adjacency primitive unnecessary here.
    #[test]
    fn omamori_audit_key_rotate_block_matches_regardless_of_token_order() {
        use crate::rules::{CommandInvocation, match_rule};
        let rules = default_rules();
        let inv = CommandInvocation::new(
            "omamori".to_string(),
            vec!["audit".to_string(), "rotate".to_string(), "key".to_string()],
        );
        let matched = match_rule(&rules, &inv);
        assert_eq!(
            matched.map(|r| r.name.as_str()),
            Some("omamori-audit-key-rotate-block"),
            "match_all must match \"key\"/\"rotate\" regardless of their relative order"
        );
    }

    /// #387 known limitation (documented, not fixed — same structural gap
    /// the other 7 omamori-*-block rules accept): `match_all`'s
    /// position-independent semantics mean a read-only command that happens
    /// to carry both tokens as flag *values* also matches. No `RuleConfig`
    /// primitive expresses "these two tokens must be the literal verb at
    /// args[1]/args[2]" today. This test pins the current (accepted)
    /// behavior explicitly rather than leaving it as an untested comment —
    /// if a future change to `rule_matches` narrows this, this test should
    /// be updated to assert non-match instead.
    #[test]
    fn omamori_audit_key_rotate_block_known_limitation_flag_value_collision() {
        use crate::rules::{CommandInvocation, match_rule};
        let rules = default_rules();
        let inv = CommandInvocation::new(
            "omamori".to_string(),
            vec![
                "audit".to_string(),
                "show".to_string(),
                "--rule".to_string(),
                "key".to_string(),
                "--action".to_string(),
                "rotate".to_string(),
            ],
        );
        let matched = match_rule(&rules, &inv);
        assert_eq!(
            matched.map(|r| r.name.as_str()),
            Some("omamori-audit-key-rotate-block"),
            "known limitation: `audit show --rule key --action rotate` false-matches \
             because match_all does not distinguish the literal verb from flag values \
             at this position — accepted, not a regression"
        );
    }

    /// Verify each `omamori-*-block` rule actually matches its target invocation
    /// via `match_rule`, independently of Phase 1A `command.contains`.
    #[test]
    fn omamori_self_protect_rules_match_via_phase2() {
        use crate::rules::{CommandInvocation, match_rule};
        let rules = default_rules();
        let cases: &[(&str, &[&str], &str)] = &[
            (
                "omamori",
                &["config", "disable", "rm-recursive-to-trash"],
                "omamori-config-modify-block",
            ),
            (
                "omamori",
                &["config", "enable", "git-reset-block"],
                "omamori-config-modify-block",
            ),
            (
                "omamori",
                &["config", "add", "my-rule", "--command", "rm"],
                "omamori-config-modify-block",
            ),
            ("omamori", &["uninstall"], "omamori-uninstall-block"),
            ("omamori", &["init", "--force"], "omamori-init-force-block"),
            ("omamori", &["override"], "omamori-override-block"),
            ("omamori", &["doctor", "--fix"], "omamori-doctor-fix-block"),
            (
                "omamori",
                &["explain", "rm", "-rf", "/"],
                "omamori-explain-block",
            ),
            (
                "omamori",
                &["break-glass", "--rule", "rm-recursive-to-trash"],
                "omamori-break-glass-block",
            ),
            (
                "omamori",
                &["audit", "key", "rotate"],
                "omamori-audit-key-rotate-block",
            ),
        ];
        for (program, args, expected) in cases {
            let inv = CommandInvocation::new(
                program.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            );
            let matched = match_rule(&rules, &inv);
            assert!(
                matched.is_some(),
                "command `{} {:?}` should match a rule",
                program,
                args
            );
            assert_eq!(
                matched.unwrap().name,
                *expected,
                "command `{} {:?}` should match `{}`",
                program,
                args,
                expected
            );
        }
    }

    /// DI-13 false-positive regression guard. The `omamori-*-block` rules use
    /// `subcommand` constraint so that arguments at non-subcommand positions
    /// containing protected words do not trigger a false block. Without
    /// `subcommand`, `match_any` would match any argument anywhere.
    /// Codex review (PR1a R1) flagged this as a P2 regression risk.
    #[test]
    fn omamori_self_protect_rules_skip_false_positive_data_args() {
        use crate::rules::{CommandInvocation, match_rule};
        let rules = default_rules();
        // Each command has args[0] != target subcommand, but contains protected
        // words at non-subcommand positions. Should NOT match any omamori-* rule.
        let benign_cases: &[(&str, &[&str])] = &[
            ("omamori", &["exec", "--", "echo", "disable", "config"]),
            ("omamori", &["report", "--by_rule", "uninstall"]),
            ("omamori", &["audit", "show", "--filter", "override"]),
            ("omamori", &["status", "--note", "explain something"]),
            ("omamori", &["init"]), // no --force, must not match init-force-block
            ("omamori", &["doctor"]), // no --fix, must not match doctor-fix-block
            // "add" is a far more common English/CLI verb than
            // disable/enable, so it carries elevated false-positive risk
            // (config add, PR-C2, #325). args[0] != "config" must still gate.
            ("omamori", &["exec", "--", "git", "add", "."]),
            ("omamori", &["report", "--note", "add a rule later"]),
            ("omamori", &["config", "list"]), // real config subcommand, but not "add"
            ("omamori", &["config", "validate"]),
            // #387 V-387-1: audit read commands (show/verify/unknown) must
            // stay allowed in AI environments — only "audit key rotate"
            // (the mutating verb) should be blocked. match_all requires
            // BOTH "key" and "rotate" as exact args, so a single token
            // appearing as a flag *value* on a read command must not match.
            ("omamori", &["audit", "show"]),
            ("omamori", &["audit", "verify"]),
            ("omamori", &["audit", "unknown"]),
            ("omamori", &["audit", "show", "--rule", "key"]),
            ("omamori", &["audit", "show", "--action", "rotate"]),
        ];
        // Known limitation, tracked separately: `audit show --rule key
        // --action rotate` (both tokens present as flag *values*, not the
        // literal verb) DOES false-match `omamori-audit-key-rotate-block`
        // under match_all's position-independent semantics. No `RuleConfig`
        // primitive expresses "these two tokens must be adjacent, positional
        // args[1]/args[2]" today — the same structural gap the other
        // omamori-*-block rules accept for their own match_any fields. This
        // is documented in the PR body rather than silently asserted here.
        for (program, args) in benign_cases {
            let inv = CommandInvocation::new(
                program.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            );
            let matched = match_rule(&rules, &inv);
            if let Some(m) = matched {
                assert!(
                    !m.name.starts_with("omamori-"),
                    "benign command `{} {:?}` must not match self-protect rule `{}`",
                    program,
                    args,
                    m.name
                );
            }
        }
    }

    /// Codex review (PR1a R2) [P2]: user-defined rules in TOML must honor the
    /// `subcommand` field. Earlier `UserRule` was missing this field, silently
    /// dropping it for custom rules. This test pins that user rules can declare
    /// `subcommand` and have it propagate into the resolved Config.
    #[test]
    fn user_rule_with_subcommand_field_is_honored() {
        let toml_str = r#"
[[rules]]
name = "my-custom-block"
command = "mytool"
action = "block"
subcommand = "danger"
match_any = ["--really"]
"#;
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        let rule = config
            .rules
            .iter()
            .find(|r| r.name == "my-custom-block")
            .expect("user-defined rule should be merged");
        assert_eq!(
            rule.subcommand.as_deref(),
            Some("danger"),
            "subcommand field on user rule must be propagated"
        );
    }

    #[test]
    fn user_config_without_detectors_uses_defaults() {
        let toml_str = r#"
[[rules]]
name = "git-push-force-block"
enabled = false
"#;
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        assert!(user.detectors.is_none());
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.detectors.len(), 6); // defaults (claude-code, codex-cli, cursor, gemini-cli, cline, ai-guard-fallback)
    }

    #[test]
    fn user_config_with_custom_detectors_replaces() {
        let toml_str = r#"
[[detectors]]
name = "my-tool"
type = "env_var"
env_key = "MY_TOOL"
env_value = "1"
"#;
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        assert!(user.detectors.is_some());
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.detectors.len(), 1);
        assert_eq!(config.detectors[0].name, "my-tool");
    }

    #[test]
    fn enabled_field_defaults_to_true_in_toml() {
        let toml_str = r#"
[[rules]]
name = "test-rule"
command = "rm"
action = "block"
"#;
        // Parse as full RuleConfig (simulating direct deserialization)
        #[derive(Deserialize)]
        struct Wrapper {
            rules: Vec<RuleConfig>,
        }
        let parsed: Wrapper = toml::from_str(toml_str).unwrap();
        assert!(parsed.rules[0].enabled);
    }

    // --- CI consistency checks (PR 2: config.default.toml ↔ code sync) ---

    #[test]
    fn config_default_toml_rules_match_default_rules() {
        let toml_str = include_str!("../config.default.toml");
        let parsed: Config = toml::from_str(toml_str).unwrap();
        let toml_names: HashSet<&str> = parsed.rules.iter().map(|r| r.name.as_str()).collect();
        let code_rules = default_rules();
        let code_names: HashSet<&str> = code_rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            toml_names,
            code_names,
            "config.default.toml rules and default_rules() are out of sync.\n\
             In TOML only: {:?}\n\
             In code only: {:?}",
            toml_names.difference(&code_names).collect::<Vec<_>>(),
            code_names.difference(&toml_names).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn config_default_toml_detectors_match_default_detectors() {
        let toml_str = include_str!("../config.default.toml");
        let parsed: Config = toml::from_str(toml_str).unwrap();
        let toml_names: HashSet<&str> = parsed.detectors.iter().map(|d| d.name.as_str()).collect();
        let code_detectors = default_detectors();
        let code_names: HashSet<&str> = code_detectors.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            toml_names,
            code_names,
            "config.default.toml detectors and default_detectors() are out of sync.\n\
             In TOML only: {:?}\n\
             In code only: {:?}",
            toml_names.difference(&code_names).collect::<Vec<_>>(),
            code_names.difference(&toml_names).collect::<Vec<_>>(),
        );
    }

    // --- Context default-on (v0.10.9) ---

    #[test]
    fn default_config_has_context_enabled() {
        let config = Config::default();
        assert!(
            config.context.is_some(),
            "context should be enabled by default"
        );
        let ctx = config.context.unwrap();
        assert!(!ctx.regenerable_paths.is_empty());
        assert!(!ctx.protected_paths.is_empty());
        assert!(ctx.git.enabled, "git-aware should be enabled by default");
    }

    #[test]
    fn config_default_toml_context_matches_defaults() {
        let toml_str = include_str!("../config.default.toml");
        let parsed: Config = toml::from_str(toml_str).unwrap();
        let code_ctx = crate::context::ContextConfig::default();
        let toml_ctx = parsed
            .context
            .expect("config.default.toml must have [context]");
        assert_eq!(toml_ctx.regenerable_paths, code_ctx.regenerable_paths);
        assert_eq!(toml_ctx.protected_paths, code_ctx.protected_paths);
        assert_eq!(toml_ctx.git.enabled, code_ctx.git.enabled);
        assert_eq!(toml_ctx.git.timeout_ms, code_ctx.git.timeout_ms);
    }

    #[test]
    fn config_template_roundtrip_has_context() {
        let template = config_template();
        let parsed: Config = toml::from_str(&template).unwrap();
        assert!(
            parsed.context.is_some(),
            "config_template() must produce a TOML with [context] active"
        );
    }

    #[test]
    fn serde_empty_git_section_defaults_enabled_true() {
        let toml_str = "[context]\n[context.git]\n";
        let parsed: Config = toml::from_str(toml_str).unwrap();
        let ctx = parsed.context.expect("[context] should parse");
        assert!(
            ctx.git.enabled,
            "empty [context.git] should default to enabled=true"
        );
    }

    #[test]
    fn existing_config_without_context_stays_none() {
        let toml_str = r#"
[[detectors]]
name = "claude-code"
type = "env_var"
env_key = "CLAUDECODE"
env_value = "1"

[[rules]]
name = "rm-recursive-to-trash"
command = "rm"
action = "trash"
match_any = ["-r", "-rf"]
message = "moved to trash"
"#;
        let parsed: Config = toml::from_str(toml_str).unwrap();
        assert!(
            parsed.context.is_none(),
            "config without [context] section must parse to context: None"
        );
    }

    // --- G-05: write_default_config ---

    #[test]
    fn write_default_config_creates_with_correct_permissions() {
        let dir = std::env::temp_dir().join(format!("omamori-cfg-g05-1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let path = dir.join("config.toml");
        let result = write_default_config(&path, false);
        assert!(result.is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(&path).unwrap();
            assert_eq!(meta.mode() & 0o777, 0o600, "file should be mode 600");
            let dir_meta = fs::metadata(&dir).unwrap();
            assert_eq!(dir_meta.mode() & 0o777, 0o700, "dir should be mode 700");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_default_config_rejects_symlink_target() {
        let dir = std::env::temp_dir().join(format!("omamori-cfg-g05-2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        #[cfg(unix)]
        {
            let real_file = dir.join("real.toml");
            fs::write(&real_file, "real").unwrap();
            let link_path = dir.join("config.toml");
            std::os::unix::fs::symlink(&real_file, &link_path).unwrap();

            let result = write_default_config(&link_path, false);
            assert!(result.is_err());
            let err = format!("{}", result.unwrap_err());
            assert!(err.contains("symlink"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_default_config_force_atomic_write() {
        let dir = std::env::temp_dir().join(format!("omamori-cfg-g05-3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let path = dir.join("config.toml");
        // First create
        write_default_config(&path, false).unwrap();
        let content1 = fs::read_to_string(&path).unwrap();

        // Force overwrite
        let result = write_default_config(&path, true);
        assert!(result.is_ok());
        let content2 = fs::read_to_string(&path).unwrap();
        assert_eq!(content1, content2, "content should be the same template");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_default_config_no_force_errors_on_existing() {
        let dir = std::env::temp_dir().join(format!("omamori-cfg-g05-4-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let path = dir.join("config.toml");
        write_default_config(&path, false).unwrap();

        // Second create without force should fail
        let result = write_default_config(&path, false);
        assert!(result.is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    // --- G-06: load_config permissions ---

    #[test]
    fn load_config_rejects_insecure_permissions() {
        let dir = std::env::temp_dir().join(format!("omamori-cfg-g06-1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let path = dir.join("config.toml");
        fs::write(&path, "[structural]\naction = \"block\"\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

            let result = load_config(Some(&path)).unwrap();
            assert!(
                result.warnings.iter().any(|w| w.contains("permissions")),
                "should warn about insecure permissions"
            );
            assert!(result.degraded, "an insecure config is a degraded load");
            assert_eq!(
                result.config.structural.action,
                StructuralAction::Materialize,
                "the file's own settings are not applied"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    // --- Structural config (#299) ---

    #[test]
    fn structural_default_is_materialize() {
        let config = Config::default();
        assert_eq!(config.structural.action, StructuralAction::Materialize);
    }

    #[test]
    fn structural_action_materialize_parsed() {
        let toml_str = r#"
[structural]
action = "materialize"
"#;
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.action, StructuralAction::Materialize);
        assert!(warnings.is_empty());
    }

    #[test]
    fn structural_action_block_parsed() {
        let toml_str = r#"
[structural]
action = "block"
"#;
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.action, StructuralAction::Block);
        assert!(warnings.is_empty());
    }

    #[test]
    fn structural_action_invalid_falls_back_to_block() {
        let toml_str = r#"
[structural]
action = "typo"
"#;
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.action, StructuralAction::Block);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("not a recognized value") && w.contains("typo")),
            "expected invalid-action warning, got: {warnings:?}"
        );
    }

    #[test]
    fn structural_section_absent_defaults_to_materialize() {
        let toml_str = r#"
[[rules]]
name = "git-push-force-block"
message = "custom"
"#;
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        assert!(user.structural.is_none());
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.action, StructuralAction::Materialize);
    }

    #[test]
    fn structural_section_without_action_defaults_to_materialize() {
        let toml_str = "[structural]\n";
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.action, StructuralAction::Materialize);
        assert!(warnings.is_empty());
    }

    #[test]
    fn config_template_roundtrip_has_structural() {
        let template = config_template();
        assert!(
            template.contains("[structural]"),
            "template must include [structural] section"
        );
        assert!(template.contains("action = \"materialize\""));
    }

    #[test]
    fn config_default_toml_structural_matches_defaults() {
        let toml_str = include_str!("../config.default.toml");
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let raw = user
            .structural
            .expect("config.default.toml must have [structural]");
        assert_eq!(raw.action, "materialize");
        assert_eq!(raw.retention_days, Some(DEFAULT_STAGING_RETENTION_DAYS));
        assert_eq!(raw.max_files, Some(DEFAULT_STAGING_MAX_FILES));
    }

    #[test]
    fn load_config_accepts_secure_permissions() {
        let dir = std::env::temp_dir().join(format!("omamori-cfg-g06-2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let path = dir.join("config.toml");
        // Write a minimal valid config
        fs::write(&path, "# valid config\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

            let result = load_config(Some(&path)).unwrap();
            // No permission warnings
            assert!(
                !result.warnings.iter().any(|w| w.contains("permissions")),
                "should not warn about secure permissions"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_config_that_does_not_parse_sends_init_force_to_a_terminal_without_ai() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("omamori-cfg-unparsed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        fs::write(&path, "[[rules]\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let result = load_config(Some(&path)).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w
                    .contains("run `omamori init --force` directly in your terminal (not via AI)")),
            "{:?}",
            result.warnings
        );
    }

    // --- Staging GC config (#313) ---

    #[test]
    fn structural_defaults_include_retention_and_max_files() {
        let config = Config::default();
        assert_eq!(
            config.structural.retention_days,
            DEFAULT_STAGING_RETENTION_DAYS
        );
        assert_eq!(config.structural.max_files, DEFAULT_STAGING_MAX_FILES);
    }

    #[test]
    fn structural_defaults_are_spec_values() {
        assert_eq!(DEFAULT_STAGING_RETENTION_DAYS, 7);
        assert_eq!(DEFAULT_STAGING_MAX_FILES, 500);
    }

    #[test]
    fn structural_retention_days_zero_disables() {
        let toml_str = "[structural]\nretention_days = 0\n";
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.retention_days, 0);
        assert!(warnings.is_empty());
    }

    #[test]
    fn structural_max_files_zero_disables() {
        let toml_str = "[structural]\nmax_files = 0\n";
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.max_files, 0);
        assert!(warnings.is_empty());
    }

    #[test]
    fn structural_max_files_below_min_clamps_to_10() {
        let toml_str = "[structural]\nmax_files = 3\n";
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.max_files, 10);
        assert!(warnings.iter().any(|w| w.contains("below minimum 10")));
    }

    #[test]
    fn structural_max_files_above_max_clamps() {
        let toml_str = "[structural]\nmax_files = 200000\n";
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.max_files, 100_000);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("exceeds maximum 100000"))
        );
    }

    #[test]
    fn structural_retention_days_above_max_clamps() {
        let toml_str = "[structural]\nretention_days = 5000\n";
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(config.structural.retention_days, 3650);
        assert!(warnings.iter().any(|w| w.contains("exceeds maximum 3650")));
    }

    #[test]
    fn structural_absent_section_uses_retention_defaults() {
        let toml_str = "# no structural section\n";
        let user: UserConfig = toml::from_str(toml_str).unwrap();
        let mut warnings = Vec::new();
        let config = build_merged_config(user, &mut warnings);
        assert_eq!(
            config.structural.retention_days,
            DEFAULT_STAGING_RETENTION_DAYS
        );
        assert_eq!(config.structural.max_files, DEFAULT_STAGING_MAX_FILES);
    }

    #[test]
    fn config_template_roundtrip_has_retention_fields() {
        let template = config_template();
        assert!(template.contains("retention_days = 7"));
        assert!(template.contains("max_files = 500"));
    }

    // -----------------------------------------------------------------
    // default_config_path() HOME-unusable fail-close: an empty/relative
    // HOME must not resolve against CWD, matching the XDG_CONFIG_HOME
    // absoluteness check already applied above it (Codex② finding).
    // -----------------------------------------------------------------

    use crate::test_support::with_home_and_xdg;

    #[test]
    #[serial_test::serial(home_env)]
    fn default_config_path_none_when_home_empty() {
        assert_eq!(with_home_and_xdg(Some(""), default_config_path), None);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn default_config_path_none_when_home_relative() {
        assert_eq!(
            with_home_and_xdg(Some("relative/path"), default_config_path),
            None
        );
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn default_config_path_some_when_home_absolute() {
        assert_eq!(
            with_home_and_xdg(Some("/tmp/omamori-config-path-test"), default_config_path),
            Some(PathBuf::from(
                "/tmp/omamori-config-path-test/.config/omamori/config.toml"
            ))
        );
    }
}
