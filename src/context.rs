use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::rules::{ActionKind, CommandInvocation, RuleConfig, gives};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ContextEvaluation {
    pub action_override: Option<ActionKind>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextConfig {
    #[serde(default = "default_regenerable_paths")]
    pub regenerable_paths: Vec<String>,
    #[serde(default = "default_protected_paths")]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub git: GitContextConfig,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            regenerable_paths: default_regenerable_paths(),
            protected_paths: default_protected_paths(),
            git: GitContextConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitContextConfig {
    #[serde(default = "default_git_enabled")]
    pub enabled: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for GitContextConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_ms: default_timeout_ms(),
        }
    }
}

fn default_timeout_ms() -> u64 {
    100
}

fn default_git_enabled() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Built-in defaults
// ---------------------------------------------------------------------------

pub fn default_regenerable_paths() -> Vec<String> {
    vec![
        "target/".to_string(),
        "node_modules/".to_string(),
        ".next/".to_string(),
        "dist/".to_string(),
        "build/".to_string(),
        "__pycache__/".to_string(),
        ".cache/".to_string(),
    ]
}

pub fn default_protected_paths() -> Vec<String> {
    vec![
        "src/".to_string(),
        "lib/".to_string(),
        ".git/".to_string(),
        ".env".to_string(),
        ".ssh/".to_string(),
    ]
}

/// Paths that can never be classified as regenerable, regardless of config.
/// If a user adds one of these to regenerable_paths, it is silently ignored
/// and a config warning is emitted.
pub const NEVER_REGENERABLE: &[&str] = &["src", "lib", "app", ".git", ".env", ".ssh"];

// ---------------------------------------------------------------------------
// Path normalization
// ---------------------------------------------------------------------------

/// Captures the process's current working directory once, for callers that
/// need a `base: &Path` and have no more specific origin than "wherever the
/// AI tool/user shell currently is". Returns `None` rather than silently
/// substituting something else when the CWD is unresolvable (e.g. deleted
/// out from under the running process) — mirroring [`home_dir`]'s fail-close
/// discipline (#373): an unusable value must not silently change which path
/// a downstream `protected_paths`/`regenerable_paths` match, or a protected-
/// file check, evaluates.
///
/// `base` is security-load-bearing: `is_protected_file_path`
/// (`engine::hook`) resolves relative `file_path`s against it to decide
/// whether an AI tool may write to omamori's own config/hooks/audit files.
/// Callers must construct `base` only from the process's own CWD (this
/// function) or an equivalently trusted origin — never from external input
/// (hook payload fields, arguments meant for the target command, etc.).
// reason: this is the one sanctioned CWD-read entry point (#175); every
// other caller in the crate must go through this function instead.
#[allow(clippy::disallowed_methods)]
pub(crate) fn process_base() -> Option<PathBuf> {
    env::current_dir().ok()
}

// `#460` removed `process_base_or_root`. It applied the `/` fallback
// unconditionally, which is only sound for `protected_paths` patterns that need
// no components from `base` — the gap `#175` documented here and did not close.
// The fallback now lives inside `evaluate_context`, next to the check that
// decides whether it is sound for the config in hand, so callers pass
// `process_base()`'s `Option` through unchanged and no caller re-invents a
// default. `is_protected_file_path` was never routed through it and is
// unaffected: it fails closed on `None` directly (`engine::hook`).

/// Lexical path normalization with an explicit base directory for relative-path
/// resolution: expand `~`, resolve relative paths against `base`, remove `.` and
/// `..`. Does NOT access the filesystem (no symlink resolution).
///
/// `~` expansion uses `home_dir` (fail-close, #373): if `HOME` is unset,
/// empty, or relative, `~/foo` is left untouched rather than falling back to
/// a CWD-relative resolution of `foo` — an unusable `HOME` must not silently
/// change which path a `protected_paths`/`regenerable_paths` match evaluates.
///
/// `base` must be absolute — callers resolve it via `process_base` (or an
/// equivalently trusted origin) before calling. Enforced with a real
/// `assert!` (not `debug_assert!`, so this holds in release builds too):
/// `Path::join` alone never touches the filesystem, so a relative `base`
/// would not make *this* function CWD-dependent — but `resolve_path` (and
/// [`evaluate_context`], which calls it) feed this function's result into
/// `fs::canonicalize`, which silently resolves a still-relative path
/// against the real process CWD. A caller-supplied relative `base` must be
/// caught here, at the one place both call paths share, not left to
/// silently reintroduce the exact CWD dependence this PR (#175) exists to
/// remove (Codex Round 1 review finding).
pub fn normalize_path(path: &str, base: &Path) -> PathBuf {
    assert!(
        base.is_absolute(),
        "normalize_path: base must be absolute, got {base:?} — see module docs"
    );
    // Step 1: ~ expansion
    let path = if let Some(rest) = path.strip_prefix("~/") {
        match home_dir() {
            Some(home) => home.join(rest),
            None => PathBuf::from(path),
        }
    } else {
        PathBuf::from(path)
    };

    // Step 2: relative → absolute (based on explicit base, not process CWD)
    let path = if path.is_relative() {
        base.join(&path)
    } else {
        path
    };

    // Step 3: lexical resolution of .. / . / //
    let mut components: Vec<Component> = Vec::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                if let Some(last) = components.last()
                    && !matches!(last, Component::RootDir)
                {
                    components.pop();
                }
            }
            Component::CurDir => {}
            other => components.push(other),
        }
    }
    components.iter().collect()
}

/// Try to resolve the real path (symlinks included) via `fs::canonicalize`
/// after lexically absolutizing against `base`.
///
/// Because the value passed to `fs::canonicalize` is already absolute, the
/// result is independent of the process CWD — this closes the v0.9.5
/// `multi_target_*` quarantine root cause (#164).
///
/// Returns `(canonical, true)` on success, `(lexical, false)` if the path
/// does not exist. `base` must be absolute (see [`normalize_path`] doc).
pub(crate) fn resolve_path(raw: &str, base: &Path) -> (PathBuf, bool) {
    let lexical = normalize_path(raw, base);
    // canonicalize on the absolute lexical path, not on `raw`, so the result
    // does not depend on the current process CWD.
    match fs::canonicalize(&lexical) {
        Ok(canonical) => (canonical, true),
        Err(_) => (lexical, false),
    }
}

// ---------------------------------------------------------------------------
// HOME resolution (fail-close)
// ---------------------------------------------------------------------------

/// Resolve `$HOME` as an absolute path. `None` when `HOME` is unset, empty,
/// or relative — callers must treat this as "no usable HOME", not silently
/// fall back to the current working directory.
///
/// `env::var_os("HOME")` returns `Some("")` for `HOME=""`, so a bare
/// `?`/`map` chain without the `is_absolute()` filter does not catch the
/// empty-string case (nor a relative value like `HOME=.` or `HOME=rel`).
pub(crate) fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// Resolve `$HOME/.local/share/omamori`. `None` when `HOME` is unusable
/// (see `home_dir`). Single source of truth for this data directory —
/// consumers (heartbeat, break-glass state, staging, audit log default)
/// all fail closed together rather than each re-deriving their own
/// CWD-fallback logic.
pub(crate) fn data_dir() -> Option<PathBuf> {
    home_dir().map(|home| home.join(".local").join("share").join("omamori"))
}

// ---------------------------------------------------------------------------
// Component boundary matching
// ---------------------------------------------------------------------------

/// A path bundled with its pre-collected components, for callers that match
/// several patterns against the same path (#374). [`MatchPath::new`] is the
/// only place the collect happens, so the component slice can never describe
/// a different path than `path` itself — passing path and components as two
/// separate arguments would let them drift apart in a security-load-bearing
/// matcher.
pub(crate) struct MatchPath<'a> {
    path: &'a Path,
    components: Vec<Component<'a>>,
}

impl<'a> MatchPath<'a> {
    pub(crate) fn new(path: &'a Path) -> Self {
        Self {
            path,
            components: path.components().collect(),
        }
    }

    pub(crate) fn path(&self) -> &'a Path {
        self.path
    }

    /// Component-boundary window match against `pattern` — the semantics of
    /// [`path_matches_pattern`], reusing the components collected at
    /// construction instead of re-collecting per pattern.
    pub(crate) fn matches_pattern(&self, pattern: &str) -> bool {
        let pattern_components: Vec<Component> = Path::new(pattern).components().collect();

        if pattern_components.is_empty() {
            return false;
        }

        self.components
            .windows(pattern_components.len())
            .any(|window| window == pattern_components.as_slice())
    }
}

/// Check if `normalized` path contains `pattern` as a contiguous subsequence
/// of path components. This ensures "target" matches "/foo/target/bar" but
/// NOT "/foo/target_dir/bar".
pub fn path_matches_pattern(normalized: &Path, pattern: &str) -> bool {
    MatchPath::new(normalized).matches_pattern(pattern)
}

/// The reason [`evaluate_context`] gives when it refuses to decide Priority 1
/// without a base. Shared so the shim's block message, `explain` and
/// `omamori test` all say the same thing — the three surfaces print
/// `ContextEvaluation::reason` verbatim.
pub const BASE_UNRESOLVABLE_REASON: &str = "the process working directory could not be resolved, and this config has a protected_paths \
     pattern that needs it to match — escalating rather than deciding without it";

/// `#460`: does matching this pattern require components from `base`?
///
/// [`path_matches_pattern`] matches a contiguous window of components. A
/// single-component pattern completes its window out of the target's own
/// components, so the synthetic `/` root that used to stand in for an
/// unresolvable CWD gave the same verdict as the real one. A pattern of two or
/// more components can need the leading part of that window to come from
/// `base` — under the real CWD it matches, under `/` it silently does not, and
/// Priority 1 escalation is skipped. That is the fail-*open* `#175` documented
/// and did not close.
///
/// The rule is uniform: a pattern needs a base exactly when its window is wider
/// than one component.
///
/// **An absolute pattern is not exempt** — a first draft excluded it on the
/// grounds that `normalize_path` never joins `base` onto an already-absolute
/// *target*, which is true and beside the point (Codex review, P1). The
/// dependency runs through the target's resolution, not the pattern's shape:
/// with `protected_paths = ["/tmp/proj/secret"]`, a real CWD of `/tmp/proj` and
/// a relative target `secret`, the target resolves to `/tmp/proj/secret` and
/// matches; against the synthetic root it resolves to `/secret`, which cannot
/// contain a four-component window, and the escalation is skipped. Excluding
/// absolute patterns re-opened, in the exclusion, the same hole this function
/// exists to close. `RootDir` therefore counts like any other component, which
/// leaves `/` alone at one component — every absolute path starts with it, so
/// that pattern matches with or without a base.
///
/// Two shapes still contribute nothing:
///
/// - **`.`** — `CurDir` is dropped by `normalize_path`, so it never appears in
///   a resolved path and cannot widen a window. That keeps
///   `protected_paths = ["."]` at one component — the config `#458` pinned as
///   writable-but-never-matching.
/// - **`..`** — `normalize_path` pops `ParentDir` rather than emitting it, so a
///   pattern carrying one can never window-match anything, with or without a
///   base. Treating it as needing `base` would fail closed for a pattern that
///   is inert either way.
fn pattern_needs_base(pattern: &str) -> bool {
    let mut significant = 0usize;
    for component in Path::new(pattern).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => return false,
            _ => significant += 1,
        }
    }
    significant >= 2
}

/// Check if a path matches any pattern in a list.
fn matches_any_pattern(path: &Path, patterns: &[String]) -> Option<String> {
    // #374: same one-path × many-patterns shape as PROTECTED_FILE_PATTERNS —
    // collect the path's components once, not once per pattern.
    let match_path = MatchPath::new(path);
    for pattern in patterns {
        if match_path.matches_pattern(pattern) {
            return Some(pattern.clone());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// NEVER_REGENERABLE validation
// ---------------------------------------------------------------------------

/// Check if a path pattern conflicts with NEVER_REGENERABLE.
pub fn is_never_regenerable(pattern: &str) -> bool {
    let clean = pattern.trim_end_matches('/');
    NEVER_REGENERABLE.contains(&clean)
}

/// Validate regenerable_paths against NEVER_REGENERABLE.
/// Returns warnings for conflicting patterns.
pub fn validate_regenerable_paths(paths: &[String]) -> Vec<String> {
    let mut warnings = Vec::new();
    for path in paths {
        if is_never_regenerable(path) {
            warnings.push(format!(
                "regenerable_paths pattern \"{}\" conflicts with protected system path; pattern ignored for security",
                path
            ));
        }
    }
    warnings
}

/// Filter out NEVER_REGENERABLE patterns from a list.
fn effective_regenerable_paths(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter(|p| !is_never_regenerable(p))
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Context evaluation (Tier 1: path-based)
// ---------------------------------------------------------------------------

/// Evaluate context for a matched rule.
///
/// Evaluation priority (highest first):
/// 1. protected_paths match on any target → escalate to Block
/// 2. NEVER_REGENERABLE patterns are dropped from regenerable_paths
/// 3. Downgrade to LogOnly:
///    - for an `rm` rule, only when every path `rm` would remove — both the entry and
///      what it resolves to, resolved the way the kernel resolves it — is
///      regenerable, or, for a trash rule, below the user's temporary
///      directory. Never when the working directory is unresolvable.
///    - for any other rule, a regenerable target that canonicalizes is enough,
///      but `git clean` needs every target to be regenerable.
/// 4. Otherwise → keep original
///
/// For the protected check and for rules other than `rm`, relative target
/// paths in `invocation` are resolved against `base` via `resolve_path`; an
/// `rm` downgrade resolves `base` joined with each operand through `realpath`.
/// Either way the verdict does not depend on the process CWD.
/// `base` must be absolute (see [`normalize_path`] doc) — callers resolve it
/// via `process_base`/`process_base_or_root` before calling. Priority 1
/// (protected_paths) matches on path components, so it still functions
/// against `process_base_or_root`'s synthetic `/` fallback for the default,
/// single-component `protected_paths` entries; see that function's doc for
/// the narrower multi-component-entry caveat this does *not* cover.
pub fn evaluate_context(
    invocation: &CommandInvocation,
    rule: &RuleConfig,
    config: &ContextConfig,
    base: Option<&Path>,
) -> ContextEvaluation {
    let targets = invocation.path_targets();
    let base_known = base.is_some();

    // `#460`: the `/` fallback for an unresolvable CWD used to live in
    // `process_base_or_root` and applied unconditionally. It is only sound for
    // patterns that need no components from `base` (see `pattern_needs_base`),
    // so the decision moved in here — one place decides, instead of three
    // callers each re-deriving the same condition.
    let base = match base {
        Some(base) => {
            // Real `assert!`, not `debug_assert!` — see `normalize_path`'s doc
            // for why (this also protects the empty-`targets` early return
            // below, which never reaches `resolve_path`'s own transitive check).
            assert!(
                base.is_absolute(),
                "evaluate_context: base must be absolute, got {base:?} — see module docs"
            );
            base
        }
        None => {
            // Fail closed only where the gap actually is. A relative target is
            // what would be resolved against `base`; an absolute one never
            // consults it. Both conditions have to hold, so the default
            // config — whose `protected_paths` entries are all single
            // component — reaches the fallback below exactly as before.
            let needs_base = config.protected_paths.iter().any(|p| pattern_needs_base(p));
            let has_relative_target = targets.iter().any(|t| Path::new(t).is_relative());
            if needs_base && has_relative_target {
                return ContextEvaluation {
                    action_override: Some(ActionKind::Block),
                    reason: BASE_UNRESOLVABLE_REASON.to_string(),
                };
            }
            Path::new("/")
        }
    };

    if targets.is_empty() {
        return ContextEvaluation {
            action_override: None,
            reason: "no target paths to evaluate".to_string(),
        };
    }

    // Priority 1 is checked for every target before any downgrade, so a
    // regenerable path cannot shadow a later protected one (`rm -rf target/ src/`).
    for target in &targets {
        let (resolved, _) = resolve_path(target, base);
        if let Some(pattern) = matches_any_pattern(&resolved, &config.protected_paths) {
            return ContextEvaluation {
                action_override: Some(ActionKind::Block),
                reason: format!("protected path (matched: {})", pattern),
            };
        }
    }

    let effective_regenerable = effective_regenerable_paths(&config.regenerable_paths);
    let regenerable = |target: &&str| {
        matches_any_pattern(&resolve_path(target, base).0, &effective_regenerable).is_some()
    };
    // Not on one of several, as for the rules below: `git clean` removes them all.
    if rule.command == "git" && !targets.iter().all(regenerable) {
        return ContextEvaluation {
            action_override: None,
            reason: NO_PATTERN_REASON.to_string(),
        };
    }
    if rule.command != "rm" {
        return any_target_regenerable(&targets, base, &effective_regenerable);
    }

    let downgrade = if base_known {
        let temp_dir = (rule.action == ActionKind::Trash)
            .then(user_temp_dir)
            .flatten();
        rm_downgrade(
            &invocation.args,
            base,
            &effective_regenerable,
            temp_dir.as_deref(),
        )
    } else {
        None
    };

    match downgrade {
        Some(reason) => ContextEvaluation {
            action_override: Some(ActionKind::LogOnly),
            reason,
        },
        // One reason for every "not downgraded" outcome: the shim warns on any
        // other reason, which would fire on an agent's every ordinary `rm -rf`.
        None => ContextEvaluation {
            action_override: None,
            reason: NO_PATTERN_REASON.to_string(),
        },
    }
}

// Not reworded: the shim stays quiet only for reasons containing "no context
// pattern", and every other reason prints a warning.
const NO_PATTERN_REASON: &str = "no context pattern matched";

pub const USER_TEMP_DIR_REASON: &str = "inside the user's temporary directory";

// Requiring every target here would count `chmod`'s mode, `find`'s predicates
// and `rsync`'s source as targets and stop every downgrade of those rules.
fn any_target_regenerable(targets: &[&str], base: &Path, patterns: &[String]) -> ContextEvaluation {
    let mut result = ContextEvaluation {
        action_override: None,
        reason: NO_PATTERN_REASON.to_string(),
    };
    for target in targets {
        let (resolved, canonicalized) = resolve_path(target, base);
        if result.action_override.is_none()
            && let Some(pattern) = matches_any_pattern(&resolved, patterns)
        {
            result = if canonicalized {
                ContextEvaluation {
                    action_override: Some(ActionKind::LogOnly),
                    reason: format!("regenerable path (matched: {})", pattern),
                }
            } else {
                ContextEvaluation {
                    action_override: None,
                    reason: format!(
                        "regenerable pattern matched ({}) but path could not be resolved; keeping original action",
                        pattern
                    ),
                }
            };
        }
    }
    result
}

// Not `non_flag_args`: it reads only past a `--` and skips later words that
// start with `-`, and `rm` removes both. A lone `-` is an operand too.
fn rm_operands(args: &[String]) -> &[String] {
    for (i, arg) in args.iter().enumerate() {
        if arg == "--" {
            return &args[i + 1..];
        }
        if arg == "-" || !arg.starts_with('-') {
            return &args[i..];
        }
    }
    &[]
}

enum Removal {
    Nothing,
    At { entry: PathBuf, resolved: PathBuf },
}

fn removal(raw: &str, base: &Path) -> Option<Removal> {
    if raw.is_empty() {
        return None;
    }
    // Not `normalize_path`: folding `..` before following links, or expanding
    // `~` from `HOME`, names a different path than the one `rm` removes.
    let path = base.join(raw);
    let name = path.file_name()?;
    let entry = fs::canonicalize(path.parent()?).ok()?.join(name);
    match fs::symlink_metadata(&entry) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Removal::Nothing),
        Err(_) => return None,
    }
    let resolved = fs::canonicalize(&path).ok()?;
    Some(Removal::At { entry, resolved })
}

fn rm_downgrade(
    args: &[String],
    base: &Path,
    regenerable: &[String],
    temp_dir: Option<&Path>,
) -> Option<String> {
    let below = |path: &Path, root: &Path| path.starts_with(root) && path != root;
    let mut reason = None;
    for raw in rm_operands(args) {
        let Removal::At { entry, resolved } = removal(raw, base)? else {
            continue;
        };
        let regenerable_pattern = matches_any_pattern(&entry, regenerable)
            .filter(|_| matches_any_pattern(&resolved, regenerable).is_some());
        let this = if let Some(pattern) = regenerable_pattern {
            format!("regenerable path (matched: {pattern})")
        } else if temp_dir.is_some_and(|root| below(&entry, root) && below(&resolved, root)) {
            USER_TEMP_DIR_REASON.to_string()
        } else {
            return None;
        };
        reason.get_or_insert(this);
    }
    reason
}

#[cfg(target_os = "macos")]
pub(crate) fn user_temp_dir() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: `confstr` writes at most `buf.len()` bytes, NUL included.
    let len = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if len == 0 || len > buf.len() {
        return None;
    }
    let value = std::ffi::CStr::from_bytes_until_nul(&buf).ok()?;
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    validate_user_temp_dir(
        Path::new(std::ffi::OsStr::from_bytes(value.to_bytes())),
        uid,
    )
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn user_temp_dir() -> Option<PathBuf> {
    None
}

// Not trusted as returned: only `/var/folders/<a>` is root's and the directories
// below it are the user's, so `T` itself can be swapped for a link, and confstr
// can fall back to `TMPDIR`. The canonical shape check catches both.
#[cfg(target_os = "macos")]
fn validate_user_temp_dir(candidate: &Path, uid: u32) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let canonical = fs::canonicalize(candidate).ok()?;
    let parts: Vec<Component> = canonical.components().collect();
    let shaped = matches!(
        parts.as_slice(),
        [Component::RootDir, Component::Normal(p), Component::Normal(v), Component::Normal(f), Component::Normal(_), Component::Normal(_), Component::Normal(t)]
            if *p == "private" && *v == "var" && *f == "folders" && *t == "T"
    );
    let meta = fs::symlink_metadata(&canonical).ok()?;
    (shaped && meta.is_dir() && meta.uid() == uid).then_some(canonical)
}

// ---------------------------------------------------------------------------
// Git-aware evaluation (Tier 2)
// ---------------------------------------------------------------------------

/// Git env vars that must be removed from subprocess to prevent spoofing (T4).
const GIT_SPOOFABLE_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
];

fn prepare_git_command(
    cmd: &mut std::process::Command,
    detector_env_keys: &[String],
    cwd: Option<&Path>,
    injected_env: &[(&str, &str)],
) {
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }

    for (key, value) in injected_env {
        cmd.env(key, value);
    }

    // Remove AI detector env vars (self-interference prevention)
    for key in detector_env_keys {
        cmd.env_remove(key);
    }
    // Remove git spoofable env vars (T4 defense)
    for key in GIT_SPOOFABLE_ENV_VARS {
        cmd.env_remove(key);
    }
}

/// Query `git status --porcelain` with timeout and env var sanitization.
/// Returns Ok(output) on success, Err(reason) on failure/timeout.
fn git_status_porcelain(
    detector_env_keys: &[String],
    timeout_ms: u64,
    cwd: Option<&Path>,
    injected_env: &[(&str, &str)],
) -> Result<String, String> {
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    let mut cmd = Command::new("git");
    // `--untracked-files=normal` overrides a repo's `status.showUntrackedFiles=no`,
    // which would otherwise hide the untracked files `git clean` deletes.
    cmd.args(["status", "--porcelain", "--untracked-files=normal"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    prepare_git_command(&mut cmd, detector_env_keys, cwd, injected_env);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn git: {e}"))?;

    let (tx, rx) = mpsc::channel();
    let child_stdout = child.stdout.take();

    std::thread::spawn(move || {
        use std::io::Read;
        let mut output = String::new();
        if let Some(mut stdout) = child_stdout {
            let _ = stdout.read_to_string(&mut output);
        }
        let _ = tx.send(output);
    });

    match rx.recv_timeout(Duration::from_millis(timeout_ms)) {
        Ok(output) => {
            let _ = child.wait(); // reap
            Ok(output)
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait(); // reap zombie
            Err(format!("git status timed out after {}ms", timeout_ms))
        }
    }
}

/// Whether the command may act on a repository other than the one
/// `git status` would report on here.
///
/// `git status` below runs in the cwd with [`GIT_SPOOFABLE_ENV_VARS`] removed
/// (T4), but the command itself follows its own global options (`-C`,
/// `--git-dir`, ...) and inherits those variables. When either is present the
/// "no changes, so log-only" downgrade would judge one repository and let the
/// command destroy another, so it is not applied. Deliberately does not read
/// what the options say: any global option at all is enough, so a misread
/// option can only keep the stash, never skip it.
fn command_may_act_elsewhere(
    invocation: &CommandInvocation,
    injected_env: &[(&str, &str)],
) -> bool {
    invocation.args.first().is_some_and(|a| a.starts_with('-'))
        || GIT_SPOOFABLE_ENV_VARS
            .iter()
            .any(|key| env::var_os(key).is_some() || injected_env.iter().any(|(k, _)| k == key))
}

/// Check if we're inside a git repository.
fn is_inside_git_repo(
    detector_env_keys: &[String],
    cwd: Option<&Path>,
    injected_env: &[(&str, &str)],
) -> bool {
    use std::process::{Command, Stdio};

    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", "--is-inside-work-tree"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    prepare_git_command(&mut cmd, detector_env_keys, cwd, injected_env);

    cmd.status().map(|s| s.success()).unwrap_or(false)
}

/// Evaluate git context for a matched rule.
/// Only applies to git commands (reset --hard, clean).
/// Returns None if git-aware is disabled or not applicable.
fn evaluate_git_context_in_dir(
    invocation: &CommandInvocation,
    config: &GitContextConfig,
    detector_env_keys: &[String],
    cwd: Option<&Path>,
    injected_env: &[(&str, &str)],
) -> Option<ContextEvaluation> {
    if !config.enabled {
        return None;
    }

    // Only evaluate git commands
    if invocation.program != "git" {
        return None;
    }

    if command_may_act_elsewhere(invocation, injected_env) {
        return Some(ContextEvaluation {
            action_override: None,
            reason: "the command selects its repository with a global option or a GIT_* variable; skipping git-aware evaluation".to_string(),
        });
    }

    // Not inside a git repo → skip (avoid false positives)
    if !is_inside_git_repo(detector_env_keys, cwd, injected_env) {
        return Some(ContextEvaluation {
            action_override: None,
            reason: "not inside a git repository; skipping git-aware evaluation".to_string(),
        });
    }

    let git = invocation.git_command()?;

    // git reset --hard: check for uncommitted changes
    if git.subcommand == "reset" && gives(&git.options, &[], &["hard"]) {
        return match git_status_porcelain(detector_env_keys, config.timeout_ms, cwd, injected_env) {
            Ok(output) if output.trim().is_empty() => Some(ContextEvaluation {
                action_override: Some(ActionKind::LogOnly),
                reason: "no uncommitted changes detected".to_string(),
            }),
            Ok(_) => Some(ContextEvaluation {
                action_override: None,
                reason: "uncommitted changes present; keeping original action".to_string(),
            }),
            Err(reason) => Some(ContextEvaluation {
                action_override: None,
                reason: format!("git status failed ({}); keeping original action", reason),
            }),
        };
    }

    // git clean with force flag: check for untracked files
    let forced_clean = git.subcommand == "clean" && gives(&git.options, &['f'], &["force"]);
    // `git status --porcelain` does not list ignored files, so "no untracked
    // files" says nothing about what `-x` / `-X`, or an `-e '!.env'`, would delete.
    let removes_ignored = gives(&git.options, &['x', 'X'], &[])
        || invocation.args.iter().any(|arg| arg.contains('!'));
    if forced_clean && removes_ignored {
        return Some(ContextEvaluation {
            action_override: None,
            reason: "git clean -x/-X, or a `!` pattern, also removes ignored files; keeping original action"
                .to_string(),
        });
    }
    if forced_clean {
        return match git_status_porcelain(detector_env_keys, config.timeout_ms, cwd, injected_env) {
            Ok(output) => {
                let has_untracked = output.lines().any(|line| line.starts_with("??"));
                if has_untracked {
                    Some(ContextEvaluation {
                        action_override: None,
                        reason: "untracked files present; keeping original action".to_string(),
                    })
                } else {
                    Some(ContextEvaluation {
                        action_override: Some(ActionKind::LogOnly),
                        reason: "no untracked files detected".to_string(),
                    })
                }
            }
            Err(reason) => Some(ContextEvaluation {
                action_override: None,
                reason: format!("git status failed ({}); keeping original action", reason),
            }),
        };
    }

    None // Not a git command we evaluate
}

pub fn evaluate_git_context(
    invocation: &CommandInvocation,
    config: &GitContextConfig,
    detector_env_keys: &[String],
) -> Option<ContextEvaluation> {
    evaluate_git_context_in_dir(invocation, config, detector_env_keys, None, &[])
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // NOTE (v0.9.6 structural fix for #164; #175 completed the promotion):
    // The v0.9.5 `multi_target_*` quarantine was resolved by introducing
    // base-taking internal helpers, later promoted to be the public
    // `normalize_path`/`resolve_path`/`evaluate_context` signatures
    // themselves (#175). Tests that previously relied on the process CWD to
    // resolve relative paths now pass an explicit base (via `test_base()`
    // or `normalize_test_base()`), so `fs::canonicalize` receives an
    // absolute path and its result no longer depends on concurrent
    // `env::set_current_dir` calls in the `git_context_*` family.
    //
    // As a result:
    //   - `multi_target_*` tests no longer need `#[serial_test::serial]`.
    //   - `git_context_*` tests pass an explicit cwd into the internal
    //     subprocess helpers, so they do not mutate process CWD.
    //
    // The process CWD is now read in exactly one place in this module
    // (`process_base`), and is banned everywhere else in the crate outside
    // shim/hook entry points via `clippy.toml`'s `disallowed-methods`.

    /// Absolute base for `normalize_path` tests. Unlike `evaluate_context`/
    /// `resolve_path` tests (`test_base()`), `normalize_path` never touches
    /// the filesystem, so this needs no `/tmp` fixture directory — any
    /// absolute path literal is sufficient.
    fn normalize_test_base() -> PathBuf {
        PathBuf::from("/omamori-normalize-test-base")
    }

    // --- process_base (V-A09) ---

    #[test]
    // Reads the real process CWD (via `process_base`) — shares the `cwd`
    // serial group with `process_base_fails_closed_when_cwd_is_unlinked`
    // and every other real-CWD-reading test in the crate, so none of them
    // can observe a CWD another one is mutating (Security Phase 8 review:
    // `serial(cwd)` was previously held by only one test, making the lock
    // inert).
    #[serial_test::serial(cwd)]
    fn process_base_returns_some_for_a_normal_cwd() {
        assert!(process_base().is_some());
    }

    // #175/#373: `process_base` must fail-close (return `None`) rather than
    // silently substituting something else when the CWD is unresolvable —
    // e.g. deleted out from under the running process. `#460` moved what to do
    // with that `None` into `evaluate_context`, where the config is in scope;
    // this test covers only the fail-close itself.
    //
    // Verified (not assumed) on both CI legs: `getcwd(3)` after the CWD
    // directory has been unlinked returns `ENOENT` on both Linux and macOS
    // (confirmed empirically on Darwin 24.3.0 — this comment previously
    // claimed macOS could silently return a dangling path instead, which
    // was wrong; QA + Security Phase 8 review both independently caught
    // it). No `#[cfg(target_os = ...)]` gate — this runs unconditionally on
    // every platform CI builds for (`ci.yml`'s matrix), so the fail-close
    // guarantee is verified on the actual macOS runtime omamori ships on
    // (`docs/CONTRACT.md`), not only on a CI-only Linux leg.
    #[test]
    #[serial_test::serial(cwd)]
    fn process_base_fails_closed_when_cwd_is_unlinked() {
        let dir = env::temp_dir().join(format!("omamori-cwd-unlink-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // reason: this reads the *real* process CWD deliberately — the
        // whole point of this test is to observe process_base()'s behavior
        // against a genuinely unlinked real CWD, which cannot be simulated
        // any other way.
        #[allow(clippy::disallowed_methods)]
        let original_cwd = env::current_dir().unwrap();
        // reason: same real-CWD test as above — moves the process into the
        // fixture dir that gets unlinked out from under it.
        #[allow(clippy::disallowed_methods)]
        {
            env::set_current_dir(&dir).unwrap();
        }
        fs::remove_dir(&dir).unwrap();

        let result = process_base();

        // reason: same real-CWD test as above — restores the process's
        // original CWD so this test doesn't leak state into siblings.
        #[allow(clippy::disallowed_methods)]
        {
            env::set_current_dir(&original_cwd).unwrap();
        }

        assert_eq!(
            result, None,
            "process_base must return None (fail-close), not a stale/dangling path"
        );
    }

    // --- normalize_path ---

    #[test]
    fn normalize_resolves_dot_dot() {
        let result = normalize_path("target/../src/main.rs", &normalize_test_base());
        assert!(
            result.ends_with("src/main.rs"),
            "expected ends_with src/main.rs, got: {}",
            result.display()
        );
        // Must NOT contain "target" after normalization
        let s = result.to_string_lossy();
        assert!(
            !s.contains("/target/"),
            "should not contain /target/ after normalization: {}",
            s
        );
    }

    #[test]
    fn normalize_resolves_dot() {
        let result = normalize_path("./target/", &normalize_test_base());
        assert!(result.ends_with("target"));
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn normalize_expands_tilde() {
        // Reads ambient HOME directly — tagged so it can't observe a
        // torn/transient value from a concurrent HOME-mutating test
        // elsewhere in this file (#344-class flake; this exact test name
        // was previously observed flaking for the same reason).
        let result = normalize_path("~/Documents", &normalize_test_base());
        if let Some(home) = env::var_os("HOME") {
            assert!(result.starts_with(PathBuf::from(home)));
        }
    }

    #[test]
    fn normalize_joins_relative_path_against_absolute_base() {
        // Successor to the pre-#175 `normalize_makes_absolute`: verifies the
        // explicit-base contract directly (relative path + absolute base →
        // absolute result equal to their join), rather than relying on
        // process CWD to make this true implicitly.
        let result = normalize_path("target", &normalize_test_base());
        assert!(result.is_absolute());
        assert_eq!(result, normalize_test_base().join("target"));
    }

    // V-A12: degenerate inputs must not panic and must resolve to a
    // documented, deterministic value (pinning current behavior explicitly
    // rather than leaving it implicit).
    #[test]
    fn normalize_degenerate_inputs_do_not_panic() {
        let base = normalize_test_base();
        assert_eq!(
            normalize_path("", &base),
            base,
            "empty path resolves to base itself"
        );
        assert_eq!(
            normalize_path(".", &base),
            base,
            "\".\" resolves to base itself"
        );
        // "~" alone (no trailing slash) does not match the `~/` prefix
        // `strip_prefix` checks for, so it is treated as a literal relative
        // component rather than triggering HOME expansion.
        assert_eq!(
            normalize_path("~", &base),
            base.join("~"),
            "bare ~ (no trailing slash) is NOT tilde-expanded, joined as a literal component"
        );
        assert_eq!(
            normalize_path("~x", &base),
            base.join("~x"),
            "~x (not ~/) is not tilde-expanded, joined as a literal component"
        );
        // A long run of leading ".." components has nothing to pop past
        // the base's own RootDir component — must not panic or underflow.
        assert_eq!(
            normalize_path("../../../../../../etc/passwd", &base),
            PathBuf::from("/etc/passwd"),
            "excess .. components stop popping at the root, not before"
        );
    }

    // V-A01/V-A02 (redesigned per Codex Round 1 P0): a caller-supplied
    // *relative* base is now a hard `assert!` failure in every build
    // profile, not just debug. The original design of this test verified
    // that `normalize_path` computed a CWD-independent (if wrong) result
    // even with a relative base in release builds, on the theory that
    // `Path::join` never touches the filesystem. That theory is correct for
    // `normalize_path` in isolation, but Codex Round 1 found the real gap
    // it was papering over: `resolve_path`/`evaluate_context` feed
    // `normalize_path`'s result into `fs::canonicalize`, which — if the
    // result is still relative because `base` was relative — silently
    // resolves against the real process CWD, reintroducing exactly the
    // dependence #175 exists to remove. A "graceful" relative-base result
    // is therefore not actually safe to allow anywhere in this call chain;
    // panicking loudly is the correct behavior, and this test now verifies
    // that instead of verifying the old (insufficient) graceful fallback.
    #[test]
    #[should_panic(expected = "must be absolute")]
    fn normalize_path_panics_on_relative_base_in_every_profile() {
        let _ = normalize_path("x", Path::new("rel"));
    }

    #[test]
    #[should_panic(expected = "must be absolute")]
    fn evaluate_context_panics_on_relative_base_in_every_profile() {
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "target/".to_string()],
        );
        let _ = evaluate_context(&inv, &test_rule(), &test_config(), Some(Path::new("rel")));
    }

    // --- path_matches_pattern ---

    // #175: these tests exercise `path_matches_pattern`'s pure component
    // matching directly — the specific absolute path used is irrelevant to
    // what's under test, so `normalize_test_base()` replaces what was
    // previously an unnecessary `env::current_dir()` read (banned outside
    // `context::process_base` by `clippy.toml`'s `disallowed-methods`).

    #[test]
    fn pattern_matches_exact_component() {
        let base = normalize_test_base();
        assert!(path_matches_pattern(&base.join("target"), "target"));
        assert!(path_matches_pattern(&base.join("target/debug"), "target"));
    }

    #[test]
    fn pattern_does_not_match_partial_name() {
        let base = normalize_test_base();
        assert!(!path_matches_pattern(&base.join("target_dir"), "target"));
        assert!(!path_matches_pattern(&base.join("my-target"), "target"));
        assert!(!path_matches_pattern(&base.join("src_backup"), "src"));
    }

    #[test]
    fn pattern_matches_intermediate_component() {
        let base = normalize_test_base();
        assert!(path_matches_pattern(&base.join("lib/src/foo"), "src"));
    }

    #[test]
    fn trailing_slash_does_not_affect_match() {
        let base = normalize_test_base();
        let path = base.join("target");
        assert!(path_matches_pattern(&path, "target"));
        assert!(path_matches_pattern(&path, "target/"));

        let path_slash = base.join("target/");
        assert!(path_matches_pattern(&path_slash, "target"));
    }

    /// #374 differential oracle: verbatim copy of the pre-#374
    /// `path_matches_pattern` body (collect-per-call). Rule-matching is a
    /// frozen 1.0 surface, so the refactor must not change a single verdict —
    /// this pins the old algorithm as the spec rather than trusting that the
    /// hoisted-collect version "obviously" agrees.
    fn reference_path_matches_pattern(normalized: &Path, pattern: &str) -> bool {
        let pattern_path = Path::new(pattern);
        let pattern_components: Vec<Component> = pattern_path.components().collect();
        let path_components: Vec<Component> = normalized.components().collect();

        if pattern_components.is_empty() {
            return false;
        }

        path_components
            .windows(pattern_components.len())
            .any(|window| window == pattern_components.as_slice())
    }

    #[test]
    fn refactored_matcher_agrees_with_pre_374_reference_on_boundary_corpus() {
        // Paths cover: absolute/relative, root alone, empty, un-normalized
        // dot segments, trailing slash, names that embed a pattern as a
        // substring but not a component, and every PROTECTED_FILE_PATTERNS
        // Subpath entry's home shape.
        let paths = [
            "/",
            "",
            ".",
            "..",
            "/home/user/.config/omamori/config.toml",
            "/home/user/omamori/config.toml.bak",
            "/home/user/.local/share/omamori/audit.jsonl",
            "/home/user/.local/share/omamori-extra/audit.jsonl",
            "/home/user/.codex/hooks.json",
            "/home/user/.codex/config.toml",
            "/home/user/.claude/settings.json",
            "/home/user/project/.claude/settings.json/nested",
            "relative/omamori/config.toml",
            "omamori/config.toml",
            "./omamori/../omamori/config.toml",
            "/tmp/proj/secret",
            "/foo/target/bar",
            "/foo/target_dir/bar",
            "target",
        ];
        let edge_patterns = [
            "",
            "/",
            ".",
            "..",
            "config.toml",
            "target",
            "target/",
            "/tmp/proj/secret",
            "./omamori",
        ];
        // The Subpath entries come from the constant itself, not hand copies —
        // a Subpath pattern added to PROTECTED_FILE_PATTERNS later is covered
        // here without anyone remembering this test exists.
        let subpath_patterns: Vec<&str> = crate::engine::hook::PROTECTED_FILE_PATTERNS
            .iter()
            .filter(|(_, kind, _)| *kind == crate::engine::hook::MatchKind::Subpath)
            .map(|(pattern, _, _)| *pattern)
            .collect();
        assert!(
            !subpath_patterns.is_empty(),
            "the Subpath filter found nothing — the oracle corpus silently shrank"
        );
        for path in paths {
            for pattern in edge_patterns.iter().chain(subpath_patterns.iter()) {
                let p = Path::new(path);
                assert_eq!(
                    path_matches_pattern(p, pattern),
                    reference_path_matches_pattern(p, pattern),
                    "verdict diverged from pre-#374 reference for path={path:?} pattern={pattern:?}"
                );
            }
        }
    }

    // --- NEVER_REGENERABLE ---

    #[test]
    fn never_regenerable_catches_src() {
        assert!(is_never_regenerable("src"));
        assert!(is_never_regenerable("src/"));
        assert!(is_never_regenerable(".git"));
        assert!(is_never_regenerable(".git/"));
        assert!(is_never_regenerable(".env"));
    }

    #[test]
    fn never_regenerable_allows_target() {
        assert!(!is_never_regenerable("target"));
        assert!(!is_never_regenerable("target/"));
        assert!(!is_never_regenerable("node_modules"));
        assert!(!is_never_regenerable("dist"));
    }

    #[test]
    fn validate_regenerable_warns_on_conflict() {
        let paths = vec!["target/".to_string(), "src/".to_string()];
        let warnings = validate_regenerable_paths(&paths);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("src/"));
    }

    // --- evaluate_context ---

    fn test_config() -> ContextConfig {
        ContextConfig {
            regenerable_paths: vec!["target/".to_string(), "node_modules/".to_string()],
            protected_paths: vec!["src/".to_string(), ".git/".to_string()],
            git: GitContextConfig::default(),
        }
    }

    fn test_rule() -> RuleConfig {
        RuleConfig::new(
            "rm-recursive-to-trash",
            "rm",
            ActionKind::Trash,
            Vec::new(),
            vec!["-rf".to_string()],
            Some("test".to_string()),
        )
    }

    /// Unique absolute base for context tests that need deterministic path
    /// resolution regardless of concurrent `env::set_current_dir` elsewhere
    /// in the process. Tied to the current PID so parallel test binaries
    /// cannot collide either.
    ///
    /// Also idempotently creates fixture children (`target/`, `node_modules/`)
    /// so that `fs::canonicalize` through `resolve_path` succeeds and
    /// regenerable-path canonicalization tests can reach the `LogOnly`
    /// branch. Cleanup is deliberately skipped: parallel tests in the same
    /// PID would race on a cleanup, and the tree is tiny under `/tmp`.
    ///
    /// Example: `/tmp/omamori-ctx-test-12345/target/` is what a relative
    /// `target/` arg resolves to when evaluating via
    /// `evaluate_context(&inv, &rule, &config, Some(&test_base()))`.
    fn test_base() -> PathBuf {
        let base = PathBuf::from(format!("/tmp/omamori-ctx-test-{}", std::process::id()));
        std::fs::create_dir_all(base.join("target")).unwrap();
        std::fs::create_dir_all(base.join("node_modules")).unwrap();
        base
    }

    #[test]
    fn evaluate_context_reads_no_git_option_value_or_reset_ref_as_a_target() {
        // `git -C node_modules reset --hard` resets the repository at
        // node_modules; it does not delete a path called node_modules. Reading
        // the `-C` value as a target downgraded the reset to log-only through
        // the regenerable list, so it ran with no stash. `reset --hard` is
        // never confined to a path argument, so no argument of it is a target.
        let base = test_base();
        let reset = RuleConfig::new(
            "git-reset-hard-stash",
            "git",
            ActionKind::StashThenExec,
            vec!["reset".to_string(), "--hard".to_string()],
            Vec::new(),
            None,
        );
        for args in [
            &["-C", "node_modules", "reset", "--hard"][..],
            &["--work-tree", "target", "reset", "--hard"][..],
            &["-C", "src", "reset", "--hard"][..],
            &["reset", "--hard", "target"][..],
            // A ref that shares a regenerable directory's name, and an
            // option's value: neither is a path the command deletes.
            &["push", "--force", "origin", "target"][..],
            &["clean", "-fd", "-e", "node_modules"][..],
            &["clean", "-dfe", "node_modules"][..],
            &["clean", "-fd", "--excl", "node_modules"][..],
        ] {
            let eval = evaluate_context(&git_invocation(args), &reset, &test_config(), Some(&base));
            assert_eq!(eval.action_override, None, "{args:?}: {}", eval.reason);
        }

        // Control: a clean confined to a path is still judged by that path.
        let clean = RuleConfig::new(
            "git-clean-force-block",
            "git",
            ActionKind::Block,
            vec!["clean".to_string()],
            vec!["-f".to_string()],
            None,
        );
        for (args, expected) in [
            (
                &["clean", "-fd", "node_modules"][..],
                Some(ActionKind::LogOnly),
            ),
            (
                &["clean", "-fd", "node_modules", "target"][..],
                Some(ActionKind::LogOnly),
            ),
            (
                &["clean", "-fd", "src", "--", "node_modules"][..],
                Some(ActionKind::Block),
            ),
            (&["clean", "-fd", "node_modules", "--", "docs"][..], None),
            (&["clean", "-fd", "docs", "--", "node_modules"][..], None),
        ] {
            let eval = evaluate_context(&git_invocation(args), &clean, &test_config(), Some(&base));
            assert_eq!(eval.action_override, expected, "{args:?}: {}", eval.reason);
        }
    }

    // --- #460: an unresolvable base ---

    fn rm_rf(target: &str) -> CommandInvocation {
        CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), target.to_string()],
        )
    }

    /// The table `#460`'s plan fixed before implementing. Each row is a claim
    /// about whether matching the pattern can consume components from `base`,
    /// and the fail-closed arm fires on exactly the `true` rows.
    #[test]
    fn pattern_needs_base_counts_only_components_that_widen_the_window() {
        for (pattern, expected, why) in [
            ("src/", false, "single component completes its own window"),
            ("a/b", true, "two components can span the base boundary"),
            (".", false, "CurDir contributes nothing to a window"),
            (
                "./foo",
                false,
                "CurDir plus one Normal is still one component",
            ),
            (
                "/a/b",
                true,
                "an absolute pattern still needs base — the *target* is what gets resolved                  against it (Codex P1)",
            ),
            (
                "/",
                false,
                "every absolute path starts with RootDir, so this always matches",
            ),
            (
                "a/../b",
                false,
                "normalize_path strips ParentDir, so this pattern matches nothing either way",
            ),
        ] {
            assert_eq!(
                pattern_needs_base(pattern),
                expected,
                "pattern {pattern:?}: {why}"
            );
        }
    }

    /// The default config is all single-component, so an unresolvable base must
    /// give the identical verdict it gave before `#460`. This is the half that
    /// stops the fix from being "escalate whenever the CWD is missing".
    #[test]
    fn default_shaped_config_is_unchanged_by_an_unresolvable_base() {
        let config = test_config(); // src/ and .git/ — both single component
        for target in ["src/", "target/", "data/"] {
            let with_base = evaluate_context(
                &rm_rf(target),
                &test_rule(),
                &config,
                Some(Path::new("/nonexistent-omamori-460")),
            );
            let without_base = evaluate_context(&rm_rf(target), &test_rule(), &config, None);
            assert_eq!(
                with_base.action_override, without_base.action_override,
                "target {target:?}: the verdict must not depend on the base being resolvable \
                 when no configured pattern needs it"
            );
            assert_eq!(
                with_base.reason, without_base.reason,
                "target {target:?}: the reason is printed by shim, explain and `omamori test`, \
                 so it must not change either"
            );
        }
    }

    /// The gap `#175` documented: with a multi-component pattern the synthetic
    /// root silently fails to match, so Priority 1 was skipped. It now escalates
    /// instead of deciding without the information.
    #[test]
    fn multi_component_protected_path_escalates_when_the_base_is_unresolvable() {
        let mut config = test_config();
        config.protected_paths = vec!["some/nested/dir".to_string()];

        let result = evaluate_context(&rm_rf("dir"), &test_rule(), &config, None);
        assert_eq!(
            result.action_override,
            Some(ActionKind::Block),
            "a config whose protected pattern needs the base must not silently not-match"
        );
        assert_eq!(result.reason, BASE_UNRESOLVABLE_REASON);
    }

    /// Codex review P1: the first draft exempted absolute patterns, which
    /// re-opened the hole inside the exclusion. The target is what gets
    /// resolved against `base`, so an absolute pattern deeper than `/` is
    /// exactly as base-dependent as a relative one.
    #[test]
    fn an_absolute_multi_component_protected_path_still_escalates() {
        let mut config = test_config();
        config.protected_paths = vec!["/tmp/proj/secret".to_string()];

        let result = evaluate_context(&rm_rf("secret"), &test_rule(), &config, None);
        assert_eq!(
            result.action_override,
            Some(ActionKind::Block),
            "an absolute pattern is not base-independent — `secret` resolves under the real              CWD and would match, but resolves to `/secret` against the synthetic root"
        );
        assert_eq!(result.reason, BASE_UNRESOLVABLE_REASON);
    }

    /// Control for the test above, on two axes at once: the same config with a
    /// base resolves normally, and an absolute target needs no base even when
    /// the config does. Without these, "escalate whenever `protected_paths` has
    /// a multi-component entry" would pass.
    #[test]
    fn multi_component_config_does_not_escalate_when_the_base_is_not_needed() {
        let mut config = test_config();
        config.protected_paths = vec!["some/nested/dir".to_string()];

        let with_base = evaluate_context(
            &rm_rf("dir"),
            &test_rule(),
            &config,
            Some(Path::new("/nonexistent-omamori-460")),
        );
        assert_ne!(
            with_base.reason, BASE_UNRESOLVABLE_REASON,
            "a resolvable base must never reach the fail-closed arm"
        );

        let absolute_target = evaluate_context(&rm_rf("/tmp/dir"), &test_rule(), &config, None);
        assert_ne!(
            absolute_target.reason, BASE_UNRESOLVABLE_REASON,
            "an absolute target is not resolved against the base, so the gap does not apply"
        );
    }

    /// `protected_paths = ["."]` is writable and never matches anything
    /// (`#458` pinned that). It must not be read as multi-component and drag
    /// every relative target into a block.
    #[test]
    fn a_curdir_protected_path_does_not_trigger_the_fail_closed_arm() {
        let mut config = test_config();
        config.protected_paths = vec![".".to_string()];

        let result = evaluate_context(&rm_rf("anything"), &test_rule(), &config, None);
        assert_ne!(result.reason, BASE_UNRESOLVABLE_REASON);
        assert_eq!(result.action_override, None);
    }

    #[test]
    fn context_protected_path_escalates_to_block() {
        let config = test_config();
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "src/".to_string()],
        );
        let result = evaluate_context(&inv, &test_rule(), &config, Some(&test_base()));
        assert_eq!(result.action_override, Some(ActionKind::Block));
        assert!(result.reason.contains("protected path"));
    }

    #[test]
    fn context_no_targets_returns_none() {
        let config = test_config();
        let inv = CommandInvocation::new("rm".to_string(), vec!["-rf".to_string()]);
        let result = evaluate_context(&inv, &test_rule(), &config, Some(&test_base()));
        assert!(result.action_override.is_none());
    }

    #[test]
    fn context_unmatched_path_returns_none() {
        let config = test_config();
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "data/".to_string()],
        );
        let result = evaluate_context(&inv, &test_rule(), &config, Some(&test_base()));
        assert!(result.action_override.is_none());
    }

    #[test]
    fn context_never_regenerable_overrides_config() {
        // Even if user adds "src/" to regenerable_paths, it should be ignored
        let config = ContextConfig {
            regenerable_paths: vec!["src/".to_string()],
            protected_paths: vec![],
            git: GitContextConfig::default(),
        };
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "src/".to_string()],
        );
        let result = evaluate_context(&inv, &test_rule(), &config, Some(&test_base()));
        // src/ is in NEVER_REGENERABLE, so it should NOT be downgraded
        assert!(
            result.action_override.is_none(),
            "src/ should not be downgraded even if in regenerable_paths"
        );
    }

    #[test]
    fn context_both_match_escalation_wins() {
        // A path that matches both regenerable and protected should be blocked
        let config = ContextConfig {
            regenerable_paths: vec!["shared/".to_string()],
            protected_paths: vec!["shared/".to_string()],
            git: GitContextConfig::default(),
        };
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "shared/".to_string()],
        );
        let result = evaluate_context(&inv, &test_rule(), &config, Some(&test_base()));
        assert_eq!(result.action_override, Some(ActionKind::Block));
    }

    #[test]
    fn traversal_attack_is_caught() {
        let config = test_config();
        // target/../src/ normalizes to <test_base()>/src/ and matches
        // protected_paths via component matching — re-verified against the
        // explicit base (not assumed to carry over mechanically from the
        // pre-#175 CWD-implicit version, per QA review of this test).
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "target/../src/".to_string()],
        );
        let result = evaluate_context(&inv, &test_rule(), &config, Some(&test_base()));
        assert_eq!(
            result.action_override,
            Some(ActionKind::Block),
            "target/../src/ should be caught as protected path after normalization"
        );
    }

    #[test]
    fn component_boundary_prevents_false_match() {
        let config = test_config();
        // target_dir should NOT match "target" pattern
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "target_dir/".to_string()],
        );
        let result = evaluate_context(&inv, &test_rule(), &config, Some(&test_base()));
        assert!(
            result.action_override.is_none(),
            "target_dir should not match target pattern"
        );
    }

    #[test]
    fn multi_target_protected_wins_over_regenerable() {
        // P1-1: rm -rf target/ src/ — src/ must be caught even though target/ matches first.
        //
        // Uses `test_base()` so concurrent process CWD changes cannot flip
        // the verdict. This closes the v0.9.5 #164 quarantine (structural
        // fix, v0.9.6 scope 10).
        let base = test_base();
        let config = test_config();
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "target/".to_string(), "src/".to_string()],
        );
        let result = evaluate_context(&inv, &test_rule(), &config, Some(&base));
        assert_eq!(
            result.action_override,
            Some(ActionKind::Block),
            "protected src/ must win even when regenerable target/ appears first"
        );
    }

    #[test]
    fn multi_target_all_regenerable_downgrades() {
        // #164 structural fix: explicit base instead of relying on process
        // CWD. See module note.
        let base = test_base();
        let config = test_config();
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec![
                "-rf".to_string(),
                "target/".to_string(),
                "node_modules/".to_string(),
            ],
        );
        let result = evaluate_context(&inv, &test_rule(), &config, Some(&base));
        assert_eq!(result.action_override, Some(ActionKind::LogOnly));
    }

    // Not under the user's temporary directory, or every row would be let
    // through as temporary. Every name must exist: a missing one removes
    // nothing and drops out of the verdict for that reason instead.
    fn escape_base() -> (PathBuf, PathBuf) {
        let base = PathBuf::from(format!("/tmp/omamori-ctx-escape-{}", std::process::id()));
        let outside = base.join("outside");
        for dir in [
            "target/Documents",
            "target/x",
            "other",
            "-",
            "outside/inner",
            "outside/Documents",
            "outside/x",
            "outside/dir",
        ] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        for (link, to) in [
            ("-x", outside.join("dir")),
            ("target/l", outside.join("inner")),
            ("~", outside.clone()),
            ("outside/lnk", base.join("target")),
        ] {
            match std::os::unix::fs::symlink(&to, base.join(link)) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => panic!("{link}: {e}"),
                _ => {}
            }
        }
        (base, outside)
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn rm_is_not_let_through_when_any_path_it_removes_is_outside_a_regenerable_path() {
        use crate::test_support::with_home;
        let (base, outside) = escape_base();
        let home = base.join("target");
        let lnk = outside.join("lnk");
        let rows: [&[&str]; 7] = [
            &["-rf", "target/", "other/"],
            &["-rf", "other", "--", "target"],
            &["-rf", "-", "target"],
            &["-rf", "target", "-x/"],
            &["-rf", "target/l/../Documents"],
            &["-rf", "~/x"],
            &["-rf", lnk.to_str().unwrap()],
        ];
        let mut let_through = Vec::new();
        for args in rows {
            let inv = CommandInvocation::new(
                "rm".to_string(),
                args.iter().map(|a| a.to_string()).collect(),
            );
            let result = with_home(home.to_str(), || {
                evaluate_context(&inv, &test_rule(), &test_config(), Some(&base))
            });
            if result.action_override.is_some() {
                let_through.push(format!("{args:?}: {}", result.reason));
            }
        }
        assert!(let_through.is_empty(), "let through: {let_through:#?}");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn rm_below_the_user_temp_directory_is_let_through_and_nothing_else_is() {
        let root = user_temp_dir().expect("macOS has a per-user temporary directory");
        // Not the canonical root: `mktemp -d` hands out `/var/folders/...`, and a
        // comparison against `/private/var/...` alone would never match it.
        let as_mktemp_gives = Path::new("/").join(root.strip_prefix("/private").unwrap());
        let x = as_mktemp_gives.join(format!("omamori-ctx-temp-{}", std::process::id()));
        let (_, outside) = escape_base();
        std::fs::create_dir_all(x.join("a")).unwrap();
        for (link, to) in [
            (x.join("out"), outside.join("dir")),
            (outside.join("to-temp"), x.join("a")),
        ] {
            match std::os::unix::fs::symlink(&to, &link) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => panic!("{link:?}: {e}"),
                _ => {}
            }
        }
        let config = ContextConfig {
            regenerable_paths: Vec::new(),
            ..test_config()
        };
        let path = |p: PathBuf| p.to_str().unwrap().to_string();
        let eval = |rule: &RuleConfig, targets: &[String], base: Option<&Path>| {
            let mut args = vec!["-rf".to_string()];
            args.extend_from_slice(targets);
            evaluate_context(
                &CommandInvocation::new("rm".to_string(), args),
                rule,
                &config,
                base,
            )
        };
        let any_base = Some(Path::new("/"));

        for targets in [vec![path(x.join("a"))], vec![path(x.clone())]] {
            let result = eval(&test_rule(), &targets, any_base);
            assert_eq!(
                result.action_override,
                Some(ActionKind::LogOnly),
                "{targets:?}"
            );
            assert_eq!(result.reason, USER_TEMP_DIR_REASON);
        }

        let block_rule = RuleConfig::new(
            "my-rm-block",
            "rm",
            ActionKind::Block,
            Vec::new(),
            vec!["-rf".to_string()],
            None,
        );
        for (rule, targets, base, why) in [
            (
                test_rule(),
                vec![path(as_mktemp_gives.clone())],
                any_base,
                "the root itself",
            ),
            (
                test_rule(),
                vec![path(x.join("out"))],
                any_base,
                "a link inside to outside",
            ),
            (
                test_rule(),
                vec![path(outside.join("to-temp"))],
                any_base,
                "a link outside to inside",
            ),
            (
                test_rule(),
                vec![path(x.join("a")), path(outside.join("dir"))],
                any_base,
                "one target outside",
            ),
            (
                test_rule(),
                vec![path(x.join("a"))],
                None,
                "an unresolvable working directory",
            ),
            (
                block_rule,
                vec![path(x.join("a"))],
                any_base,
                "a rule that blocks",
            ),
        ] {
            let result = eval(&rule, &targets, base);
            assert_eq!(result.action_override, None, "{why}: {}", result.reason);
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_user_temp_directory_that_is_swapped_or_not_the_users_is_not_used() {
        let root = user_temp_dir().expect("macOS has a per-user temporary directory");
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        assert_eq!(validate_user_temp_dir(&root, uid), Some(root.clone()));
        assert_eq!(
            validate_user_temp_dir(&root, uid + 1),
            None,
            "another user's"
        );

        let (base, outside) = escape_base();
        let fake = base.join("fake");
        std::fs::create_dir_all(fake.join("real/T")).unwrap();
        match std::os::unix::fs::symlink(&outside, fake.join("T")) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => panic!("{e}"),
            _ => {}
        }
        assert_eq!(
            validate_user_temp_dir(&fake.join("T"), uid),
            None,
            "a link named T"
        );
        assert_eq!(
            validate_user_temp_dir(&fake.join("real/T"), uid),
            None,
            "a T elsewhere"
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn the_user_temp_directory_does_not_follow_tmpdir() {
        let output = std::process::Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "context::tests::print_user_temp_dir",
                "--ignored",
                "--nocapture",
            ])
            .env("TMPDIR", "/etc")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let printed = stdout
            .lines()
            .find_map(|line| line.strip_prefix("user_temp_dir="))
            .unwrap_or_else(|| panic!("child printed nothing: {stdout}"));
        assert_eq!(printed, format!("{:?}", user_temp_dir()));
        assert!(user_temp_dir().is_some());
    }

    #[test]
    #[ignore = "run in a child process by the_user_temp_directory_does_not_follow_tmpdir"]
    fn print_user_temp_dir() {
        println!("user_temp_dir={:?}", user_temp_dir());
    }

    // --- CI consistency check: NEVER_REGENERABLE ⊃ default_protected_paths ---

    // --- evaluate_git_context (G-01) ---

    /// Helper: create a real git repo in a temp directory.
    /// Returns the temp dir path (caller must clean up).
    fn create_git_repo() -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT_REPO_ID: AtomicUsize = AtomicUsize::new(0);

        let id = NEXT_REPO_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("omamori-git-ctx-{}-{}", std::process::id(), id));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::process::Command::new("git")
            .args(["init"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.email", "test@test.com"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        dir
    }

    fn git_config() -> GitContextConfig {
        GitContextConfig {
            enabled: true,
            timeout_ms: 5000,
        }
    }

    #[test]
    fn git_context_explicit_dir_downgrades_clean_repo_without_process_cwd() {
        let dir = create_git_repo();

        std::fs::write(dir.join("dummy.txt"), "init").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();

        let inv = CommandInvocation::new(
            "git".to_string(),
            vec!["reset".to_string(), "--hard".to_string()],
        );
        let result = evaluate_git_context_in_dir(&inv, &git_config(), &[], Some(&dir), &[]);
        assert!(result.is_some());
        let eval = result.unwrap();
        assert_eq!(eval.action_override, Some(ActionKind::LogOnly));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn committed_repo() -> PathBuf {
        let dir = create_git_repo();
        std::fs::write(dir.join("dummy.txt"), "init").unwrap();
        for args in [&["add", "."][..], &["commit", "-m", "init"][..]] {
            std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
        }
        dir
    }

    fn git_invocation(args: &[&str]) -> CommandInvocation {
        CommandInvocation::new(
            "git".to_string(),
            args.iter().map(|a| a.to_string()).collect(),
        )
    }

    #[test]
    fn git_context_does_not_downgrade_when_a_global_option_selects_the_repository() {
        // The cwd repo is clean, which is what used to downgrade
        // `git -C <elsewhere> reset --hard` to log-only while it reset
        // <elsewhere> unstashed. Any global option is enough, read or not.
        let dir = committed_repo();
        for args in [
            &["-C", "/elsewhere", "reset", "--hard"][..],
            &["--git-dir=/elsewhere/.git", "reset", "--hard"][..],
            &["--no-pager", "reset", "--hard"][..],
        ] {
            let eval = evaluate_git_context_in_dir(
                &git_invocation(args),
                &git_config(),
                &[],
                Some(&dir),
                &[],
            )
            .expect("git commands are evaluated");
            assert_eq!(eval.action_override, None, "{args:?}: {}", eval.reason);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_sees_untracked_files_a_repo_config_hides_from_status() {
        // `status.showUntrackedFiles=no` makes plain `git status --porcelain`
        // print no `??` lines, which read as "nothing for clean to delete".
        let dir = committed_repo();
        std::process::Command::new("git")
            .args(["config", "status.showUntrackedFiles", "no"])
            .current_dir(&dir)
            .status()
            .unwrap();
        std::fs::write(dir.join("untracked.txt"), "work").unwrap();
        let eval = evaluate_git_context_in_dir(
            &git_invocation(&["clean", "-fd"]),
            &git_config(),
            &[],
            Some(&dir),
            &[],
        )
        .expect("git commands are evaluated");
        assert_eq!(eval.action_override, None, "{}", eval.reason);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_does_not_downgrade_clean_that_removes_ignored_files() {
        // `git status --porcelain` lists no ignored files, so a repo with no
        // untracked files can still lose `.env` to `git clean -x`.
        let dir = committed_repo();
        for args in [
            &["clean", "-fdx"][..],
            &["clean", "-f", "-X"][..],
            &["clean", "-f", "-xe.x"][..],
            &["clean", "-f", "-e", "--", "-x"][..],
            &["clean", "-f", "-e!.env"][..],
            &["clean", "-f", "--excl", "!.env"][..],
            &["clean", "-fdx", "--", ".", "reset", "--hard"][..],
        ] {
            let eval = evaluate_git_context_in_dir(
                &git_invocation(args),
                &git_config(),
                &[],
                Some(&dir),
                &[],
            )
            .expect("git commands are evaluated");
            assert_eq!(eval.action_override, None, "{args:?}: {}", eval.reason);
        }
        // Control: without -x/-X the same clean repo still downgrades.
        for args in [
            &["clean", "-fd"][..],
            &["clean", "-fd", "-ex"][..],
            &["clean", "-f", "--", "-x"][..],
        ] {
            let eval = evaluate_git_context_in_dir(
                &git_invocation(args),
                &git_config(),
                &[],
                Some(&dir),
                &[],
            )
            .expect("git commands are evaluated");
            assert_eq!(
                eval.action_override,
                Some(ActionKind::LogOnly),
                "{args:?}: {}",
                eval.reason
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_does_not_downgrade_a_force_push_of_a_branch_named_clean() {
        let dir = committed_repo();
        for args in [
            &["push", "--force", "origin", "clean"][..],
            &["push", "-f", "origin", "reset", "--hard"][..],
        ] {
            let eval = evaluate_git_context_in_dir(
                &git_invocation(args),
                &git_config(),
                &[],
                Some(&dir),
                &[],
            );
            assert_eq!(eval.and_then(|eval| eval.action_override), None, "{args:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_clean_repo_downgrades_to_log_only() {
        let dir = create_git_repo();

        // Create initial commit so repo is clean
        std::fs::write(dir.join("dummy.txt"), "init").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();

        for option in ["--hard", "--har"] {
            let eval = evaluate_git_context_in_dir(
                &git_invocation(&["reset", option]),
                &git_config(),
                &[],
                Some(&dir),
                &[],
            );
            assert_eq!(
                eval.and_then(|eval| eval.action_override),
                Some(ActionKind::LogOnly),
                "{option}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_dirty_repo_keeps_original() {
        let dir = create_git_repo();

        // Create initial commit
        std::fs::write(dir.join("dummy.txt"), "init").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();

        // Make dirty
        std::fs::write(dir.join("dirty.txt"), "uncommitted").unwrap();

        let inv = CommandInvocation::new(
            "git".to_string(),
            vec!["reset".to_string(), "--hard".to_string()],
        );
        let result = evaluate_git_context_in_dir(&inv, &git_config(), &[], Some(&dir), &[]);
        assert!(result.is_some());
        let eval = result.unwrap();
        assert!(eval.action_override.is_none());
        assert!(eval.reason.contains("uncommitted"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_timeout_keeps_original() {
        let dir = create_git_repo();

        let config = GitContextConfig {
            enabled: true,
            timeout_ms: 0, // 0ms = guaranteed timeout
        };
        let inv = CommandInvocation::new(
            "git".to_string(),
            vec!["reset".to_string(), "--hard".to_string()],
        );
        // With 0ms timeout, git status may or may not time out depending on system.
        // Either way, the result should not downgrade to LogOnly for a dirty/timeout case.
        let result = evaluate_git_context_in_dir(&inv, &config, &[], Some(&dir), &[]);
        // We just check it returns Some (git command is evaluated)
        assert!(result.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_does_not_downgrade_when_git_dir_is_set() {
        let dir = create_git_repo();

        // Create initial commit so repo is clean
        std::fs::write(dir.join("dummy.txt"), "init").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();

        // The cwd repo is clean, but `git reset --hard` inherits GIT_DIR and
        // acts on that repository, which `git status` here (GIT_DIR removed,
        // T4) never looked at. Downgrading on this cwd's cleanliness is what
        // let a reset destroy another repository's changes unstashed.
        let inv = CommandInvocation::new(
            "git".to_string(),
            vec!["reset".to_string(), "--hard".to_string()],
        );
        let result = evaluate_git_context_in_dir(
            &inv,
            &git_config(),
            &[],
            Some(&dir),
            &[("GIT_DIR", "/nonexistent/.git")],
        );

        let eval = result.expect("git commands are evaluated");
        assert_eq!(eval.action_override, None, "{}", eval.reason);
        assert!(eval.reason.contains("GIT_* variable"), "{}", eval.reason);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_does_not_downgrade_when_git_work_tree_is_set() {
        let dir = create_git_repo();

        // Create initial commit so repo is clean
        std::fs::write(dir.join("dummy.txt"), "init").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();

        // Same as GIT_DIR: the reset follows GIT_WORK_TREE, the status check
        // does not, so the cwd's cleanliness says nothing about it.
        let inv = CommandInvocation::new(
            "git".to_string(),
            vec!["reset".to_string(), "--hard".to_string()],
        );
        let result = evaluate_git_context_in_dir(
            &inv,
            &git_config(),
            &[],
            Some(&dir),
            &[("GIT_WORK_TREE", "/nonexistent/fake")],
        );

        let eval = result.expect("git commands are evaluated");
        assert_eq!(eval.action_override, None, "{}", eval.reason);
        assert!(eval.reason.contains("GIT_* variable"), "{}", eval.reason);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_non_git_command_returns_none() {
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "target/".to_string()],
        );
        let result = evaluate_git_context(&inv, &git_config(), &[]);
        assert!(result.is_none());
    }

    #[test]
    fn git_context_disabled_returns_none() {
        let config = GitContextConfig {
            enabled: false,
            timeout_ms: 100,
        };
        let inv = CommandInvocation::new(
            "git".to_string(),
            vec!["reset".to_string(), "--hard".to_string()],
        );
        let result = evaluate_git_context(&inv, &config, &[]);
        assert!(result.is_none());
    }

    #[test]
    fn git_context_non_git_directory_returns_some_none_override() {
        let dir = std::env::temp_dir().join(format!("omamori-nongit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let inv = CommandInvocation::new(
            "git".to_string(),
            vec!["reset".to_string(), "--hard".to_string()],
        );
        let result = evaluate_git_context_in_dir(&inv, &git_config(), &[], Some(&dir), &[]);
        assert!(result.is_some());
        let eval = result.unwrap();
        assert!(eval.action_override.is_none());
        assert!(eval.reason.contains("not inside a git repository"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- evaluate_git_context: git clean path (G-01 cont.) ---

    #[test]
    fn git_context_clean_no_untracked_downgrades_to_log_only() {
        let dir = create_git_repo();

        // Create initial commit so repo is clean with no untracked files
        std::fs::write(dir.join("committed.txt"), "init").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();

        let inv = super::CommandInvocation::new(
            "git".to_string(),
            // `-fd`, not `-fdx`: with -x/-X the downgrade is refused, because
            // `git status --porcelain` cannot see the ignored files it deletes
            // (git_context_does_not_downgrade_clean_that_removes_ignored_files).
            vec!["clean".to_string(), "-fd".to_string()],
        );
        let result = evaluate_git_context_in_dir(&inv, &git_config(), &[], Some(&dir), &[]);
        assert!(result.is_some());
        let eval = result.unwrap();
        assert_eq!(eval.action_override, Some(ActionKind::LogOnly));
        assert!(eval.reason.contains("no untracked"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_context_clean_with_untracked_keeps_original() {
        let dir = create_git_repo();

        // Create initial commit, then add an untracked file
        std::fs::write(dir.join("committed.txt"), "init").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        std::fs::write(dir.join("untracked.txt"), "not tracked").unwrap();

        let inv = super::CommandInvocation::new(
            "git".to_string(),
            vec!["clean".to_string(), "-fd".to_string()],
        );
        let result = evaluate_git_context_in_dir(&inv, &git_config(), &[], Some(&dir), &[]);
        assert!(result.is_some());
        let eval = result.unwrap();
        assert!(eval.action_override.is_none());
        assert!(eval.reason.contains("untracked files present"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- #78: git clean with split flags must also trigger context evaluation ---

    #[test]
    fn git_context_clean_split_flags_triggers_evaluation() {
        let dir = create_git_repo();

        std::fs::write(dir.join("committed.txt"), "init").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();

        // git clean -f -d (split flags) should still trigger evaluation
        let inv = super::CommandInvocation::new(
            "git".to_string(),
            vec!["clean".to_string(), "-f".to_string(), "-d".to_string()],
        );
        let result = evaluate_git_context_in_dir(&inv, &git_config(), &[], Some(&dir), &[]);
        assert!(
            result.is_some(),
            "split -f -d must trigger context evaluation"
        );
        let eval = result.unwrap();
        assert_eq!(eval.action_override, Some(ActionKind::LogOnly));

        // git clean --force -d should also trigger
        let inv2 = super::CommandInvocation::new(
            "git".to_string(),
            vec!["clean".to_string(), "--force".to_string(), "-d".to_string()],
        );
        let result2 = evaluate_git_context_in_dir(&inv2, &git_config(), &[], Some(&dir), &[]);
        assert!(result2.is_some(), "--force must trigger context evaluation");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------
    // home_dir() / data_dir() — HOME shape sweep (#323/#306)
    // -----------------------------------------------------------------
    //
    // Mutates the process-global HOME env var; every test here is tagged
    // `#[serial_test::serial(home_env)]` per the crate-wide convention
    // (see lib.rs::shim_argv0_without_hook_check_still_enters_shim) to
    // avoid racing other HOME-mutating tests. HOME is saved and restored
    // around each mutation.

    use crate::test_support::with_home;

    #[test]
    #[serial_test::serial(home_env)]
    fn home_dir_none_when_unset() {
        assert_eq!(with_home(None, home_dir), None);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn home_dir_none_when_empty() {
        // `env::var_os("HOME")` returns `Some("")` for `HOME=""` — this is
        // the case a bare `?`/`map` chain does not catch (V-001/T1).
        assert_eq!(with_home(Some(""), home_dir), None);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn home_dir_none_when_relative() {
        assert_eq!(with_home(Some("relative/path"), home_dir), None);
        assert_eq!(with_home(Some("."), home_dir), None);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn home_dir_some_when_absolute() {
        assert_eq!(
            with_home(Some("/tmp/omamori-home-dir-test"), home_dir),
            Some(PathBuf::from("/tmp/omamori-home-dir-test"))
        );
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn normalize_path_leaves_tilde_untouched_when_home_unusable() {
        // #373: an unusable HOME (unset/empty/relative) must not silently
        // fall back to a CWD-relative resolution of the tilde-stripped
        // remainder — that would let `~/protected-dir` resolve to a
        // completely different path than intended, potentially missing a
        // protected_paths/regenerable_paths match (evaluate_context consumes
        // this via resolve_path). Instead `~/foo` is left as a literal
        // (non-existent) path relative to `base`.
        let base = Path::new("/base");
        for home in [None, Some(""), Some("relative")] {
            let result = with_home(home, || normalize_path("~/protected-dir", base));
            assert_eq!(
                result,
                PathBuf::from("/base/~/protected-dir"),
                "HOME={home:?} should leave ~/ untouched, not resolve it to a CWD-relative path"
            );
        }
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn normalize_path_expands_tilde_when_home_absolute() {
        let base = Path::new("/base");
        let result = with_home(Some("/tmp/omamori-tilde-test"), || {
            normalize_path("~/protected-dir", base)
        });
        assert_eq!(
            result,
            PathBuf::from("/tmp/omamori-tilde-test/protected-dir")
        );
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn data_dir_none_propagates_from_home_dir() {
        assert_eq!(with_home(Some(""), data_dir), None);
        assert_eq!(with_home(None, data_dir), None);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn data_dir_joins_expected_subpath_when_home_absolute() {
        assert_eq!(
            with_home(Some("/tmp/omamori-data-dir-test"), data_dir),
            Some(PathBuf::from(
                "/tmp/omamori-data-dir-test/.local/share/omamori"
            ))
        );
    }

    #[test]
    fn never_regenerable_covers_all_default_protected_paths() {
        let protected = default_protected_paths();
        let never: std::collections::HashSet<&str> = NEVER_REGENERABLE.iter().copied().collect();
        let missing: Vec<&str> = protected
            .iter()
            .map(|p| p.trim_end_matches('/'))
            .filter(|p| !never.contains(p))
            .collect();
        assert!(
            missing.is_empty(),
            "default_protected_paths() contains entries not in NEVER_REGENERABLE: {:?}\n\
             Either add them to NEVER_REGENERABLE or remove from default_protected_paths()",
            missing,
        );
    }
}
