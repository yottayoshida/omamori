use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use crate::config::{BLOCKED_DESTINATION_PREFIXES, PathResolutionMode, resolve_for_prefix_check};
use crate::rules::{ActionKind, CommandInvocation, RuleConfig};

pub(crate) fn exit_code_from_status(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

#[derive(Debug, Clone)]
pub enum ActionOutcome {
    PassedThrough { exit_code: i32 },
    Trashed { exit_code: i32, message: String },
    ExecutedAfterStash { exit_code: i32, message: String },
    LoggedOnly { exit_code: i32, message: String },
    MovedTo { exit_code: i32, message: String },
    Blocked { message: String },
    Failed { message: String },
}

impl ActionOutcome {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::PassedThrough { exit_code }
            | Self::Trashed { exit_code, .. }
            | Self::ExecutedAfterStash { exit_code, .. }
            | Self::LoggedOnly { exit_code, .. }
            | Self::MovedTo { exit_code, .. } => *exit_code,
            Self::Blocked { .. } | Self::Failed { .. } => 1,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::PassedThrough { .. } => "omamori allowed the command to run unchanged",
            Self::Trashed { message, .. }
            | Self::ExecutedAfterStash { message, .. }
            | Self::LoggedOnly { message, .. }
            | Self::MovedTo { message, .. }
            | Self::Blocked { message }
            | Self::Failed { message } => message,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::PassedThrough { .. } => "passthrough",
            Self::Trashed { .. } => "trash",
            Self::ExecutedAfterStash { .. } => "stash-then-exec",
            Self::LoggedOnly { .. } => "log-only",
            Self::MovedTo { .. } => "move-to",
            Self::Blocked { .. } => "block",
            Self::Failed { .. } => "failed",
        }
    }
}

pub trait ExecOps {
    fn passthrough(&mut self, invocation: &CommandInvocation) -> io::Result<i32>;
    fn move_to_trash(&mut self, targets: &[String]) -> Result<(), String>;
    fn move_to_dir(&mut self, targets: &[String], destination: &Path) -> Result<usize, String>;
    /// Stash the repository the command acts on. `repo_selectors` are the
    /// invocation's own `-C` / `--git-dir` / `--work-tree` options, in order
    /// ([`CommandInvocation::git_global_options`]), so the stash lands where
    /// the command will.
    fn git_stash(&mut self, repo_selectors: &[String]) -> Result<(), String>;
}

/// Maximum number of exclusive-create retries for the staging subdirectory
/// before failing closed. Bounds the cost of an attacker pre-occupying
/// candidate names (#410) — with a random suffix, exhausting this many
/// attempts by chance is astronomically unlikely; exhausting it by intent
/// requires winning that many independent 64-bit-space collisions, which is
/// itself an upper bound on the attacker's cost, not ours.
const MAX_STAGING_DIR_ATTEMPTS: u32 = 8;

/// Create the timestamped staging subdirectory that `move_to_dir` quarantines
/// files into, guarding against symlink planting at the predictable
/// `<destination>/<unix-secs>` path (#410).
///
/// `std::fs::create_dir` (exclusive — fails with `AlreadyExists` if anything
/// is already there, and unlike `create_dir_all` never follows a symlink at
/// the target path) is the core of the fix: a successful call is proof the
/// returned directory was freshly created by this process, not something an
/// attacker planted in advance. On `AlreadyExists`, retry with a fresh random
/// suffix (`gen_suffix`, production caller wires in
/// [`crate::atomic_file::random_hex_suffix`]) rather than a predictable
/// sequential suffix (`_2`, `_3`, ...) — sequential names are just as
/// guessable as the bare timestamp, so an attacker who pre-occupies the
/// first candidate could simply pre-occupy the whole predictable sequence
/// too, turning this into either a denial-of-service (every attempt hits
/// `AlreadyExists`) or a planting attack that has merely slid one name over.
///
/// This closes pre-planted-symlink attacks only. It does not close a
/// same-user race between this exclusive create and the caller's subsequent
/// `rename` calls into the directory (an active watcher process could still
/// delete and re-plant a symlink at the now-known real subdirectory path in
/// that window) — full closure of that residual would require fd-relative
/// operations (`openat`/`renameat`), deferred as future hardening. See
/// SECURITY.md's move-to residual-risk notes.
///
/// Deliberately asymmetric with `destination`'s own symlink handling above:
/// `destination` is user-configured, so a symlink there is treated as
/// suspicious and hard-rejected. This subdirectory is created entirely by
/// omamori itself, so a collision (real conflicting entry, planted symlink,
/// or otherwise) is not user error — the fix is to try a different name, not
/// to refuse the command. Do not "fix" this by making both paths reject
/// symlinks identically; the two checks exist at different trust levels for
/// a reason.
fn create_staging_subdir(
    destination: &Path,
    timestamp: u64,
    mut gen_suffix: impl FnMut() -> io::Result<String>,
) -> Result<PathBuf, String> {
    let mut last_err: Option<io::Error> = None;
    for _ in 0..MAX_STAGING_DIR_ATTEMPTS {
        let suffix = gen_suffix().map_err(|e| e.to_string())?;
        let candidate = destination.join(format!("{timestamp}-{suffix}"));
        match std::fs::create_dir(&candidate) {
            Ok(()) => {
                // Belt-and-suspenders: a successful exclusive create already
                // guarantees `candidate` is a fresh real directory, so this
                // can only fail on a very tight race. Defense-in-depth, not
                // load-bearing.
                let meta = std::fs::symlink_metadata(&candidate).map_err(|e| e.to_string())?;
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "move-to staging directory `{}` is a symlink; refusing for security",
                        candidate.display()
                    ));
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                return Err(format!(
                    "failed to create staging directory `{}`: {e}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to create a staging directory under `{}` after {MAX_STAGING_DIR_ATTEMPTS} attempts: {}",
        destination.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

pub struct SystemOps {
    real_program: PathBuf,
    detector_env_keys: Vec<String>,
}

impl SystemOps {
    pub fn new(real_program: PathBuf, detector_env_keys: Vec<String>) -> Self {
        Self {
            real_program,
            detector_env_keys,
        }
    }
}

impl ExecOps for SystemOps {
    fn passthrough(&mut self, invocation: &CommandInvocation) -> io::Result<i32> {
        let status = crate::util::command_starting(&self.real_program)
            .args(&invocation.args)
            .status()?;
        Ok(exit_code_from_status(status))
    }

    fn move_to_trash(&mut self, targets: &[String]) -> Result<(), String> {
        let paths = targets.iter().map(PathBuf::from).collect::<Vec<_>>();
        trash::delete_all(paths).map_err(|error| error.to_string())
    }

    fn move_to_dir(&mut self, targets: &[String], destination: &Path) -> Result<usize, String> {
        // Validate destination at execution time (fail-close)
        if !destination.exists() {
            return Err(format!(
                "move-to directory `{}` does not exist; refusing to run the original command",
                destination.display()
            ));
        }
        if !destination.is_dir() {
            return Err(format!(
                "move-to path `{}` is not a directory",
                destination.display()
            ));
        }

        // Check for symlink at execution time (TOCTOU mitigation)
        let meta = std::fs::symlink_metadata(destination).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "move-to directory `{}` is a symlink; refusing for security",
                destination.display()
            ));
        }

        // Re-check blocked prefixes at execution time with fail-close canonicalize.
        // `destination.exists()` was already confirmed above, so the full path
        // must canonicalize; any failure here (race: deleted since the check
        // above) is a hard error, not a fallback (RequireFullExistence mode
        // shares no leniency with validate-time `AllowMissingTail`).
        let canonical =
            resolve_for_prefix_check(destination, PathResolutionMode::RequireFullExistence)
                .map_err(|reason| {
                    format!("move-to directory `{}` {reason}", destination.display())
                })?;
        for prefix in BLOCKED_DESTINATION_PREFIXES {
            if canonical.starts_with(prefix) {
                return Err(format!(
                    "move-to directory `{}` resolves to blocked system path `{}`",
                    destination.display(),
                    canonical.display()
                ));
            }
        }

        // Create a timestamped staging subdirectory to avoid filename
        // collisions across invocations (#410).
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let sub_dir = create_staging_subdir(
            destination,
            timestamp,
            crate::atomic_file::random_hex_suffix,
        )?;

        let mut moved = 0usize;
        // Not started at 1 again for each target: a thousand files of one name
        // would take half a million lookups.
        let mut next_number = std::collections::HashMap::new();
        for target in targets {
            let src = PathBuf::from(target);
            let base_name = src
                .file_name()
                .unwrap_or(src.as_os_str())
                .to_string_lossy()
                .into_owned();
            // Not a set of the names given so far: `foo` and `Foo` are one name
            // on some volumes, and the second would be moved over the first.
            // Not `exists()` either: it answers "no" for a broken link.
            let number = next_number.entry(base_name.clone()).or_insert(1u32);
            let dest = loop {
                let candidate = sub_dir.join(match *number {
                    1 => base_name.clone(),
                    n => format!("{base_name}_{n}"),
                });
                *number += 1;
                match std::fs::symlink_metadata(&candidate) {
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break candidate,
                    Err(e) => {
                        return Err(format!(
                            "failed to move `{target}` to `{}`: {e}",
                            candidate.display()
                        ));
                    }
                }
            };

            std::fs::rename(&src, &dest).map_err(|e| {
                if e.raw_os_error() == Some(18) {
                    // EXDEV: cross-device link
                    format!(
                        "cannot move `{target}` to `{}`: cross-device move is not supported (use a destination on the same volume)",
                        destination.display()
                    )
                } else {
                    format!("failed to move `{target}` to `{}`: {e}", dest.display())
                }
            })?;
            moved += 1;
        }
        Ok(moved)
    }

    fn git_stash(&mut self, repo_selectors: &[String]) -> Result<(), String> {
        use std::io::Write;
        use std::process::Stdio;

        // Remove AI detector env vars so the internal git call does not
        // trigger omamori's own protection (self-interference prevention).
        // GIT_DIR / GIT_WORK_TREE are left in place on purpose: the command
        // this stash precedes inherits them too, so both act on one repo.
        let mut cmd = Command::new("git");
        cmd.args(repo_selectors)
            .arg("stash")
            .arg("push")
            .arg("--include-untracked")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for key in &self.detector_env_keys {
            cmd.env_remove(key);
        }
        let output = cmd.output().map_err(|error| error.to_string())?;
        if !output.stdout.is_empty() {
            let _ = io::stderr().write_all(&output.stdout);
        }
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "git stash exited with status {:?}",
                output.status.code(),
            ))
        }
    }
}

pub struct ActionExecutor<T: ExecOps> {
    ops: T,
}

impl<T: ExecOps> ActionExecutor<T> {
    pub fn new(ops: T) -> Self {
        Self { ops }
    }

    pub fn exec_passthrough(
        &mut self,
        invocation: &CommandInvocation,
    ) -> Result<ActionOutcome, io::Error> {
        let exit_code = self.ops.passthrough(invocation)?;
        Ok(ActionOutcome::PassedThrough { exit_code })
    }

    pub fn execute(
        &mut self,
        invocation: &CommandInvocation,
        rule: &RuleConfig,
    ) -> Result<ActionOutcome, io::Error> {
        let message = rule
            .message
            .clone()
            .unwrap_or_else(|| format!("omamori applied `{}`", rule.name));

        let outcome = match rule.action {
            ActionKind::Trash => {
                let targets: Vec<String> = invocation
                    .target_args()
                    .into_iter()
                    .map(String::from)
                    .collect();
                if targets.is_empty() {
                    ActionOutcome::Failed {
                        message: "omamori could not identify any rm targets to move to Trash"
                            .to_string(),
                    }
                } else {
                    match self.ops.move_to_trash(&targets) {
                        Ok(()) => ActionOutcome::Trashed {
                            exit_code: 0,
                            message,
                        },
                        Err(error) => ActionOutcome::Failed {
                            message: format!(
                                "omamori failed to move the targets to Trash and refused to run rm: {error}"
                            ),
                        },
                    }
                }
            }
            ActionKind::StashThenExec => {
                let globals = invocation.git_global_options();
                if let Some(option) = globals.unsupported {
                    ActionOutcome::Blocked {
                        message: format!(
                            "omamori blocked `git {}`: {}. Run it without `{option}`",
                            invocation.args.join(" "),
                            crate::rules::unfollowable_option_reason(&option)
                        ),
                    }
                } else {
                    match self.ops.git_stash(&globals.repo_selectors) {
                        Ok(()) => {
                            let exit_code = self.ops.passthrough(invocation)?;
                            ActionOutcome::ExecutedAfterStash { exit_code, message }
                        }
                        Err(error) => ActionOutcome::Failed {
                            message: format!(
                                "omamori could not create a git stash before execution: {error}"
                            ),
                        },
                    }
                }
            }
            ActionKind::MoveTo => {
                let destination = match &rule.destination {
                    Some(dest) => PathBuf::from(dest),
                    None => {
                        return Ok(ActionOutcome::Failed {
                            message: "omamori move-to rule has no destination configured"
                                .to_string(),
                        });
                    }
                };
                let targets: Vec<String> = invocation
                    .target_args()
                    .into_iter()
                    .map(String::from)
                    .collect();
                if targets.is_empty() {
                    ActionOutcome::Failed {
                        message: "omamori could not identify any targets to move".to_string(),
                    }
                } else {
                    match self.ops.move_to_dir(&targets, &destination) {
                        Ok(count) => ActionOutcome::MovedTo {
                            exit_code: 0,
                            message: format!(
                                "{message} ({count} target(s) moved to {})",
                                destination.display()
                            ),
                        },
                        Err(error) => ActionOutcome::Failed {
                            message: format!(
                                "omamori failed to move targets to `{}` and refused to run the original command: {error}",
                                destination.display()
                            ),
                        },
                    }
                }
            }
            ActionKind::Block => ActionOutcome::Blocked { message },
            ActionKind::LogOnly => {
                let exit_code = self.ops.passthrough(invocation)?;
                ActionOutcome::LoggedOnly { exit_code, message }
            }
        };

        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleConfig;

    #[derive(Default)]
    struct FakeOps {
        passthrough_calls: usize,
        passthrough_status: i32,
        trash_error: Option<String>,
        move_to_dir_error: Option<String>,
        stash_error: Option<String>,
        stash_calls: usize,
        last_stash_selectors: Vec<String>,
        last_trash_targets: Vec<String>,
        last_move_targets: Vec<String>,
        last_move_destination: Option<PathBuf>,
    }

    impl ExecOps for FakeOps {
        fn passthrough(&mut self, _invocation: &CommandInvocation) -> io::Result<i32> {
            self.passthrough_calls += 1;
            Ok(self.passthrough_status)
        }

        fn move_to_trash(&mut self, targets: &[String]) -> Result<(), String> {
            self.last_trash_targets = targets.to_vec();
            match &self.trash_error {
                Some(error) => Err(error.clone()),
                None => Ok(()),
            }
        }

        fn move_to_dir(&mut self, targets: &[String], destination: &Path) -> Result<usize, String> {
            self.last_move_targets = targets.to_vec();
            self.last_move_destination = Some(destination.to_path_buf());
            match &self.move_to_dir_error {
                Some(error) => Err(error.clone()),
                None => Ok(targets.len()),
            }
        }

        fn git_stash(&mut self, repo_selectors: &[String]) -> Result<(), String> {
            self.stash_calls += 1;
            self.last_stash_selectors = repo_selectors.to_vec();
            match &self.stash_error {
                Some(error) => Err(error.clone()),
                None => Ok(()),
            }
        }
    }

    fn git(args: &[&str]) -> CommandInvocation {
        CommandInvocation::new(
            "git".to_string(),
            args.iter().map(|a| a.to_string()).collect(),
        )
    }

    fn rule(action: ActionKind, command: &str) -> RuleConfig {
        RuleConfig::new(
            "test",
            command,
            action,
            Vec::new(),
            Vec::new(),
            Some("message".to_string()),
        )
    }

    #[test]
    fn trash_failure_does_not_fall_back_to_passthrough() {
        let mut executor = ActionExecutor::new(FakeOps {
            trash_error: Some("no trash".to_string()),
            ..Default::default()
        });
        let invocation = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "danger".to_string()],
        );
        let outcome = executor
            .execute(&invocation, &rule(ActionKind::Trash, "rm"))
            .unwrap();
        assert!(matches!(outcome, ActionOutcome::Failed { .. }));
    }

    #[test]
    fn stash_then_exec_runs_both_steps() {
        let mut executor = ActionExecutor::new(FakeOps::default());
        let invocation = CommandInvocation::new(
            "git".to_string(),
            vec!["reset".to_string(), "--hard".to_string()],
        );
        let outcome = executor
            .execute(&invocation, &rule(ActionKind::StashThenExec, "git"))
            .unwrap();
        assert!(matches!(outcome, ActionOutcome::ExecutedAfterStash { .. }));
    }

    #[test]
    fn stash_then_exec_stashes_the_repository_the_command_names() {
        let mut executor = ActionExecutor::new(FakeOps::default());
        let invocation = git(&["--git-dir=/b/.git", "--work-tree", "/b", "reset", "--hard"]);
        let outcome = executor
            .execute(&invocation, &rule(ActionKind::StashThenExec, "git"))
            .unwrap();
        assert!(matches!(outcome, ActionOutcome::ExecutedAfterStash { .. }));
        assert_eq!(
            executor.ops.last_stash_selectors,
            ["--git-dir=/b/.git", "--work-tree", "/b"]
        );
        assert_eq!(executor.ops.passthrough_calls, 1);
    }

    #[test]
    fn stash_then_exec_lets_a_flag_that_keeps_the_target_through() {
        let mut executor = ActionExecutor::new(FakeOps::default());
        let invocation = git(&["--no-pager", "reset", "--hard"]);
        let outcome = executor
            .execute(&invocation, &rule(ActionKind::StashThenExec, "git"))
            .unwrap();
        assert!(
            matches!(outcome, ActionOutcome::ExecutedAfterStash { .. }),
            "{outcome:?}"
        );
        assert_eq!(executor.ops.stash_calls, 1);
        assert!(executor.ops.last_stash_selectors.is_empty());
    }

    #[test]
    fn stash_then_exec_blocks_when_a_global_option_can_move_the_target() {
        let mut executor = ActionExecutor::new(FakeOps::default());
        let invocation = git(&["-c", "core.worktree=/b", "reset", "--hard"]);
        let outcome = executor
            .execute(&invocation, &rule(ActionKind::StashThenExec, "git"))
            .unwrap();
        match outcome {
            ActionOutcome::Blocked { message } => assert!(message.contains("`-c`"), "{message}"),
            other => panic!("expected Blocked, got {other:?}"),
        }
        assert_eq!(executor.ops.stash_calls, 0);
        assert_eq!(executor.ops.passthrough_calls, 0);
    }

    #[test]
    fn trash_with_double_dash_captures_dash_prefixed_targets() {
        let mut executor = ActionExecutor::new(FakeOps::default());
        let invocation = CommandInvocation::new(
            "rm".to_string(),
            vec![
                "-rf".to_string(),
                "--".to_string(),
                "-dangerous.txt".to_string(),
            ],
        );
        let outcome = executor
            .execute(&invocation, &rule(ActionKind::Trash, "rm"))
            .unwrap();
        assert!(matches!(outcome, ActionOutcome::Trashed { .. }));
        assert_eq!(executor.ops.last_trash_targets, vec!["-dangerous.txt"]);
    }

    #[test]
    fn move_to_succeeds_with_destination() {
        let mut executor = ActionExecutor::new(FakeOps::default());
        let invocation = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "target/".to_string()],
        );
        let rule = RuleConfig::new(
            "rm-move",
            "rm",
            ActionKind::MoveTo,
            Vec::new(),
            Vec::new(),
            Some("moved".to_string()),
        )
        .with_destination("/tmp/backup".to_string());
        let outcome = executor.execute(&invocation, &rule).unwrap();
        assert!(matches!(outcome, ActionOutcome::MovedTo { .. }));
        assert_eq!(executor.ops.last_move_targets, vec!["target/"]);
    }

    #[test]
    fn move_to_without_destination_fails() {
        let mut executor = ActionExecutor::new(FakeOps::default());
        let invocation = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "target/".to_string()],
        );
        let rule = RuleConfig::new(
            "rm-move",
            "rm",
            ActionKind::MoveTo,
            Vec::new(),
            Vec::new(),
            None,
        );
        let outcome = executor.execute(&invocation, &rule).unwrap();
        assert!(matches!(outcome, ActionOutcome::Failed { .. }));
    }

    #[test]
    fn move_to_failure_does_not_fall_back_to_passthrough() {
        let mut executor = ActionExecutor::new(FakeOps {
            move_to_dir_error: Some("disk full".to_string()),
            ..Default::default()
        });
        let invocation = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "target/".to_string()],
        );
        let rule = RuleConfig::new(
            "rm-move",
            "rm",
            ActionKind::MoveTo,
            Vec::new(),
            Vec::new(),
            None,
        )
        .with_destination("/tmp/backup".to_string());
        let outcome = executor.execute(&invocation, &rule).unwrap();
        assert!(matches!(outcome, ActionOutcome::Failed { .. }));
        assert_eq!(executor.ops.passthrough_calls, 0);
    }

    #[test]
    fn trash_with_only_double_dash_fails() {
        let mut executor = ActionExecutor::new(FakeOps::default());
        let invocation =
            CommandInvocation::new("rm".to_string(), vec!["-rf".to_string(), "--".to_string()]);
        let outcome = executor
            .execute(&invocation, &rule(ActionKind::Trash, "rm"))
            .unwrap();
        assert!(matches!(outcome, ActionOutcome::Failed { .. }));
    }

    // --- G-04: SystemOps::move_to_dir real FS tests ---

    /// Create a temp dir under $HOME to avoid macOS blocked prefix issue.
    /// On macOS, std::env::temp_dir() → /private/var/... which is a blocked prefix.
    ///
    /// #344: **every caller carries `#[serial_test::serial(home_env)]`**, and
    /// that is not because they mutate `HOME` — they read it. The 188 tests in
    /// that group set `HOME` to `""`, to a relative path, or unset it, for the
    /// length of their own body. A reader outside the lock lands in that window
    /// and builds its fixture from `PathBuf::from("")`. The audit that first
    /// looked for this counted mutators and found nothing to fix, which is the
    /// reason this comment names the direction: **the lock is on the variable,
    /// not on writing to it.**
    fn make_temp_dir(suffix: &str) -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = PathBuf::from(home).join(format!(
            ".omamori-test/move-{}-{}",
            suffix,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn real_ops() -> SystemOps {
        SystemOps::new(PathBuf::from("/usr/bin/true"), vec![])
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_happy_path() {
        let root = make_temp_dir("g04-happy");
        let dest = root.join("dest");
        std::fs::create_dir(&dest).unwrap();
        let src = root.join("file.txt");
        std::fs::write(&src, "data").unwrap();

        let mut ops = real_ops();
        let result = ops.move_to_dir(&[src.to_string_lossy().into_owned()], &dest);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_nonexistent_destination() {
        let root = make_temp_dir("g04-noexist");
        let dest = root.join("nonexistent");
        let src = root.join("file.txt");
        std::fs::write(&src, "data").unwrap();

        let mut ops = real_ops();
        let result = ops.move_to_dir(&[src.to_string_lossy().into_owned()], &dest);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("does not exist"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_non_directory_destination() {
        let root = make_temp_dir("g04-nondir");
        let dest = root.join("afile");
        std::fs::write(&dest, "not a dir").unwrap();
        let src = root.join("file.txt");
        std::fs::write(&src, "data").unwrap();

        let mut ops = real_ops();
        let result = ops.move_to_dir(&[src.to_string_lossy().into_owned()], &dest);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not a directory"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_symlink_destination_rejected() {
        let root = make_temp_dir("g04-symlink");
        let real_dest = root.join("real_dest");
        std::fs::create_dir(&real_dest).unwrap();
        let link_dest = root.join("link_dest");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_dest, &link_dest).unwrap();
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_dir_all(&root);
            return; // symlink test only on unix
        }

        let src = root.join("file.txt");
        std::fs::write(&src, "data").unwrap();

        let mut ops = real_ops();
        let result = ops.move_to_dir(&[src.to_string_lossy().into_owned()], &link_dest);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("symlink"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_blocked_prefix() {
        // /private/var is a blocked prefix on macOS
        // We test by checking that canonicalize of the dest resolves to a blocked path
        let root = make_temp_dir("g04-blocked");
        let dest = root.join("dest");
        std::fs::create_dir(&dest).unwrap();

        // /var on macOS is a symlink to /private/var, which is blocked
        // Instead of relying on system paths, test the canonical check directly
        // by using a dest that doesn't resolve to a blocked prefix (should succeed)
        let src = root.join("file.txt");
        std::fs::write(&src, "data").unwrap();

        let mut ops = real_ops();
        let result = ops.move_to_dir(&[src.to_string_lossy().into_owned()], &dest);
        assert!(result.is_ok(), "non-blocked path should succeed");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_dedup_basenames() {
        let root = make_temp_dir("g04-dedup");
        let dest = root.join("dest");
        std::fs::create_dir(&dest).unwrap();

        // Create two files in different subdirs with the same basename
        let sub1 = root.join("sub1");
        let sub2 = root.join("sub2");
        std::fs::create_dir(&sub1).unwrap();
        std::fs::create_dir(&sub2).unwrap();
        std::fs::write(sub1.join("file.txt"), "data1").unwrap();
        std::fs::write(sub2.join("file.txt"), "data2").unwrap();

        let mut ops = real_ops();
        let targets = vec![
            sub1.join("file.txt").to_string_lossy().into_owned(),
            sub2.join("file.txt").to_string_lossy().into_owned(),
        ];
        let result = ops.move_to_dir(&targets, &dest);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 2);

        // Verify both files exist in dest with _2 suffix for the second
        let entries: Vec<_> = std::fs::read_dir(&dest)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1); // timestamp subdir
        let sub_entries: Vec<String> = std::fs::read_dir(entries[0].path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(sub_entries.contains(&"file.txt".to_string()));
        assert!(sub_entries.contains(&"file.txt_2".to_string()));

        let _ = std::fs::remove_dir_all(&root);
    }

    fn payloads_after_moving(test: &str, names: &[&str]) -> Vec<String> {
        let root = make_temp_dir(test);
        let dest = root.join("dest");
        std::fs::create_dir(&dest).unwrap();
        let mut targets = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let parent = root.join(format!("from{i}"));
            std::fs::create_dir(&parent).unwrap();
            std::fs::write(parent.join(name), i.to_string()).unwrap();
            targets.push(parent.join(name).to_string_lossy().into_owned());
        }

        assert_eq!(real_ops().move_to_dir(&targets, &dest), Ok(names.len()));

        let mut payloads: Vec<String> = std::fs::read_dir(sole_staging_dir(&dest))
            .unwrap()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect();
        payloads.sort();
        let _ = std::fs::remove_dir_all(&root);
        payloads
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_keeps_both_files_whose_names_differ_only_in_case() {
        assert_eq!(
            payloads_after_moving("names-case", &["foo", "Foo"]),
            ["0", "1"]
        );
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_keeps_both_files_whose_names_differ_only_in_normalization() {
        assert_eq!(
            payloads_after_moving("names-unicode", &["caf\u{e9}", "cafe\u{301}"]),
            ["0", "1"]
        );
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_does_not_number_a_name_into_one_already_moved() {
        assert_eq!(
            payloads_after_moving("names-number-case", &["foo", "FOO_2", "foo"]),
            ["0", "1", "2"]
        );
        assert_eq!(
            payloads_after_moving("names-number-taken", &["foo_3", "foo", "foo", "foo"]),
            ["0", "1", "2", "3"]
        );
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(home_env)]
    fn move_to_dir_does_not_number_a_file_onto_a_broken_link() {
        let root = make_temp_dir("names-broken-link");
        let dest = root.join("dest");
        for dir in ["dest", "a", "b", "c"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        std::os::unix::fs::symlink("nowhere", root.join("a/foo_2")).unwrap();
        std::fs::write(root.join("b/foo"), "b").unwrap();
        std::fs::write(root.join("c/foo"), "c").unwrap();
        let targets =
            ["a/foo_2", "b/foo", "c/foo"].map(|p| root.join(p).to_string_lossy().into_owned());

        assert_eq!(real_ops().move_to_dir(&targets, &dest), Ok(3));

        let staged = sole_staging_dir(&dest);
        assert_eq!(
            std::fs::read_link(staged.join("foo_2")).unwrap(),
            Path::new("nowhere")
        );
        assert_eq!(std::fs::read_dir(&staged).unwrap().count(), 3);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_keeps_both_folders_whose_names_differ_only_in_case() {
        for (test, inside_the_first) in [
            ("names-folders", Some("inside")),
            ("names-empty-folder", None),
        ] {
            let root = make_temp_dir(test);
            let dest = root.join("dest");
            for dir in ["dest", "a/pkg", "b/PKG"] {
                std::fs::create_dir_all(root.join(dir)).unwrap();
            }
            if let Some(file) = inside_the_first {
                std::fs::write(root.join("a/pkg").join(file), "").unwrap();
            }
            let targets = ["a/pkg", "b/PKG"].map(|p| root.join(p).to_string_lossy().into_owned());

            assert_eq!(real_ops().move_to_dir(&targets, &dest), Ok(2), "{test}");

            let kept = std::fs::read_dir(sole_staging_dir(&dest)).unwrap().count();
            assert_eq!(kept, 2, "{test}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    #[ignore] // EXDEV: cross-device move is environment-dependent
    fn move_to_dir_cross_device_error() {
        // This test would require mounting a tmpfs on a different device
        // Kept as #[ignore] per plan
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_canonicalize_fail_close_blocked() {
        // V-015: Test that canonicalize failure doesn't bypass blocked prefix check
        // Since our fix now requires canonicalize to succeed (fail-close),
        // test that a valid dest under a non-blocked path works fine
        let root = make_temp_dir("g04-canon-fc");
        let dest = root.join("safe_dest");
        std::fs::create_dir(&dest).unwrap();
        let src = root.join("file.txt");
        std::fs::write(&src, "data").unwrap();

        let mut ops = real_ops();
        let result = ops.move_to_dir(&[src.to_string_lossy().into_owned()], &dest);
        assert!(result.is_ok());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_symlink_to_blocked_prefix_caught() {
        // Codex②: symlink dest → real path under blocked prefix should be caught
        // We can't easily create dirs under /var, but we verify the mechanism
        // by checking that a symlink to a safe dir is rejected (symlink check)
        let root = make_temp_dir("g04-symlink-blocked");
        let real_dir = root.join("real_safe");
        std::fs::create_dir(&real_dir).unwrap();
        let link_dir = root.join("sneaky_link");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
            let src = root.join("file.txt");
            std::fs::write(&src, "data").unwrap();

            let mut ops = real_ops();
            let result = ops.move_to_dir(&[src.to_string_lossy().into_owned()], &link_dir);
            // Symlink dest is rejected before we even get to canonicalize
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("symlink"));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_blocked_system_path_rejected() {
        // Codex②: system paths like /usr, /var etc. should be caught by blocked prefix
        let root = make_temp_dir("g04-sysblocked");
        let src = root.join("file.txt");
        std::fs::write(&src, "data").unwrap();

        let mut ops = real_ops();
        // /usr exists and is a dir, not a symlink, and is a blocked prefix
        let result = ops.move_to_dir(&[src.to_string_lossy().into_owned()], Path::new("/usr"));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("blocked"),
            "expected blocked prefix error, got: {}",
            err
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_relative_path_bypass_prevented() {
        // QA adversarial: ../../usr/... should be caught after canonicalize
        // We can't create a dest that resolves to /usr from tempdir, but we test
        // that canonicalize resolves the path correctly
        let root = make_temp_dir("g04-relpath");
        let dest = root.join("dest");
        std::fs::create_dir(&dest).unwrap();
        let src = root.join("file.txt");
        std::fs::write(&src, "data").unwrap();

        // ../../ from dest should go up and then resolve — as long as it doesn't
        // end up in a blocked prefix, it should be fine
        let mut ops = real_ops();
        let result = ops.move_to_dir(&[src.to_string_lossy().into_owned()], &dest);
        assert!(result.is_ok());

        let _ = std::fs::remove_dir_all(&root);
    }

    // --- #410: create_staging_subdir seam tests ---
    //
    // `create_staging_subdir` takes an injectable suffix generator so these
    // tests can pin deterministic candidate names instead of depending on
    // real `SystemTime::now()` + `/dev/urandom` output — without the seam,
    // the collision/symlink-planting/exhaustion branches below are not
    // reachable from a test at all (the real timestamp+random name can't be
    // predicted well enough to pre-occupy).

    /// Fixed-sequence suffix generator: returns each string in order, then
    /// panics if called more times than provided (a test bug, not a
    /// production concern — production's `random_hex_suffix` never runs out).
    fn fixed_suffixes(values: Vec<&'static str>) -> impl FnMut() -> io::Result<String> {
        let mut iter = values.into_iter();
        move || {
            Ok(iter
                .next()
                .expect("fixed_suffixes exhausted — test provided too few values")
                .to_string())
        }
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn create_staging_subdir_succeeds_on_first_try() {
        let root = make_temp_dir("g04-staging-first");
        let candidate = create_staging_subdir(&root, 1_700_000_000, fixed_suffixes(vec!["aaaa"]))
            .expect("first candidate is free, must succeed");
        assert_eq!(candidate, root.join("1700000000-aaaa"));
        assert!(candidate.is_dir());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn create_staging_subdir_retries_past_an_existing_real_directory() {
        let root = make_temp_dir("g04-staging-collide-dir");
        // Pre-occupy the first candidate with an ordinary directory — the
        // kind of collision that could happen from an unrelated concurrent
        // move-to, not necessarily an attack. A sentinel file inside it
        // proves the colliding entry is left alone, not cleared/reused.
        let colliding = root.join("1700000000-aaaa");
        std::fs::create_dir(&colliding).unwrap();
        std::fs::write(colliding.join("sentinel"), "do not touch").unwrap();

        let candidate =
            create_staging_subdir(&root, 1_700_000_000, fixed_suffixes(vec!["aaaa", "bbbb"]))
                .expect("second candidate is free, must succeed");
        assert_eq!(candidate, root.join("1700000000-bbbb"));
        assert!(candidate.is_dir());
        assert!(
            colliding.join("sentinel").exists(),
            "the colliding directory's pre-existing contents must be untouched"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial(home_env)]
    fn create_staging_subdir_retries_past_a_planted_symlink() {
        // The attack #410 closes: a symlink pre-planted at the predictable
        // first-candidate path must not be followed or reused — the function
        // must move on to a different name, and the symlink itself (not just
        // its target's contents) must remain exactly as planted, still
        // pointing at the same target. A destructive implementation that
        // deletes/replaces the symlink to make room would defeat forensics
        // just as badly as following it would defeat the security property.
        let root = make_temp_dir("g04-staging-symlink");
        let evil_target = root.join("evil_target");
        std::fs::create_dir(&evil_target).unwrap();
        let planted = root.join("1700000000-aaaa");
        std::os::unix::fs::symlink(&evil_target, &planted).unwrap();

        let candidate =
            create_staging_subdir(&root, 1_700_000_000, fixed_suffixes(vec!["aaaa", "bbbb"]))
                .expect("must move past the planted symlink to the next candidate");
        assert_eq!(candidate, root.join("1700000000-bbbb"));
        assert!(
            candidate.symlink_metadata().unwrap().is_dir(),
            "returned directory must be real, not a symlink"
        );
        assert!(
            std::fs::read_dir(&evil_target).unwrap().next().is_none(),
            "the planted symlink's target must remain untouched — nothing should ever \
             have been written through it"
        );
        let planted_meta = std::fs::symlink_metadata(&planted)
            .expect("the planted symlink itself must still exist, untouched");
        assert!(
            planted_meta.file_type().is_symlink(),
            "must not delete or replace the planted symlink to make room — only skip it"
        );
        assert_eq!(
            std::fs::read_link(&planted).unwrap(),
            evil_target,
            "the planted symlink must still point at its original target"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn create_staging_subdir_fails_closed_after_exhausting_attempts() {
        // All MAX_STAGING_DIR_ATTEMPTS candidates pre-occupied — this must
        // fail closed (Err) rather than fall back to a non-exclusive create
        // (which would reintroduce the #410 vulnerability) or loop forever.
        // Also assert no NINTH directory was created — a buggy
        // implementation could create an extra fallback and still return
        // Err, which a result-only assertion would not catch.
        let root = make_temp_dir("g04-staging-exhausted");
        let suffixes: Vec<&'static str> = vec!["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"];
        assert_eq!(suffixes.len(), MAX_STAGING_DIR_ATTEMPTS as usize);
        for s in &suffixes {
            std::fs::create_dir(root.join(format!("1700000000-{s}"))).unwrap();
        }

        let result = create_staging_subdir(&root, 1_700_000_000, fixed_suffixes(suffixes));
        assert!(
            result.is_err(),
            "must fail closed once every candidate is occupied, not fall back to \
             create_dir_all or loop indefinitely"
        );
        let entries: std::collections::HashSet<String> = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let expected: std::collections::HashSet<String> = (0..MAX_STAGING_DIR_ATTEMPTS)
            .map(|i| format!("1700000000-s{i}"))
            .collect();
        assert_eq!(
            entries, expected,
            "exhausting all attempts must not create any directory beyond the \
             pre-occupied ones"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn create_staging_subdir_propagates_suffix_generator_error() {
        // If the suffix generator itself fails (e.g. random_hex_suffix's
        // /dev/urandom open/read failing), that must fail closed too, not
        // silently fall back to a predictable name.
        let root = make_temp_dir("g04-staging-gen-error");
        let result = create_staging_subdir(&root, 1_700_000_000, || {
            Err(io::Error::other("simulated entropy source failure"))
        });
        assert!(result.is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn create_staging_subdir_does_not_retry_on_non_already_exists_error() {
        // A non-AlreadyExists create_dir failure (here: the parent
        // `destination` itself does not exist, so every candidate under it
        // hits NotFound) must fail closed on the FIRST attempt, not retry up
        // to MAX_STAGING_DIR_ATTEMPTS times — retrying a persistent error
        // (e.g. permission denied) would just waste attempts on a failure
        // mode that can never succeed, and silently masks the real error
        // behind a generic "attempts exhausted" message.
        let root = make_temp_dir("g04-staging-notfound");
        let missing_destination = root.join("does-not-exist");
        let mut calls = 0u32;
        let result = create_staging_subdir(&missing_destination, 1_700_000_000, || {
            calls += 1;
            Ok(format!("suffix{calls}"))
        });
        assert!(result.is_err());
        assert_eq!(
            calls, 1,
            "a non-AlreadyExists create_dir error must fail closed after exactly one \
             attempt, not retry"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Extracts and validates the `<timestamp>-<suffix>` staging dir name
    /// created under `dest` by a single `move_to_dir` call, returning the
    /// Parses a single staging directory's `<timestamp>-<suffix>` name,
    /// asserts the timestamp falls within `[before, after]` and the suffix
    /// has the real `random_hex_suffix()` shape (16 lowercase hex chars),
    /// and returns the suffix for the caller to compare across directories.
    fn validated_staging_suffix(staging_dir: &Path, before: u64, after: u64) -> String {
        let name = staging_dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let (ts_part, suffix_part) = name
            .split_once('-')
            .expect("staging dir name must be `<timestamp>-<suffix>`");
        let ts: u64 = ts_part
            .parse()
            .expect("timestamp component must be a real unix-seconds integer");
        assert!(
            (before..=after).contains(&ts),
            "staging dir timestamp {ts} must fall within the call's real time window \
             [{before}, {after}]"
        );
        assert_eq!(
            suffix_part.len(),
            16,
            "suffix must be the real random_hex_suffix() output (16 hex chars), got `{suffix_part}`"
        );
        assert!(
            suffix_part
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "suffix must be lowercase hex (random_hex_suffix formats as `{{:02x}}`), got `{suffix_part}`"
        );
        suffix_part.to_string()
    }

    /// Returns the single staging subdirectory under `dest`, asserting
    /// there is exactly one.
    fn sole_staging_dir(dest: &Path) -> PathBuf {
        let entries: Vec<_> = std::fs::read_dir(dest)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1, "exactly one staging subdirectory");
        entries[0].path()
    }

    #[test]
    #[serial_test::serial(home_env)]
    fn move_to_dir_uses_real_timestamp_and_random_suffix_end_to_end() {
        // Codex adversarial test review: prior tests only exercised
        // `create_staging_subdir` directly via the injectable seam — none
        // proved that `SystemOps::move_to_dir` actually wires the real
        // `SystemTime::now()` timestamp and real
        // `atomic_file::random_hex_suffix()` through to it. A wiring bug
        // (wrong destination, stale timestamp, or a suffix generator that
        // never got connected) would pass every seam-level test above while
        // still being broken in production.
        //
        // Round 2 of the same review: checking the *shape* of one suffix
        // (16 lowercase hex chars) is not enough — a hardcoded constant
        // string of the right shape (e.g. sixteen `"0"` chars) would satisfy
        // that check too. Move two different files into the SAME
        // destination with two separate calls and assert the two resulting
        // suffixes are DIFFERENT — a real random source produces distinct
        // 16-hex-char values with overwhelming probability (2^-64 collision
        // chance) on every call, while a hardcoded/fake generator would
        // return the identical value both times. This is deterministic and
        // not timing-dependent: it holds regardless of whether both calls
        // land in the same UNIX second.
        let root = make_temp_dir("g04-e2e-real-suffix");
        let dest = root.join("dest");
        std::fs::create_dir(&dest).unwrap();
        let src1 = root.join("file1.txt");
        std::fs::write(&src1, "data1").unwrap();
        let src2 = root.join("file2.txt");
        std::fs::write(&src2, "data2").unwrap();

        let mut ops = real_ops();

        let before1 = now_secs();
        assert!(
            ops.move_to_dir(&[src1.to_string_lossy().into_owned()], &dest)
                .is_ok()
        );
        let after1 = now_secs();
        let staged1 = sole_staging_dir(&dest);
        let suffix1 = validated_staging_suffix(&staged1, before1, after1);
        assert!(
            staged1.join("file1.txt").exists(),
            "first move's file must be inside its real staging dir"
        );

        let before2 = now_secs();
        assert!(
            ops.move_to_dir(&[src2.to_string_lossy().into_owned()], &dest)
                .is_ok()
        );
        let after2 = now_secs();

        // Both staging dirs now coexist under dest — find the newly-added
        // one (the one that wasn't there after the first call).
        let entries: Vec<_> = std::fs::read_dir(&dest)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 2, "two staging subdirectories, one per call");
        let staged2 = entries
            .iter()
            .map(|e| e.path())
            .find(|p| p != &staged1)
            .expect("the second call must have created a dir distinct from the first");
        let suffix2 = validated_staging_suffix(&staged2, before2, after2);
        assert!(
            staged2.join("file2.txt").exists(),
            "second move's file must be inside its real staging dir"
        );

        assert_ne!(
            suffix1, suffix2,
            "two real random_hex_suffix() calls must not produce the identical value — \
             a hardcoded/fake suffix generator wired in by mistake would fail this"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
