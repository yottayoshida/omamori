//! Shared utility functions used across CLI subcommands.

use std::env;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::AppError;

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// Did the reader on the other end of an output stream go away?
///
/// Rust disables the default `SIGPIPE` handler at startup, so `cmd | head`
/// does not kill the process the way a C program would — the write returns
/// `EPIPE` and surfaces as an ordinary error. Treating that as a failure is
/// wrong: reading the first few lines of a long report is a normal, deliberate
/// thing to do, and the command's verdict was decided before any of it was
/// printed.
///
/// `audit show` reached this conclusion first (#457, `cli::audit_cmd`); #544
/// extended it to `doctor`/`status`, whose `println!` calls panicked instead
/// and replaced a documented 0/1/2 exit code with 101. Shared from here so the
/// two answers cannot drift apart.
pub(crate) fn is_broken_pipe(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::BrokenPipe
}

// ---------------------------------------------------------------------------
// Usage text
// ---------------------------------------------------------------------------

pub(crate) const USAGE_HINT: &str = "Run `omamori --help` for usage.";

pub(crate) fn usage_text() -> &'static str {
    "\
omamori — AI tool safety guard

ESSENTIALS
  setup [--dry-run] [--non-interactive] [--source PATH] Install + shell profile + verify
  doctor                                                Check protection health
  test                                                  Verify policy rules match expected actions

DIAGNOSTICS
  report [--last <duration>] [--json] [--verbose] Aggregate audit summary
  explain [--json] [--config PATH] -- <cmd...>    Show what omamori would do for a command
  audit <verify|show> [options]                   Audit log operations
  status [--refresh]                              Show installed defense layers
  break-glass --rule <id> [--duration <dur>]      Time-limited bypass for false positives
  break-glass --status                            Show active bypasses
  break-glass --clear [--rule <id>]               Revoke bypass(es)

CONFIGURATION
  config <list|add|disable|enable|validate> [rule|path]  Rule management
  override <disable|enable> <rule>                Disable/restore core safety rules
  init [--force] [--stdout]                       Generate starter config template
  install [--base-dir PATH] [--source PATH] [--hooks]  Install PATH shims (and hooks)
  uninstall [--base-dir PATH]                     Remove PATH shims

FLAGS
  --version                                       Show version
  --help                                          Show this help
  --help-all                                      Show all commands including internal ones"
}

pub(crate) fn usage_text_full() -> &'static str {
    "\
omamori — AI tool safety guard

ESSENTIALS
  setup [--dry-run] [--non-interactive] [--source PATH] Install + shell profile + verify
  doctor                                                Check protection health
  test                                                  Verify policy rules match expected actions

DIAGNOSTICS
  report [--last <duration>] [--json] [--verbose] Aggregate audit summary
  explain [--json] [--config PATH] -- <cmd...>    Show what omamori would do for a command
  audit <verify|show> [options]                   Audit log operations
  status [--refresh]                              Show installed defense layers
  break-glass --rule <id> [--duration <dur>]      Time-limited bypass for false positives
  break-glass --status                            Show active bypasses
  break-glass --clear [--rule <id>]               Revoke bypass(es)

CONFIGURATION
  config <list|add|disable|enable|validate> [rule|path]  Rule management
  override <disable|enable> <rule>                Disable/restore core safety rules
  init [--force] [--stdout]                       Generate starter config template
  install [--base-dir PATH] [--source PATH] [--hooks]  Install PATH shims (and hooks)
  uninstall [--base-dir PATH]                     Remove PATH shims

INTERNAL (called by hooks, not intended for direct use)
  hook-check [--provider NAME] [--json-error]     Hook detection engine (stdin → exit code)
  cursor-hook                                     Cursor beforeShellExecution handler
  exec [--config PATH] -- <command> [args...]     Shim execution wrapper

FLAGS
  --version                                       Show version
  --help                                          Show this help
  --help-all                                      Show all commands including internal ones

When installed as a PATH shim (for example via a symlink named `rm`), omamori
uses the invoked binary name as the target command and evaluates its policies."
}

pub(crate) fn print_usage() {
    println!("{}", usage_text());
}

pub(crate) fn print_usage_full() {
    println!("{}", usage_text_full());
}

// ---------------------------------------------------------------------------
// Argument parsing helpers
// ---------------------------------------------------------------------------

pub(crate) fn parse_config_flag(args: &[OsString]) -> Result<Option<PathBuf>, AppError> {
    if args.is_empty() {
        return Ok(None);
    }
    if args.len() != 2 || args[0].to_str() != Some("--config") {
        return Err(AppError::Usage(format!(
            "expected `--config PATH`\n\n{USAGE_HINT}"
        )));
    }
    Ok(Some(PathBuf::from(&args[1])))
}

/// Reads `args[index + 1]` as this flag's value (as `&OsString`, preserving
/// non-UTF8 paths — Shape A: `install`/`setup`/`status`/`doctor`'s
/// `--base-dir`/`--source`), or returns `err()`'s message as a `Usage` error
/// if absent. Returns the value and the caller's next `index` as a tuple so
/// index advancement can't be forgotten or mis-added (#392/#377 — previously
/// each of 7 call sites hand-wrote `index += 2` after this check). Does not
/// validate the current arg itself; callers must only invoke this from
/// inside a matched flag arm.
pub(crate) fn flag_value(
    args: &[OsString],
    index: usize,
    err: impl FnOnce() -> String,
) -> Result<(&OsString, usize), AppError> {
    let value = args.get(index + 1).ok_or_else(|| AppError::Usage(err()))?;
    Ok((value, index + 2))
}

/// Like `flag_value`, but returns `&str` and folds "missing value" and
/// "value is not valid UTF-8" into the SAME error (Shape B: `audit`'s
/// `--last`/`--rule`/`--provider`/`--action`, `report`'s `--last` —
/// deliberate existing behavior, not something this refactor changes). A
/// single `flag_value` plus a caller-side `.to_str()` cannot preserve this
/// fold without either duplicating `err()`'s message or double-consuming the
/// `FnOnce` closure — this is why a dedicated variant exists rather than
/// composing `flag_value`.
pub(crate) fn flag_value_str(
    args: &[OsString],
    index: usize,
    err: impl FnOnce() -> String,
) -> Result<(&str, usize), AppError> {
    let value = args
        .get(index + 1)
        .and_then(|v| v.to_str())
        .ok_or_else(|| AppError::Usage(err()))?;
    Ok((value, index + 2))
}

// ---------------------------------------------------------------------------
// String / OsString utilities
// ---------------------------------------------------------------------------

pub(crate) fn binary_name(path: &OsStr) -> String {
    Path::new(path)
        .file_name()
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn clone_lossy(value: &OsString) -> String {
    value.to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------------
// Sudo detection (platform-specific)
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub(crate) fn should_block_for_sudo() -> bool {
    (unsafe { libc_geteuid() }) == 0 && env::var_os("SUDO_USER").is_some()
}

#[cfg(not(unix))]
pub(crate) fn should_block_for_sudo() -> bool {
    false
}

#[cfg(unix)]
unsafe fn libc_geteuid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

// ---------------------------------------------------------------------------
// PATH-based command resolution
// ---------------------------------------------------------------------------

const STARTED_ENV: &str = "OMAMORI_STARTED";

// A version manager's shim can hand its name back to PATH, where it finds ours
// again. What was started is told apart by the parent, not by the path alone:
// `git` also runs `git` from a hook, and that one has to start. Nor is it read
// for `omamori exec`: `sh -c 'omamori exec -- sh'` can keep the parent, and
// asks for `sh` anew.
fn handed_back_by() -> Vec<PathBuf> {
    if env::args_os()
        .next()
        .is_none_or(|argv0| binary_name(&argv0) == "omamori")
    {
        return Vec::new();
    }
    let value = env::var_os(STARTED_ENV).unwrap_or_default();
    let mut entries = env::split_paths(&value);
    let starter = entries.next();
    if starter == Some(std::os::unix::process::parent_id().to_string().into()) {
        entries.collect()
    } else {
        Vec::new()
    }
}

pub(crate) fn command_starting(program: &Path) -> Command {
    let mut command = Command::new(program);
    let started = std::iter::once(std::process::id().to_string().into())
        .chain(handed_back_by())
        .chain(std::iter::once(program.to_path_buf()));
    // Not a value that is not UTF-8: `env::vars()` panics on one.
    if let Some(started) = env::join_paths(started)
        .ok()
        .filter(|it| it.to_str().is_some())
    {
        command.env(STARTED_ENV, started);
    }
    command
}

fn unable_to_run(path: &Path, why: impl std::fmt::Display) -> AppError {
    AppError::Config(format!("unable to run `{}`: {why}", path.display()))
}

fn check_executable(path: &Path) -> std::io::Result<()> {
    if path.is_dir() {
        return Err(std::io::ErrorKind::IsADirectory.into());
    }
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    match unsafe { libc::access(path.as_ptr(), libc::X_OK) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

// Another install's shim counts too, by the name of what it links to: started
// as `rm`, it would look for `rm` in the same PATH, find ours, and the two
// would start each other without end.
fn is_shim(candidate: &Path, current_exe: &Path) -> Result<bool, AppError> {
    let is_named_omamori = |path: &Path| path.file_name() == Some(OsStr::new("omamori"));
    let target = match candidate.canonicalize() {
        Ok(target) => target,
        // Not a reason to refuse: a sandbox that hides a folder above a program
        // still runs it. A shim links to omamori by name, so one step shows it.
        Err(_) if candidate.is_file() => candidate
            .read_link()
            .unwrap_or_else(|_| candidate.to_path_buf()),
        Err(error) => return Err(unable_to_run(candidate, error)),
    };
    if is_named_omamori(candidate) {
        return if target == current_exe {
            Err(unable_to_run(candidate, "it is omamori itself"))
        } else {
            Ok(false)
        };
    }
    Ok(target == current_exe || is_named_omamori(&target))
}

// Not the target of a link: a program can act on the name or the place it is
// started from, as the `python` of a virtual environment does.
pub(crate) fn resolve_real_command(program: &OsStr) -> Result<PathBuf, AppError> {
    let current_exe = env::current_exe()?;
    let current_exe = current_exe.canonicalize().unwrap_or(current_exe);

    let mut name = program;
    if program
        .as_encoded_bytes()
        .contains(&(std::path::MAIN_SEPARATOR as u8))
    {
        let path = Path::new(program);
        if !is_shim(path, &current_exe)? {
            // Before the rule's action: a stash would be taken, and nothing run.
            check_executable(path).map_err(|error| unable_to_run(path, error))?;
            return Ok(path.to_path_buf());
        }
        name = path.file_name().unwrap_or(program);
    }

    let path_value = env::var_os("PATH").ok_or_else(|| {
        AppError::Config("PATH is not set; unable to resolve real command".to_string())
    })?;

    resolve_real_command_from_path(name, &path_value, &current_exe, &handed_back_by())
}

pub(crate) fn resolve_real_command_from_path(
    program: &OsStr,
    path_value: &OsStr,
    current_exe: &Path,
    handed_back_by: &[PathBuf],
) -> Result<PathBuf, AppError> {
    for dir in env::split_paths(path_value) {
        // An empty entry is the working directory. Joined as it is, it gives a
        // bare name, which the OS looks up in PATH again and finds our shim.
        let candidate = if dir.as_os_str().is_empty() {
            Path::new(".").join(program)
        } else {
            dir.join(program)
        };
        if candidate.is_file()
            && !handed_back_by.contains(&candidate)
            && !is_shim(&candidate, current_exe)?
        {
            return Ok(candidate);
        }
    }

    Err(AppError::Config(format!(
        "unable to locate the real `{}` outside the omamori shim path",
        program.display()
    )))
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/// The UTC calendar day `t` falls on, as a Julian day number.
///
/// #308: three call sites spelled this conversion out independently — the
/// heartbeat's "was this written today" check (`engine::shim`), and `doctor`'s
/// two "how many days ago" readouts (the heartbeat, and the oldest staging
/// file). The issue reported two; the third does not start from a `Metadata`,
/// which is why the signature takes a `SystemTime` rather than the
/// `&Metadata` the issue proposed.
///
/// **UTC, always.** [`time::OffsetDateTime::from_unix_timestamp`] yields a UTC
/// value, and this function deliberately takes no "now" and no offset — the
/// caller cannot accidentally introduce a local-time reading. What each caller
/// does with the day number (compare it to today, or subtract) stays at the
/// call site, because those three differ.
///
/// `None` for a pre-epoch `t`: `duration_since(UNIX_EPOCH)` fails there, which
/// is what all three sites did before this was extracted. `time` does provide
/// `impl From<SystemTime> for OffsetDateTime` and it would fold the four steps
/// into one, but it represents pre-epoch instants as `UNIX_EPOCH - duration`
/// rather than refusing them — adopting it would change that behaviour, or
/// require a pre-epoch guard that costs back what it saved.
pub(crate) fn system_time_utc_julian_day(t: std::time::SystemTime) -> Option<i32> {
    let secs = t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    Some(
        time::OffsetDateTime::from_unix_timestamp(secs as i64)
            .ok()?
            .date()
            .to_julian_day(),
    )
}

// ---------------------------------------------------------------------------
// Directory listings
// ---------------------------------------------------------------------------

/// A directory listing that stopped partway (#485): the names read before
/// the failing entry, and the error it failed with.
#[derive(Debug)]
pub(crate) struct ListingStopped {
    /// Names read before the error, in listing order.
    pub(crate) seen: Vec<OsString>,
    pub(crate) err: std::io::Error,
}

/// Collect a directory listing, failing on the first per-entry error.
///
/// #477 measured why a failed entry cannot simply be skipped: enumerating a
/// 300-file directory while its volume was detached returned 151 `Ok`s and
/// then one `Err`, and `std` sets `end_of_stream` on that error — the rest is
/// never read. Skipping the error does not drop one name, it drops everything
/// after it, as a result that looks complete.
///
/// What was seen travels with the error: a caller that decides one entry at
/// a time (the staging prune's age pass) may still act on it, while a caller
/// that needs the whole set (a count, "empty", the highest key epoch) must
/// refuse. Takes an iterator rather than a directory so the failing branch is
/// reachable from a test — no condition that produces a per-entry `Err` can
/// be provisioned by the suite.
pub(crate) fn collect_listing(
    entries: impl Iterator<Item = std::io::Result<OsString>>,
) -> Result<Vec<OsString>, ListingStopped> {
    let mut seen = Vec::new();
    for entry in entries {
        match entry {
            Ok(name) => seen.push(name),
            Err(err) => return Err(ListingStopped { seen, err }),
        }
    }
    Ok(seen)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_listing_returns_every_name_when_no_entry_fails() {
        let names: Vec<OsString> = ["a", "b", "c"].into_iter().map(OsString::from).collect();
        let got = collect_listing(names.clone().into_iter().map(Ok)).unwrap();
        assert_eq!(got, names);
    }

    #[test]
    fn collect_listing_stops_at_the_first_error_and_keeps_what_it_saw() {
        let entries = vec![
            Ok(OsString::from("a")),
            Ok(OsString::from("b")),
            Err(std::io::Error::other("volume detached")),
            Ok(OsString::from("never-read")),
        ];
        let stop = collect_listing(entries.into_iter()).unwrap_err();
        assert_eq!(stop.seen, vec![OsString::from("a"), OsString::from("b")]);
        assert_eq!(stop.err.to_string(), "volume detached");
    }

    /// #308: the four-step conversion exists here and nowhere else.
    ///
    /// Source-level because the defect is a *duplicate* — three independent
    /// spellings that drift apart when one is changed. No runtime assertion can
    /// see a second copy that happens to agree today.
    ///
    /// Scoped as "absent from the other files" rather than "present exactly
    /// once", because this file's own doc comment names the function it wraps;
    /// counting occurrences would break on a comment edit.
    ///
    /// The ban is deliberately wider than mtime: review noted that an unrelated
    /// Unix-timestamp conversion added to either file would fail this. Kept
    /// anyway — a false positive stops CI and gets read by a person, while a
    /// false negative lets the duplicate come back unnoticed, which is the whole
    /// point. If a legitimate unrelated use ever appears, narrow the assertion
    /// to that file's mtime-reading functions rather than deleting it.
    #[test]
    fn the_mtime_conversion_lives_only_in_this_module() {
        for (name, src) in [
            ("engine/shim.rs", include_str!("engine/shim.rs")),
            ("cli/doctor.rs", include_str!("cli/doctor.rs")),
        ] {
            assert!(
                !src.contains("from_unix_timestamp"),
                "{name} spells the mtime conversion out again — call \
                 system_time_utc_julian_day instead (#308)"
            );
            assert!(
                src.contains("system_time_utc_julian_day"),
                "{name} no longer reaches the shared conversion; if its use was \
                 removed on purpose, this list is stale (#308)"
            );
        }

        // Control: the conversion is genuinely somewhere, so that "no
        // duplicates" cannot be satisfied by "no implementation".
        //
        // Deliberately a behavioural check rather than another string search.
        // Two string searches were tried and both were unsound against this
        // file: the bare function name also matches the doc comment above, and
        // the name-with-argument also matches *this test's own source*, since
        // `include_str!("util.rs")` reads the file it is written in. A search
        // that finds its own needle always passes.
        assert!(
            system_time_utc_julian_day(std::time::UNIX_EPOCH).is_some(),
            "the shared conversion should still be implemented and working here"
        );
    }

    /// #308: what the shared conversion promises, from both sides.
    ///
    /// The day number is a *calendar day* in UTC — it must not move with the
    /// clock inside one day, and it must advance by exactly one across a day
    /// boundary. Pre-epoch is refused, which is what all three call sites did
    /// before this was extracted.
    #[test]
    fn utc_julian_day_counts_calendar_days_and_refuses_pre_epoch() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let epoch_jd = system_time_utc_julian_day(UNIX_EPOCH).expect("the epoch converts");

        let late_same_day: SystemTime = UNIX_EPOCH + Duration::from_secs(23 * 3600 + 59 * 60);
        assert_eq!(
            system_time_utc_julian_day(late_same_day),
            Some(epoch_jd),
            "the day number must not move with the clock inside one UTC day"
        );

        let next_day: SystemTime = UNIX_EPOCH + Duration::from_secs(24 * 3600);
        assert_eq!(
            system_time_utc_julian_day(next_day),
            Some(epoch_jd + 1),
            "crossing midnight UTC must advance the day number by exactly one"
        );

        let before_epoch: SystemTime = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(
            system_time_utc_julian_day(before_epoch),
            None,
            "a pre-epoch instant is refused, not folded backwards"
        );
    }

    #[test]
    fn binary_name_uses_file_name() {
        assert_eq!(binary_name(&OsString::from("/tmp/rm")), "rm");
    }

    // --- G-03: should_block_for_sudo ---

    #[test]
    fn sudo_block_returns_false_when_not_root() {
        // Normal test process is not root
        let result = should_block_for_sudo();
        assert!(!result, "non-root user should not be blocked");
    }

    // Note: Testing the true path (euid=0 + SUDO_USER set) requires actual
    // root privileges. We test the negative path and trust the implementation.
    // The function is 2 lines of platform-specific code with no branching.

    // --- V-001: --help shows category headers, hides internal commands ---

    #[test]
    fn help_contains_category_headers() {
        let text = usage_text();
        assert!(text.contains("ESSENTIALS"), "missing ESSENTIALS header");
        assert!(text.contains("DIAGNOSTICS"), "missing DIAGNOSTICS header");
        assert!(
            text.contains("CONFIGURATION"),
            "missing CONFIGURATION header"
        );
        assert!(text.contains("FLAGS"), "missing FLAGS header");
    }

    #[test]
    fn help_hides_internal_commands() {
        let text = usage_text();
        assert!(!text.contains("hook-check"), "hook-check should be hidden");
        assert!(
            !text.contains("cursor-hook"),
            "cursor-hook should be hidden"
        );
        assert!(
            !text.contains("exec [--config"),
            "exec should be hidden from default help"
        );
        assert!(
            !text.contains("INTERNAL"),
            "INTERNAL section should not appear in default help"
        );
    }

    // --- V-002: --help-all shows ALL commands including internal ---

    #[test]
    fn help_all_contains_internal_section() {
        let text = usage_text_full();
        assert!(text.contains("INTERNAL"), "missing INTERNAL header");
        assert!(text.contains("hook-check"), "missing hook-check");
        assert!(text.contains("cursor-hook"), "missing cursor-hook");
        assert!(text.contains("exec [--config"), "missing exec");
    }

    #[test]
    fn help_all_contains_all_categories() {
        let text = usage_text_full();
        assert!(text.contains("ESSENTIALS"));
        assert!(text.contains("DIAGNOSTICS"));
        assert!(text.contains("CONFIGURATION"));
        assert!(text.contains("INTERNAL"));
        assert!(text.contains("FLAGS"));
    }

    // --- V-003: error messages use short hint, not full usage ---

    #[test]
    fn usage_hint_is_concise() {
        assert!(
            USAGE_HINT.contains("--help"),
            "hint should reference --help"
        );
        assert!(
            !USAGE_HINT.contains("ESSENTIALS"),
            "hint should not contain full usage text"
        );
        assert!(USAGE_HINT.len() < 60, "hint should be a short one-liner");
    }

    // --- V-007: --help-all does NOT contain the "Use --help-all" footer ---

    #[test]
    fn help_all_no_self_referential_footer() {
        let text = usage_text_full();
        let has_footer = text.contains("--help-all")
            && text
                .lines()
                .any(|l| l.contains("--help-all") && !l.trim().starts_with("--help-all"));
        assert!(
            !has_footer,
            "--help-all should not suggest using --help-all"
        );
    }

    // --- V-008: --help contains "Use --help-all" pointer ---

    #[test]
    fn help_references_help_all() {
        let text = usage_text();
        assert!(
            text.contains("--help-all"),
            "--help should mention --help-all"
        );
    }

    // --- V-011: help inventory covers all routable commands ---

    #[test]
    fn help_inventory_covers_routable_commands() {
        let help = usage_text();
        let help_all = usage_text_full();

        let routable = [
            "test",
            "setup",
            "install",
            "uninstall",
            "init",
            "config",
            "override",
            "audit",
            "doctor",
            "explain",
            "report",
            "status",
        ];
        for cmd in &routable {
            assert!(
                help.contains(cmd),
                "routable command '{cmd}' missing from --help"
            );
        }

        let internal = ["hook-check", "cursor-hook", "exec"];
        for cmd in &internal {
            assert!(
                help_all.contains(cmd),
                "internal command '{cmd}' missing from --help-all"
            );
        }
    }

    #[test]
    fn resolve_real_command_skips_the_shim_path() {
        let root = std::env::temp_dir().join(format!("omamori-resolve-{}", std::process::id()));
        let shim_dir = root.join("shim");
        let real_dir = root.join("real");
        std::fs::create_dir_all(&shim_dir).unwrap();
        std::fs::create_dir_all(&real_dir).unwrap();

        let shim_path = shim_dir.join("rm");
        let real_path = real_dir.join("rm");
        std::fs::write(&shim_path, "shim").unwrap();
        std::fs::write(&real_path, "real").unwrap();

        let joined = env::join_paths([shim_dir.clone(), real_dir.clone()]).unwrap();
        let resolved = resolve_real_command_from_path(
            "rm".as_ref(),
            &joined,
            &shim_path.canonicalize().unwrap(),
            &[],
        )
        .unwrap();
        assert_eq!(resolved, real_path);

        let _ = std::fs::remove_dir_all(root);
    }

    // Only here, never through a real binary: when this breaks, a shim starts
    // another shim without end.
    #[test]
    #[serial_test::serial(cwd)]
    fn a_program_found_in_the_working_directory_is_given_as_a_path() {
        let resolved = resolve_real_command_from_path(
            "Cargo.toml".as_ref(),
            ":/usr/bin".as_ref(),
            Path::new("/x"),
            &[],
        )
        .unwrap();
        assert_eq!(resolved, Path::new("./Cargo.toml"));
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_is_not_utf8_is_not_put_in_the_environment() {
        use std::os::unix::ffi::OsStrExt;
        for (program, expected) in [(&b"/x/a"[..], true), (&b"/x/\xff"[..], false)] {
            let command = command_starting(Path::new(OsStr::from_bytes(program)));
            let marked = command.get_envs().any(|(key, _)| key == STARTED_ENV);
            assert_eq!(marked, expected, "{program:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_shim_of_another_omamori_is_passed_over() {
        let root = std::env::temp_dir().join(format!("omamori-two-{}", std::process::id()));
        for dir in ["bin", "shim", "real"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("bin/omamori"), "another omamori").unwrap();
        std::os::unix::fs::symlink(root.join("bin/omamori"), root.join("shim/rm")).unwrap();
        std::fs::write(root.join("real/rm"), "real").unwrap();

        let path = env::join_paths([root.join("shim"), root.join("real")]).unwrap();
        let resolved =
            resolve_real_command_from_path("rm".as_ref(), &path, Path::new("/x/omamori"), &[])
                .unwrap();
        assert_eq!(resolved, root.join("real/rm"));

        let _ = std::fs::remove_dir_all(root);
    }

    // --- flag_value / flag_value_str (#392/#377, V-HELPER-UNIT) ---

    #[test]
    fn flag_value_consumes_adjacent_flag_shaped_token_as_literal_value() {
        // Codex Phase 6-B: the call-site-level greedy-consumption test in
        // install.rs proves only a downstream side effect (an "unknown
        // flag" error further along); this pins the property directly at
        // the helper level — args[index+1] is returned as the value
        // unconditionally, even when it looks like another flag, with no
        // lookahead rejecting flag-shaped tokens.
        let args: Vec<OsString> = vec![
            "omamori".into(),
            "install".into(),
            "--base-dir".into(),
            "--source".into(),
        ];
        let (value, next) = flag_value(&args, 2, || "unreachable".to_string()).unwrap();
        assert_eq!(value, &OsString::from("--source"));
        assert_eq!(next, 4);
    }

    #[test]
    fn flag_value_ok_returns_value_and_advances_index_by_two() {
        let args: Vec<OsString> = vec![
            "omamori".into(),
            "install".into(),
            "--base-dir".into(),
            "/tmp".into(),
        ];
        let (value, next) = flag_value(&args, 2, || "unreachable".to_string()).unwrap();
        assert_eq!(value, &OsString::from("/tmp"));
        assert_eq!(next, 4);
    }

    #[test]
    fn flag_value_missing_returns_err_message() {
        let args: Vec<OsString> = vec!["omamori".into(), "install".into(), "--base-dir".into()];
        let err = flag_value(&args, 2, || "custom missing message".to_string()).unwrap_err();
        assert_eq!(err.to_string(), "custom missing message");
    }

    #[test]
    fn flag_value_boundary_at_end_of_args_does_not_panic() {
        // index+1 pointing exactly past the end of args must error, not panic.
        let args: Vec<OsString> = vec!["omamori".into()];
        let err = flag_value(&args, 0, || "boundary".to_string()).unwrap_err();
        assert_eq!(err.to_string(), "boundary");
    }

    #[test]
    fn flag_value_empty_string_value_is_not_missing() {
        // A present-but-blank value is a valid take, not a missing-value error.
        let args: Vec<OsString> = vec![
            "omamori".into(),
            "install".into(),
            "--base-dir".into(),
            "".into(),
        ];
        let (value, next) = flag_value(&args, 2, || "unreachable".to_string()).unwrap();
        assert_eq!(value, &OsString::from(""));
        assert_eq!(next, 4);
    }

    #[test]
    #[cfg(unix)]
    fn flag_value_accepts_non_utf8_value() {
        let non_utf8 = crate::test_support::non_utf8_osstring();
        let args: Vec<OsString> = vec![
            "omamori".into(),
            "install".into(),
            "--base-dir".into(),
            non_utf8.clone(),
        ];
        let (value, next) = flag_value(&args, 2, || "unreachable".to_string()).unwrap();
        assert_eq!(value, &non_utf8);
        assert_eq!(next, 4);
    }

    #[test]
    fn flag_value_str_ok_returns_str_and_advances_index_by_two() {
        let args: Vec<OsString> = vec![
            "omamori".into(),
            "audit".into(),
            "--rule".into(),
            "my-rule".into(),
        ];
        let (value, next) = flag_value_str(&args, 2, || "unreachable".to_string()).unwrap();
        assert_eq!(value, "my-rule");
        assert_eq!(next, 4);
    }

    #[test]
    fn flag_value_str_missing_returns_err_message() {
        let args: Vec<OsString> = vec!["omamori".into(), "audit".into(), "--rule".into()];
        let err = flag_value_str(&args, 2, || "custom missing message".to_string()).unwrap_err();
        assert_eq!(err.to_string(), "custom missing message");
    }

    #[test]
    fn flag_value_str_boundary_at_end_of_args_does_not_panic() {
        let args: Vec<OsString> = vec!["omamori".into()];
        let err = flag_value_str(&args, 0, || "boundary".to_string()).unwrap_err();
        assert_eq!(err.to_string(), "boundary");
    }

    #[test]
    fn flag_value_str_empty_string_value_is_not_missing() {
        let args: Vec<OsString> =
            vec!["omamori".into(), "audit".into(), "--rule".into(), "".into()];
        let (value, next) = flag_value_str(&args, 2, || "unreachable".to_string()).unwrap();
        assert_eq!(value, "");
        assert_eq!(next, 4);
    }

    #[test]
    #[cfg(unix)]
    fn flag_value_str_rejects_non_utf8_value_with_same_message_as_missing() {
        // The key behavioral difference from flag_value: a non-UTF8 value
        // must fold into the SAME error as a missing value, not a distinct
        // "invalid UTF-8" message — this is the entire reason flag_value_str
        // exists as a separate primitive rather than composing flag_value.
        let non_utf8 = crate::test_support::non_utf8_osstring();
        let args: Vec<OsString> = vec!["omamori".into(), "audit".into(), "--rule".into(), non_utf8];
        let missing_args: Vec<OsString> = vec!["omamori".into(), "audit".into(), "--rule".into()];

        let non_utf8_err =
            flag_value_str(&args, 2, || "--rule requires a value".to_string()).unwrap_err();
        let missing_err =
            flag_value_str(&missing_args, 2, || "--rule requires a value".to_string()).unwrap_err();
        // Codex Phase 6-B mirror-check finding: comparing the two errors to
        // each other alone would pass even if BOTH regressed to the same
        // wrong message — pin each to the hardcoded expected string too.
        assert_eq!(non_utf8_err.to_string(), "--rule requires a value");
        assert_eq!(missing_err.to_string(), "--rule requires a value");
        assert_eq!(non_utf8_err.to_string(), missing_err.to_string());
    }
}
