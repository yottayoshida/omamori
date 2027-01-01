use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandInvocation {
    pub program: String,
    pub args: Vec<String>,
}

pub(crate) struct GitCommand<'a> {
    pub(crate) subcommand: &'a str,
    pub(crate) options: Vec<&'a str>,
    pub(crate) operands: Vec<&'a str>,
}

impl CommandInvocation {
    pub fn new(program: String, args: Vec<String>) -> Self {
        Self { program, args }
    }

    /// Extract non-flag arguments (targets) from the command args.
    /// Respects the POSIX `--` separator: everything after `--` is a target,
    /// regardless of whether it starts with `-`.
    pub fn target_args(&self) -> Vec<&str> {
        non_flag_args(&self.args)
    }

    /// The paths a command's effect is confined to, for path-based (Tier 1)
    /// context evaluation. Same as [`Self::target_args`] except for `git`,
    /// where a non-flag argument is often not a path at all: the value of a
    /// global option (`-C node_modules/pkg` names a repository, it does not
    /// delete one), the subcommand, a ref (`git reset --hard build`,
    /// `git push --force origin build`) or an option's value
    /// (`git clean -e node_modules`). So for `git` only `clean` has path
    /// targets — it is the one git command a path confines — and only when
    /// no global option is present (which repository it acts on is then not
    /// a path rule's call): the non-flag arguments after `clean`, skipping
    /// the values of `-e` / `--exclude`.
    pub fn path_targets(&self) -> Vec<&str> {
        if self.program != "git" {
            return self.target_args();
        }
        if self.args.first().map(String::as_str) != Some("clean") {
            return Vec::new();
        }
        self.git_command()
            .map(|git| git.operands)
            .unwrap_or_default()
    }

    pub(crate) fn git_command(&self) -> Option<GitCommand<'_>> {
        let mut words = self.args.iter().map(String::as_str);
        let subcommand = loop {
            let word = words.next()?;
            if !word.starts_with('-') {
                break word;
            }
            if GIT_GLOBAL_OPTIONS_WITH_VALUE.contains(&word) {
                words.next();
            }
        };
        // Not one list for every subcommand: `--rec` is `--receive-pack` to a push,
        // and to a reset it is `--recurse-submodules`, which takes no next word.
        let (letters, long): (&[char], &[&str]) = match subcommand {
            "clean" => (&['e'], &["--exclude"]),
            "push" => (
                &['o'],
                &["--exec", "--push-option", "--receive-pack", "--repo"],
            ),
            _ => (&[], &[]),
        };
        let (mut options, mut operands) = (Vec::new(), Vec::new());
        while let Some(word) = words.next() {
            if word == "--" || word == "--end-of-options" {
                operands.extend(words);
                break;
            }
            if !word.starts_with('-') {
                operands.push(word);
                continue;
            }
            // Not read on into the value an option takes: `-e -n` is no dry run,
            // and the options do not end at the `--` of `-e --`.
            let value = if word.starts_with("--") {
                long.iter()
                    .any(|option| option.starts_with(word))
                    .then_some(word.len())
            } else {
                word.find(letters).map(|at| at + 1)
            };
            options.push(&word[..value.unwrap_or(word.len())]);
            if value == Some(word.len()) {
                words.next();
            }
        }
        Some(GitCommand {
            subcommand,
            options,
            operands,
        })
    }

    /// Read the global options a `git` invocation carries before its
    /// subcommand, which is where git decides which repository and work tree
    /// the command acts on. `git -C <dir> reset --hard` resets `<dir>`, not the
    /// process cwd, so anything omamori does to "the repository" first — the
    /// stash of stash-then-exec — has to be pointed at the same place.
    pub fn git_global_options(&self) -> GitGlobalOptions {
        let mut options = GitGlobalOptions::default();
        if self.program != "git" {
            return options;
        }
        let mut args = self.args.iter();
        while let Some(arg) = args.next() {
            if !arg.starts_with('-') {
                break; // the subcommand
            }
            match arg.as_str() {
                "-C" | "--git-dir" | "--work-tree" => match args.next() {
                    Some(value) => {
                        options.repo_selectors.push(arg.clone());
                        options.repo_selectors.push(value.clone());
                    }
                    None => {
                        options.unsupported = Some(arg.clone());
                        break;
                    }
                },
                a if a.starts_with("--git-dir=") || a.starts_with("--work-tree=") => {
                    options.repo_selectors.push(arg.clone());
                }
                a if GIT_GLOBAL_FLAGS_THAT_KEEP_THE_TARGET.contains(&a) => {}
                _ => {
                    options.unsupported = Some(arg.clone());
                    break;
                }
            }
        }
        options
    }
}

/// Everything after a POSIX `--`, or else every argument not starting with `-`.
fn non_flag_args(args: &[String]) -> Vec<&str> {
    if let Some(sep) = args.iter().position(|a| a == "--") {
        args[(sep + 1)..].iter().map(String::as_str).collect()
    } else {
        args.iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect()
    }
}

const GIT_GLOBAL_OPTIONS_WITH_VALUE: &[&str] = &[
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--attr-source",
    "--shallow-file",
];

/// git(1) global options that touch none of the repository, work tree,
/// index, config or executable location a command acts on. Anything else
/// before the subcommand (`-c`, `--config-env`, `--bare`, `--namespace`,
/// `--exec-path`, `--attr-source`, ...) can move where it lands, so omamori
/// cannot tell which repository to stash.
const GIT_GLOBAL_FLAGS_THAT_KEEP_THE_TARGET: &[&str] = &[
    "--no-pager",
    "-P",
    "-p",
    "--paginate",
    "--no-optional-locks",
    "--no-advice",
    "--no-replace-objects",
    "--no-lazy-fetch",
    "--literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
];

/// Why a git command carrying `option` is blocked rather than stashed. One
/// sentence for the executor that blocks it and `omamori explain` that
/// reports it, so the two cannot drift apart.
pub fn unfollowable_option_reason(option: &str) -> String {
    format!(
        "`{option}` can change which repository this acts on, so omamori cannot stash that repository first"
    )
}

/// Result of [`CommandInvocation::git_global_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitGlobalOptions {
    /// `-C <dir>`, `--git-dir <dir>` / `--git-dir=<dir>`, `--work-tree ...`,
    /// each with its value, in the order written. Order matters: a relative
    /// `-C` or `--git-dir` resolves against the `-C` before it.
    pub repo_selectors: Vec<String>,
    /// The first global option that is neither a repository selector nor on
    /// [`GIT_GLOBAL_FLAGS_THAT_KEEP_THE_TARGET`].
    pub unsupported: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ActionKind {
    Trash,
    StashThenExec,
    Block,
    LogOnly,
    MoveTo,
}

impl ActionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Trash => "trash",
            Self::StashThenExec => "stash-then-exec",
            Self::Block => "block",
            Self::LogOnly => "log-only",
            Self::MoveTo => "move-to",
        }
    }

    /// Inverse of `as_str`, plus a `"stash"` CLI-friendly alias for
    /// `StashThenExec`. Used by `omamori config add`'s `--action` flag.
    /// Kept alongside `as_str` (rather than hand-rolled at the call site) so
    /// the forward/inverse mapping lives in one place.
    pub fn from_cli_str(s: &str) -> Option<Self> {
        match s {
            "trash" => Some(Self::Trash),
            "stash" | "stash-then-exec" => Some(Self::StashThenExec),
            "block" => Some(Self::Block),
            "log-only" => Some(Self::LogOnly),
            "move-to" => Some(Self::MoveTo),
            _ => None,
        }
    }

    /// Defense level: higher = stronger protection.
    /// Actions that share a level are not interchangeable: `stash-then-exec` on
    /// an `rm` runs the real `rm`.
    pub fn defense_level(&self) -> u8 {
        match self {
            Self::LogOnly => 0,
            Self::Trash | Self::MoveTo | Self::StashThenExec => 1,
            Self::Block => 2,
        }
    }

    /// Generate a context-aware message that always matches the actual action.
    /// Used when context evaluation overrides the original rule's action,
    /// ensuring the user sees accurate feedback (e.g. "blocked" not "moved to Trash").
    pub fn context_message(&self, reason: &str) -> String {
        match self {
            Self::Block => format!("omamori blocked this command ({})", reason),
            Self::LogOnly => format!("omamori allowed this command ({})", reason),
            Self::Trash => format!("omamori moved targets to Trash ({})", reason),
            Self::StashThenExec => format!("omamori stashed changes first ({})", reason),
            Self::MoveTo => format!("omamori moved targets to backup ({})", reason),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    pub name: String,
    pub command: String,
    pub action: ActionKind,
    #[serde(default)]
    pub match_all: Vec<String>,
    #[serde(default)]
    pub match_any: Vec<String>,
    pub message: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub destination: Option<String>,
    /// Optional subcommand position constraint (v0.10.3+, DI-13).
    /// When `Some(s)`, the rule matches only when `args[0] == s`.
    /// Prevents false positives like `omamori exec -- echo disable config`
    /// matching a generic `match_any=["disable"]` builtin rule.
    /// Used by the 8 `omamori-*-block` self-protection rules.
    #[serde(default)]
    pub subcommand: Option<String>,
    /// True for the 15 built-in core safety rules. Cannot be injected via config.toml.
    #[serde(skip)]
    pub is_builtin: bool,
}

impl RuleConfig {
    pub fn new(
        name: &str,
        command: &str,
        action: ActionKind,
        match_all: Vec<String>,
        match_any: Vec<String>,
        message: Option<String>,
    ) -> Self {
        Self {
            name: name.to_string(),
            command: command.to_string(),
            action,
            match_all,
            match_any,
            message,
            enabled: true,
            destination: None,
            subcommand: None,
            is_builtin: false,
        }
    }

    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn with_destination(mut self, destination: String) -> Self {
        self.destination = Some(destination);
        self
    }

    pub fn with_subcommand(mut self, subcommand: &str) -> Self {
        self.subcommand = Some(subcommand.to_string());
        self
    }

    pub fn with_builtin(mut self, is_builtin: bool) -> Self {
        self.is_builtin = is_builtin;
        self
    }
}

pub fn match_rule<'a>(
    rules: &'a [RuleConfig],
    invocation: &CommandInvocation,
) -> Option<&'a RuleConfig> {
    let matching = |is_builtin: bool| {
        rules.iter().filter(move |rule| {
            rule.enabled && rule.is_builtin == is_builtin && rule_matches(rule, invocation)
        })
    };
    let by_effect = built_in_rule_by_effect(invocation)
        .and_then(|name| rules.iter().find(|rule| rule.enabled && rule.name == name));
    // Not the first that matches: words count anywhere on the line, so
    // `git clean -fdx -- reset --hard` is a reset too, stashed for and then run.
    // A tie goes to the effect: break-glass lifts a rule by name, and must not
    // lift one that only a word brought in.
    let built_in = [matching(true).next(), by_effect]
        .into_iter()
        .flatten()
        .max_by_key(|rule| rule.action.defense_level());
    // Not by level here: `trash`, `move-to` and `stash-then-exec` share one, and
    // each fails to protect against some command that another one is there for.
    // A `block` of the user's own goes first even over a built-in one, or
    // break-glass on the built-in rule would lift it too.
    let own = match built_in {
        Some(_) => matching(false).find(|rule| rule.action == ActionKind::Block),
        None => matching(false).next(),
    };
    own.or(built_in)
}

// Not as more words in the rules: `-i` for `git clean -i` would stop
// `git grep -i clean`. And not only what the words miss: they may have matched
// a weaker rule.
fn built_in_rule_by_effect(invocation: &CommandInvocation) -> Option<&'static str> {
    let words: Vec<&str> = invocation.args.iter().map(String::as_str).collect();
    match invocation.program.as_str() {
        "rm" => {
            let options = words.split(|word| *word == "--").next()?;
            gives(options, &['r', 'R'], &["recursive"]).then_some("rm-recursive-to-trash")
        }
        "chmod" => words
            .iter()
            .any(|word| gives_everyone_rwx(word))
            .then_some("chmod-777-block"),
        "rsync" => (words
            .iter()
            .any(|word| *word == "--del" || word.starts_with("--delete"))
            || gives(&words, &[], &["remove-source-files", "remove-sent-files"]))
        .then_some("rsync-delete-block"),
        "git" => {
            let git = invocation.git_command()?;
            let gives = |letters: &[char], long: &[&str]| gives(&git.options, letters, long);
            match git.subcommand {
                "reset" => gives(&[], &["hard"]).then_some("git-reset-hard-stash"),
                // Not only with a force option: `-i` needs none, and nothing
                // does once a config file sets `clean.requireForce` to false.
                "clean" => {
                    let dry_run =
                        gives(&['n', 'h'], &["dry-run", "help"]) && !gives(&[], &["no-dry-run"]);
                    (!dry_run).then_some("git-clean-force-block")
                }
                "push" => (gives(&['f'], &["force", "mirror"])
                    || git.operands.iter().any(|refspec| refspec.starts_with('+')))
                .then_some("git-push-force-block"),
                _ => None,
            }
        }
        _ => None,
    }
}

// No table of how short an option may be cut: the program refuses one that is
// too short for it.
pub(crate) fn gives(options: &[&str], letters: &[char], long: &[&str]) -> bool {
    options
        .iter()
        .any(|option| match option.strip_prefix("--") {
            Some(name) => !name.is_empty() && long.iter().any(|whole| whole.starts_with(name)),
            None => option.starts_with('-') && option.contains(letters),
        })
}

// Not with the sticky bit, as on `/tmp`: there nobody can remove what is
// another's.
fn gives_everyone_rwx(mode: &str) -> bool {
    u32::from_str_radix(mode, 8)
        .ok()
        .or_else(|| symbolic_mode(mode))
        .is_some_and(|bits| bits & 0o1777 == 0o777)
}

// Not counting the permissions the file has already: the text does not show
// them. And not passing over a letter that no mode has: every word of the
// command comes here, and a file can be named `env=raw/index`.
fn symbolic_mode(mode: &str) -> Option<u32> {
    let mut bits = 0;
    for clause in mode.split(',') {
        let (who, changes) = clause.split_at(clause.find(['+', '-', '='])?);
        // Not 0o1777 for a clause that names nobody: chmod keeps back from it
        // what the umask does, and that is 022 unless someone changed it.
        let mut classes = if who.is_empty() { 0o1755 } else { 0 };
        for class in who.chars() {
            classes |= match class {
                'u' => 0o700,
                'g' => 0o070,
                'o' => 0o007,
                'a' => 0o1777,
                _ => return None,
            };
        }
        let (mut change, mut before) = ('+', bits);
        for (at, c) in changes.char_indices() {
            let permission = match c {
                '+' | '-' | '=' => {
                    (change, before) = (c, bits);
                    if c == '=' {
                        bits &= !classes;
                    }
                    continue;
                }
                'r' => 0o444,
                'w' => 0o222,
                'x' | 'X' => 0o111,
                't' => 0o1000,
                'u' => ((before >> 6) & 0o7) * 0o111,
                'g' => ((before >> 3) & 0o7) * 0o111,
                'o' => (before & 0o7) * 0o111,
                's' => 0,
                '0'..='7' if who.is_empty() => {
                    let octal = u32::from_str_radix(&changes[at..], 8).ok()?;
                    bits = match change {
                        '+' => before | octal,
                        '-' => before & !octal,
                        _ => octal,
                    };
                    break;
                }
                _ => return None,
            };
            if change == '-' {
                bits &= !(classes & permission);
            } else {
                bits |= classes & permission;
            }
        }
    }
    Some(bits)
}

/// Expand combined short flags like `-rfv` into individual flags
/// `["-rfv", "-r", "-f", "-v"]`, preserving the original.
/// Only expands when the flag chars are all ASCII alphabetic and there
/// are at least 2 chars after the leading `-`.
fn expand_short_flags(args: &[String]) -> Vec<String> {
    let mut expanded = Vec::with_capacity(args.len());
    // Track which single-letter flags have been emitted to avoid O(n²) contains() checks.
    // Index: 0-25 = a-z, 26-51 = A-Z.
    let mut seen = [false; 52];
    for arg in args {
        expanded.push(arg.clone());
        let bytes = arg.as_bytes();
        if bytes.len() >= 3
            && bytes[0] == b'-'
            && bytes[1] != b'-'
            && bytes[1..].iter().all(|b| b.is_ascii_alphabetic())
        {
            for &ch in &bytes[1..] {
                let idx = match ch {
                    b'a'..=b'z' => (ch - b'a') as usize,
                    b'A'..=b'Z' => (ch - b'A') as usize + 26,
                    _ => continue,
                };
                if !seen[idx] {
                    seen[idx] = true;
                    expanded.push(format!("-{}", ch as char));
                }
            }
        }
    }
    expanded
}

fn rule_matches(rule: &RuleConfig, invocation: &CommandInvocation) -> bool {
    if rule.command != invocation.program {
        return false;
    }

    // DI-13: subcommand position constraint. When `Some`, args[0] must match exactly.
    // This prevents `omamori exec -- echo disable config` from matching a generic
    // `match_any=["disable"]` rule by ensuring the verb is at the subcommand position.
    if let Some(ref sub) = rule.subcommand
        && invocation.args.first().map(String::as_str) != Some(sub.as_str())
    {
        return false;
    }

    let expanded = expand_short_flags(&invocation.args);

    if !rule
        .match_all
        .iter()
        .all(|needle| expanded.iter().any(|arg| arg == needle))
    {
        return false;
    }

    if rule.match_any.is_empty() {
        return true;
    }

    rule.match_any
        .iter()
        .any(|needle| expanded.iter().any(|arg| arg == needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(args: &[&str]) -> CommandInvocation {
        CommandInvocation::new(
            "git".to_string(),
            args.iter().map(|a| a.to_string()).collect(),
        )
    }

    #[test]
    fn git_global_options_keep_repo_selectors_in_order_and_stop_at_the_subcommand() {
        let options = git(&[
            "-C",
            "x",
            "--no-pager",
            "-C",
            "y",
            "--git-dir=g",
            "--work-tree",
            "w",
            "reset",
            "--hard",
            "-C",
            "not-a-global-option",
        ])
        .git_global_options();
        assert_eq!(
            options.repo_selectors,
            ["-C", "x", "-C", "y", "--git-dir=g", "--work-tree", "w"]
        );
        assert_eq!(options.unsupported, None);
    }

    #[test]
    fn git_global_options_name_the_first_option_that_can_move_the_target() {
        for (args, unsupported) in [
            (&["-c", "core.worktree=/b", "reset", "--hard"][..], "-c"),
            (&["-C", "x", "--bare", "reset", "--hard"][..], "--bare"),
            (&["--namespace", "n", "reset", "--hard"][..], "--namespace"),
            (
                &["--config-env=a=b", "reset", "--hard"][..],
                "--config-env=a=b",
            ),
            // A selector with its value missing is not a selector.
            (&["-C"][..], "-C"),
        ] {
            assert_eq!(
                git(args).git_global_options().unsupported.as_deref(),
                Some(unsupported),
                "{args:?}"
            );
        }
    }

    #[test]
    fn git_global_options_are_empty_for_a_plain_invocation_and_for_other_programs() {
        assert_eq!(
            git(&["reset", "--hard"]).git_global_options(),
            GitGlobalOptions::default()
        );
        let rm = CommandInvocation::new("rm".to_string(), vec!["-C".to_string(), "x".to_string()]);
        assert_eq!(rm.git_global_options(), GitGlobalOptions::default());
    }

    /// /code-review R1 (Reuse) finding: `from_cli_str` matches on `&str`
    /// with a catch-all `_ => None`, unlike `as_str`/`defense_level`/
    /// `context_message` which match exhaustively *on the enum* (compiler-
    /// enforced — a new variant forces a compile error there). Adding a
    /// variant to `ActionKind` without updating `from_cli_str` would compile
    /// fine and silently create a capability gap: `config.toml` accepts the
    /// new action via serde, but `omamori config add --action <new>` rejects
    /// it as unknown. This test's `match action { ... }` IS exhaustive over
    /// the enum, so a new variant forces a compile error here too, catching
    /// the omission at the same point `as_str` would.
    #[test]
    fn from_cli_str_round_trips_every_action_kind_via_as_str() {
        for action in [
            ActionKind::Trash,
            ActionKind::StashThenExec,
            ActionKind::Block,
            ActionKind::LogOnly,
            ActionKind::MoveTo,
        ] {
            // Exhaustive match: a new variant added above without a case
            // here fails to compile, not just silently passes.
            match action {
                ActionKind::Trash
                | ActionKind::StashThenExec
                | ActionKind::Block
                | ActionKind::LogOnly
                | ActionKind::MoveTo => {}
            }
            assert_eq!(
                ActionKind::from_cli_str(action.as_str()),
                Some(action.clone()),
                "from_cli_str(as_str({action:?})) must round-trip"
            );
        }
        // The one deliberate non-round-tripping alias: "stash" -> StashThenExec.
        assert_eq!(
            ActionKind::from_cli_str("stash"),
            Some(ActionKind::StashThenExec)
        );
    }

    #[test]
    fn matches_when_all_tokens_present() {
        let rule = RuleConfig::new(
            "git-reset",
            "git",
            ActionKind::StashThenExec,
            vec!["reset".to_string(), "--hard".to_string()],
            Vec::new(),
            None,
        );
        let invocation = CommandInvocation::new(
            "git".to_string(),
            vec!["reset".to_string(), "--hard".to_string()],
        );
        assert!(match_rule(&[rule], &invocation).is_some());
    }

    #[test]
    fn does_not_match_without_required_any_token() {
        let rule = RuleConfig::new(
            "git-push-force",
            "git",
            ActionKind::Block,
            vec!["push".to_string()],
            vec!["-f".to_string(), "--force".to_string()],
            None,
        );
        let invocation = CommandInvocation::new("git".to_string(), vec!["push".to_string()]);
        assert!(match_rule(&[rule], &invocation).is_none());
    }

    fn rule_for(rules: &[RuleConfig], line: &str) -> Option<String> {
        let mut words = line.split(' ').map(String::from);
        let invocation = CommandInvocation::new(words.next().unwrap(), words.collect());
        match_rule(rules, &invocation).map(|rule| rule.name.clone())
    }

    #[test]
    fn built_in_rules_stop_what_they_name_however_the_program_lets_it_be_written() {
        for (rule, lines) in [
            (
                "rm-recursive-to-trash",
                &[
                    "rm -R d",
                    "rm -Rf d",
                    "rm -fR d",
                    "rm --recurs d",
                    "rm d --r",
                ][..],
            ),
            (
                "git-reset-hard-stash",
                &[
                    "git reset --har",
                    "git reset --h HEAD",
                    "git -C x reset -q --ha",
                    "git reset --rec --har",
                ][..],
            ),
            (
                "git-clean-force-block",
                &[
                    "git clean --forc",
                    "git clean -d --f",
                    "git clean -fe.x",
                    "git clean -dfe.n",
                    "git clean -i",
                    "git clean -di",
                    "git clean --int",
                    "git clean -d -- -n",
                    "git clean -d --forc -e -n",
                    "git clean -d --forc --excl -n",
                    "git clean -i -n --no-dry-run",
                    "git clean -fdx -- reset --hard",
                    "git clean -i -- . reset --hard",
                    "git clean -i --end-of-options . -n",
                    "git clean -dfe.x --end-of-options . -n",
                    "git -C x clean -i",
                    "git -c clean.requireForce=false clean -d",
                    "git --config-env clean.requireForce=NO clean",
                ][..],
            ),
            (
                "git-push-force-block",
                &[
                    "git push -4f origin main",
                    "git push -foci.skip origin main",
                    "git push origin +main",
                    "git push origin main +side:side",
                    "git push -- origin +main",
                    "git push --mirror origin",
                    "git push --mi origin",
                    "git push -o -- --mirror origin",
                    "git push --push-option -- -4f origin main",
                    "git push -o reset -o --hard origin +main",
                    "git push --force -o reset -o --hard origin main",
                    "git push --repo -- --mirror origin",
                    "git push --receive-pack -- --mirror origin",
                    "git push --exec -- --mirror origin",
                    "git --no-pager push origin +main",
                    "git -C x push origin +main",
                    "git --git-dir x --work-tree y push origin +main",
                    "git --namespace n --attr-source HEAD --shallow-file f push origin +main",
                ][..],
            ),
            (
                "rsync-delete-block",
                &[
                    "rsync -a --delete-b a b",
                    "rsync -a --delete-du a b",
                    "rsync -a --delete-de a b",
                    "rsync -a --delete-a a b",
                    "rsync -a --delete-e a b",
                    "rsync -a --rem a b",
                    "rsync -a --remove-sent-files a b",
                ][..],
            ),
            (
                "chmod-777-block",
                &[
                    "chmod 0777 f",
                    "chmod -R 00777 d",
                    "chmod 2777 d",
                    "chmod =777 f",
                    "chmod u+x,=777 f",
                    "chmod a=rx,+222 f",
                    "chmod +x=777 f",
                    "chmod -+777 f",
                    "chmod a+rwx f",
                    "chmod a=xwr f",
                    "chmod -R ugo+rwx d",
                    "chmod u=rwx,go=rwx f",
                    "chmod a+rw,a+x f",
                    "chmod a+rwx,g-s d",
                    "chmod a-s,a+rwx f",
                    "chmod -R a+rwX d",
                    "chmod a=rw,+x f",
                    "chmod u=rwx,go=u f",
                    "chmod u=rwx,g=u,o=g f",
                    "chmod o=rwx,ug=o f",
                    "chmod u=rwx,a=u f",
                    "chmod a+rwx=u f",
                    "chmod -x,a+rwx f",
                ][..],
            ),
        ] {
            for line in lines {
                assert_eq!(
                    rule_for(&crate::config::default_rules(), line).as_deref(),
                    Some(rule),
                    "{line}"
                );
            }
        }
    }

    #[test]
    fn what_a_built_in_rule_lists_is_read_by_effect_too() {
        for rule in crate::config::default_rules() {
            if ["find", "omamori"].contains(&rule.command.as_str()) {
                continue;
            }
            let listed = if rule.match_any.is_empty() {
                &rule.match_all
            } else {
                &rule.match_any
            };
            for word in listed {
                let args = [rule.match_all.clone(), vec![word.clone()]].concat();
                let invocation = CommandInvocation::new(rule.command.clone(), args);
                let by_effect = built_in_rule_by_effect(&invocation);
                assert_eq!(by_effect, Some(rule.name.as_str()), "{invocation:?}");
            }
        }
    }

    #[test]
    fn built_in_rules_leave_what_they_do_not_name_alone() {
        for line in [
            "rm -f bar",
            "rm -- --r",
            "git reset --soft HEAD~1",
            "git reset HEAD -- --har",
            "git clean -n",
            "git clean -nd -e.x",
            "git clean -nd -e -- -x",
            "git clean -xdn",
            "git clean --dry d",
            "git clean -h",
            "git clean --help",
            "git grep -i clean",
            "git grep clean -i",
            "git log -i --grep clean",
            "git -C clean status -i",
            "git stash push -mfix-1",
            "git push -u origin main",
            "git push -oci.fast origin main",
            "git push -o +fast origin main",
            "git push --force-with-lease origin main",
            "git push --follow-tags",
            "git push origin main:side",
            "git fetch origin +refs/heads/*:refs/remotes/origin/*",
            "git clone --mirror url",
            "rsync -a --delay-updates a b",
            "rsync -a --recursive a b",
            "rsync -a -- a b",
            "chmod 755 f",
            "chmod 1777 d",
            "chmod a+rwxt d",
            "chmod a+rx f",
            "chmod a+r-wx f",
            "chmod a=rwx,o=rx f",
            "chmod a+rwx,o-w f",
            "chmod o+rwx f",
            "chmod +rwx f",
            "chmod a+rw f",
            "chmod g=u f",
            "chmod a+rwx,-022 f",
            "chmod u+x,-777 f",
            "chmod a+w,=755 f",
            "chmod 644 env=raw/index",
            "chmod +x auto+worker_max",
            "chmod +x a+rwx.sh",
            "chmod +x data+rwx",
            "chmod 644 u=777",
        ] {
            assert_eq!(
                rule_for(&crate::config::default_rules(), line),
                None,
                "{line}"
            );
        }
    }

    fn own_rule(name: &str, command: &str, word: &str, action: ActionKind) -> RuleConfig {
        RuleConfig::new(name, command, action, vec![word.into()], Vec::new(), None)
    }

    #[test]
    fn a_rule_of_ones_own_goes_before_a_built_in_one_only_to_block() {
        for (program, word, built_in, lines) in [
            ("rm", "d", "rm-recursive-to-trash", ["rm -rf d", "rm -R d"]),
            (
                "git",
                "reset",
                "git-reset-hard-stash",
                ["git reset --hard", "git reset --har"],
            ),
            (
                "git",
                "push",
                "git-push-force-block",
                ["git push --force", "git push o +main"],
            ),
        ] {
            for (action, expected) in [
                (ActionKind::LogOnly, built_in),
                (ActionKind::Trash, built_in),
                (ActionKind::MoveTo, built_in),
                (ActionKind::StashThenExec, built_in),
                (ActionKind::Block, "mine"),
            ] {
                let mut rules = crate::config::default_rules();
                rules.push(own_rule("mine", program, word, action.clone()));
                for line in lines {
                    assert_eq!(
                        rule_for(&rules, line).as_deref(),
                        Some(expected),
                        "{line} with a rule of one's own that is {action:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn rules_of_ones_own_apply_in_the_order_written() {
        let mut rules = crate::config::default_rules();
        rules.push(own_rule("allow", "git", "docs", ActionKind::LogOnly));
        rules.push(own_rule("stop", "git", "push", ActionKind::Block));
        assert_eq!(
            rule_for(&rules, "git push o docs").as_deref(),
            Some("allow")
        );
        assert_eq!(rule_for(&rules, "git push o main").as_deref(), Some("stop"));
    }

    #[test]
    fn a_block_of_ones_own_applies_where_an_earlier_rule_of_ones_own_gives_way() {
        let mut rules = crate::config::default_rules();
        rules.push(own_rule("move", "rm", "-r", ActionKind::MoveTo));
        rules.push(own_rule("stop", "rm", "-rf", ActionKind::Block));
        assert_eq!(rule_for(&rules, "rm -rf d").as_deref(), Some("stop"));
    }

    #[test]
    fn of_two_built_in_rules_as_strict_the_one_for_what_the_command_does_applies() {
        assert_eq!(
            rule_for(&crate::config::default_rules(), "git clean -f push").as_deref(),
            Some("git-clean-force-block")
        );
    }

    // --- target_args tests (Fix 1) ---

    #[test]
    fn target_args_respects_double_dash_separator() {
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec![
                "-rf".to_string(),
                "--".to_string(),
                "-dangerous.txt".to_string(),
            ],
        );
        assert_eq!(inv.target_args(), vec!["-dangerous.txt"]);
    }

    #[test]
    fn target_args_empty_after_double_dash() {
        let inv =
            CommandInvocation::new("rm".to_string(), vec!["-rf".to_string(), "--".to_string()]);
        assert!(inv.target_args().is_empty());
    }

    #[test]
    fn target_args_all_after_double_dash() {
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec![
                "--".to_string(),
                "-a".to_string(),
                "-b".to_string(),
                "-c".to_string(),
            ],
        );
        assert_eq!(inv.target_args(), vec!["-a", "-b", "-c"]);
    }

    #[test]
    fn target_args_no_separator_filters_flags() {
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rf".to_string(), "target/".to_string()],
        );
        assert_eq!(inv.target_args(), vec!["target/"]);
    }

    // --- expand_short_flags tests (Fix 2) ---

    #[test]
    fn expand_short_flags_splits_combined() {
        let args = vec!["-rfv".to_string()];
        let expanded = expand_short_flags(&args);
        assert!(expanded.contains(&"-rfv".to_string()));
        assert!(expanded.contains(&"-r".to_string()));
        assert!(expanded.contains(&"-f".to_string()));
        assert!(expanded.contains(&"-v".to_string()));
    }

    #[test]
    fn expand_short_flags_ignores_long_flags() {
        let args = vec!["--recursive".to_string()];
        let expanded = expand_short_flags(&args);
        assert_eq!(expanded, vec!["--recursive".to_string()]);
    }

    #[test]
    fn expand_short_flags_ignores_non_alpha() {
        let args = vec!["-C2".to_string(), "-1".to_string()];
        let expanded = expand_short_flags(&args);
        assert_eq!(expanded, vec!["-C2".to_string(), "-1".to_string()]);
    }

    #[test]
    fn expand_short_flags_single_char_not_expanded() {
        let args = vec!["-f".to_string()];
        let expanded = expand_short_flags(&args);
        assert_eq!(expanded, vec!["-f".to_string()]);
    }

    #[test]
    fn combined_flag_matches_rm_trash_rule() {
        let rule = RuleConfig::new(
            "rm-recursive",
            "rm",
            ActionKind::Trash,
            Vec::new(),
            vec![
                "-r".to_string(),
                "-rf".to_string(),
                "-fr".to_string(),
                "--recursive".to_string(),
            ],
            None,
        );
        // -rfv should match because it expands to include -r
        let inv = CommandInvocation::new(
            "rm".to_string(),
            vec!["-rfv".to_string(), "target/".to_string()],
        );
        assert!(match_rule(&[rule], &inv).is_some());
    }

    #[test]
    fn disabled_rule_is_skipped() {
        let rule = RuleConfig::new(
            "git-push-force",
            "git",
            ActionKind::Block,
            vec!["push".to_string()],
            vec!["-f".to_string(), "--force".to_string()],
            None,
        )
        .with_enabled(false);
        let inv = CommandInvocation::new(
            "git".to_string(),
            vec!["push".to_string(), "--force".to_string()],
        );
        assert!(match_rule(&[rule], &inv).is_none());
    }

    #[test]
    fn enabled_rule_still_matches() {
        let rule = RuleConfig::new(
            "git-push-force",
            "git",
            ActionKind::Block,
            vec!["push".to_string()],
            vec!["-f".to_string(), "--force".to_string()],
            None,
        )
        .with_enabled(true);
        let inv = CommandInvocation::new(
            "git".to_string(),
            vec!["push".to_string(), "--force".to_string()],
        );
        assert!(match_rule(&[rule], &inv).is_some());
    }

    #[test]
    fn move_to_action_serializes_correctly() {
        let rule = RuleConfig::new(
            "rm-to-backup",
            "rm",
            ActionKind::MoveTo,
            Vec::new(),
            vec!["-rf".to_string()],
            None,
        )
        .with_destination("/tmp/backup".to_string());
        assert_eq!(rule.action.as_str(), "move-to");
        assert_eq!(rule.destination.as_deref(), Some("/tmp/backup"));
    }

    #[test]
    fn git_push_dash_f_matches_block_rule() {
        let rule = RuleConfig::new(
            "git-push-force",
            "git",
            ActionKind::Block,
            vec!["push".to_string()],
            vec!["-f".to_string(), "--force".to_string()],
            None,
        );
        let inv = CommandInvocation::new(
            "git".to_string(),
            vec![
                "push".to_string(),
                "-f".to_string(),
                "origin".to_string(),
                "main".to_string(),
            ],
        );
        assert!(match_rule(&[rule], &inv).is_some());
    }

    // --- context_message tests (#36) ---

    #[test]
    fn context_message_matches_action_kind() {
        let reason = "NEVER_REGENERABLE path";
        assert_eq!(
            ActionKind::Block.context_message(reason),
            "omamori blocked this command (NEVER_REGENERABLE path)"
        );
        assert_eq!(
            ActionKind::LogOnly.context_message(reason),
            "omamori allowed this command (NEVER_REGENERABLE path)"
        );
        assert_eq!(
            ActionKind::Trash.context_message(reason),
            "omamori moved targets to Trash (NEVER_REGENERABLE path)"
        );
        assert_eq!(
            ActionKind::StashThenExec.context_message(reason),
            "omamori stashed changes first (NEVER_REGENERABLE path)"
        );
        assert_eq!(
            ActionKind::MoveTo.context_message(reason),
            "omamori moved targets to backup (NEVER_REGENERABLE path)"
        );
    }

    #[test]
    fn context_message_includes_reason() {
        let msg = ActionKind::Block.context_message("git working tree has uncommitted changes");
        assert!(msg.contains("blocked"));
        assert!(msg.contains("git working tree has uncommitted changes"));
    }
}
