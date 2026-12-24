# Configuration

How to change what omamori does. For the list of built-in rules, see [How omamori works](how-it-works.md#what-it-blocks).

## Context-aware actions

omamori can adjust actions based on what the command targets:

| Command | Without context | With context |
|---------|----------------|-------------|
| `rm -rf target/` | trash | **log-only** (regenerable) |
| `rm -rf "$(mktemp -d)"` | trash | **log-only** (inside the user's temporary directory; macOS) |
| `rm -rf src/` | trash | **block** (protected) |
| `git reset --hard` (no changes) | stash-then-exec | **log-only** (git-aware; not applied when the command picks its repository with a global option or a `GIT_*` variable) |
| `git clean -fd target/` | block | **log-only** (regenerable; every path given to it has to be) |
| `git clean -f` (nothing untracked) | block | **log-only** (git-aware; not with `-x`, `-X` or a pattern with a `!`, which also remove ignored files) |

A recursive `rm` that a trash rule catches runs as log-only only when every path rm would remove is a regenerable path or lies inside the user's temporary directory; otherwise it goes to Trash. "Every path rm would remove" is every operand `rm` itself reads — including one before a `--` or one starting with `-` after the first — at the place it resolves to after following links. One operand outside is enough to send the whole command to Trash.

The user's temporary directory is the per-user `/var/folders/…/T` that `mktemp -d` and `$TMPDIR` normally point to; `/tmp` is not included. What an agent removes there is gone for good — it does not go to Trash. Only trash rules are affected: an `rm` rule you wrote to block or move keeps doing so there. See SECURITY.md → User's Temporary Directory.

**Enabled by default.** Built-in lists for regenerable (`target/`, `node_modules/`, etc.) and protected (`src/`, `.git/`, `.env`, etc.) paths are active out of the box. To customize, add a `[context]` section to `~/.config/omamori/config.toml`:

```toml
[context]
# Specifying a list replaces the built-in defaults (not appends).
# regenerable_paths = ["target/", "node_modules/", "my-cache/"]
# protected_paths = ["src/", "lib/", ".git/", ".env", ".ssh/", "secrets/"]
```

> **Note**: specifying `regenerable_paths` or `protected_paths` **replaces** the built-in defaults (not appends). Include the built-in entries you want to keep.

Security features: symlink defense via `canonicalize()`, path traversal normalization, NEVER_REGENERABLE hardcoded list, fail-close on errors.

## Rule configuration

Built-in rules are always inherited. Only write the rules you want to change:

```bash
omamori config list                          # show all rules
omamori config add my-rule --command rm --action block --match-any -rf  # scaffold a custom rule
omamori config disable my-rule               # disable it
omamori config enable my-rule                # re-enable it
omamori override disable git-push-force-block  # disable a built-in (core rules use override, not config disable)
omamori test                                 # verify policy
```

`omamori test` tries `rm -rf`, `git reset --hard`, `git push --force`, `find -delete` and `rsync --delete` as an AI tool would run them, and looks at the action of the rule that matches, before `[context]` changes it. The default action passes, and so does another that protects as well: `block` for any of them, `move-to` for `rm`. Any other action fails, and so does no rule at all or an AI tool that is not detected. It also tries a `find` without `-delete` and an `rsync` without `--delete`, which pass when no rule matches or a rule of your own blocks them. A rule of your own is tried with these commands only, not with every spelling it lists.

Or edit `~/.config/omamori/config.toml` directly. Config is auto-created by `omamori setup` (or `install --hooks`). See `omamori init --stdout` for the full template.

**Configuration examples:**

**Disable a custom rule** (built-ins ignore `enabled = false` here — see below):
```toml
[[rules]]
name = "my-rule"
enabled = false
```

**Disable a built-in rule** (core rules can only be disabled via `[overrides]`, equivalent to `omamori override disable <rule-name>`):
```toml
[overrides]
git-push-force-block = false
```

**Move files to a custom directory**:
```toml
[[rules]]
name = "rm-to-backup"
command = "rm"
action = "move-to"
destination = "/Users/you/.omamori-quarantine/"  # under your home directory, not /tmp
match_any = ["-r", "-rf", "-fr", "--recursive"]
```

**Override an existing rule**:
```toml
[[rules]]
name = "rm-recursive-to-trash"
action = "move-to"
destination = "/Users/you/.omamori-quarantine/"  # under your home directory, not /tmp
```

**Enable audit retention** (prunes entries older than N days, about once a day):
```toml
[audit]
retention_days = 90  # 0 = keep all (default). Minimum 7 days.
```

Entries are removed in batches, not one by one as they age out: a prune runs once the oldest entry at the head of the log is more than a day past the period, and then removes everything older than the period. So an entry can stay up to a day longer than `retention_days` (longer on a log that sees fewer than 1000 entries a day, since the check runs every 1000), and never less. A prune copies the part of the log it keeps, so it takes about a second per gigabyte kept and needs that much free space while it runs. See SECURITY.md → Audit Retention.

**Enable strict mode** (block shim-intercepted commands when HMAC secret is unavailable):
```toml
[audit]
strict = true  # default: false. Hook-only commands (ls, cat, etc.) are not affected.
```

**Control structural block behavior** (materialize vs hard-block):
```toml
[structural]
action = "block"     # default: "materialize". Set to "block" to hard-block all structural patterns.
                     # Either way, a command no rule blocks is the only one this applies to, and a
                     # command past the size limits (2,000 segments, 20,000 words) is always blocked.
retention_days = 7   # auto-prune staging files older than N days. 0 = disabled.
max_files = 500      # cap on staging file count; oldest deleted first. 0 = disabled.
```

**Words in a rule of your own** match as you write them, and a single letter also inside a bundle of letters (`-f` in `-rf`). Unlike a built-in rule, yours does not catch a long option cut short or another name for it: list each spelling you mean. A rule of yours does not weaken a built-in one that catches the same command.

**Notes**: config requires `chmod 600`. Destinations must be absolute paths on the same volume. System directories and symlinks are rejected.
