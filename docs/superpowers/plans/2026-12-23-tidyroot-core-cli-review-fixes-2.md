# Tidyroot core + CLI: PR #1 review, round 2

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Fix the 8 Important defects found by the second review of `feat/core-cli`. Some of them came in with the round-1 fixes.

**Architecture:** The changes stay inside the existing modules, with no new dependencies. All OS access goes through `Env`, and `FakeEnv` gains whatever the tests need.

**Tech Stack:** Rust 1.97.1 (this branch's pin).

**Spec:** `docs/superpowers/specs/2026-12-21-tidyroot-design.md`, AGENTS.md. Round 1 plan: `docs/superpowers/plans/2026-12-22-tidyroot-core-cli-review-fixes.md`.

## Global Constraints

- `scan` must be safe on the real machine. It must never execute code from a repository's config, hooks or attributes.
- Green means the item recreates itself. Nothing may be deleted that the confirmation did not show. `revalidate` re-checks every scan condition and fails closed.
- When it is unknown whether an app was used, treat it as Unknown and never as unused.
- Never rewrite the user's config on load.
- No network calls, no sudo, and no `git fetch`. User-facing text is in en, ru and et. fmt, clippy `-D warnings`, a build with no warnings and the full test suite must all pass. Use TDD with RED evidence; where the old code already passes a test, show a mutation RED instead.

## Review Focus

- A downloaded `node_modules` package or archive that contains a `.git` with a hostile config.
- A repo nested inside a nested repo's ignored folder.
- Copies of the same app with different bundle ids, symlinked copies, and freshly installed or excluded apps.
- Roots nested deeper than the walk depth, and case-sensitive volumes.

---

### Task 1: Hardened git invocations (finding 1)

**Files:** `strategies/worktrees.rs` (`git_raw`), `clean.rs` (the dry-run and real prune), any other `"git"` invocation in core (artifacts `ls-files`), plus tests.

- Every git call made by core gets these config overrides before the subcommand:
  `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.untrackedCache=false -c diff.external= -c core.pager=cat`.
  Also pass `--no-pager`.
  The call also sets these environment variables through `run_env`: `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`.
- Put the overrides in one helper, `pub(crate) fn safe_git_args(dir, args) -> Vec<String>` or an equivalent, so no call site can miss them. A test asserts that every recorded `git` run in a worktree scan, a clean and a prune carries `core.fsmonitor=false`.
- Real-git test `hostile_fsmonitor_in_nested_repo_is_not_run`: create a repo with `.git/config` `core.fsmonitor = <script that touches a marker file>`, nested inside a worktree's ignored folder, then scan. The marker must not exist.

### Task 2: Keep walking past nested repos (finding 2)

**Files:** `strategies/worktrees.rs` (`nested_repos`/`nested_state`), plus tests.

- The walk does not stop at a found `.git`. It keeps descending until the depth limit and checks every `.git` it finds, at any level, including repos inside a nested repo's ignored folders.
- Ignored files of every nested repo are shown and revalidated, as in round 1, with paths relative to the outer worktree. If two found repos are actually one repo, check it only once.
- Test: `repo_inside_nested_repos_ignored_folder_is_checked`. It sets up an outer worktree containing `vendor/a`, a nested repo, which contains `build/b`, a repo with an unpushed commit. The outer worktree must be blocked.

### Task 3: Unused IDE copies, symlinks, unindexed bundles (findings 3, 4, 5)

**Files:** `strategies/unused_apps.rs`, `env.rs` (the Spotlight wrapper and raw reads), `testenv.rs`, plus tests.

- **Finding 3:**
  - Copies of the rule's own bundle name, at `dir.join(rule bundle)` across the applications dirs, are one group by name, whatever their ids.
  - Shared data may go with an old copy only if every other same-name copy is unused (known and past the threshold) and unblocked.
  - Test: `same_name_copy_with_other_id_protects_shared_data`, with two `GoLand.app` copies that have different ids, one of them used recently.
- **Finding 4:**
  - For a copy that is a symlink, read the last use of its resolved target. Resolve it with `fs::canonicalize`; this is a read. If the target cannot be resolved, or its last use is not known, the copy's last use is `Unknown`.
  - A symlinked live copy protects the shared data. It is still never offered itself, as before.
  - Test: `symlinked_live_copy_protects_shared_data`.
- **Finding 5:**
  - A raw `(null)` last use means `Never` only when Spotlight has indexed the bundle itself. That holds when `mdls -raw -name kMDItemContentTypeTree` (or `kMDItemFSName`) on the bundle is non-null, and the volume is indexed as before. Otherwise the last use is `Unknown`.
  - When the bundle's `kMDItemDateAdded` is within the threshold, the app counts as recently used (`At(date_added)`).
  - Tests: `null_last_use_on_unindexed_bundle_is_unknown`, `recently_added_app_is_not_unused`, `indexed_never_used_old_app_is_unused`.
- All reads go through `Env::run` (mdls).

### Task 4: Scan roots — dedupe results, not roots; keep the user's list (findings 6, 7)

**Files:** `config.rs` (`normalize_roots`, `load`), `strategies/artifacts.rs`, `strategies/worktrees.rs`, plus tests.

- `Config::load` and `default_for` no longer rewrite `project_roots`. The list is kept exactly as the user wrote it, so a later `save` writes it back unchanged.
- At scan time:
  - expand `~`;
  - drop only exact duplicates by file identity (dev, ino), keeping the first spelling;
  - drop missing roots that are byte-equal after expansion.
  - Nested roots are not dropped, and nothing is lowercased.
- Results are deduplicated by canonical path: a finding whose canonical path was already emitted in this scan is skipped. This covers nested roots and differently-cased spellings of one folder. It applies to artifacts and worktrees.
- Tests:
  - `deep_repo_under_nested_root_is_found`: the outer root walk is too shallow, but the nested root reaches the repo.
  - `nested_roots_produce_no_duplicate_findings`.
  - `case_spellings_of_one_root_produce_no_duplicates`.
  - `load_does_not_rewrite_roots` (load then save keeps `~/Projects` and a nested root verbatim).
  - `distinct_case_dirs_on_case_sensitive_volume_both_scanned`: simulate it with two distinct existing directories whose identities differ, and assert both are kept.
- Replace the round-1 tests `nested_root_is_dropped` and `case_differing_nested_root_is_dropped`, and explain in the report why their expectation is now obsolete.

### Task 5: lsof caret-escaped control characters (finding 8)

**Files:** `safety.rs` (`open_files`), plus tests.

- lsof prints control characters as `^X` (no backslash). Treat a name line that contains `^` the same way as one with a backslash. The unreadable prefix is the text up to the first `\` or `^`, cut back to the last `/`, and it blocks only the findings related to that folder, as in round 1.
- Tests: `caret_escaped_path_blocks_its_folder`, `caret_elsewhere_does_not_block`.
