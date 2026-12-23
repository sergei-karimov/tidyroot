# Tidyroot core + CLI: PR #1 review, round 3

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Fix the 1 Critical, 2 Important and 1 Minor defect found by the third review of `feat/core-cli`.

**Architecture:** The changes stay inside the existing modules, with no new dependencies (`serde_json` is already a core dependency). All OS access goes through `Env`, and `FakeEnv` gains whatever the tests need.

**Tech Stack:** Rust 1.97.1 (this branch's pin).

**Spec:** `docs/superpowers/specs/2026-12-21-tidyroot-design.md`, AGENTS.md. Earlier rounds: `docs/superpowers/plans/2026-12-22-tidyroot-core-cli-review-fixes.md`, `docs/superpowers/plans/2026-12-23-tidyroot-core-cli-review-fixes-2.md`.

## Global Constraints

- `scan` must be safe on the real machine.
- Nothing may be deleted that the confirmation did not show. `revalidate` re-checks every scan condition right before the action and fails closed: an error that is not a plain "not found" never counts as "absent" or "safe".
- When it is unknown whether an app or its copies were used, treat it as Unknown and never as unused.
- No network calls, no sudo, and no `git fetch`. User-facing text is in en, ru and et. fmt, clippy `-D warnings`, a build with no warnings and the full test suite must all pass. Use TDD with RED evidence; where the old code already passes a test, show a mutation RED instead.
- Tests that change permissions restore them (even on assertion failure) so the temp dir can be removed.

## Review Focus

- A nested repository whose `.git` cannot be stat'ed (a parent without search permission, an I/O error).
- A folder that became unreadable between scan and clean.
- A Toolbox-installed IDE that lives several levels deep, or in a Toolbox folder that cannot be read.
- A purge whose journal stops accepting writes after the first removal.

---

### Task 1: An unreadable nested `.git` blocks the worktree (Critical)

**Files:** `crates/tidyroot-core/src/strategies/worktrees.rs` (`nested_repos`, its inner `walk`), tests in `crates/tidyroot-core/tests/clean.rs` (next to `nested_dirty_worktree_blocks_outer`).

- In `nested_repos::walk`, `std::fs::symlink_metadata(sub.join(".git"))`: `Ok` → push `sub`; `Err` with `ErrorKind::NotFound` → not a repository; any other `Err` → return `Err(sub.join(".git"))`. The existing caller already maps `Err` to a block; confirm it is `BlockReason::NoAccess` (both at scan and in `revalidate`) and make it so if not.
- Update the doc comment of `nested_repos` to say that an entry that cannot be checked is an `Err`.
- `find_repos` (discovery of repositories to scan, line ~63) stays as is: missing a repository there only means fewer findings.
- Test `nested_git_that_cannot_be_checked_blocks_worktree`: a worktree with a subfolder `sub` that holds a real nested repository (use the `nested_clone` helper or `git init`), then `chmod 0o600 sub` (readable, not searchable, so `lstat(sub/.git)` fails with EACCES while `read_dir(sub)` works). Scan: the worktree finding is blocked with `BlockReason::NoAccess`; `revalidate` of a finding produced before the chmod returns `Err(SkipReason::Blocked(BlockReason::NoAccess))`. Restore the mode with a drop guard.

### Task 2: `revalidate` repeats the access check of Trash paths (Important 1)

**Files:** `crates/tidyroot-core/src/strategies/mod.rs` (new helper), `strategies/paths.rs:32`, `strategies/artifacts.rs:152`, `strategies/versioned.rs:251`, `crates/tidyroot-core/src/safety.rs` (`revalidate_in`, `Action::Trash` arm), tests in `crates/tidyroot-core/tests/clean.rs`.

- Add `pub(crate) fn access_block(path: &Path) -> Option<BlockReason>` in `strategies/mod.rs`. It returns `Some(BlockReason::NoAccess)` when `symlink_metadata(path)` fails with anything other than `NotFound`, or when `path` is a directory (not a symlink) and `read_dir(path)` fails with anything other than `NotFound`; `None` otherwise. The three scan sites use it instead of their own inline checks. Paths scan today blocks only on `PermissionDenied`; widening to "any error but NotFound" is intended (fail closed).
- In `revalidate_in`, `Action::Trash`: after the protection check and before `revalidate_paths`, if any path in `existing` has `access_block(p)` → `Some(b)`, return `blocked(b)`. Update the doc comment's check order list ("… protection, access, the rule's own live conditions …").
- Test `trash_path_unreadable_after_scan_is_blocked`: scan a paths rule (or project artifact) that finds a readable folder, then `chmod 0o000` that folder, then `revalidate` → `Err(SkipReason::Blocked(BlockReason::NoAccess))`; `clean` of that finding moves nothing (the folder still exists afterwards). Restore the mode with a drop guard.
- Unit test for `access_block`: readable dir → `None`; missing path → `None`; dir with mode `0o000` → `Some(NoAccess)`; regular file → `None`.

### Task 3: Toolbox copies and inventory errors protect shared data (Important 2)

**Files:** `crates/tidyroot-core/src/strategies/unused_apps.rs` (`Survey::installed`, `read_dir_sorted`, `Survey::other_bundle_is_live`), tests in `crates/tidyroot-core/tests/strategy_apps.rs`.

- `Survey::installed` returns `Result<Vec<PathBuf>, ()>` (cached like `running`). It inventories:
  1. every applications dir from `env.applications_dirs()`: bundles directly in it and in its subfolders one level down (as today);
  2. the Toolbox apps root `<home>/Library/Application Support/JetBrains/Toolbox/apps`, recursively up to 6 levels below it (Toolbox 1.x layout is `apps/<Product>/ch-0/<build>/<Name>.app`);
  3. the Toolbox custom install location: if `<home>/Library/Application Support/JetBrains/Toolbox/.settings.json` exists, parse it with `serde_json`; if it has a string `install_location`, inventory that folder the same way as the Toolbox apps root (recursive, 6 levels).
- Walk rules: symlinks are not followed (a symlinked `.app` entry is still listed as a bundle, its folder is not entered); a `.app` is listed and not descended into.
- Errors: a root folder that does not exist (`NotFound`) is fine. Any other error reading a folder that the inventory has to enter (`read_dir`, an entry, its file type) → `Err(())`. `.settings.json` that exists but cannot be read or parsed, or whose `install_location` is present but not a string → `Err(())`. Replace `read_dir_sorted`'s `unwrap_or_default` accordingly (it may stay as the helper, returning `io::Result`).
- `other_bundle_is_live`: `let Ok(installed) = self.installed() else { return true; };` — an inventory that cannot be completed means another live copy may exist, so the shared data is not offered. The bundle of the copy itself may still be offered; only the shared paths are withheld (this is what `true` already does).
- Only direct copies are offered for deletion, as today; deep copies only protect the shared data.
- Tests (FakeEnv with a temp HOME; Spotlight fakes as in the existing tests):
  - `deep_toolbox_copy_in_use_keeps_shared_data`: an old unused direct copy `~/Applications/IntelliJ IDEA.app` (same bundle id) plus a recently used copy at `~/Library/Application Support/JetBrains/Toolbox/apps/IDEA-U/ch-0/243.1/IntelliJ IDEA.app`, not running. The finding for the old copy offers no shared settings or caches.
  - `toolbox_install_location_is_inventoried`: same, but the recent copy is in a folder named by `.settings.json` `{"install_location": "<tmp>/Tools"}`, at `<tmp>/Tools/IntelliJ IDEA.app`.
  - `unreadable_toolbox_dir_withholds_shared_data`: the Toolbox apps root (or a subfolder of it) has mode `0o000`; the old copy's finding offers no shared data. Restore the mode with a drop guard.
  - `bad_toolbox_settings_withholds_shared_data`: `.settings.json` holds `not json`; no shared data offered.
  - `unreadable_applications_dir_withholds_shared_data`: a subfolder of an applications dir with mode `0o000`; no shared data offered.
  - `revalidate` of a finding with shared data produced before a deep recent copy appears → `Err(SkipReason::Blocked(_))` (the existing `revalidate` re-runs `offers`, so this checks the wiring).

### Task 4: A purge journal error is reported (Minor)

**Files:** `crates/tidyroot-core/src/clean.rs` (`purge_trashed`, `PurgeReport` doc), `crates/tidyroot-core/src/journal.rs` (test-only constructor), unit tests in `clean.rs` `mod tests`.

- In `purge_trashed`, when `journal.record(&event)` fails with `e`: push `(item.clone(), format!("journal write failed: {e}"))` to `report.failed` (in addition to whatever the item's own outcome added; a removed item stays in `removed` and its bytes stay counted, because it is gone), then stop as today. The CLI already exits `1` when `failed` is not empty; no CLI change is needed beyond confirming that.
- Document on `PurgeReport::failed` that it also carries journal write failures, and that an item can then be in both `removed` and `failed`.
- Add `#[cfg(test)] pub(crate) fn Journal::unwritable(path: &Path) -> io::Result<Journal>` that opens an existing file read-only, so `record` fails.
- Unit test `purge_journal_failure_is_reported`: two trashed items in a temp "trash root"; journal from `Journal::unwritable`. After `purge_trashed`: the first item is in `removed` and in `failed` with a message starting `journal write failed`, the second is in `failed` with `not attempted: journal write failed` and still exists on disk.
