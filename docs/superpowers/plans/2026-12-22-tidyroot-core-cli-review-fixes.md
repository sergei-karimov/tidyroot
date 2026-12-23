# Tidyroot core + CLI: fixes from the PR #1 review

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Fix the 13 defects the owner found in PR #1 (`feat/core-cli`) before it merges. Every fix fails closed: when in doubt, nothing is offered or deleted.

**Architecture:** The changes stay inside the existing strategy, safety and CLI modules. There are no new crates or dependencies. Every external read goes through `Env`, and `FakeEnv` (`testenv.rs`) gains whatever each test needs.

**Tech Stack:** Rust 1.97.1 (this branch's pin), the existing crates only.

**Spec:** `docs/superpowers/specs/2026-12-21-tidyroot-design.md`, plus the binding rules in `AGENTS.md`.

## Global Constraints

- Green = recreates itself or is re-downloadable with no user data. Anything that may hold user files is yellow, or red when it is not recoverable.
- Nothing may be deleted that the confirmation did not show. `revalidate` re-checks, right before deletion, every condition the scan used to offer an item. If a condition fails or cannot be checked, the item is skipped (fail closed).
- No network calls: never run a cleaning or listing command against a remote Docker or Ollama endpoint.
- All user-facing text is in en, ru and et. `cargo fmt --check`, `clippy --workspace --all-targets -D warnings` and `cargo build --workspace` must report no warnings, and `cargo test --workspace` must be green.
- Tests use a temp HOME and `FakeEnv`. Never delete on the real machine. No `git fetch`, no sudo.
- TDD: each fix needs a failing test first. Where a test already passes on the old code, a mutation RED is required.

## Review Focus

- Spotlight is disabled, or an app has never been indexed: unknown is not "never used".
- Multiple copies of the same tool: an old copy must never take the live copy's data with it.
- Paths with Cyrillic or Estonian letters, when the GUI is launched from Finder under the C locale.
- Repos with several worktrees, some of them on an unmounted disk.
- `DOCKER_HOST`, or a docker context with an `ssh://`/`tcp://` endpoint.

---

### Task 1: Unknown last-use, re-checked unused apps, duplicate IDE copies (findings 5b, 7, 11)

**Files:** `crates/tidyroot-core/src/env.rs`, `testenv.rs`, `strategies/unused_apps.rs`, `safety.rs` (revalidate dispatch), and the tests next to them.

- `Env::app_last_used(&self, app) -> LastUsed`, with `pub enum LastUsed { At(SystemTime), Never, Unknown }`. `SystemEnv` maps the `mdls` results like this:
  - `(null)` with Spotlight indexing on for the volume → `Never`;
  - a failed call, unparsable output, or indexing off → `Unknown`.
  - Indexing is read once per scan with `mdutil -s <volume>`. If the output does not contain "Indexing enabled", the state is `Unknown`.
- Scan: `Unknown` is never treated as unused. When at least one app is skipped because its last use is unknown, the rule emits one Notice in en/ru/et: "Spotlight could not say when apps were last used, so no app is offered".
- Revalidate: `unused_apps` re-reads the last use of the finding's `.app` and re-checks the threshold. It skips with `ChangedSinceScan` if the app is now used within the threshold, and with `NoAccess` if its last use is now `Unknown`.
- Duplicate copies: group the app copies by bundle id (`CFBundleIdentifier` from `Contents/Info.plist`, read with the existing plist path). If a group has a copy that is used within the threshold, or whose last use is `Unknown`, then each old copy's finding holds only its own `.app`. The shared support, cache and preference paths are left out, and the detail says so in en/ru/et.
- Tests:
  - `unknown_last_use_is_not_unused`;
  - `spotlight_off_emits_notice_and_no_findings`;
  - `revalidate_skips_app_used_since_scan`;
  - `revalidate_skips_app_whose_last_use_became_unknown`;
  - `old_copy_does_not_take_live_copys_data`;
  - `all_copies_unused_keep_shared_data`.

### Task 2: Versioned revalidation and the JetBrains settings split (findings 4, 5a)

**Files:** `strategies/versioned.rs`, `rules/ide_editors.toml`, the revalidate dispatch, and the tests.

- Revalidate for `versioned`: list the finding's parent again and regroup it with the rule's `group_by`. The item still qualifies only if its group still has a newer version that exists, and the item is not that newest one. Otherwise skip with `ChangedSinceScan`. This applies to every versioned rule.
- Split `jetbrains-old-versions` into two rules:
  - `jetbrains-old-versions`: green, with parents `~/Library/Caches/JetBrains` and `~/Library/Logs/JetBrains`. Its description and after_delete text no longer mention settings or scratches.
  - `jetbrains-old-settings`: yellow, with parent `~/Library/Application Support/JetBrains`, the same `group_by`, and `keep = "newest"`. Its text, in en/ru/et, says that the folders hold the old version's settings, scratches, consoles and local database connections, and that they go to the Trash.
- Tests:
  - `revalidate_skips_when_kept_newer_version_is_gone`;
  - `revalidate_skips_when_item_became_newest`;
  - `jetbrains_support_folders_are_yellow` (a catalog test: no green rule's parent is under `Application Support/JetBrains`);
  - update the existing catalog and JetBrains tests.

### Task 3: VS Code obsolete extensions only (finding 1)

**Files:** `strategies/vscode.rs` and its tests.

- A candidate is a directory under `extensions_dir` whose name is listed in `.obsolete` with the value `true`. Unreferenced directories are no longer offered on their own.
- Belt and braces: also drop any candidate referenced by any profile's list, meaning the default `extensions.json` and every `~/Library/Application Support/Code/User/profiles/*/extensions.json`. If a list cannot be read or parsed, emit no findings and a Notice in en/ru/et.
- Revalidate applies the same rule.
- Tests:
  - `unlisted_unreferenced_dir_is_not_offered`;
  - `obsolete_dir_used_by_other_profile_is_not_offered`;
  - `unreadable_profile_list_blocks_rule`;
  - `obsolete_dir_is_offered`.

### Task 4: Docker containers by id, and remote endpoints (findings 3, 10)

**Files:** `strategies/docker.rs`, `strategies/ollama.rs`, `env.rs` (an env-var read, if `Env` lacks one), `testenv.rs`, and the tests.

- Stopped containers:
  - Replace `container prune -f` with `docker container rm <id…>` (no `-f`). The ids are the stopped containers listed at scan with `docker ps -a -q --no-trunc -f status=exited -f status=created` (plus `status=dead`). The finding's detail lines are the ids, with names where they can be read.
  - `is_own_command` accepts `container rm` followed by ids only (64-hex).
  - Revalidate refuses with `ChangedSinceScan` unless every id is among the shown detail lines and the counts match. It refuses with `NoAccess` if the list cannot be read.
  - If the list of stopped containers shows a container that was not there at scan, that container is not removed: the command names only the shown ids.
- Remote endpoints, at scan time, before any other docker or ollama command:
  - Docker counts as remote if `DOCKER_HOST` is set and is not `unix://…`, or if the active context endpoint (`docker context inspect --format '{{.Endpoints.docker.Host}}'`) is not `unix://`.
  - Ollama counts as remote if `OLLAMA_HOST` is set and is not one of `127.0.0.1`, `localhost` or `::1`, with or without a port or scheme.
  - A remote endpoint emits no findings and a Notice in en/ru/et ("Docker points at a remote host (…); Tidyroot only cleans this Mac").
  - Revalidate checks the same condition again and returns `NoAccess`.
  - Env vars are read through `Env` (add `fn var(&self, name) -> Option<String>` if it is missing; `FakeEnv::with_var`).
- Tests:
  - `containers_removed_by_shown_ids`;
  - `container_rm_with_unshown_id_is_refused`;
  - `new_stopped_container_after_scan_is_not_removed`;
  - `docker_host_tcp_is_skipped`;
  - `docker_context_ssh_is_skipped`;
  - `docker_host_unix_is_scanned`;
  - `ollama_remote_host_is_skipped`;
  - `ollama_localhost_with_port_is_scanned`.

### Task 5: lsof locale, nested worktrees, scoped prune (findings 6, 8, 9)

**Files:** `safety.rs`, `strategies/worktrees.rs`, `clean.rs`, `text`/journal messages, and the tests.

- lsof:
  - Run it with `run_env`, setting `LC_ALL=en_US.UTF-8` and `LANG=en_US.UTF-8`.
  - lsof escapes bytes it cannot print as `\xNN` (and `\^`…). If any path line contains `\x`, `open_files` returns an error, so the in-use check fails closed: deletion is blocked with `NoAccess` (the existing behaviour for an lsof error).
- Nested worktrees and repos:
  - Before a worktree is offered, and again at revalidate, look for every `.git` entry (file or dir) below the worktree's top level. Walk up to depth 8 and do not follow symlinks.
  - For each one found, run the same status check the strategy uses (no uncommitted changes, nothing unpushed, inspectable). If any is dirty, unpushed, or cannot be checked, block the worktree with the existing block reason and a detail naming the nested path.
- Scoped prune:
  - After a worktree is trashed, run `git -C <repo> worktree prune --dry-run --verbose` first.
  - Prune only if every line it would remove refers to the trashed worktree's admin entry.
  - Otherwise skip the prune and record in the report and journal, in en/ru/et, that the repo's stale entry for this worktree was left, and that other worktrees with missing folders were not touched.
- Tests:
  - `lsof_runs_with_utf8_locale`;
  - `escaped_lsof_path_blocks_deletion`;
  - `nested_dirty_worktree_blocks_outer`;
  - `nested_clean_repo_does_not_block`;
  - `prune_skipped_when_other_entries_would_go`;
  - `prune_runs_when_only_own_entry`.

### Task 6: Stop a finding after a path fails, case-insensitive roots, CLI shows paths (findings 12, 13, 2)

**Files:** `clean.rs`, `config.rs` (or wherever roots are normalized), `crates/tidyroot-cli/src/main.rs`, and the tests.

- Clean: a finding's paths are processed in their listed order. The first trash or delete failure stops that finding: none of its remaining paths are touched, and the report shows the failure plus "the remaining N paths were not touched" in en/ru/et. The same holds with `--permanent`.
- Roots: deduplicate `project_roots` by file identity (dev and ino from `metadata`), keeping the first spelling. Then drop any root nested inside another. Roots that do not exist are compared as written, case-insensitively, after `~` expansion.
- CLI confirmation: a finding with several paths lists every path (indented) under its title, as the GUI does, in addition to the existing detail lines.
- Tests:
  - `failure_stops_remaining_paths_of_finding` (trash and permanent);
  - `roots_differing_only_in_case_are_one_root`;
  - `nested_root_is_dropped`;
  - `clean_prompt_lists_every_path` (CLI).
