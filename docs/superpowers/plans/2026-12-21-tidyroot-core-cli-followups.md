# Plan 1 (core + CLI): follow-ups for plan 2+

Deferred items from the per-task and final reviews of feat/core-cli (copied from the SDD ledger before the workspace was deleted). Highest priority first:

- Switch Docker volume cleanup to `docker volume rm <shown names>` (closes the re-check vs prune race).
- `Env::run` has no timeout: a hung docker/git/lsof hangs scan or clean (GUI cannot Ctrl-C) — first task of plan 2.
- A panicking strategy aborts the whole scan — catch_unwind per rule and emit a Notice before the GUI.
- JSON `ScanEvent` notices are externally tagged (`{"Notice":{...}}`) — settle the shape before the GUI consumes it.
- CLI accepts HOME=/; reject it or compare with the passwd home.
- `format_size` units not localized (GB in ru/et).
- brew rule after_delete: mention old installed versions (kegs) are removed.
- Tracked files inside artifact dirs (committed build/ or bin/) are offered as artifacts.
- `~` in config paths (project_roots) is not expanded (fails safe).

## Raw ledger lines

- Task 2: minor (deferred): more catalog tests (append new id, sorted order, unit Kind variants, unknown kind type) — partly folded into fix round
- Task 2: minor (deferred): builtin uniqueness/3-language test → Task 15 already has it
- Task 2: minor (deferred): Localized lacks deny_unknown_fields (typo like `ruu` ignored) — out-of-scope obs
- Task 3: minor (deferred): SystemEnv home empty when $HOME unset; untested SystemEnv paths (which extra dirs, cwd, applications_dirs); is_app_running nested-app over-match (safe side, add comment); loose day validation in mdls parser
- Task 4: minor (deferred): double stat per entry; walk crosses filesystem boundaries; no test for unreadable root / cross-dir hardlinks
- Task 5: minor (deferred): invalid glob pattern in rule silently empty (expand returns Vec) — surface in catalog validation later
- Task 5: minor (deferred): fallback when entry's link target canonicalize fails (non-NotFound) doesn't protect the partial target (e.g. ~/.gnupg -> ~/locked/gpg with ~/locked 0600 → ~/locked unprotected); low risk
- Task 5: minor (deferred): is_protected re-globs 6 entries per call — perf for scan
- Task 6: minor (deferred): duplicate finding ids if two patterns of one rule expand to same path; non-PermissionDenied metadata error untested; blocked findings carry Trash action — T14 must enforce blocked (it does per plan)
- Task 7: minor (deferred): invalid marker globs dropped silently; nondeterministic order within a dir; overlapping roots walk twice; vacuous combined skip test (no positive control); missing tests for protected skip / NoAccess / unmatched node_modules / last_modified value; non-UTF-8 names never match
- Task 8: minor (deferred): missing tests protected child / NoAccess / exe via symlink / current → non-child; loose double-scan tests
- Ruling: worktree detail lines English key:value in v1; localization deferred to GUI plan — cost: CLI shows English details in ru/et mode. → deferred minor for plan 2
- Task 9: note: sparse-checkout worktrees always blocked (skip-worktree on excluded files) — accepted, fail closed; deferred minor
- Task 9: minor (deferred): worktree Notice texts English-only (Localized::en) — violates 3-language rule → final review must fix; sequencer/ not checked; unreadable gitdir exists() leans open (negligible)
- Task 10: minor (deferred): unparseable Reclaimable drops Size from sum → false Docker.raw notice; no integrated Docker.raw notice test (RAW_REL path); no test that scan runs only read-only commands
- Ruling: fold Minors 1 (.obsolete parsed per spec), 2 (ancestry dedup of paths), 3 (bundle must contain Contents/Info.plist), 4 (NotWritable also if bundle itself not writable), 6 (boundary/protected leftover/symlinked bundle tests). Deferred: 5 (mdls failure = never used), 7 (format_date placement), 8 (libc vs rustix).
- Task 12: minor (deferred): strategy panic aborts whole scan (catch_unwind → Notice); exe canonicalize per process×finding perf; synthetic "processes" rule_id/category for Notice; selected_total worktree-equal-path double count & blocked-in-selection; test gaps (worktree in_use, preserved blocks, Command not in-use, notice languages)
- Task 13: minor (deferred): trash_dir independence from $HOME untested; StoredLine wrapper; dir fsync
- Deferred: worktree status error text (Unverifiable); prune touches other missing worktrees (design note); other-volume trash not purgeable (CLI/GUI note); stale process list in long runs.
- Task 14: minor (deferred): entries under a symlinked leftover pass inside_without_symlinks (stays within rule-declared leftover); purge returns only u64 (journal failure invisible to caller); worktree status error shown as NoAccess; prune touches other missing worktrees; other-volume trash not purgeable; stale process list in long runs
- Task 15: review → Approved (0 Critical/Important). ⚠️ verified by controller: CurrentSymlink with no current falls back to newest (versioned.rs:185-199). Ruling: fold cheap user-facing minors in round 1 (et grammar; plist overlap IDEA/CE PyCharm/CE; jetbrains after_delete mentions scratches/data sources; pub global tools). Deferred: thin table-assertion tests.
- Task 15: minor (deferred): thin table-assertion tests; group_by test hard-codes found==1; gradle caches trashed during in-flight build (recoverable)
- Task 16: minor (deferred): purge qualification duplicated inline vs purgeable (pinned by test); latest_trash_session hard-errors on unreadable newer session (fail-safe); no CLI test for purge exit 1; chmod-based tests fail as root; prompt shows [y/N] in all langs; yellow+red under one "Review" header
- Deferred to plan 2: HOME=/ accepted; format_size units not localized (GB in ru/et); brew after_delete should mention old kegs removed.
