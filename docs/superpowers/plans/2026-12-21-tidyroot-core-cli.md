# Tidyroot Core + CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `tidyroot-core` (rule catalog, scanning, safety checks, deletion, journal) and `tidyroot-cli` (`scan` / `clean` / `purge-trash`) so the whole cleanup logic works and is testable without a GUI.

**Architecture:** Cargo workspace. `tidyroot-core` is a library with no GUI dependency: built-in TOML rule catalog → strategies produce `Finding`s → safety checks block unsafe ones → cleaner re-validates and moves to Trash / runs tool commands → journal. All OS access that tests must fake (commands, processes, Spotlight dates, clock, home) goes through an `Env` trait; filesystem work runs for real on temp dirs. `tidyroot-cli` is a thin `clap` front end. The GPUI app (plan 2) and the release pipeline (plan 3) are separate plans.

**Tech Stack:** Rust 1.97.1 (pinned in `rust-toolchain.toml`, 2024 edition), serde + toml + serde_json, glob, jwalk, sysinfo, objc2 + objc2-foundation (Trash), thiserror, clap, anyhow (CLI only), tempfile (dev).

**Spec:** `docs/superpowers/specs/2026-12-21-tidyroot-design.md` (Russian). Read it before starting any task.

## Global Constraints

- Target: macOS 14+, Apple Silicon only (`aarch64-apple-darwin`).
- Nothing is deleted without explicit confirmation (CLI: interactive `[y/N]`, or `--yes`).
- Works only inside the user's home folder plus user-level `docker`/`brew`/`ollama`/`git` commands; never sudo.
- UI/rule texts: `en`, `ru`, `et`. `en` required; missing language falls back to `en`. Built-in rules must have all three.
- Default deletion = move to Trash; permanent deletion only by option (`CleanOptions.permanent`, default `false`).
- "Delete permanently" afterwards touches **only** items Tidyroot itself moved to Trash.
- Sizes = allocated blocks (`st_blocks * 512`), hard links counted once.
- Never deletable (even by user rules): `~/.ssh`, `~/.gnupg`, `~/.android/debug.keystore`, `~/.android/adbkey*`, `~/.claude/projects`, `~/.codex/sessions`, the home folder itself, any `.git` dir that is not part of a worktree action.
- Risk defaults: green pre-selected; yellow, red not; blocked not selectable.
- `git fetch` is never run.
- Unused app threshold default: 60 days.
- Default project roots (those that exist): `~/source`, `~/src`, `~/Projects`, `~/projects`, `~/dev`, `~/code`, `~/Developer`, `~/repos`.
- Config: `~/.config/tidyroot/config.toml`; user rules: `~/.config/tidyroot/rules.d/*.toml`; journal: `~/Library/Logs/Tidyroot/`.

## Review Focus

1. **Paths with spaces / non-ASCII** (`Finch machine`, `Application Support`) — scanned, sized, trashed and passed to `git -C` correctly. → Task 7 `artifacts_in_path_with_spaces`, Task 9 `worktree_path_with_spaces`.
2. **Symlinks** — sizing never follows symlinks; a rule path that is (or resolves through) a symlink into a protected or out-of-home location is refused; trashing a symlink moves the link, not its target. → Task 4 `size_does_not_follow_symlinks`, Task 5 `symlink_into_protected_is_protected`.
3. **Helper processes vs. the app** — `Claude.app/Contents/Helpers/chrome-native-host` alone must not count as "Claude is running"; the main executable or a nested helper `.app/Contents/MacOS/` must. → Task 3 `running_app_ignores_bare_helpers`.
4. **Overlapping findings** — a `target` inside a worktree and the worktree itself both selected: total counts bytes once; cleaning the worktree first makes the inner item "gone", reported as skipped, not failed. → Task 12 `selected_total_dedupes_nested`, Task 14 `nested_item_gone_after_parent`.
5. **Unreadable / malformed input** — permission-denied subfolder yields a partial size flagged `size_partial`, not a crash; a malformed user rule file is skipped with a warning while built-ins still load. → Task 4 `unreadable_subdir_marks_partial`, Task 2 `malformed_user_rule_is_skipped`.

---

## File Structure

```
Cargo.toml                         workspace
crates/tidyroot-core/
  Cargo.toml
  rules/*.toml                     built-in catalog (Task 15)
  src/lib.rs                       module wiring + re-exports
  src/i18n.rs                      Lang, Localized, detect_lang
  src/rules.rs                     Rule, Kind, Category, Risk, Detect + TOML parsing
  src/catalog.rs                   Catalog: built-ins + user overrides + validation
  src/env.rs                       Env trait, SystemEnv, CmdOutput, ProcessInfo
  src/testenv.rs                   FakeEnv (cfg(test) + feature "testenv")
  src/paths.rs                     expand ~ and globs
  src/protected.rs                 is_protected
  src/size.rs                      allocated_size
  src/config.rs                    Config load/save/defaults
  src/finding.rs                   Finding, Action, BlockReason, ScanEvent, selection helpers
  src/safety.rs                    running-app / in-use checks, revalidate
  src/strategies/mod.rs            dispatch Kind → strategy
  src/strategies/paths.rs
  src/strategies/artifacts.rs
  src/strategies/versioned.rs
  src/strategies/worktrees.rs
  src/strategies/docker.rs
  src/strategies/brew.rs
  src/strategies/ollama.rs
  src/strategies/vscode.rs
  src/strategies/unused_apps.rs
  src/scan.rs                      scan orchestration
  src/trash.rs                     move_to_trash via NSFileManager
  src/journal.rs                   session JSONL journal
  src/clean.rs                     clean, purge_trashed
  tests/*.rs                       integration tests per task
crates/tidyroot-cli/
  Cargo.toml
  src/main.rs
  tests/cli.rs
```

---

### Task 1: Workspace + i18n

**Files:**
- Create: `Cargo.toml`, `crates/tidyroot-core/Cargo.toml`, `crates/tidyroot-core/src/lib.rs`, `crates/tidyroot-core/src/i18n.rs` (`.gitignore`, `rust-toolchain.toml`, `AGENTS.md` already exist)
- Test: `crates/tidyroot-core/src/i18n.rs` (unit tests)

**Interfaces:**
- Produces:
  - `enum Lang { En, Ru, Et }` (serde lowercase `en|ru|et`), `Lang::from_code(&str) -> Option<Lang>` (accepts `ru`, `ru-EE`, `ru_RU`…)
  - `struct Localized { en: String, ru: Option<String>, et: Option<String> }` (serde), `Localized::get(&self, Lang) -> &str` (falls back to `en`), `Localized::en(s)` constructor
  - `fn lang_from_apple_languages(output: &str) -> Lang` — parses `defaults read -g AppleLanguages` output, first supported wins, else `En`

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn falls_back_to_en() { let l = Localized { en: "Cache".into(), ru: None, et: None }; assert_eq!(l.get(Lang::Et), "Cache"); }
#[test] fn picks_language() { let l = Localized { en: "a".into(), ru: Some("б".into()), et: Some("c".into()) }; assert_eq!(l.get(Lang::Ru), "б"); }
#[test] fn apple_languages_first_supported() {
    assert_eq!(lang_from_apple_languages("(\n    \"en-US\",\n    \"ru-EE\",\n    \"et-EE\"\n)"), Lang::En);
    assert_eq!(lang_from_apple_languages("(\n    \"de-DE\",\n    \"et-EE\"\n)"), Lang::Et);
    assert_eq!(lang_from_apple_languages("garbage"), Lang::En);
}
#[test] fn parses_localized_toml() { let l: Localized = toml::from_str(r#"en = "x"
ru = "й""#).unwrap(); assert_eq!(l.get(Lang::Ru), "й"); }
```

- [ ] **Step 2: Run** `cargo test -p tidyroot-core` — Expected: FAIL (types not defined)
- [ ] **Step 3: Implement** workspace (`members = ["crates/*"]`, `resolver = "3"`, edition 2024) and `i18n.rs`.
- [ ] **Step 4: Run** `cargo test -p tidyroot-core` — Expected: PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): workspace and i18n"`

---

### Task 2: Rule model + catalog

**Files:**
- Create: `crates/tidyroot-core/src/rules.rs`, `crates/tidyroot-core/src/catalog.rs`
- Test: `crates/tidyroot-core/tests/catalog.rs`

**Interfaces:**
- Consumes: `Localized`, `Lang` (Task 1)
- Produces:
  - `enum Category { Projects, ToolCaches, IdeEditors, AiTools, DockerVm, Mobile }` (serde snake_case)
  - `enum Risk { Green, Yellow, Red }` (serde lowercase)
  - `struct Detect { paths: Vec<String>, commands: Vec<String>, apps: Vec<String> }` (all `#[serde(default)]`; installed if **any** matches; all empty = always)
  - `struct AppSpec { name: String, bundle: String, leftovers: Vec<String> }` — `bundle` like `"GoLand.app"`
  - `struct ArtifactSpec { dir: String, markers: Vec<String> }` — markers are file-name globs checked in the artifact's parent dir
  - `enum Keep { CurrentSymlink, Newest }`
  - `#[serde(tag = "type", rename_all = "snake_case")] enum Kind { Paths { paths: Vec<String> }, ProjectArtifacts { artifacts: Vec<ArtifactSpec> }, Versioned { parents: Vec<String>, keep: Keep, #[serde(default)] group_by: Option<String> }, GitWorktrees, Docker, Brew, Ollama, VscodeObsolete { extensions_dir: String }, UnusedApps { apps: Vec<AppSpec> } }` (Docker/Brew/Ollama are the spec's `command` kind; the rest of the typed variants are the spec's `checker` kind)
  - `struct Rule { id: String, category: Category, risk: Risk, title: Localized, description: Localized, after_delete: Localized, #[serde(default)] detect: Detect, #[serde(default)] running_apps: Vec<String>, #[serde(default)] running_paths: Vec<String>, kind: Kind }` — `running_paths`: the rule's findings are blocked (`InUse`) while any process `exe` lies under one of these expanded paths (e.g. a running Android emulator)
  - TOML file shape: `[[rule]]` array, each with a `[rule.kind]` table.
  - `struct Catalog { rules: Vec<Rule>, warnings: Vec<String> }`, `Catalog::builtin() -> Catalog` (parses `include_str!` of every `rules/*.toml`, panics on error — built-ins are tested), `Catalog::load(user_dir: &Path) -> Catalog` (built-ins, then each `*.toml` in `user_dir` sorted by name; same `id` replaces built-in; unparsable file → `warnings` entry naming the file, file skipped), `Catalog::get(&self, id: &str) -> Option<&Rule>`
  - `fn parse_rules(src: &str) -> Result<Vec<Rule>, toml::de::Error>`

- [ ] **Step 1: Write failing tests** (create `rules/` with one placeholder rule `example.toml` so `builtin()` compiles; Task 15 replaces it)

```rust
#[test] fn parses_paths_rule() {
    let r = &parse_rules(r#"
[[rule]]
id = "gradle-caches"
category = "tool_caches"
risk = "green"
title = { en = "Gradle caches" }
description = { en = "d" }
after_delete = { en = "a" }
detect = { paths = ["~/.gradle"] }
[rule.kind]
type = "paths"
paths = ["~/.gradle/caches"]
"#).unwrap()[0];
    assert_eq!(r.id, "gradle-caches"); assert_eq!(r.risk, Risk::Green);
    assert!(matches!(&r.kind, Kind::Paths { paths } if paths == &vec!["~/.gradle/caches".to_string()]));
}
#[test] fn user_rule_overrides_builtin() { /* write rules.d/x.toml with id of a builtin rule and different title; Catalog::load → get(id).title.en is the user one; rules.len() unchanged */ }
#[test] fn malformed_user_rule_is_skipped() { /* rules.d/bad.toml = "[[rule]]\nid=" ; load → warnings.len()==1 and mentions "bad.toml"; builtin rules still present */ }
#[test] fn missing_user_dir_is_fine() { /* load(nonexistent) == builtin().rules.len(), no warnings */ }
```

- [ ] **Step 2: Run** `cargo test -p tidyroot-core --test catalog` — Expected: FAIL
- [ ] **Step 3: Implement** `rules.rs` + `catalog.rs` (use `include_dir`-free approach: a `const BUILTIN: &[&str] = &[include_str!("../rules/example.toml")]` list maintained by hand).
- [ ] **Step 4: Run** — Expected: PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): rule model and catalog"`

---

### Task 3: Env abstraction

**Files:**
- Create: `crates/tidyroot-core/src/env.rs`, `crates/tidyroot-core/src/testenv.rs`
- Modify: `crates/tidyroot-core/Cargo.toml` (feature `testenv`, `sysinfo`; self dev-dependency `tidyroot-core = { path = ".", features = ["testenv"] }` so integration tests in `tests/` can use `FakeEnv`)
- Test: `crates/tidyroot-core/tests/env.rs`

**Interfaces:**
- Produces:
  - `struct CmdOutput { success: bool, stdout: String, stderr: String }`
  - `struct ProcessInfo { pid: u32, exe: PathBuf }`
  - `trait Env: Send + Sync { fn home(&self) -> &Path; fn which(&self, cmd: &str) -> Option<PathBuf>; fn run(&self, program: &str, args: &[&str], cwd: Option<&Path>) -> std::io::Result<CmdOutput>; fn run_env(&self, program: &str, args: &[&str], cwd: Option<&Path>, envs: &[(&str, &str)]) -> std::io::Result<CmdOutput>; fn processes(&self) -> std::io::Result<Vec<ProcessInfo>>; fn app_last_used(&self, app: &Path) -> Option<SystemTime>; fn now(&self) -> SystemTime; fn applications_dirs(&self) -> Vec<PathBuf>; }`
  - `SystemEnv::new() -> SystemEnv` — home from `$HOME`; `which` searches `$PATH` plus `/opt/homebrew/bin`, `/usr/local/bin` (GUI apps start without shell PATH); `run` via `std::process::Command` with that extended PATH; `processes` via `sysinfo` (enumeration failure → `Err`; a process whose `exe()` is unavailable falls back to its first command-line argument when that is an absolute path, otherwise it is skipped); `app_last_used` via `mdls -raw -name kMDItemLastUsedDate` (parse `2026-12-21 16:52:21 +0000`, `(null)` → None); `applications_dirs` = `/Applications`, `~/Applications`.
  - `testenv::FakeEnv` (behind `#[cfg(any(test, feature = "testenv"))]`): `FakeEnv::new(home: &Path)`, builder methods `.with_command(program, args_prefix: &[&str], CmdOutput)` (first registered prefix match wins; unregistered → `Err(NotFound)`), `.with_which(cmd)`, `.with_process(exe)`, `.with_last_used(app, SystemTime)`, `.with_now(SystemTime)`, `.with_applications_dir(path)`. `run` of `git` is **passed through to the real git** unless overridden (worktree tests use real repos).
  - `fn is_app_running(processes: &[ProcessInfo], app_name: &str) -> bool` — true iff some `exe` path contains `/{app_name}.app/Contents/MacOS/` or `/{app_name}.app/Contents/` followed by `Frameworks/…/*.app/Contents/MacOS/` (nested helper app).

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn running_app_matches_main_exe() { assert!(is_app_running(&[p("/Applications/Visual Studio Code.app/Contents/MacOS/Electron")], "Visual Studio Code")); }
#[test] fn running_app_matches_nested_helper() { assert!(is_app_running(&[p("/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper")], "Claude")); }
#[test] fn running_app_ignores_bare_helpers() { assert!(!is_app_running(&[p("/Applications/Claude.app/Contents/Helpers/chrome-native-host")], "Claude")); }
#[test] fn running_app_no_prefix_confusion() { assert!(!is_app_running(&[p("/Applications/Claude Beta.app/Contents/MacOS/x")], "Claude")); }
#[test] fn fake_env_command_prefix() { /* with_command("docker", &["info"], ok) → run("docker", &["info","--format","x"]) succeeds; run("docker", &["ps"]) is Err */ }
#[test] fn system_env_runs_echo() { let e = SystemEnv::new(); assert_eq!(e.run("echo", &["hi"], None).unwrap().stdout.trim(), "hi"); }
```
(`p(s)` = `ProcessInfo { pid: 1, exe: s.into() }`.)

- [ ] **Step 2: Run** `cargo test -p tidyroot-core --test env` — Expected: FAIL
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run** — Expected: PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): env abstraction"`

---

### Task 4: Allocated size

**Files:**
- Create: `crates/tidyroot-core/src/size.rs`
- Test: `crates/tidyroot-core/tests/size.rs`

**Interfaces:**
- Produces: `struct SizeResult { bytes: u64, partial: bool }`, `fn allocated_size(path: &Path) -> SizeResult` — `symlink_metadata` only (never follows links; a symlink counts its own blocks), `blocks()*512`, `(dev, ino)` dedupe for `nlink > 1`, parallel walk with `jwalk` (`follow_links(false)`), any read error → `partial = true`; missing path → `{0, false}`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn sparse_file_counts_allocated() { /* File::create + set_len(1 << 30) → bytes < 1 << 20 */ }
#[test] fn hardlinks_counted_once() { /* 1 MiB file + hard_link → bytes ≈ single file (within 64 KiB) */ }
#[test] fn size_does_not_follow_symlinks() { /* dir/link -> outside dir with 10 MiB file → size(dir) < 1 MiB */ }
#[test] fn unreadable_subdir_marks_partial() { /* dir/locked with file, chmod 000 → partial == true; restore perms in teardown */ }
#[test] fn path_with_spaces_and_unicode() { /* "Finch machine/Ünïcode dir/f" 1 MiB → bytes >= 1 MiB */ }
```

- [ ] **Step 2: Run** `cargo test -p tidyroot-core --test size` — Expected: FAIL
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run** — Expected: PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): allocated size"`

---

### Task 5: Path expansion + protected paths

**Files:**
- Create: `crates/tidyroot-core/src/paths.rs`, `crates/tidyroot-core/src/protected.rs`
- Test: `crates/tidyroot-core/tests/paths.rs`

**Interfaces:**
- Produces:
  - `fn expand(pattern: &str, home: &Path) -> Vec<PathBuf>` — `~` → home; glob (`glob` crate, literal spaces OK); only existing paths; sorted.
  - `fn is_protected(path: &Path, home: &Path) -> bool` — true if the path, or its canonicalized form, is the home dir or an ancestor of it, is outside home, equals or lies inside one of the Global Constraints protected entries (`adbkey*` as glob), **or contains** a protected entry (deleting `~/.android` would take `debug.keystore` — protected). A path that is a `.git` dir/file is protected (worktree removal goes through `Action::Worktree`, which is checked separately).

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn expands_tilde_and_glob() { /* home/Library/Caches/JetBrains/{RustRover2026.2,RustRover2026.3} → expand("~/Library/Caches/JetBrains/RustRover*") == both, sorted */ }
#[test] fn expand_with_spaces() { /* "~/Library/Application Support/Claude/Cache.noindex" exists → 1 result */ }
#[test] fn protects_listed_and_ancestors() {
    for p in ["~/.ssh", "~/.ssh/id_ed25519", "~/.android", "~/.android/adbkey.pub", "~/.claude/projects/x", "~/.codex/sessions", "~", "/etc"] { assert!(is_protected(&ex(p), &home), "{p}"); }
    for p in ["~/.android/avd", "~/.gradle/caches", "~/.codex/cache"] { assert!(!is_protected(&ex(p), &home), "{p}"); }
}
#[test] fn symlink_into_protected_is_protected() { /* home/link -> home/.ssh → is_protected(home/link) */ }
#[test] fn symlink_to_outside_home_is_protected() { /* home/link -> /tmp/x → true */ }
```

- [ ] **Step 2: Run** `cargo test -p tidyroot-core --test paths` — Expected: FAIL
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run** — Expected: PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): path expansion and protected paths"`

---

### Task 6: Finding model, config, Paths strategy

**Files:**
- Create: `crates/tidyroot-core/src/finding.rs`, `crates/tidyroot-core/src/config.rs`, `crates/tidyroot-core/src/strategies/mod.rs`, `crates/tidyroot-core/src/strategies/paths.rs`
- Test: `crates/tidyroot-core/tests/strategy_paths.rs`

**Interfaces:**
- Consumes: `Rule`, `Kind`, `Env`, `expand`, `is_protected`, `allocated_size`
- Produces:
  - `enum Action { Trash { paths: Vec<PathBuf> }, Command { program: String, args: Vec<String>, #[serde(default)] env: Vec<(String, String)> }, Worktree { repo: PathBuf, path: PathBuf } }` (serde)
  - `enum BlockReason { AppRunning { app: String }, Uncommitted { files: usize }, Unpushed { commits: usize }, InUse { pid: u32 }, NoAccess, NotWritable, Protected, ProcessCheckUnavailable }` (`ProcessCheckUnavailable`: the process list could not be read, so running-app/in-use safety cannot be verified — fail closed) with `fn message(&self, lang: Lang) -> String` (en/ru/et literal strings, e.g. ru `"Закройте {app}"`, `"{files} незакоммиченных файлов"`, `"{commits} коммитов не запушены"`)
  - `struct Finding { id: String, rule_id: String, category: Category, risk: Risk, title: Localized, description: Localized, after_delete: Localized, detail: Vec<Localized>, bytes: u64, size_partial: bool, blocked: Option<BlockReason>, action: Action, last_modified: Option<SystemTime> }`; `Finding::default_selected(&self) -> bool` (Green && not blocked)
  - Finding id format: `"{rule_id}:{key}"`, key = path relative to home (or model/group name for command findings).
  - `enum ScanEvent { Finding(Finding), Notice { rule_id: String, category: Category, message: Localized } }`
  - `struct Config { project_roots: Vec<PathBuf>, unused_app_days: u32, permanent_delete: bool, language: Option<Lang> }`; `Config::default_for(home: &Path) -> Config` (existing default roots, 60, false, None); `Config::load(path: &Path, home: &Path) -> Config` (missing/invalid → default); `Config::save(&self, path: &Path) -> io::Result<()>`
  - `struct ScanCtx<'a> { env: &'a dyn Env, config: &'a Config }`
  - `fn rule_detected(rule: &Rule, ctx: &ScanCtx) -> bool`
  - strategy fn signature used by all strategies: `fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent))`
  - `paths::scan` — one Finding per expanded path; protected paths skipped silently; unreadable top dir → `blocked: Some(NoAccess)`; `action = Trash { paths: vec![p] }`; `last_modified` = path mtime; zero-byte paths skipped.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn paths_rule_yields_finding() { /* home/.gradle/caches with 2 MiB → 1 finding id "gradle-caches:.gradle/caches", bytes >= 2 MiB, Trash{[that path]}, default_selected() */ }
#[test] fn rule_not_detected_yields_nothing() { /* detect.paths ["~/.gradle"] absent → rule_detected false */ }
#[test] fn protected_path_in_rule_is_skipped() { /* user rule paths ["~/.ssh"] → no findings */ }
#[test] fn block_reason_messages_localized() { assert_eq!(BlockReason::AppRunning{app:"VS Code".into()}.message(Lang::Ru), "Закройте VS Code"); }
#[test] fn config_defaults_only_existing_roots() { /* home with only "source" → project_roots == [home/source], unused_app_days == 60 */ }
```

- [ ] **Step 2–4:** run `cargo test -p tidyroot-core --test strategy_paths` (FAIL) → implement → (PASS)
- [ ] **Step 5: Commit** `git commit -m "feat(core): findings, config, paths strategy"`

---

### Task 7: Project artifacts strategy

**Files:**
- Create: `crates/tidyroot-core/src/strategies/artifacts.rs`
- Test: `crates/tidyroot-core/tests/strategy_artifacts.rs`

**Interfaces:**
- Consumes: Task 6 types
- Produces: `artifacts::scan` — walks each `config.project_roots` to depth 8; skips descending into `.git`, and into any dir already matched as an artifact; does **not** skip other hidden dirs (worktrees live under `.claude/worktrees`). A dir named `spec.dir` whose parent contains a file matching any `spec.markers` glob → one Finding, `last_modified` = newest mtime among the parent's direct children (project activity), detail line = project dir relative to home. Key = artifact path relative to home.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn finds_rust_target_with_marker() { /* source/repos/demo/{Cargo.toml,target/x} → 1 finding "...:source/repos/demo/target" */ }
#[test] fn ignores_dir_without_marker() { /* source/x/target without Cargo.toml → none */ }
#[test] fn glob_marker_csproj() { /* source/app/{App.csproj,bin/,obj/} with ArtifactSpec{dir:"bin",markers:["*.csproj"]} and obj → 2 findings */ }
#[test] fn no_nested_node_modules() { /* web/{package.json,node_modules/dep/{package.json,node_modules/x}} → exactly 1 finding */ }
#[test] fn finds_inside_hidden_claude_worktrees() { /* demo/.claude/worktrees/lexer/{Cargo.toml,target} → found */ }
#[test] fn artifacts_in_path_with_spaces() { /* "source/repos/Finch machine/{Cargo.toml,target}" → found, key contains "Finch machine" */ }
```

- [ ] **Step 2–4:** `cargo test -p tidyroot-core --test strategy_artifacts` FAIL → implement → PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): project artifacts strategy"`

---

### Task 8: Versioned strategy

**Files:**
- Create: `crates/tidyroot-core/src/strategies/versioned.rs`
- Test: `crates/tidyroot-core/tests/strategy_versioned.rs`

**Interfaces:**
- Consumes: Task 6 types, `Env::processes`
- Produces: `versioned::scan` — each `parents` glob match is a dir whose children are versions. Children grouped by `group_by` regex named group `name` (no regex = one group); version = regex group `version` or the whole child name. Kept per group:
  - `Keep::CurrentSymlink`: the child that `<parent>/../current` points to (canonicalized); if no `current` link exists → keep the newest (fail safe).
  - `Keep::Newest`: highest version by numeric-segment comparison (`2.1.353 > 2.1.352`, `2026.3 > 2026.2`, `0.178.0-aarch64… > 0.177.4-aarch64…`), tie → newest mtime.
  - Also kept: any child under which a running process's `exe` lives.
  - Each non-kept child → Finding (key = child relative to home), Trash action. Single-version groups yield nothing.
  - Add dependency `regex`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn keeps_current_symlink_target() { /* releases/{0.171.0-aarch64-apple-darwin,0.174.0-aarch64-apple-darwin}, current -> releases/0.174.0… → 1 finding for 0.171.0 */ }
#[test] fn current_may_point_to_older() { /* current -> 0.171.0 → finding is 0.174.0 */ }
#[test] fn no_current_link_keeps_newest() { /* → finding for older only */ }
#[test] fn newest_numeric_not_lexical() { /* claude-code/{2.1.9,2.1.353} Keep::Newest → finding 2.1.9 */ }
#[test] fn groups_jetbrains_by_ide() { /* JetBrains/{RustRover2026.2,RustRover2026.3,PyCharm2026.3,Daemon} group_by "^(?P<name>[A-Za-z]+)(?P<version>\\d{4}\\.\\d+)$" → only RustRover2026.2; Daemon (no match) never a finding */ }
#[test] fn running_process_keeps_version() { /* FakeEnv process exe under 0.171.0/bin/codex → no finding for it */ }
```

- [ ] **Step 2–4:** `cargo test -p tidyroot-core --test strategy_versioned` FAIL → implement → PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): versioned strategy"`

---

### Task 9: Git worktrees strategy

**Files:**
- Create: `crates/tidyroot-core/src/strategies/worktrees.rs`
- Test: `crates/tidyroot-core/tests/strategy_worktrees.rs` (real git in temp dirs: bare repo as `origin`)

**Interfaces:**
- Consumes: Task 6 types, `Env::run`
- Produces:
  - `fn find_repos(roots: &[PathBuf]) -> Vec<PathBuf>` — dirs containing a `.git` **directory**, depth ≤ 4, not descending into found repos' `node_modules`/`target`.
  - `struct WorktreeStatus { branch: Option<String>, uncommitted: usize, unpushed: usize, merged_into_base: Option<bool>, last_fetch: Option<SystemTime>, ignored_non_artifacts: Vec<String> }`
  - `fn worktree_status(env: &dyn Env, wt: &Path, repo: &Path) -> io::Result<WorktreeStatus>`:
    - uncommitted = lines of `git -C wt status --porcelain` (includes untracked)
    - unpushed = `git -C wt rev-list --count HEAD --not --remotes`
    - merged = `git -C wt merge-base --is-ancestor HEAD <base>`; base = `git -C repo symbolic-ref --short refs/remotes/origin/HEAD`, else `origin/main`, `origin/master`, `main`, `master` (first that `rev-parse --verify` accepts); none → `None`
    - last_fetch = mtime of `<git-common-dir>/FETCH_HEAD`
    - ignored = `git -C wt status --porcelain --ignored=matching` lines `!! path`, excluding paths whose first component is one of `target`, `node_modules`, `build`, `.dart_tool`, `.venv`, `.gradle`, `bin`, `obj`, `dist`, `.next`
  - `fn block_for(status: &WorktreeStatus) -> Option<BlockReason>` — `Uncommitted` if >0, else `Unpushed` if >0, else None
  - `worktrees::scan` — for each repo: `git -C repo worktree list --porcelain`, skip first entry (main) and entries marked `prunable`; one Finding per worktree: risk always `Red`, `blocked = block_for`, `detail` lines: branch, merged yes/no/unknown, last fetch date, then `"ignored: <path>"` for each ignored non-artifact file; `action = Worktree { repo, path }`; key = worktree path relative to home.

- [ ] **Step 1: Write failing tests** (helper `setup()` → bare origin, clone `repo`, one pushed commit on `main`, `origin/HEAD` set)

```rust
#[test] fn clean_pushed_worktree_is_selectable_red() { /* git worktree add ../wt -b feat; commit; push -u → finding risk Red, blocked None, not default_selected */ }
#[test] fn dirty_worktree_blocked() { /* untracked file → Uncommitted{files:1} */ }
#[test] fn unpushed_commit_blocked() { /* commit not pushed → Unpushed{commits:1} */ }
#[test] fn squash_merged_but_pushed_is_selectable() { /* branch pushed, merged_into_base == Some(false), blocked None */ }
#[test] fn ignored_env_file_listed() { /* .gitignore ".env\ntarget", create .env and target/x → detail contains "ignored: .env", not "target" */ }
#[test] fn prunable_worktree_skipped() { /* rm -rf the worktree dir → no finding */ }
#[test] fn worktree_path_with_spaces() { /* worktree at "my wt" → finding found, status ok */ }
```

- [ ] **Step 2–4:** `cargo test -p tidyroot-core --test strategy_worktrees` FAIL → implement → PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): git worktrees strategy"`

---

### Task 10: Docker, Brew, Ollama strategies

**Files:**
- Create: `crates/tidyroot-core/src/strategies/docker.rs`, `brew.rs`, `ollama.rs`
- Test: `crates/tidyroot-core/tests/strategy_commands.rs` (FakeEnv canned outputs)

**Interfaces:**
- Consumes: Task 6 types, `Env::run`, `Env::which`, `allocated_size`
- Produces:
  - `fn parse_docker_size(s: &str) -> Option<u64>` — decimal units `B, kB, KB, MB, GB, TB` (`"1.098GB"` → 1_098_000_000; `"0B"` → 0)
  - `docker::scan`: `docker info` fails → `ScanEvent::Notice` ("Docker не запущен" / "Docker is not running" / "Docker ei tööta"), return. Else `docker system df --format '{{json .}}'` (one JSON object per line, fields `Type`, `Reclaimable` like `"1.2GB (50%)"`). Findings with reclaimable > 0 (key = group name):
    - `Build Cache` → `docker-build-cache`, Green, `docker builder prune -a -f`
    - `Images` → `docker-images`, Yellow, `docker image prune -a -f`
    - `Containers` → `docker-containers`, Red, `docker container prune -f`
    - `Local Volumes` → `docker-volumes`, Red, `docker volume prune -a -f`; detail = names from `docker volume ls -q -f dangling=true`
    - Finding id is `"{rule_id}:{group key}"`; titles/descriptions per group are fixed localized strings in `docker.rs` (all three languages).
    - Notice if `allocated_size(~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw)` exceeds the sum of all `Size` values by > 5 GB: "restart Docker Desktop to return space".
  - `brew::scan`: `brew --cache` → path; bytes = `allocated_size`; one Green finding, `Command { "brew", ["cleanup", "--prune=all", "-s"] }`.
  - `ollama::scan`: `ollama list` fails → Notice ("Ollama не запущен — запустите, чтобы увидеть модели"); else parse table rows `NAME ID SIZE MODIFIED` (size like `4.7 GB`, decimal) → one Yellow finding per model, key = model name, `Command { "ollama", ["rm", name] }`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn parses_docker_sizes() { assert_eq!(parse_docker_size("1.098GB"), Some(1_098_000_000)); assert_eq!(parse_docker_size("32.77kB"), Some(32_770)); assert_eq!(parse_docker_size("0B"), Some(0)); }
#[test] fn docker_not_running_gives_notice() { /* which docker, `docker info` → success:false → only a Notice */ }
#[test] fn docker_groups_with_risks() { /* df lines: Images reclaimable "1GB (90%)", Build Cache "2GB", Containers "0B", Local Volumes "500MB" → findings docker-images Yellow, docker-build-cache Green, docker-volumes Red; no containers finding; actions match spec commands */ }
#[test] fn brew_cache_finding() { /* brew --cache → temp dir with 1 MiB → Green, Command brew cleanup --prune=all -s */ }
#[test] fn ollama_models() { /* "NAME ID SIZE MODIFIED\nqwen2.5-coder:7b abc 4.7 GB 2 months ago\n" → 1 finding key "qwen2.5-coder:7b", bytes 4_700_000_000, Command ollama rm qwen2.5-coder:7b */ }
#[test] fn ollama_not_running_notice() {}
```

- [ ] **Step 2–4:** `cargo test -p tidyroot-core --test strategy_commands` FAIL → implement → PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): docker, brew, ollama strategies"`

---

### Task 11: VS Code obsolete extensions + unused apps

**Files:**
- Create: `crates/tidyroot-core/src/strategies/vscode.rs`, `crates/tidyroot-core/src/strategies/unused_apps.rs`
- Test: `crates/tidyroot-core/tests/strategy_apps.rs`

**Interfaces:**
- Consumes: Task 6 types, `Env::app_last_used`, `Env::now`, `Env::applications_dirs`
- Produces:
  - `vscode::scan` — `extensions_dir` expanded; stale = (keys of `.obsolete` JSON object) ∪ (subdirs not referenced by any `relativeLocation` in `extensions.json`); only existing dirs; never a dir referenced in `extensions.json`. One aggregated Green finding (key = `extensions_dir` relative to home), `Trash { paths: stale }`, detail = dir names. Missing/invalid `extensions.json` → no finding (fail safe).
  - `unused_apps::scan` — per `AppSpec`: find `<dir>/<bundle>` in `applications_dirs()`; `last_used = env.app_last_used(app)`; unused if `None` or older than `config.unused_app_days`; finding Yellow, key = bundle, `Trash { paths: [app] + expand(leftovers) }`, `last_modified = last_used`, detail = last-used date or "never"; app bundle's parent dir not writable by user → `blocked: NotWritable`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn vscode_stale_versions() { /* dirs a-1.0, a-2.0, b-1.0; extensions.json refs a-2.0,b-1.0; .obsolete {"a-1.0":true} → finding paths [a-1.0] */ }
#[test] fn vscode_never_trashes_referenced() { /* .obsolete lists b-1.0 which is referenced → not included */ }
#[test] fn vscode_missing_manifest_no_finding() {}
#[test] fn unused_app_older_than_threshold() { /* apps dir with GoLand.app, last_used now-90d, leftovers glob ~/Library/Logs/JetBrains/GoLand* exists → finding Yellow paths [app, log dir] */ }
#[test] fn recently_used_app_skipped() { /* now-10d → none */ }
#[test] fn never_used_app_is_unused() { /* last_used None → finding, detail mentions never */ }
```

- [ ] **Step 2–4:** `cargo test -p tidyroot-core --test strategy_apps` FAIL → implement → PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): vscode and unused apps strategies"`

---

### Task 12: Scan orchestration + selection helpers

**Files:**
- Create: `crates/tidyroot-core/src/scan.rs`, `crates/tidyroot-core/src/safety.rs`
- Modify: `crates/tidyroot-core/src/finding.rs`, `crates/tidyroot-core/src/strategies/mod.rs`
- Test: `crates/tidyroot-core/tests/scan.rs`

**Interfaces:**
- Consumes: all strategies (Tasks 6–11), `Catalog`
- Produces:
  - `strategies::run(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent))` — dispatch by `Kind`
  - `fn scan(catalog: &Catalog, ctx: &ScanCtx, out: impl FnMut(ScanEvent) + Send)` — for each detected rule (in parallel per rule, `rayon` or `std::thread::scope`), forward events; before forwarding a Finding, if it has no block and any `rule.running_apps` is running (`is_app_running`) → `blocked = AppRunning { app }`; a Trash finding with any path under a running process `exe` → `InUse { pid }`. Events delivered through a single `Mutex`-guarded callback. `env.processes()` is read once per scan; if it returns `Err`, every Finding is blocked with `ProcessCheckUnavailable` (fail closed) and one Notice is emitted.
  - `fn scan_collect(catalog: &Catalog, ctx: &ScanCtx) -> (Vec<Finding>, Vec<ScanEvent>)` — convenience (findings sorted by category, then bytes desc; notices separately)
  - `fn selected_total(findings: &[Finding], selected: &HashSet<String>) -> u64` — sums `bytes` of selected, excluding any selected finding whose every Trash path lies inside another selected finding's Trash path or Worktree path.
  - `fn running_app_block(rule: &Rule, procs: &[ProcessInfo], home: &Path) -> Option<BlockReason>` (covers `running_apps` → `AppRunning` and `running_paths` → `InUse`) and `fn in_use_block(paths: &[PathBuf], procs: &[ProcessInfo]) -> Option<BlockReason>` in `safety.rs` (reused by Task 14)

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn running_app_blocks_rule_findings() { /* paths rule running_apps ["Visual Studio Code"], FakeEnv process "/Applications/Visual Studio Code.app/Contents/MacOS/Electron" → finding.blocked == AppRunning */ }
#[test] fn undetected_rule_not_run() {}
#[test] fn process_list_failure_blocks_everything() { /* FakeEnv .with_process_error() → every finding blocked ProcessCheckUnavailable */ }
#[test] fn running_paths_block() { /* rule running_paths ["~/sdk/emulator"], process exe home/sdk/emulator/qemu/qemu-system-aarch64 → InUse */ }
#[test] fn selected_total_dedupes_nested() { /* worktree finding path W (10 MB) + artifact finding W/target (4 MB), both selected → 10 MB; only artifact selected → 4 MB */ }
#[test] fn findings_sorted_by_category_then_size() {}
```

- [ ] **Step 2–4:** `cargo test -p tidyroot-core --test scan` FAIL → implement → PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): scan orchestration"`

---

### Task 13: Trash + journal

**Files:**
- Create: `crates/tidyroot-core/src/trash.rs`, `crates/tidyroot-core/src/journal.rs`
- Modify: `crates/tidyroot-core/Cargo.toml` (`objc2`, `objc2-foundation` with `NSFileManager`, `NSURL`, `NSError`; `serde_json`; `time` or `chrono` for timestamps)
- Test: `crates/tidyroot-core/tests/trash_journal.rs`

**Interfaces:**
- Produces:
  - `fn trash_dir() -> io::Result<PathBuf>` — the user's real Trash via `NSFileManager URLForDirectory:NSTrashDirectory inDomain:NSUserDomainMask` (independent of `$HOME`)
  - `fn move_to_trash(path: &Path) -> io::Result<PathBuf>` — `NSFileManager::defaultManager().trashItemAtURL_resultingItemURL_error`, returns resulting path in Trash. Symlink is trashed as a link.
  - `struct TrashedItem { finding_id: String, original: PathBuf, in_trash: PathBuf, bytes: u64 }` (serde)
  - `enum JournalEvent { Trashed(TrashedItem), Deleted { finding_id: String, path: PathBuf, bytes: u64 }, CommandRun { finding_id: String, program: String, args: Vec<String>, success: bool, stderr: String }, Skipped { finding_id: String, reason: String }, Purged { path: PathBuf } }` (serde, `tag = "event"`)
  - `struct Journal` — `Journal::create(log_dir: &Path) -> io::Result<Journal>` creates `log_dir/session-<YYYYMMDD-HHMMSS>.jsonl`; `record(&mut self, &JournalEvent) -> io::Result<()>` (append + flush, one JSON per line); `path(&self) -> &Path`
  - `fn trashed_in_session(session_file: &Path) -> io::Result<Vec<TrashedItem>>`; `fn latest_session(log_dir: &Path) -> Option<PathBuf>`

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn trash_returns_path_in_trash() { /* temp file → move_to_trash → returned path exists, starts with trash_dir(), original gone; remove returned path at end */ }
#[test] fn trash_symlink_moves_link_only() { /* link -> target file; trash link → target still exists */ }
#[test] fn journal_roundtrip() { /* record Trashed + Skipped → trashed_in_session returns the one TrashedItem */ }
#[test] fn latest_session_picks_newest() {}
```

- [ ] **Step 2–4:** `cargo test -p tidyroot-core --test trash_journal` FAIL → implement → PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): trash and journal"`

---

### Task 14: Cleaner (revalidate, execute, purge)

**Files:**
- Create: `crates/tidyroot-core/src/clean.rs`
- Modify: `crates/tidyroot-core/src/safety.rs` (add `revalidate`)
- Test: `crates/tidyroot-core/tests/clean.rs`

**Interfaces:**
- Consumes: `Finding`, `Action`, `Catalog`, `ScanCtx`, `move_to_trash`, `Journal`, `worktree_status`, `block_for`, `running_app_block`, `in_use_block`, `is_protected`
- Produces:
  - `fn open_files(env: &dyn Env) -> io::Result<Vec<(u32, PathBuf)>>` in `safety.rs` — one `env.run("lsof", &["-n", "-P", "-F", "pn"], None)` call; parse `p<pid>` / `n<path>` lines (absolute paths only); non-zero exit **with non-empty stdout** is normal for lsof (permission noise) and is accepted; spawn failure or empty stdout → `Err`. Spec: "то, что используется запущенным процессом (открытые файлы под путём)".
  - `enum SkipReason { Gone, Blocked(BlockReason) }` with `message(&self, Lang) -> String`
  - `fn revalidate(f: &Finding, rule: &Rule, ctx: &ScanCtx) -> Result<(), SkipReason>` — `env.processes()` `Err` → `Blocked(ProcessCheckUnavailable)` for every action; for Trash and Worktree actions, any open file (from `open_files`, read once per `clean` call and passed in via a private context) lying under an action path → `Blocked(InUse { pid })`, and `open_files` `Err` → `Blocked(ProcessCheckUnavailable)`; Trash: every path still exists (none → `Gone`; some → proceed with the existing ones), not protected (a path passes if `!is_protected(p, home) || is_deletable_app_bundle(p, &env.applications_dirs())`), `running_app_block`, `in_use_block`; Worktree: dir exists else `Gone`, `block_for(worktree_status)`, running apps; Command: `which(program)` else `Gone`, running apps.
  - `struct CleanOptions { permanent: bool }`
  - `struct CleanReport { freed_bytes: u64, trashed: Vec<TrashedItem>, skipped: Vec<(String, SkipReason)>, failed: Vec<(String, String)> }`
  - `fn clean(selected: &[Finding], catalog: &Catalog, ctx: &ScanCtx, opts: &CleanOptions, journal: &mut Journal, progress: &mut dyn FnMut(&Finding)) -> CleanReport` — order: Command actions first, then Worktree, then Trash, each largest first; `revalidate` immediately before each; Trash → `move_to_trash` (or `remove_dir_all`/`remove_file` if `permanent`); Worktree → trash the dir, then `git -C repo worktree prune`; Command → `env.run`, success → `freed_bytes += f.bytes`, else `failed`. Every outcome journaled. A finding blocked at scan time is never executed (skipped with its reason).
  - `fn purge_trashed(items: &[TrashedItem], trash_root: &Path, journal: &mut Journal) -> u64` — permanently removes each `in_trash` that still exists **and** lies under `trash_root` (callers pass `trash_dir()`); returns bytes removed; others ignored.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn trashes_and_reports() { /* paths finding → trashed.len()==1, original gone, journal has Trashed */ }
#[test] fn gone_between_scan_and_clean_is_skipped() { /* scan, then rm -rf path, then clean → skipped Gone, failed empty */ }
#[test] fn worktree_dirtied_after_scan_is_skipped() { /* real repo; scan clean worktree; then create untracked file; clean → skipped Blocked(Uncommitted) and dir still exists */ }
#[test] fn worktree_removed_via_trash_and_pruned() { /* clean pushed worktree → dir gone from original place, `git worktree list` no longer lists it, branch still exists */ }
#[test] fn open_file_under_path_blocks() { /* FakeEnv lsof output "p42\nn<path>/lib/x.dylib\n" → skipped Blocked(InUse{pid:42}), path still exists */ }
#[test] fn lsof_failure_blocks_trash() { /* lsof not registered → skipped Blocked(ProcessCheckUnavailable) */ }
#[test] fn app_started_after_scan_blocks() { /* FakeEnv: after scan add process → skipped Blocked(AppRunning) */ }
#[test] fn blocked_at_scan_never_executed() {}
#[test] fn command_failure_reported() { /* FakeEnv docker builder prune → success false → failed has it, freed 0 */ }
#[test] fn nested_item_gone_after_parent() { /* worktree W + W/target selected → worktree cleaned, target skipped Gone, failed empty */ }
#[test] fn permanent_option_deletes() { /* permanent: true → path gone, trashed empty */ }
#[test] fn purge_only_touches_own_trash_items() { /* trash_root = temp dir: TrashedItem in_trash outside it → untouched; inside → removed */ }
```

Tests that trash real temp files (any test here using `move_to_trash`) must purge what they trashed with `purge_trashed(.., &trash_dir()?, ..)` or remove it directly.

```rust
```

- [ ] **Step 2–4:** `cargo test -p tidyroot-core --test clean` FAIL → implement → PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): cleaner with revalidation"`

---

### Task 15: Built-in rule catalog (v1 coverage, 3 languages)

**Files:**
- Create: `crates/tidyroot-core/rules/projects.toml`, `tool_caches.toml`, `ide_editors.toml`, `ai_tools.toml`, `docker_vm.toml`, `mobile.toml`
- Delete: `crates/tidyroot-core/rules/example.toml`
- Modify: `crates/tidyroot-core/src/catalog.rs` (BUILTIN list)
- Test: `crates/tidyroot-core/tests/builtin_rules.rs`

**Interfaces:**
- Consumes: rule schema (Task 2). Produces the rule ids below (GUI/CLI refer to them only through `Catalog`).

Rules (id → kind, risk, running_apps; paths exactly as listed):

| id | kind | risk | running_apps |
|---|---|---|---|
| `build-artifacts` | ProjectArtifacts: `target`+`Cargo.toml`; `node_modules`+`package.json`; `.dart_tool`+`pubspec.yaml`; `build`+`pubspec.yaml`; `build`+`build.gradle`/`build.gradle.kts`; `.gradle`+`settings.gradle`/`settings.gradle.kts`; `bin`+`*.csproj`; `obj`+`*.csproj`; `.venv`+`pyproject.toml` | yellow | — |
| `git-worktrees` | GitWorktrees | red | — |
| `gradle-caches` | Paths `~/.gradle/caches` | green | — |
| `konan-deps` | Paths `~/.konan/dependencies` | green | — |
| `nuget-packages` | Paths `~/.nuget/packages` | green | — |
| `uv-cache` | Paths `~/.cache/uv` | green | — |
| `npm-cache` | Paths `~/.npm/_cacache` | green | — |
| `pub-cache` | Paths `~/.pub-cache/hosted` | green | — |
| `homebrew` | Brew (detect commands `brew`) | green | — |
| `jetbrains-old-versions` | Versioned parents `~/Library/Application Support/JetBrains`, `~/Library/Caches/JetBrains`, `~/Library/Logs/JetBrains`; Keep Newest; group_by `^(?P<name>[A-Za-z]+)(?P<version>\d{4}\.\d+)$` | green | — |
| `unused-ides` | UnusedApps: IntelliJ IDEA, PyCharm, RustRover, CLion, GoLand, Rider, WebStorm, DataGrip, PhpStorm, RubyMine, Android Studio — leftovers `~/Library/Application Support/JetBrains/<Prefix>*`, `~/Library/Caches/JetBrains/<Prefix>*`, `~/Library/Logs/JetBrains/<Prefix>*`, `~/Library/Preferences/com.jetbrains.<lower>*.plist` (Android Studio: `~/Library/Application Support/Google/AndroidStudio*`, `~/Library/Caches/Google/AndroidStudio*`) | yellow | — |
| `vscode-old-extensions` | VscodeObsolete `~/.vscode/extensions` | green | Visual Studio Code |
| `vscode-caches` | Paths under `~/Library/Application Support/Code/`: `CachedExtensionVSIXs`, `CachedData`, `Cache`, `GPUCache`, `DawnWebGPUCache`, `DawnGraphiteCache`, `logs`, `CachedProfilesData` | green | Visual Studio Code |
| `claude-desktop-cache` | Paths `~/Library/Application Support/Claude/{Cache.noindex,GraphiteDawnCache,Shared Dictionary}` | green | Claude |
| `claude-code-old-versions` | Versioned `~/Library/Application Support/Claude/claude-code`, Keep Newest | green | — |
| `claude-vm-bundle` | Paths `~/Library/Application Support/Claude/vm_bundles` (after_delete: re-downloaded, ~7 GB, on next local agent run) | yellow | Claude |
| `codex-updates` | Paths `~/Library/Caches/com.openai.codex/org.sparkle-project.Sparkle` | green | — |
| `codex-old-versions` | Versioned `~/.codex/packages/*/releases`, Keep CurrentSymlink | green | — |
| `codex-caches` | Paths `~/.codex/cache`, `~/Library/Application Support/Codex/{CertificateRevocation,component_crx_cache,GraphiteDawnCache}` | green | ChatGPT, Codex |
| `ollama-models` | Ollama (detect commands `ollama`) | yellow | — |
| `docker` | Docker (detect commands `docker`) | (per group, see Task 10; rule risk field = red) | — |
| `android-sdk` | Paths `~/Library/Android/sdk` | yellow | Android Studio |
| `android-emulators` | Paths `~/.android/avd`, `~/.android/cache`; `running_paths = ["~/Library/Android/sdk/emulator"]` | yellow | Android Studio |

Every rule has `title`, `description`, `after_delete` in en, ru, et, written for a non-expert colleague (spec: «Gradle скачает заново при следующей сборке»).

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn all_builtin_rules_have_three_languages() { for r in Catalog::builtin().rules { for l in [&r.title,&r.description,&r.after_delete] { assert!(l.ru.is_some() && l.et.is_some(), "{}", r.id); } } }
#[test] fn builtin_ids_unique() {}
#[test] fn expected_rule_ids_present() { for id in ["build-artifacts","git-worktrees","gradle-caches","konan-deps","nuget-packages","uv-cache","npm-cache","pub-cache","homebrew","jetbrains-old-versions","unused-ides","vscode-old-extensions","vscode-caches","claude-desktop-cache","claude-code-old-versions","claude-vm-bundle","codex-updates","codex-old-versions","codex-caches","ollama-models","docker","android-sdk","android-emulators"] { assert!(Catalog::builtin().get(id).is_some(), "{id}"); } }
#[test] fn no_builtin_path_is_protected() { /* every Paths entry expanded against a fake home string is !is_protected */ }
#[test] fn group_by_regexes_compile() {}
```

- [ ] **Step 2–4:** `cargo test -p tidyroot-core --test builtin_rules` FAIL → write rules → PASS; then `cargo test -p tidyroot-core` (all) PASS
- [ ] **Step 5: Commit** `git commit -m "feat(core): built-in rule catalog"`

---

### Task 16: CLI

**Files:**
- Create: `crates/tidyroot-cli/Cargo.toml` (bin name `tidyroot`; deps `tidyroot-core`, `clap` derive, `anyhow`, `serde_json`), `crates/tidyroot-cli/src/main.rs`
- Test: `crates/tidyroot-cli/tests/cli.rs` (uses `assert_cmd` + a temp `HOME`)

**Interfaces:**
- Consumes: `Catalog::load`, `Config::load`, `SystemEnv`, `scan_collect`, `clean`, `purge_trashed`, `trash_dir`, `Journal`, `latest_session`, `trashed_in_session`, `selected_total`, `lang_from_apple_languages`
- Produces commands:
  - `tidyroot scan [--json] [--lang en|ru|et]` — human output grouped by category: header with category total, rows `<risk-mark> <size> <title> — <id>` plus indented detail and `⛔ <reason>` for blocked; notices at the end; footer "default selection: X". Sizes human-readable binary (`6.1 GB`). `--json` prints `{ "findings": [...], "notices": [...] }` (serde of `Finding`).
  - `tidyroot clean [<id>...] [--defaults] [--yes] [--permanent] [--lang]` — rescans; selection = ids given (+ default-selected if `--defaults`); unknown id → error exit 2 listing it; blocked ids → printed and excluded; prints confirmation list (yellow/red/commands called out separately) and total from `selected_total`; asks `Delete? [y/N]` unless `--yes`; runs `clean`; prints report (freed / in Trash / skipped with reasons / failed); "Tidyroot moved X to Trash — run `tidyroot purge-trash --last` to delete permanently". Exit 1 if any failed.
  - `tidyroot purge-trash --last [--yes]` — items from latest session; confirm; `purge_trashed`.
  - Paths: config `~/.config/tidyroot/config.toml`, rules `~/.config/tidyroot/rules.d`, journal `~/Library/Logs/Tidyroot` (all relative to `$HOME` so tests can redirect).
  - Lang: `--lang` > `config.language` > `defaults read -g AppleLanguages` > `en`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn scan_json_lists_gradle() { /* HOME=tmp with .gradle/caches 1 MiB → stdout JSON findings contains id "gradle-caches:.gradle/caches" */ }
#[test] fn clean_without_yes_and_no_answer_deletes_nothing() { /* stdin "n\n" → path still exists, exit 0 */ }
#[test] fn clean_yes_moves_to_trash() { /* --yes --lang en, id → path gone, stdout mentions "purge-trash" ; cleanup: purge-trash --last --yes */ }
#[test] fn unknown_id_errors() { /* exit code 2 */ }
#[test] fn russian_output() { /* scan --lang ru → stdout contains a Russian title of gradle-caches */ }
```

Note: tests that trash use the real user Trash; each test purges what it trashed.

- [ ] **Step 2–4:** `cargo test -p tidyroot-cli` FAIL → implement → PASS
- [ ] **Step 5: Commit** `git commit -m "feat(cli): scan, clean, purge-trash"`

---

### Task 17: Read-only smoke run on a real Mac

**Files:** none (records findings in the task report only)

- [ ] **Step 1:** `cargo build --release -p tidyroot-cli`
- [ ] **Step 2:** `./target/release/tidyroot scan --lang ru` — Expected: completes without panic; categories populated for tools installed on this Mac (Projects, Tool caches, IDE, AI, Docker or a "Docker not running" notice); no finding for any protected path; total scan time noted.
- [ ] **Step 3:** `./target/release/tidyroot scan --json | python3 -m json.tool > /dev/null` — Expected: valid JSON.
- [ ] **Step 4:** Compare sizes of 3 findings with `du -sh` of the same paths — Expected: within 5%.
- [ ] **Step 5:** Do **not** run `clean` here. Report anomalies; fix in the owning task with a regression test, then commit `fix(core): …`.
