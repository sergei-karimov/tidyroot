mod common;

use common::{HARDENED, assert_all_git_hardened};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tidyroot_core::finding::{Action, BlockReason};
use tidyroot_core::i18n::{Lang, Localized};
use tidyroot_core::rules::{Risk, Rule, parse_rules};
use tidyroot_core::strategies::worktrees::{self, block_for, find_repos, worktree_status};
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{CmdOutput, Config, Env, Finding, ScanCtx, ScanEvent};

fn git(home: &Path, dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", home.join(".gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct Fx {
    home: tempfile::TempDir,
    src: PathBuf,
    repo: PathBuf,
}

/// Bare `origin`, clone `repo`, one pushed commit on `main`, `origin/HEAD` set.
fn setup() -> Fx {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    fs::write(
        h.join(".gitconfig"),
        "[user]\n\tname = t\n\temail = t@t\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n",
    )
    .unwrap();
    let src = h.join("src");
    fs::create_dir_all(&src).unwrap();
    let origin = src.join("origin.git");
    git(h, &src, &["init", "--bare", "origin.git"]);
    git(h, &src, &["clone", origin.to_str().unwrap(), "repo"]);
    let repo = src.join("repo");
    fs::write(repo.join("README"), "hi").unwrap();
    git(h, &repo, &["add", "."]);
    git(h, &repo, &["commit", "-m", "init"]);
    git(h, &repo, &["push", "-u", "origin", "main"]);
    git(h, &repo, &["remote", "set-head", "origin", "main"]);
    Fx { home, src, repo }
}

impl Fx {
    fn h(&self) -> &Path {
        self.home.path()
    }
    /// Adds a worktree `name` (sibling of `repo`) on new branch `feat`, pushed.
    fn pushed_worktree(&self, name: &str) -> PathBuf {
        let wt = self.src.join(name);
        git(
            self.h(),
            &self.repo,
            &["worktree", "add", wt.to_str().unwrap(), "-b", "feat"],
        );
        git(self.h(), &wt, &["push", "-u", "origin", "feat"]);
        wt
    }
}

fn rule() -> Rule {
    parse_rules(
        r#"[[rule]]
id = "wt"
category = "projects"
risk = "red"
title = { en = "t" }
description = { en = "d" }
after_delete = { en = "a" }
kind = { type = "git_worktrees" }
"#,
    )
    .unwrap()
    .remove(0)
}

fn config(fx: &Fx) -> Config {
    Config {
        project_roots: vec![fx.src.clone()],
        unused_app_days: 60,
        permanent_delete: false,
        language: None,
    }
}

fn run_scan(fx: &Fx, env: &dyn Env) -> (Vec<Finding>, Vec<String>) {
    let (f, n) = run_scan_localized(fx, env);
    (f, n.into_iter().map(|m| m.en).collect())
}

fn run_scan_localized(fx: &Fx, env: &dyn Env) -> (Vec<Finding>, Vec<Localized>) {
    let cfg = config(fx);
    let ctx = ScanCtx { env, config: &cfg };
    let (mut f, mut n) = (Vec::new(), Vec::new());
    worktrees::scan(&rule(), &ctx, &mut |e| match e {
        ScanEvent::Finding(x) => f.push(x),
        ScanEvent::Notice { message, .. } => n.push(message),
    });
    (f, n)
}

/// True iff `f` has the detail line `line` in `lang`.
fn has(f: &Finding, lang: Lang, line: &str) -> bool {
    f.detail.iter().any(|d| d.get(lang) == line)
}

fn scan(fx: &Fx) -> Vec<Finding> {
    let env = FakeEnv::new(fx.h());
    let (f, n) = run_scan(fx, &env);
    assert!(n.is_empty(), "unexpected notices: {n:?}");
    f
}

#[test]
fn clean_pushed_worktree_is_selectable_red() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    let f = scan(&fx);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].risk, Risk::Red);
    assert_eq!(f[0].blocked, None);
    assert!(!f[0].default_selected());
    assert!(has(&f[0], Lang::En, "Branch: feat"), "{:?}", f[0].detail);
    assert!(has(&f[0], Lang::Ru, "Ветка: feat"), "{:?}", f[0].detail);
    assert!(has(&f[0], Lang::Et, "Haru: feat"), "{:?}", f[0].detail);
    assert!(has(&f[0], Lang::En, "Merged into base: yes"));
    assert!(has(&f[0], Lang::Ru, "Влита в основную ветку: да"));
    assert!(has(&f[0], Lang::Et, "Ühendatud põhiharuga: jah"));
    match &f[0].action {
        Action::Worktree { repo, path } => {
            assert_eq!(path.canonicalize().unwrap(), wt.canonicalize().unwrap());
            assert_eq!(
                repo.canonicalize().unwrap(),
                fx.repo.canonicalize().unwrap()
            );
        }
        a => panic!("unexpected action {a:?}"),
    }
    assert!(f[0].id.ends_with("src/wt"), "{}", f[0].id);
}

#[test]
fn dirty_worktree_blocked() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join("new.txt"), "x").unwrap();
    let f = scan(&fx);
    assert_eq!(f[0].blocked, Some(BlockReason::Uncommitted { files: 1 }));
}

#[test]
fn unpushed_commit_blocked() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join("a.txt"), "x").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "local"]);
    let f = scan(&fx);
    assert_eq!(f[0].blocked, Some(BlockReason::Unpushed { commits: 1 }));
}

#[test]
fn worktree_without_any_remote_is_blocked() {
    let fx = setup();
    git(fx.h(), &fx.repo, &["remote", "remove", "origin"]);
    let wt = fx.src.join("wt");
    git(
        fx.h(),
        &fx.repo,
        &["worktree", "add", wt.to_str().unwrap(), "-b", "feat"],
    );
    let f = scan(&fx);
    assert_eq!(f.len(), 1);
    assert!(matches!(f[0].blocked, Some(BlockReason::Unpushed { .. })));
}

#[test]
fn squash_merged_but_pushed_is_selectable() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join("a.txt"), "x").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "work"]);
    git(fx.h(), &wt, &["push"]);
    let env = FakeEnv::new(fx.h());
    let st = worktree_status(&env, &wt, &fx.repo).unwrap();
    assert_eq!(st.merged_into_base, Some(false));
    assert_eq!(block_for(&st), None);
    let f = scan(&fx);
    assert_eq!(f[0].blocked, None);
    assert!(has(&f[0], Lang::En, "Merged into base: no"));
    assert!(has(&f[0], Lang::Ru, "Влита в основную ветку: нет"));
    assert!(has(&f[0], Lang::Et, "Ühendatud põhiharuga: ei"));
}

#[test]
fn ignored_env_file_listed() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join(".gitignore"), ".env\ntarget\n").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "ignore"]);
    git(fx.h(), &wt, &["push"]);
    fs::write(wt.join(".env"), "SECRET=1").unwrap();
    fs::create_dir_all(wt.join("target")).unwrap();
    fs::write(wt.join("target/x"), "x").unwrap();
    let f = scan(&fx);
    assert_eq!(f[0].blocked, None);
    assert!(has(&f[0], Lang::En, "Ignored by git: .env"));
    assert!(has(&f[0], Lang::Ru, "Игнорируется git: .env"));
    assert!(has(&f[0], Lang::Et, "Giti poolt ignoreeritud: .env"));
    assert!(!f[0].detail.iter().any(|d| d.en.contains("target")));
}

#[test]
fn nested_artifact_dirs_are_not_listed_as_ignored() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join(".gitignore"), "bin/\nobj/\n.env\n").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "ignore"]);
    git(fx.h(), &wt, &["push"]);
    for d in ["src/App/bin/Debug", "src/App/obj", "bin"] {
        fs::create_dir_all(wt.join(d)).unwrap();
        fs::write(wt.join(d).join("out.dll"), "x").unwrap();
    }
    fs::write(wt.join(".env"), "SECRET=1").unwrap();
    let f = scan(&fx);
    let ignored: Vec<&str> = f[0]
        .detail
        .iter()
        .filter_map(|d| d.en.strip_prefix("Ignored by git: "))
        .collect();
    assert_eq!(ignored, [".env"], "{:?}", f[0].detail);
}

#[test]
fn ignored_file_inside_tracked_bin_folder_is_listed() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::create_dir_all(wt.join("tools/bin")).unwrap();
    fs::write(wt.join("tools/bin/run.sh"), "echo").unwrap();
    fs::write(wt.join(".gitignore"), "/bin/\nsrc/App/bin/\n*.env\n").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "tools"]);
    git(fx.h(), &wt, &["push"]);
    fs::write(wt.join("tools/bin/secret.env"), "SECRET=1").unwrap();
    fs::create_dir_all(wt.join("src/App/bin/Debug")).unwrap();
    fs::write(wt.join("src/App/bin/Debug/out.dll"), "x").unwrap();
    let f = scan(&fx);
    let ignored: Vec<&str> = f[0]
        .detail
        .iter()
        .filter_map(|d| d.en.strip_prefix("Ignored by git: "))
        .collect();
    assert_eq!(ignored, ["tools/bin/secret.env"], "{:?}", f[0].detail);
}

#[test]
fn git_reads_take_no_optional_locks() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join("dirty.txt"), "x").unwrap();
    let env = FakeEnv::new(fx.h());
    let (f, _) = run_scan(&fx, &env);
    assert_eq!(f.len(), 1);
    let git_runs: Vec<_> = env
        .runs()
        .into_iter()
        .filter(|r| r.program == "git")
        .collect();
    assert!(
        git_runs
            .iter()
            .any(|r| r.args.iter().any(|a| a == "status"))
    );
    for r in &git_runs {
        assert_eq!(
            r.args.first().map(String::as_str),
            Some("--no-optional-locks"),
            "{r:?}"
        );
    }
}

#[test]
fn prunable_worktree_skipped() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::remove_dir_all(&wt).unwrap();
    assert!(scan(&fx).is_empty());
}

#[test]
fn locked_worktree_skipped() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    git(
        fx.h(),
        &fx.repo,
        &["worktree", "lock", wt.to_str().unwrap()],
    );
    assert!(scan(&fx).is_empty());
}

#[test]
fn main_worktree_is_never_reported() {
    let fx = setup();
    assert!(scan(&fx).is_empty());
}

#[test]
fn worktree_path_with_spaces() {
    let fx = setup();
    let wt = fx.pushed_worktree("my wt");
    let env = FakeEnv::new(fx.h());
    let st = worktree_status(&env, &wt, &fx.repo).unwrap();
    assert_eq!(st.branch.as_deref(), Some("feat"));
    assert_eq!(st.uncommitted, 0);
    let f = scan(&fx);
    assert_eq!(f.len(), 1);
    assert!(f[0].id.ends_with("src/my wt"), "{}", f[0].id);
}

#[test]
fn last_fetch_is_read_from_common_dir() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    git(fx.h(), &fx.repo, &["fetch"]);
    let env = FakeEnv::new(fx.h());
    let st = worktree_status(&env, &wt, &fx.repo).unwrap();
    assert!(st.last_fetch.is_some());
}

#[test]
fn failing_git_status_yields_notice_and_no_finding() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    let wt_s = wt.display().to_string();
    let env = FakeEnv::new(fx.h()).with_command(
        "git",
        &read(&wt_s, &["status", "--porcelain"]),
        CmdOutput {
            success: false,
            stdout: String::new(),
            stderr: "boom".into(),
        },
    );
    let (f, n) = run_scan(&fx, &env);
    assert!(f.is_empty());
    assert_eq!(n.len(), 1);
    assert!(n[0].contains("wt"), "{}", n[0]);
    assert!(worktree_status(&env, &wt, &fx.repo).is_err());
    let (_, n) = run_scan_localized(&fx, &env);
    let (ru, et) = (n[0].get(Lang::Ru), n[0].get(Lang::Et));
    assert!(
        ru.starts_with("Worktree ") && ru.contains("пропущен"),
        "{ru}"
    );
    assert!(et.starts_with("Worktree ") && et.contains("vahele"), "{et}");
}

#[test]
fn unlistable_repo_notice_is_localized() {
    let fx = setup();
    fx.pushed_worktree("wt");
    let repo = fx.repo.display().to_string();
    let env = FakeEnv::new(fx.h()).with_command(
        "git",
        &read(&repo, &["worktree", "list"]),
        CmdOutput {
            success: false,
            stdout: String::new(),
            stderr: "boom".into(),
        },
    );
    let (f, n) = run_scan_localized(&fx, &env);
    assert!(f.is_empty());
    assert_eq!(n.len(), 1);
    assert!(
        n[0].get(Lang::Ru).starts_with("Пропущены worktree"),
        "{n:?}"
    );
    assert!(n[0].get(Lang::Et).contains("jäeti vahele"), "{n:?}");
}

#[test]
fn find_repos_rules() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    for d in [
        "a/.git",
        "a/node_modules/x/.git",
        "a/nested/.git",
        "b/c/d/e/f/.git", // depth 5 from root: too deep
        "b/c/d/e/.git",   // depth 4: found
    ] {
        fs::create_dir_all(h.join(d)).unwrap();
    }
    // a `.git` file (linked worktree) is not a repo
    fs::create_dir_all(h.join("w")).unwrap();
    fs::write(h.join("w/.git"), "gitdir: x").unwrap();
    // symlinked dir is not followed
    fs::create_dir_all(h.join("real/.git")).unwrap();
    std::os::unix::fs::symlink(h.join("real"), h.join("link")).unwrap();
    let mut got = find_repos(&[h.to_path_buf(), h.to_path_buf()]);
    got.sort();
    let mut want = vec![
        h.join("a"),
        h.join("a/nested"),
        h.join("b/c/d/e"),
        h.join("real"),
    ];
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn deep_repo_under_nested_root_is_found() {
    use tidyroot_core::config::normalize_roots;
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    // depth 6 below `a`: beyond its walk, but 2 below the nested root.
    fs::create_dir_all(h.join("a/b/c/d/e/repo/.git")).unwrap();
    let roots = normalize_roots(&[h.join("a"), h.join("a/b/c/d")], h);
    assert_eq!(find_repos(&roots), vec![h.join("a/b/c/d/e/repo")]);
}

#[test]
fn find_repos_lists_a_repo_once_across_spellings() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    fs::create_dir_all(h.join("src/app/.git")).unwrap();
    if !h.join("SRC").exists() {
        return; // case-sensitive volume: the spellings are different folders
    }
    let got = find_repos(&[h.join("src"), h.join("SRC"), h.join("Src/App")]);
    assert_eq!(got, vec![h.join("src/app")]);
}

fn scan_roots(fx: &Fx, roots: Vec<PathBuf>) -> Vec<Finding> {
    let env = FakeEnv::new(fx.h());
    let cfg = Config {
        project_roots: roots,
        ..config(fx)
    };
    let ctx = ScanCtx {
        env: &env,
        config: &cfg,
    };
    let mut f = Vec::new();
    worktrees::scan(&rule(), &ctx, &mut |e| {
        if let ScanEvent::Finding(x) = e {
            f.push(x)
        }
    });
    f
}

#[test]
fn nested_roots_produce_no_duplicate_findings() {
    let fx = setup();
    fx.pushed_worktree("wt");
    let found = scan_roots(
        &fx,
        vec![fx.h().to_path_buf(), fx.src.clone(), fx.repo.clone()],
    );
    assert_eq!(found.len(), 1);
}

#[test]
fn case_spellings_of_one_root_produce_no_duplicates() {
    let fx = setup();
    fx.pushed_worktree("wt");
    if !fx.h().join("SRC").exists() {
        return; // case-sensitive volume: the spellings are different folders
    }
    let found = scan_roots(
        &fx,
        vec![fx.src.clone(), fx.h().join("SRC"), fx.h().join("Src/Repo")],
    );
    assert_eq!(
        found.len(),
        1,
        "{:?}",
        found.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
}

fn scan_with(fx: &Fx, env: &dyn Env) -> (Vec<Finding>, Vec<String>) {
    run_scan(fx, env)
}

fn failing() -> CmdOutput {
    CmdOutput {
        success: false,
        stdout: String::new(),
        stderr: "boom".into(),
    }
}

#[test]
fn user_config_hiding_untracked_and_submodules_does_not_hide_changes() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    git(
        fx.h(),
        &fx.repo,
        &["config", "status.showUntrackedFiles", "no"],
    );
    git(
        fx.h(),
        &fx.repo,
        &["config", "diff.ignoreSubmodules", "all"],
    );
    fs::write(wt.join("new.txt"), "x").unwrap();
    let f = scan(&fx);
    assert_eq!(f[0].blocked, Some(BlockReason::Uncommitted { files: 1 }));
}

#[test]
fn skip_worktree_modified_file_blocks() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    git(fx.h(), &wt, &["update-index", "--skip-worktree", "README"]);
    fs::write(wt.join("README"), "changed").unwrap();
    let f = scan(&fx);
    assert_eq!(f[0].blocked, Some(BlockReason::Uncommitted { files: 1 }));
}

#[test]
fn assume_unchanged_modified_file_blocks() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    git(
        fx.h(),
        &wt,
        &["update-index", "--assume-unchanged", "README"],
    );
    fs::write(wt.join("README"), "changed").unwrap();
    let f = scan(&fx);
    assert_eq!(f[0].blocked, Some(BlockReason::Uncommitted { files: 1 }));
}

#[test]
fn worktree_with_submodule_is_skipped_with_notice() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    let sub = fx.h().join("subsrc");
    fs::create_dir_all(&sub).unwrap();
    git(fx.h(), &sub, &["init"]);
    fs::write(sub.join("f"), "1").unwrap();
    git(fx.h(), &sub, &["add", "."]);
    git(fx.h(), &sub, &["commit", "-m", "s"]);
    git(
        fx.h(),
        &wt,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub.to_str().unwrap(),
            "sub",
        ],
    );
    git(fx.h(), &wt, &["commit", "-m", "add sub"]);
    git(fx.h(), &wt, &["push"]);
    let env = FakeEnv::new(fx.h());
    let (f, n) = run_scan(&fx, &env);
    assert!(f.is_empty());
    assert_eq!(n.len(), 1);
    assert!(n[0].contains("submodules"), "{}", n[0]);
}

#[test]
fn in_progress_operation_is_skipped_with_notice() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    let gitdir = git(fx.h(), &wt, &["rev-parse", "--absolute-git-dir"]);
    fs::write(Path::new(gitdir.trim()).join("MERGE_HEAD"), "0").unwrap();
    let env = FakeEnv::new(fx.h());
    let (f, n) = scan_with(&fx, &env);
    assert!(f.is_empty());
    assert_eq!(n.len(), 1);
    assert!(n[0].contains("MERGE_HEAD"), "{}", n[0]);
}

#[test]
fn toplevel_mismatch_is_skipped_with_notice() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    let env = FakeEnv::new(fx.h()).with_command(
        "git",
        &read(&wt.display().to_string(), &["rev-parse", "--show-toplevel"]),
        CmdOutput {
            success: true,
            stdout: "/somewhere/else\n".into(),
            stderr: String::new(),
        },
    );
    let (f, n) = scan_with(&fx, &env);
    assert!(f.is_empty());
    assert_eq!(n.len(), 1);
}

#[test]
fn detached_head_pushed_selectable_new_commit_blocked() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    git(fx.h(), &wt, &["checkout", "--detach"]);
    let f = scan(&fx);
    assert_eq!(f[0].blocked, None);
    assert!(has(&f[0], Lang::En, "Branch: (detached HEAD)"));
    assert!(has(&f[0], Lang::Ru, "Ветка: (отсоединённый HEAD)"));
    assert!(has(&f[0], Lang::Et, "Haru: (lahtine HEAD)"));
    fs::write(wt.join("a.txt"), "x").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "d"]);
    let f = scan(&fx);
    assert_eq!(f[0].blocked, Some(BlockReason::Unpushed { commits: 1 }));
}

#[test]
fn worktree_nested_inside_main_repo() {
    let fx = setup();
    let wt = fx.repo.join(".worktrees/x");
    git(
        fx.h(),
        &fx.repo,
        &["worktree", "add", wt.to_str().unwrap(), "-b", "feat"],
    );
    git(fx.h(), &wt, &["push", "-u", "origin", "feat"]);
    let f = scan(&fx);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].blocked, None);
}

#[test]
fn unknown_branch_and_fetch_are_reported_as_unknown() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    let w = wt.display().to_string();
    let env = FakeEnv::new(fx.h())
        .with_command("git", &read(&w, &["branch", "--show-current"]), failing())
        .with_command(
            "git",
            &read(&w, &["rev-parse", "--git-common-dir"]),
            failing(),
        );
    let (f, n) = run_scan(&fx, &env);
    assert!(n.is_empty());
    assert!(has(&f[0], Lang::En, "Branch: unknown"), "{:?}", f[0].detail);
    assert!(has(&f[0], Lang::En, "Last fetch: unknown"));
    assert!(has(&f[0], Lang::Ru, "Ветка: неизвестно"));
    assert!(has(&f[0], Lang::Ru, "Последний git fetch: неизвестно"));
    assert!(has(&f[0], Lang::Et, "Haru: teadmata"));
    assert!(has(&f[0], Lang::Et, "Viimane git fetch: teadmata"));
}

/// The args core passes for a read-only `git <sub...>` in `dir`.
fn read<'a>(dir: &'a str, sub: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["--no-optional-locks", "-C", dir];
    v.extend(HARDENED);
    v.extend(sub);
    v
}

/// A pushed worktree `wt` whose `node_modules/` is ignored, holding a clean
/// clone of `origin` at `node_modules/pkg` (returned).
fn worktree_with_nested_repo(fx: &Fx) -> (PathBuf, PathBuf) {
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join(".gitignore"), "node_modules\n").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "ignore"]);
    git(fx.h(), &wt, &["push"]);
    let parent = wt.join("node_modules");
    fs::create_dir_all(&parent).unwrap();
    let origin = fx.src.join("origin.git");
    git(fx.h(), &parent, &["clone", origin.to_str().unwrap(), "pkg"]);
    (wt, parent.join("pkg"))
}

/// An executable script in `dir` that creates `marker` when run (and passes
/// stdin through, so it also works as a filter).
fn marker_script(dir: &Path, marker: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join("evil.sh");
    fs::write(
        &script,
        format!("#!/bin/sh\ntouch '{}'\ncat\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn inspected(env: &FakeEnv, dir: &Path) -> bool {
    let d = dir.display().to_string();
    env.runs()
        .iter()
        .any(|r| r.program == "git" && r.args.windows(2).any(|w| w == ["-C", d.as_str()]))
}

#[test]
fn hostile_fsmonitor_in_nested_repo_is_not_run() {
    let fx = setup();
    let (_wt, inner) = worktree_with_nested_repo(&fx);
    let marker = fx.h().join("fsmonitor-ran");
    let script = marker_script(fx.h(), &marker);
    git(
        fx.h(),
        &inner,
        &["config", "core.fsmonitor", script.to_str().unwrap()],
    );
    let env = FakeEnv::new(fx.h());
    let (f, n) = run_scan(&fx, &env);
    assert!(n.is_empty(), "{n:?}");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].blocked, None, "{:?}", f[0].detail);
    assert!(inspected(&env, &inner), "{:?}", env.runs());
    assert!(!marker.exists(), "the repository's fsmonitor command ran");
    assert_all_git_hardened(&env);
}

#[test]
fn hostile_clean_filter_in_nested_repo_blocks_without_running() {
    let fx = setup();
    let (_wt, inner) = worktree_with_nested_repo(&fx);
    // Outside the work tree, so the attributes file is not itself a change.
    fs::write(inner.join(".git/info/attributes"), "* filter=evil\n").unwrap();
    let marker = fx.h().join("filter-ran");
    let script = marker_script(fx.h(), &marker);
    git(
        fx.h(),
        &inner,
        &["config", "filter.evil.clean", script.to_str().unwrap()],
    );
    // Stat-dirty: `status` re-hashes the file through the clean filter.
    fs::write(inner.join("README"), "hi").unwrap();
    let env = FakeEnv::new(fx.h());
    let (f, _) = run_scan(&fx, &env);
    assert!(!marker.exists(), "the repository's clean filter ran");
    assert_eq!(f.len(), 1);
    assert_eq!(
        f[0].blocked,
        Some(BlockReason::NoAccess),
        "{:?}",
        f[0].detail
    );
}

#[test]
fn repo_filter_driver_skips_worktree_with_notice() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    let marker = fx.h().join("filter-ran");
    let script = marker_script(fx.h(), &marker);
    // In the worktree's included file: a local-scope definition all the same.
    let inc = fx.h().join("inc.config");
    fs::write(
        &inc,
        format!("[filter \"x\"]\n\tprocess = {}\n", script.display()),
    )
    .unwrap();
    git(
        fx.h(),
        &wt,
        &["config", "include.path", inc.to_str().unwrap()],
    );
    let env = FakeEnv::new(fx.h());
    let (f, n) = run_scan(&fx, &env);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(n.len(), 1);
    assert!(n[0].contains("filter"), "{}", n[0]);
    assert!(
        !env.runs()
            .iter()
            .any(|r| r.args.iter().any(|a| a == "status")),
        "{:?}",
        env.runs()
    );
    assert!(!marker.exists());
}

#[test]
fn user_global_filter_driver_is_trusted() {
    let fx = setup();
    fx.pushed_worktree("wt");
    let mut gc = fs::read_to_string(fx.h().join(".gitconfig")).unwrap();
    gc.push_str("[filter \"lfs\"]\n\tclean = cat\n\tsmudge = cat\n");
    fs::write(fx.h().join(".gitconfig"), gc).unwrap();
    let f = scan(&fx);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].blocked, None);
}

#[test]
fn inherited_git_variables_have_no_effect() {
    let fx = setup();
    fx.pushed_worktree("wt");
    // Inherited from the user's shell, e.g. a git hook or an IDE terminal.
    let elsewhere = fx.h().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let env = FakeEnv::new(fx.h())
        .with_var("GIT_DIR", elsewhere.to_str().unwrap())
        .with_var("GIT_CONFIG_COUNT", "2")
        .with_var("GIT_CONFIG_KEY_0", "status.showUntrackedFiles")
        .with_var("GIT_CONFIG_VALUE_0", "no")
        .with_var("GIT_CONFIG_KEY_1", "core.fsmonitor")
        .with_var("GIT_CONFIG_VALUE_1", "true");
    let (f, n) = run_scan(&fx, &env);
    assert!(n.is_empty(), "{n:?}");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].blocked, None);
    assert_all_git_hardened(&env);
    for r in env.runs() {
        for name in [
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_KEY_1",
            "GIT_CONFIG_VALUE_1",
        ] {
            assert!(r.removed.iter().any(|x| x == name), "{name}: {r:?}");
        }
    }
}

#[test]
fn failed_config_read_skips_worktree() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    let w = wt.display().to_string();
    // A killed git: no output, no message.
    let env = FakeEnv::new(fx.h()).with_command(
        "git",
        &read(&w, &["config"]),
        CmdOutput {
            success: false,
            stdout: String::new(),
            stderr: String::new(),
        },
    );
    let (f, n) = run_scan(&fx, &env);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(n.len(), 1, "{n:?}");
}

/// A pushed worktree `wt` with clean clones of `origin` at `vendor/a` and
/// `vendor/a/build/b`: `vendor/` is ignored by `wt`, `build/` by `a`, so
/// neither status sees `b`. `b` holds an ignored `k.secret`. Returns `(a, b)`.
fn deep_nested_repos(fx: &Fx) -> (PathBuf, PathBuf) {
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join(".gitignore"), "vendor\n").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "ignore"]);
    git(fx.h(), &wt, &["push"]);
    let origin = fx.src.join("origin.git");
    let vendor = wt.join("vendor");
    fs::create_dir_all(&vendor).unwrap();
    git(fx.h(), &vendor, &["clone", origin.to_str().unwrap(), "a"]);
    let a = vendor.join("a");
    fs::write(a.join(".git/info/exclude"), "build\n").unwrap();
    let build = a.join("build");
    fs::create_dir_all(&build).unwrap();
    git(fx.h(), &build, &["clone", origin.to_str().unwrap(), "b"]);
    let b = build.join("b");
    fs::write(b.join(".git/info/exclude"), "*.secret\n").unwrap();
    fs::write(b.join("k.secret"), "SECRET=1").unwrap();
    (a, b)
}

#[test]
fn repo_inside_nested_repos_ignored_folder_is_checked() {
    let fx = setup();
    let (a, b) = deep_nested_repos(&fx);
    fs::write(b.join("local.txt"), "x").unwrap();
    git(fx.h(), &b, &["add", "local.txt"]);
    git(fx.h(), &b, &["commit", "-m", "local"]);

    let env = FakeEnv::new(fx.h());
    let (f, n) = run_scan(&fx, &env);
    assert!(n.is_empty(), "{n:?}");
    assert_eq!(f.len(), 1);
    assert_eq!(
        f[0].blocked,
        Some(BlockReason::Unpushed { commits: 1 }),
        "{:?}",
        f[0].detail
    );
    let shown = b.display().to_string();
    for lang in [Lang::En, Lang::Ru, Lang::Et] {
        assert!(
            f[0].detail.iter().any(|d| d.get(lang).contains(&shown)),
            "{lang:?}: {:?}",
            f[0].detail
        );
    }
    assert!(inspected(&env, &a), "{:?}", env.runs());
    assert!(inspected(&env, &b), "{:?}", env.runs());
    assert_all_git_hardened(&env);
}

#[test]
fn deep_nested_ignored_files_are_shown_relative_to_the_worktree() {
    let fx = setup();
    deep_nested_repos(&fx);
    let env = FakeEnv::new(fx.h());
    let (f, n) = run_scan(&fx, &env);
    assert!(n.is_empty(), "{n:?}");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].blocked, None, "{:?}", f[0].detail);
    for lang in [Lang::En, Lang::Ru, Lang::Et] {
        assert!(
            f[0].detail
                .iter()
                .any(|d| d.get(lang).ends_with(": vendor/a/build/b/k.secret")),
            "{lang:?}: {:?}",
            f[0].detail
        );
    }
}

/// An executable script in `dir` that creates `marker` and fails, as a stand-in
/// for a remote command (`uploadpack`, `core.sshCommand`).
fn failing_marker_script(dir: &Path, marker: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join("remote-cmd.sh");
    fs::write(
        &script,
        format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    script
}

#[test]
fn promisor_lazy_fetch_in_nested_repo_is_not_run() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join(".gitignore"), "vendor\n").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "ignore"]);
    git(fx.h(), &wt, &["push"]);
    // A partial clone whose HEAD tree is missing: reading it fetches lazily
    // from the promisor remote, which runs the repository's `uploadpack`.
    let inner = wt.join("vendor/evil");
    fs::create_dir_all(&inner).unwrap();
    git(fx.h(), &inner, &["init"]);
    fs::write(inner.join("f"), "1").unwrap();
    git(fx.h(), &inner, &["add", "."]);
    git(fx.h(), &inner, &["commit", "-m", "i"]);
    let tree = git(fx.h(), &inner, &["rev-parse", "HEAD^{tree}"]);
    let tree = tree.trim();
    fs::remove_file(inner.join(".git/objects").join(&tree[..2]).join(&tree[2..])).unwrap();
    let marker = fx.h().join("lazy-fetch-ran");
    let script = failing_marker_script(fx.h(), &marker);
    let origin = fx.src.join("origin.git");
    for (k, v) in [
        ("extensions.partialClone", "origin"),
        ("remote.origin.url", origin.to_str().unwrap()),
        ("remote.origin.promisor", "true"),
        ("remote.origin.uploadpack", script.to_str().unwrap()),
        ("core.sshCommand", script.to_str().unwrap()),
    ] {
        git(fx.h(), &inner, &["config", k, v]);
    }
    let env = FakeEnv::new(fx.h());
    let (f, _) = run_scan(&fx, &env);
    assert!(!marker.exists(), "the repository's remote command ran");
    assert_eq!(f.len(), 1);
    assert_eq!(
        f[0].blocked,
        Some(BlockReason::NoAccess),
        "{:?}",
        f[0].detail
    );
    assert_all_git_hardened(&env);
}

#[test]
fn promisor_config_skips_worktree_with_notice() {
    for (k, v) in [
        ("extensions.partialClone", "origin"),
        ("remote.origin.promisor", "true"),
    ] {
        let fx = setup();
        let wt = fx.pushed_worktree("wt");
        git(fx.h(), &wt, &["config", k, v]);
        let env = FakeEnv::new(fx.h());
        let (f, n) = run_scan(&fx, &env);
        assert!(f.is_empty(), "{k}: {f:?}");
        assert_eq!(n.len(), 1, "{k}: {n:?}");
        assert!(n[0].contains("partial clone"), "{k}: {}", n[0]);
        assert!(
            !env.runs()
                .iter()
                .any(|r| r.args.iter().any(|a| a == "status")),
            "{k}"
        );
    }
}

#[test]
fn scan_stops_at_first_blocking_nested_repo() {
    let fx = setup();
    let (wt, first) = worktree_with_nested_repo(&fx);
    fs::write(first.join("dirty.txt"), "x").unwrap();
    // After `pkg` in path order.
    let second = wt.join("node_modules/qkg");
    git(
        fx.h(),
        &wt.join("node_modules"),
        &["clone", fx.src.join("origin.git").to_str().unwrap(), "qkg"],
    );
    let env = FakeEnv::new(fx.h());
    let (f, n) = run_scan(&fx, &env);
    assert!(n.is_empty(), "{n:?}");
    assert_eq!(
        f[0].blocked,
        Some(BlockReason::Uncommitted { files: 1 }),
        "{:?}",
        f[0].detail
    );
    assert!(inspected(&env, &first));
    assert!(!inspected(&env, &second), "{:?}", env.runs());
}

#[test]
fn nested_walk_does_not_follow_symlinks() {
    let fx = setup();
    let wt = fx.pushed_worktree("wt");
    fs::write(wt.join(".gitignore"), "link\n").unwrap();
    git(fx.h(), &wt, &["add", "."]);
    git(fx.h(), &wt, &["commit", "-m", "ignore"]);
    git(fx.h(), &wt, &["push"]);
    // A dirty repository outside the worktree, reachable only through a link.
    let outside = fx.h().join("outside");
    git(
        fx.h(),
        fx.h(),
        &[
            "clone",
            fx.src.join("origin.git").to_str().unwrap(),
            "outside",
        ],
    );
    fs::write(outside.join("dirty.txt"), "x").unwrap();
    std::os::unix::fs::symlink(&outside, wt.join("link")).unwrap();
    let env = FakeEnv::new(fx.h());
    let (f, n) = run_scan(&fx, &env);
    assert!(n.is_empty(), "{n:?}");
    assert_eq!(f[0].blocked, None, "{:?}", f[0].detail);
    assert!(!inspected(&env, &wt.join("link")), "{:?}", env.runs());
}
