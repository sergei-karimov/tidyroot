use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tidyroot_core::finding::{Action, BlockReason};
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
    let cfg = config(fx);
    let ctx = ScanCtx { env, config: &cfg };
    let (mut f, mut n) = (Vec::new(), Vec::new());
    worktrees::scan(&rule(), &ctx, &mut |e| match e {
        ScanEvent::Finding(x) => f.push(x),
        ScanEvent::Notice { message, .. } => n.push(message.en),
    });
    (f, n)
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
    assert!(f[0].detail.contains(&"branch: feat".to_string()));
    assert!(f[0].detail.contains(&"merged: yes".to_string()));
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
    assert!(f[0].detail.contains(&"merged: no".to_string()));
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
    assert!(f[0].detail.contains(&"ignored: .env".to_string()));
    assert!(!f[0].detail.iter().any(|d| d.contains("target")));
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
        &["-C", &wt_s, "status", "--porcelain"],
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
        &[
            "-C",
            &wt.display().to_string(),
            "rev-parse",
            "--show-toplevel",
        ],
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
    assert!(f[0].detail.contains(&"branch: (detached)".to_string()));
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
        .with_command("git", &["-C", &w, "branch", "--show-current"], failing())
        .with_command(
            "git",
            &["-C", &w, "rev-parse", "--git-common-dir"],
            failing(),
        );
    let (f, n) = run_scan(&fx, &env);
    assert!(n.is_empty());
    assert!(f[0].detail.contains(&"branch: unknown".to_string()));
    assert!(f[0].detail.contains(&"last fetch: unknown".to_string()));
}
