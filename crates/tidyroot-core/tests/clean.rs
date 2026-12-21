use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tidyroot_core::catalog::Catalog;
use tidyroot_core::i18n::{Lang, Localized};
use tidyroot_core::rules::{Category, Risk, parse_rules};
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{
    Action, BlockReason, CleanOptions, CleanReport, CmdOutput, Config, Finding, Journal, ScanCtx,
    SkipReason, TrashedItem, allocated_size, clean, open_files, purge_trashed, revalidate,
    scan_collect, trash_dir, trashed_in_session,
};

// ---------- helpers ----------

/// Removes from the real Trash whatever a `clean` call moved there, even when an
/// assertion fails. Only paths inside the user's Trash are touched.
struct TrashGuard(Vec<PathBuf>);

impl TrashGuard {
    fn of(r: &CleanReport) -> Self {
        TrashGuard(r.trashed.iter().map(|t| t.in_trash.clone()).collect())
    }
}

impl Drop for TrashGuard {
    fn drop(&mut self) {
        let Ok(root) = trash_dir() else { return };
        for p in &self.0 {
            if !p.starts_with(&root) || p == &root {
                continue;
            }
            match fs::symlink_metadata(p) {
                Ok(m) if m.is_dir() => {
                    let _ = fs::remove_dir_all(p);
                }
                Ok(_) => {
                    let _ = fs::remove_file(p);
                }
                Err(_) => {}
            }
        }
    }
}

fn out(success: bool, stdout: &str, stderr: &str) -> CmdOutput {
    CmdOutput {
        success,
        stdout: stdout.into(),
        stderr: stderr.into(),
    }
}

/// A FakeEnv whose `lsof` reports no files under the test paths.
fn env(home: &Path) -> FakeEnv {
    FakeEnv::new(home).with_command("lsof", &[], out(true, "p1\nf3\nn/dev/null\n", ""))
}

fn rules(src: &str) -> Catalog {
    Catalog {
        rules: parse_rules(src).unwrap(),
        warnings: Vec::new(),
    }
}

/// A paths rule `id` over `path`, with extra rule keys.
fn paths_rule(id: &str, path: &str, extra: &str) -> String {
    format!(
        r#"[[rule]]
id = "{id}"
category = "tool_caches"
risk = "green"
title = {{ en = "t" }}
description = {{ en = "d" }}
after_delete = {{ en = "a" }}
{extra}
kind = {{ type = "paths", paths = ["{path}"] }}
"#
    )
}

fn blob(path: &Path, bytes: usize) {
    fs::create_dir_all(path).unwrap();
    fs::write(path.join("data"), vec![1u8; bytes]).unwrap();
}

fn scan(catalog: &Catalog, env: &FakeEnv, config: &Config) -> Vec<Finding> {
    let ctx = ScanCtx { env, config };
    let (f, _) = scan_collect(catalog, &ctx);
    f
}

fn finding(id: &str, rule_id: &str, action: Action, bytes: u64) -> Finding {
    Finding {
        id: id.into(),
        rule_id: rule_id.into(),
        category: Category::ToolCaches,
        risk: Risk::Green,
        title: Localized::en("t"),
        description: Localized::en("d"),
        after_delete: Localized::en("a"),
        detail: Vec::new(),
        bytes,
        size_partial: false,
        blocked: None,
        action,
        last_modified: None,
    }
}

fn trash_action(paths: &[&Path]) -> Action {
    Action::Trash {
        paths: paths.iter().map(|p| p.to_path_buf()).collect(),
    }
}

struct Run {
    report: CleanReport,
    journal: String,
    log: PathBuf,
}

fn run(
    findings: &[Finding],
    catalog: &Catalog,
    env: &FakeEnv,
    config: &Config,
    permanent: bool,
) -> Run {
    let logs = tidyroot_core::Env::home(env).join("logs");
    let mut journal = Journal::create(&logs).unwrap();
    let ctx = ScanCtx { env, config };
    let report = clean(
        findings,
        catalog,
        &ctx,
        &CleanOptions { permanent },
        &mut journal,
        &mut |_| {},
    );
    let text = fs::read_to_string(journal.path()).unwrap();
    Run {
        report,
        journal: text,
        log: journal.path().to_path_buf(),
    }
}

fn skipped(r: &CleanReport) -> Vec<SkipReason> {
    r.skipped.iter().map(|(_, s)| s.clone()).collect()
}

// ---------- git fixture (as in strategy_worktrees.rs) ----------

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
    wt: PathBuf,
}

impl Fx {
    fn h(&self) -> &Path {
        self.home.path()
    }
    fn config(&self) -> Config {
        Config {
            project_roots: vec![self.src.clone()],
            unused_app_days: 60,
            permanent_delete: false,
            language: None,
        }
    }
}

/// Bare origin, clone `repo` with `.gitignore` (`target`) pushed, and a pushed
/// worktree `wt` on branch `feat`.
fn git_setup() -> Fx {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    fs::write(
        h.join(".gitconfig"),
        "[user]\n\tname = t\n\temail = t@t\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n",
    )
    .unwrap();
    let src = h.join("src");
    fs::create_dir_all(&src).unwrap();
    git(h, &src, &["init", "--bare", "origin.git"]);
    git(
        h,
        &src,
        &["clone", src.join("origin.git").to_str().unwrap(), "repo"],
    );
    let repo = src.join("repo");
    fs::write(repo.join(".gitignore"), "target\n").unwrap();
    git(h, &repo, &["add", "."]);
    git(h, &repo, &["commit", "-m", "init"]);
    git(h, &repo, &["push", "-u", "origin", "main"]);
    let wt = src.join("wt");
    git(
        h,
        &repo,
        &["worktree", "add", wt.to_str().unwrap(), "-b", "feat"],
    );
    git(h, &wt, &["push", "-u", "origin", "feat"]);
    Fx {
        home,
        src,
        repo,
        wt,
    }
}

const WT_RULE: &str = r#"[[rule]]
id = "wt"
category = "projects"
risk = "red"
title = { en = "t" }
description = { en = "d" }
after_delete = { en = "a" }
kind = { type = "git_worktrees" }
"#;

fn worktree_listed(fx: &Fx) -> bool {
    let list = git(fx.h(), &fx.repo, &["worktree", "list", "--porcelain"]);
    let canon = fx.wt.canonicalize().unwrap_or(fx.wt.clone());
    list.lines().any(|l| {
        l.strip_prefix("worktree ")
            .is_some_and(|p| Path::new(p) == fx.wt || Path::new(p) == canon)
    })
}

// ---------- tests ----------

#[test]
fn trashes_and_reports() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join(".cache/tool");
    blob(&target, 8192);
    let cat = rules(&paths_rule("c", "~/.cache/tool", ""));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    let expected = allocated_size(&target).bytes;
    let r = run(&findings, &cat, &env, &cfg, false);
    let g = TrashGuard::of(&r.report);
    assert_eq!(r.report.trashed.len(), 1);
    assert_eq!(r.report.trashed[0].original, target);
    assert!(
        r.report.trashed[0]
            .in_trash
            .starts_with(trash_dir().unwrap())
    );
    assert!(r.report.trashed[0].in_trash.exists());
    assert!(!target.exists());
    assert_eq!(r.report.freed_bytes, expected);
    assert!(r.report.skipped.is_empty() && r.report.failed.is_empty());
    assert_eq!(trashed_in_session(&r.log).unwrap(), r.report.trashed);
    drop(g);
    assert!(
        !r.report.trashed[0].in_trash.exists(),
        "guard must empty the Trash"
    );
}

#[test]
fn gone_between_scan_and_clean_is_skipped() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join(".cache/tool");
    blob(&target, 4096);
    let cat = rules(&paths_rule("c", "~/.cache/tool", ""));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    fs::remove_dir_all(&target).unwrap();
    let r = run(&findings, &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        r.report.skipped,
        vec![(findings[0].id.clone(), SkipReason::Gone)]
    );
    assert!(r.report.failed.is_empty());
    assert!(r.report.trashed.is_empty());
    assert_eq!(r.report.freed_bytes, 0);
    assert!(r.journal.contains(r#""event":"skipped""#), "{}", r.journal);
}

#[test]
fn partially_gone_trash_cleans_the_rest() {
    let home = tempfile::tempdir().unwrap();
    let (a, b) = (home.path().join("a"), home.path().join("b"));
    blob(&a, 4096);
    blob(&b, 4096);
    let expected = allocated_size(&b).bytes;
    let cat = rules(&paths_rule("c", "~/a", ""));
    let f = finding("c:x", "c", trash_action(&[&a, &b]), 999_999);
    fs::remove_dir_all(&a).unwrap();
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let r = run(&[f], &cat, &env, &cfg, true);
    assert!(!b.exists());
    assert_eq!(r.report.freed_bytes, expected);
    assert!(r.report.skipped.is_empty() && r.report.failed.is_empty());
    assert!(r.journal.contains(r#""event":"deleted""#), "{}", r.journal);
}

#[test]
fn worktree_dirtied_after_scan_is_skipped() {
    let fx = git_setup();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].blocked, None);
    fs::write(fx.wt.join("new.txt"), "work").unwrap();
    let r = run(&findings, &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::Uncommitted { files: 1 })]
    );
    assert!(fx.wt.join("new.txt").exists());
    assert!(r.report.trashed.is_empty());
}

#[test]
fn worktree_removed_via_trash_and_pruned() {
    let fx = git_setup();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    assert!(worktree_listed(&fx));
    let r = run(&findings, &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert_eq!(r.report.trashed.len(), 1);
    assert_eq!(r.report.trashed[0].original, fx.wt);
    assert!(!fx.wt.exists());
    assert!(!worktree_listed(&fx));
    assert!(
        !git(fx.h(), &fx.repo, &["branch", "--list", "feat"])
            .trim()
            .is_empty()
    );
    assert!(
        r.journal.contains(r#""event":"command_run""#),
        "{}",
        r.journal
    );
}

#[test]
fn worktree_prune_failure_is_reported_after_trash() {
    let fx = git_setup();
    let cat = rules(WT_RULE);
    let repo = fx.repo.to_str().unwrap();
    let env = env(fx.h()).with_command(
        "git",
        &["-C", repo, "worktree", "prune"],
        out(false, "", "prune broke"),
    );
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    let r = run(&findings, &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(r.report.trashed.len(), 1);
    assert!(!fx.wt.exists());
    assert_eq!(r.report.failed.len(), 1);
    assert!(
        r.report.failed[0].1.contains("prune broke"),
        "{:?}",
        r.report.failed
    );
}

#[test]
fn open_file_under_path_blocks() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let lsof = format!("p42\nf3\nn{}/lib/x.dylib\n", target.display());
    let env = FakeEnv::new(home.path()).with_command("lsof", &[], out(true, &lsof, ""));
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let r = run(&[f], &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::InUse { pid: 42 })]
    );
    assert!(target.exists());
}

#[test]
fn open_file_reported_by_canonical_path_blocks() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let canon = target.canonicalize().unwrap();
    let lsof = format!("p7\nn{}/data\n", canon.display());
    let env = FakeEnv::new(home.path()).with_command("lsof", &[], out(false, &lsof, "noise"));
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let r = run(&[f], &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::InUse { pid: 7 })]
    );
    assert!(target.exists());
}

#[test]
fn open_file_reported_through_symlink_blocks() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let link = home.path().join("alias");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let lsof = format!("p9\nn{}/data\n", link.display());
    let env = FakeEnv::new(home.path()).with_command("lsof", &[], out(true, &lsof, ""));
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let r = run(&[f], &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::InUse { pid: 9 })]
    );
    assert!(target.exists());
}

#[test]
fn lsof_failure_blocks_trash() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let env = FakeEnv::new(home.path());
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let r = run(&[f], &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ProcessCheckUnavailable)]
    );
    assert!(target.exists());
}

#[test]
fn lsof_empty_output_blocks_trash() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let env = FakeEnv::new(home.path()).with_command("lsof", &[], out(false, "", "denied"));
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let r = run(&[f], &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ProcessCheckUnavailable)]
    );
    assert!(target.exists());
}

#[test]
fn open_files_parses_lsof_output() {
    let home = tempfile::tempdir().unwrap();
    let env = FakeEnv::new(home.path()).with_command(
        "lsof",
        &["-n", "-P", "-F", "pn"],
        out(
            false,
            "p10\nf1\nn/a/b\nncwd-relative\np20\nf4\nn/c\n",
            "warn",
        ),
    );
    assert_eq!(
        open_files(&env).unwrap(),
        vec![(10, PathBuf::from("/a/b")), (20, PathBuf::from("/c"))]
    );
    let empty = FakeEnv::new(home.path()).with_command("lsof", &[], out(true, "  \n", ""));
    assert!(open_files(&empty).is_err());
    assert!(open_files(&FakeEnv::new(home.path())).is_err());
}

#[test]
fn process_list_failure_blocks_every_action() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let env = env(home.path()).with_which("docker").with_process_error();
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let cfg = Config::default_for(home.path());
    let cmd = Action::Command {
        program: "docker".into(),
        args: vec!["builder".into(), "prune".into()],
    };
    let fs_ = [
        finding("c:tool", "c", trash_action(&[&target]), 4096),
        finding("c:cmd", "c", cmd, 10),
    ];
    let r = run(&fs_, &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ProcessCheckUnavailable); 2]
    );
    assert!(target.exists());
    assert!(!r.journal.contains("command_run"));
}

#[test]
fn app_started_after_scan_blocks() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join(".foo/cache");
    blob(&target, 4096);
    let cat = rules(&paths_rule(
        "c",
        "~/.foo/cache",
        r#"running_apps = ["Foo"]"#,
    ));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].blocked, None);
    env.add_process("/Applications/Foo.app/Contents/MacOS/Foo");
    let r = run(&findings, &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::AppRunning {
            app: "Foo".into()
        })]
    );
    assert!(target.exists());
}

#[test]
fn protected_path_is_never_removed() {
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    blob(&ssh, 4096);
    let cat = rules(&paths_rule("c", "~/.ssh", ""));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let f = finding("c:ssh", "c", trash_action(&[&ssh]), 4096);
    let r = run(&[f], &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::Protected)]
    );
    assert!(ssh.join("data").exists());
}

#[test]
fn blocked_at_scan_never_executed() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let mut f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    f.blocked = Some(BlockReason::Unpushed { commits: 2 });
    let r = run(&[f], &cat, &env, &cfg, true);
    assert_eq!(
        r.report.skipped,
        vec![(
            "c:tool".to_string(),
            SkipReason::Blocked(BlockReason::Unpushed { commits: 2 })
        )]
    );
    assert!(target.exists());
    assert_eq!(r.report.freed_bytes, 0);
}

#[test]
fn command_failure_reported() {
    let home = tempfile::tempdir().unwrap();
    let env = env(home.path()).with_which("docker").with_command(
        "docker",
        &["builder", "prune"],
        out(false, "", "daemon down"),
    );
    let cat = rules(&paths_rule("docker", "~/none", ""));
    let cfg = Config::default_for(home.path());
    let f = finding(
        "docker:build-cache",
        "docker",
        Action::Command {
            program: "docker".into(),
            args: vec!["builder".into(), "prune".into(), "-a".into(), "-f".into()],
        },
        5000,
    );
    let r = run(&[f], &cat, &env, &cfg, false);
    assert_eq!(r.report.failed.len(), 1);
    assert_eq!(r.report.failed[0].0, "docker:build-cache");
    assert!(r.report.failed[0].1.contains("daemon down"));
    assert_eq!(r.report.freed_bytes, 0);
    assert!(r.journal.contains(r#""success":false"#), "{}", r.journal);
}

#[test]
fn command_success_frees_reported_bytes() {
    let home = tempfile::tempdir().unwrap();
    let env = env(home.path()).with_which("docker").with_command(
        "docker",
        &["builder", "prune"],
        out(true, "ok", ""),
    );
    let cat = rules(&paths_rule("docker", "~/none", ""));
    let cfg = Config::default_for(home.path());
    let cmd = |p: &str| Action::Command {
        program: p.into(),
        args: vec!["builder".into(), "prune".into()],
    };
    let fs_ = [
        finding("docker:a", "docker", cmd("docker"), 5000),
        finding("docker:b", "docker", cmd("podman"), 7000),
    ];
    let r = run(&fs_, &cat, &env, &cfg, false);
    assert_eq!(r.report.freed_bytes, 5000);
    assert!(r.report.failed.is_empty());
    assert_eq!(
        r.report.skipped,
        vec![("docker:b".to_string(), SkipReason::Gone)]
    );
    assert!(r.journal.contains(r#""success":true"#), "{}", r.journal);
}

#[test]
fn nested_item_gone_after_parent() {
    let fx = git_setup();
    blob(&fx.wt.join("target"), 4096);
    let src = format!("{WT_RULE}{}", paths_rule("tgt", "~/src/wt/target", ""));
    let cat = rules(&src);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(findings.iter().all(|f| f.blocked.is_none()), "{findings:?}");
    let mut order = Vec::new();
    let logs = fx.h().join("logs");
    let mut journal = Journal::create(&logs).unwrap();
    let ctx = ScanCtx {
        env: &env,
        config: &cfg,
    };
    // Pass the inner item first: the cleaner must still run the worktree first.
    let mut sorted = findings.clone();
    sorted.sort_by_key(|f| matches!(f.action, Action::Worktree { .. }));
    let report = clean(
        &sorted,
        &cat,
        &ctx,
        &CleanOptions { permanent: false },
        &mut journal,
        &mut |f| order.push(f.id.clone()),
    );
    let _g = TrashGuard::of(&report);
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.trashed.len(), 1);
    assert_eq!(report.trashed[0].original, fx.wt);
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].1, SkipReason::Gone);
    assert!(order[0].starts_with("wt:"), "{order:?}");
}

#[test]
fn order_commands_then_worktrees_then_trash_largest_first() {
    let home = tempfile::tempdir().unwrap();
    let (small, big) = (home.path().join("small"), home.path().join("big"));
    blob(&small, 4096);
    blob(&big, 4096);
    let env = env(home.path())
        .with_which("docker")
        .with_command("docker", &[], out(true, "", ""));
    let cat = rules(&paths_rule("c", "~/small", ""));
    let cfg = Config::default_for(home.path());
    let cmd = Action::Command {
        program: "docker".into(),
        args: vec![],
    };
    let fs_ = [
        finding("small", "c", trash_action(&[&small]), 10),
        finding("big", "c", trash_action(&[&big]), 1000),
        finding("cmd", "c", cmd, 1),
    ];
    let mut order = Vec::new();
    let mut journal = Journal::create(&home.path().join("logs")).unwrap();
    let ctx = ScanCtx {
        env: &env,
        config: &cfg,
    };
    clean(
        &fs_,
        &cat,
        &ctx,
        &CleanOptions { permanent: true },
        &mut journal,
        &mut |f| order.push(f.id.clone()),
    );
    assert_eq!(order, ["cmd", "big", "small"]);
}

#[test]
fn permanent_option_deletes() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let outside = home.path().join("outside.txt");
    fs::write(&outside, "keep").unwrap();
    let link = home.path().join("link");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let fs_ = [
        finding("c:tool", "c", trash_action(&[&target]), 4096),
        finding("c:link", "c", trash_action(&[&link]), 1),
    ];
    let r = run(&fs_, &cat, &env, &cfg, true);
    assert!(!target.exists());
    assert!(fs::symlink_metadata(&link).is_err());
    assert!(outside.exists(), "symlink target must survive");
    assert!(r.report.trashed.is_empty());
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert!(r.report.freed_bytes > 0);
}

#[test]
fn unknown_rule_is_not_executed() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let f = finding("x:tool", "missing", trash_action(&[&target]), 4096);
    let r = run(&[f], &cat, &env, &cfg, true);
    assert!(target.exists());
    assert_eq!(r.report.failed.len(), 1);
}

#[test]
fn revalidate_standalone_reads_live_state() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let rule = cat.get("c").unwrap();
    let ok = env(home.path());
    let ctx = ScanCtx {
        env: &ok,
        config: &cfg,
    };
    assert_eq!(revalidate(&f, rule, &ctx), Ok(()));
    let no_lsof = FakeEnv::new(home.path());
    let ctx = ScanCtx {
        env: &no_lsof,
        config: &cfg,
    };
    assert_eq!(
        revalidate(&f, rule, &ctx),
        Err(SkipReason::Blocked(BlockReason::ProcessCheckUnavailable))
    );
}

#[test]
fn skip_reason_messages_in_three_languages() {
    for lang in [Lang::En, Lang::Ru, Lang::Et] {
        assert!(!SkipReason::Gone.message(lang).is_empty());
        assert_eq!(
            SkipReason::Blocked(BlockReason::Protected).message(lang),
            BlockReason::Protected.message(lang)
        );
    }
    assert_ne!(
        SkipReason::Gone.message(Lang::En),
        SkipReason::Gone.message(Lang::Ru)
    );
}

#[test]
fn purge_only_touches_own_trash_items() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Trash");
    fs::create_dir_all(&root).unwrap();
    let inside = root.join("cache");
    blob(&inside, 4096);
    let inside_link = root.join("link");
    let elsewhere = tmp.path().join("elsewhere");
    blob(&elsewhere, 4096);
    std::os::unix::fs::symlink(&elsewhere, &inside_link).unwrap();
    let outside = tmp.path().join("outside");
    blob(&outside, 4096);
    let sneaky = root.join("..").join("outside");
    let item = |p: &Path| TrashedItem {
        finding_id: "f".into(),
        original: PathBuf::from("/orig"),
        in_trash: p.to_path_buf(),
        bytes: 1,
    };
    let expected = allocated_size(&inside).bytes + allocated_size(&inside_link).bytes;
    let mut journal = Journal::create(&tmp.path().join("logs")).unwrap();
    let freed = purge_trashed(
        &[
            item(&inside),
            item(&inside_link),
            item(&outside),
            item(&sneaky),
            item(&root.join("missing")),
            item(&root),
        ],
        &root,
        &mut journal,
    );
    assert!(!inside.exists());
    assert!(fs::symlink_metadata(&inside_link).is_err());
    assert!(
        elsewhere.join("data").exists(),
        "symlink target must survive"
    );
    assert!(outside.join("data").exists());
    assert!(root.exists());
    assert_eq!(freed, expected);
    let text = fs::read_to_string(journal.path()).unwrap();
    assert_eq!(text.matches(r#""event":"purged""#).count(), 2, "{text}");
}
