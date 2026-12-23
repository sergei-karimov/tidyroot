mod common;

use common::{HARDENED, assert_all_git_hardened};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;
use tidyroot_core::catalog::Catalog;
use tidyroot_core::i18n::{Lang, Localized};
use tidyroot_core::rules::{Category, Risk, parse_rules};
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{
    Action, BlockReason, CleanOptions, CleanReport, CmdOutput, Config, Env, Finding, Journal,
    LastUsed, ProcessInfo, ScanCtx, SkipReason, TrashedItem, allocated_size, clean, open_files,
    purge_trashed, purgeable, revalidate, scan_collect, trash_dir, trashed_in_session,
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
        let root = match trash_dir() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("TrashGuard: cannot locate the Trash, nothing removed: {e}");
                return;
            }
        };
        for p in &self.0 {
            if !p.starts_with(&root) || p == &root {
                continue;
            }
            let removed = match fs::symlink_metadata(p) {
                Ok(m) if m.is_dir() => fs::remove_dir_all(p),
                Ok(_) => fs::remove_file(p),
                Err(_) => Ok(()),
            };
            if let Err(e) = removed {
                eprintln!(
                    "TrashGuard: could not remove {} from the Trash: {e}",
                    p.display()
                );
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

const LSOF: &str = "/usr/sbin/lsof";

/// Registers `o` for core's hardened `git -C dir <sub...>`.
fn with_git(env: FakeEnv, dir: &str, sub: &[&str], o: CmdOutput) -> FakeEnv {
    let mut args = vec!["-C", dir];
    args.extend(HARDENED);
    args.extend(sub);
    env.with_command("git", &args, o)
}

/// A FakeEnv whose `lsof` reports no files under the test paths.
fn env(home: &Path) -> FakeEnv {
    FakeEnv::new(home).with_command(LSOF, &[], out(true, "p1\nf3\nn/dev/null\n", ""))
}

fn rules(src: &str) -> Catalog {
    Catalog {
        rules: parse_rules(src).unwrap(),
        warnings: Vec::new(),
    }
}

/// A rule `id` with extra rule keys and the given inline-table `kind`.
fn rule_toml(id: &str, extra: &str, kind: &str) -> String {
    format!(
        r#"[[rule]]
id = "{id}"
category = "tool_caches"
risk = "green"
title = {{ en = "t" }}
description = {{ en = "d" }}
after_delete = {{ en = "a" }}
{extra}
kind = {kind}
"#
    )
}

/// A paths rule `id` over `path`, with extra rule keys.
fn paths_rule(id: &str, path: &str, extra: &str) -> String {
    paths_rule_n(id, &[path], extra)
}

fn paths_rule_n(id: &str, paths: &[&str], extra: &str) -> String {
    let list: Vec<String> = paths.iter().map(|p| format!("\"{p}\"")).collect();
    rule_toml(
        id,
        extra,
        &format!("{{ type = \"paths\", paths = [{}] }}", list.join(", ")),
    )
}

fn docker_rule() -> String {
    rule_toml("docker", "", r#"{ type = "docker" }"#)
}

const DOCKER_BUILD: [&str; 4] = ["builder", "prune", "-a", "-f"];

/// `docker context inspect` output of a Docker on this Mac.
const LOCAL_SOCK: &str = "unix:///var/run/docker.sock\n";

/// [`env`] with a `docker` on PATH whose active context is a local socket.
fn docker_env(home: &Path) -> FakeEnv {
    env(home).with_which("docker").with_command(
        "docker",
        &["context", "inspect"],
        out(true, LOCAL_SOCK, ""),
    )
}

fn docker_cmd() -> Action {
    Action::Command {
        program: "docker".into(),
        args: DOCKER_BUILD.map(String::from).to_vec(),
        env: Vec::new(),
    }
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
    let cat = rules(&paths_rule_n("c", &["~/a", "~/b"], ""));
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
fn worktree_with_new_ignored_file_after_scan_is_skipped() {
    let fx = git_setup();
    // `target` is ignored and an artifact; `.env` is ignored and is not.
    fs::write(fx.wt.join(".gitignore"), "target\n.env\n").unwrap();
    git(fx.h(), &fx.wt, &["add", "."]);
    git(fx.h(), &fx.wt, &["commit", "-m", "ignore env"]);
    git(fx.h(), &fx.wt, &["push"]);
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].blocked, None);
    // Not shown at scan, and lost with the worktree.
    fs::write(fx.wt.join(".env"), "SECRET=1").unwrap();
    let r = run(&findings, &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ChangedSinceScan)]
    );
    assert!(fx.wt.join(".env").exists());
    assert!(r.report.trashed.is_empty());
}

#[test]
fn new_ignored_file_in_tracked_bin_folder_after_scan_is_skipped() {
    let fx = git_setup();
    fs::create_dir_all(fx.wt.join("tools/bin")).unwrap();
    fs::write(fx.wt.join("tools/bin/run.sh"), "echo").unwrap();
    fs::write(fx.wt.join(".gitignore"), "target\n/bin/\n*.env\n").unwrap();
    git(fx.h(), &fx.wt, &["add", "."]);
    git(fx.h(), &fx.wt, &["commit", "-m", "tools"]);
    git(fx.h(), &fx.wt, &["push"]);
    fs::write(fx.wt.join("tools/bin/secret.env"), "SECRET=1").unwrap();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].blocked, None);
    fs::write(fx.wt.join("tools/bin/other.env"), "SECRET=2").unwrap();
    let r = run(&findings, &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ChangedSinceScan)]
    );
    assert!(fx.wt.join("tools/bin/other.env").exists());
    assert!(r.report.trashed.is_empty());
}

#[test]
fn worktree_with_ignored_file_shown_at_scan_is_cleaned() {
    let fx = git_setup();
    fs::write(fx.wt.join(".gitignore"), "target\n.env\n").unwrap();
    git(fx.h(), &fx.wt, &["add", "."]);
    git(fx.h(), &fx.wt, &["commit", "-m", "ignore env"]);
    git(fx.h(), &fx.wt, &["push"]);
    fs::write(fx.wt.join(".env"), "SECRET=1").unwrap();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    let r = run(&findings, &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert!(r.report.skipped.is_empty(), "{:?}", r.report.skipped);
    assert_eq!(r.report.trashed.len(), 1);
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
    // The scan, the revalidation, the dry run and the prune.
    assert!(
        env.runs()
            .iter()
            .any(|x| x.args.last().is_some_and(|a| a == "prune")),
        "{:?}",
        env.runs()
    );
    assert_all_git_hardened(&env);
}

#[test]
fn worktree_prune_failure_is_reported_after_trash() {
    let fx = git_setup();
    let cat = rules(WT_RULE);
    let repo = fx.repo.to_str().unwrap();
    // The dry run lists only this worktree's entry, so the real prune runs (and fails).
    let env = with_git(
        env(fx.h()),
        repo,
        &["worktree", "prune", "--dry-run", "--verbose"],
        out(
            true,
            "Removing worktrees/wt: gitdir file points to non-existent location\n",
            "",
        ),
    );
    let env = with_git(
        env,
        repo,
        &["worktree", "prune"],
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
    let env = FakeEnv::new(home.path()).with_command(LSOF, &[], out(true, &lsof, ""));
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
    let env = FakeEnv::new(home.path()).with_command(LSOF, &[], out(false, &lsof, "noise"));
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
    let env = FakeEnv::new(home.path()).with_command(LSOF, &[], out(true, &lsof, ""));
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
    let env = FakeEnv::new(home.path()).with_command(LSOF, &[], out(false, "", "denied"));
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
        LSOF,
        &["-n", "-P", "-F", "pn"],
        out(
            false,
            "p10\nf1\nn/a/b\nncwd-relative\np20\nf4\nn/c\n",
            "warn",
        ),
    );
    assert_eq!(
        open_files(&env).unwrap().files,
        vec![(10, PathBuf::from("/a/b")), (20, PathBuf::from("/c"))]
    );
    let empty = FakeEnv::new(home.path()).with_command(LSOF, &[], out(true, "  \n", ""));
    assert!(open_files(&empty).is_err());
    assert!(open_files(&FakeEnv::new(home.path())).is_err());
}

#[test]
fn process_list_failure_blocks_every_action() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let env = docker_env(home.path()).with_process_error();
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let cfg = Config::default_for(home.path());
    let cmd = Action::Command {
        program: "docker".into(),
        args: vec!["builder".into(), "prune".into()],
        env: Vec::new(),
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
    let env = docker_env(home.path()).with_command(
        "docker",
        &["builder", "prune"],
        out(false, "", "daemon down"),
    );
    let cat = rules(&docker_rule());
    let cfg = Config::default_for(home.path());
    let f = finding("docker:build-cache", "docker", docker_cmd(), 5000);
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
    let env =
        docker_env(home.path()).with_command("docker", &["builder", "prune"], out(true, "ok", ""));
    let cat = rules(&docker_rule());
    let cfg = Config::default_for(home.path());
    let cmd = |p: &str| Action::Command {
        program: p.into(),
        args: DOCKER_BUILD.map(String::from).to_vec(),
        env: Vec::new(),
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
    let env = docker_env(home.path()).with_command("docker", &[], out(true, "", ""));
    let cat = rules(&format!(
        "{}{}",
        paths_rule_n("c", &["~/small", "~/big"], ""),
        docker_rule()
    ));
    let cfg = Config::default_for(home.path());
    let fs_ = [
        finding("small", "c", trash_action(&[&small]), 10),
        finding("big", "c", trash_action(&[&big]), 1000),
        finding("cmd", "docker", docker_cmd(), 1),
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
    assert!(!small.exists() && !big.exists());
}

fn docker_finding(key: &str, args: &[&str], bytes: u64, detail: &[&str]) -> Finding {
    let mut f = finding(
        &format!("docker:{key}"),
        "docker",
        Action::Command {
            program: "docker".into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            env: Vec::new(),
        },
        bytes,
    );
    f.detail = detail.iter().map(|d| Localized::plain(*d)).collect();
    f
}

const VOLUME_PRUNE: [&str; 4] = ["volume", "prune", "-a", "-f"];

/// The docker clean commands (`prune`, `container rm`) `env` ran, as `args[0]`
/// (`volume`, `container`, ...).
fn prunes_run(env: &FakeEnv) -> Vec<String> {
    env.runs()
        .into_iter()
        .filter(|r| {
            r.program == "docker" && r.args.get(1).is_some_and(|a| a == "prune" || a == "rm")
        })
        .map(|r| r.args[0].clone())
        .collect()
}

#[test]
fn docker_volumes_pruned_before_containers() {
    let home = tempfile::tempdir().unwrap();
    let env = docker_env(home.path())
        .with_command("docker", &["volume", "ls"], out(true, "vol_a\n", ""))
        .with_command(
            "docker",
            &["ps", "-a", "-q"],
            out(true, &format!("{ID_A}\n"), ""),
        )
        .with_command("docker", &[], out(true, "", ""));
    let cat = rules(&docker_rule());
    let cfg = Config::default_for(home.path());
    // Containers are the largest: bytes order alone would prune them first.
    let fs_ = [
        docker_finding("containers", &["container", "rm", ID_A], 9000, &[ID_A]),
        docker_finding("build-cache", &DOCKER_BUILD, 500, &[]),
        docker_finding("images", &["image", "prune", "-a", "-f"], 1000, &[]),
        docker_finding("volumes", &VOLUME_PRUNE, 10, &["vol_a"]),
    ];
    let r = run(&fs_, &cat, &env, &cfg, false);
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert!(r.report.skipped.is_empty(), "{:?}", r.report.skipped);
    assert_eq!(
        prunes_run(&env),
        ["volume", "image", "builder", "container"]
    );
}

#[test]
fn docker_volume_list_grown_since_scan_is_skipped() {
    let home = tempfile::tempdir().unwrap();
    let env = docker_env(home.path())
        .with_command(
            "docker",
            &["volume", "ls"],
            out(true, "vol_a\npgdata\n", ""),
        )
        .with_command("docker", &[], out(true, "", ""));
    let cat = rules(&docker_rule());
    let cfg = Config::default_for(home.path());
    let fs_ = [docker_finding("volumes", &VOLUME_PRUNE, 10, &["vol_a"])];
    let r = run(&fs_, &cat, &env, &cfg, false);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ChangedSinceScan)]
    );
    assert!(prunes_run(&env).is_empty(), "{:?}", env.runs());
    assert_eq!(r.report.freed_bytes, 0);
}

#[test]
fn docker_volume_list_unreadable_is_skipped() {
    let home = tempfile::tempdir().unwrap();
    let env = docker_env(home.path())
        .with_command("docker", &["volume", "ls"], out(false, "", "daemon down"))
        .with_command("docker", &[], out(true, "", ""));
    let cat = rules(&docker_rule());
    let cfg = Config::default_for(home.path());
    let fs_ = [docker_finding("volumes", &VOLUME_PRUNE, 10, &["vol_a"])];
    let r = run(&fs_, &cat, &env, &cfg, false);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::NoAccess)]
    );
    assert!(prunes_run(&env).is_empty(), "{:?}", env.runs());
}

const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ID_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// A local Docker whose stopped containers are `stopped`, with one reclaimable
/// container group; any other docker command succeeds.
fn containers_env(home: &Path, stopped: &[&str]) -> FakeEnv {
    let ids: String = stopped.iter().map(|id| format!("{id}\n")).collect();
    docker_env(home)
        .with_command(
            "docker",
            &["system", "df"],
            out(
                true,
                r#"{"Type":"Containers","Size":"10MB","Reclaimable":"10MB (100%)"}"#,
                "",
            ),
        )
        .with_command("docker", &["ps", "-a", "-q"], out(true, &ids, ""))
        .with_command("docker", &[], out(true, "", ""))
}

/// The `docker container rm` commands `env` ran, as their argument lists.
fn container_rms(env: &FakeEnv) -> Vec<Vec<String>> {
    env.runs()
        .into_iter()
        .filter(|r| r.program == "docker" && r.args.starts_with(&["container".into(), "rm".into()]))
        .map(|r| r.args)
        .collect()
}

#[test]
fn containers_removed_by_shown_ids() {
    let home = tempfile::tempdir().unwrap();
    let env = containers_env(home.path(), &[ID_A, ID_B]);
    let cat = rules(&docker_rule());
    let cfg = Config::default_for(home.path());
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let r = run(&findings, &cat, &env, &cfg, false);
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert!(r.report.skipped.is_empty(), "{:?}", r.report.skipped);
    assert_eq!(container_rms(&env), [["container", "rm", ID_A, ID_B]]);
    assert!(
        env.runs().iter().all(|x| !x.args.contains(&"prune".into())),
        "{:?}",
        env.runs()
    );
}

#[test]
fn container_rm_with_unshown_id_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let live = containers_env(home.path(), &[ID_A, ID_B]);
    let cat = rules(&docker_rule());
    let cfg = Config::default_for(home.path());
    let changed = SkipReason::Blocked(BlockReason::ChangedSinceScan);
    // An id in the command that the detail lines did not show.
    let unshown = docker_finding("containers", &["container", "rm", ID_A, ID_B], 10, &[ID_A]);
    // Shown lines that the command does not match one for one.
    let fewer = docker_finding("containers", &["container", "rm", ID_A], 10, &[ID_A, ID_B]);
    let twice = docker_finding(
        "containers",
        &["container", "rm", ID_A, ID_A],
        10,
        &[ID_A, ID_B],
    );
    let r = run(&[unshown, fewer, twice], &cat, &live, &cfg, false);
    assert_eq!(skipped(&r.report), vec![changed; 3]);
    assert!(container_rms(&live).is_empty(), "{:?}", live.runs());
    // A container list that cannot be read refuses too.
    let unreadable = docker_env(home.path())
        .with_command("docker", &["ps"], out(false, "", "daemon down"))
        .with_command("docker", &[], out(true, "", ""));
    let f = docker_finding("containers", &["container", "rm", ID_A], 10, &[ID_A]);
    let r = run(&[f], &cat, &unreadable, &cfg, false);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::NoAccess)]
    );
    assert!(container_rms(&unreadable).is_empty());
    // Only full container ids are accepted after `container rm`.
    for args in [
        &["container", "rm", "-f", ID_A][..],
        &["container", "rm", "aaaa"],
        &["container", "rm"],
        &["container", "prune", "-f"],
    ] {
        let f = docker_finding("containers", args, 10, &[ID_A]);
        let r = run(&[f], &cat, &live, &cfg, false);
        assert_eq!(
            skipped(&r.report),
            vec![SkipReason::Blocked(BlockReason::RuleMismatch)],
            "{args:?}"
        );
    }
    assert!(container_rms(&live).is_empty(), "{:?}", live.runs());
}

#[test]
fn shown_container_no_longer_stopped_is_refused() {
    let home = tempfile::tempdir().unwrap();
    // B was restarted (or removed) after the scan: only A is still stopped.
    let live = containers_env(home.path(), &[ID_A]);
    let cat = rules(&docker_rule());
    let cfg = Config::default_for(home.path());
    let f = docker_finding(
        "containers",
        &["container", "rm", ID_A, ID_B],
        10,
        &[ID_A, ID_B],
    );
    let r = run(&[f], &cat, &live, &cfg, false);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ChangedSinceScan)]
    );
    assert!(container_rms(&live).is_empty(), "{:?}", live.runs());
}

#[test]
fn new_stopped_container_after_scan_is_not_removed() {
    let home = tempfile::tempdir().unwrap();
    let cat = rules(&docker_rule());
    let cfg = Config::default_for(home.path());
    let findings = scan(&cat, &containers_env(home.path(), &[ID_A]), &cfg);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let later = containers_env(home.path(), &[ID_C, ID_A]);
    let r = run(&findings, &cat, &later, &cfg, false);
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert!(r.report.skipped.is_empty(), "{:?}", r.report.skipped);
    assert_eq!(container_rms(&later), [["container", "rm", ID_A]]);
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
    let cat = rules(&paths_rule_n("c", &["~/tool", "~/link"], ""));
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
fn block_reason_counts_use_label_form() {
    let u = BlockReason::Uncommitted { files: 2 };
    assert_eq!(u.message(Lang::En), "Uncommitted files: 2");
    assert_eq!(u.message(Lang::Ru), "Незакоммиченных файлов: 2");
    assert_eq!(u.message(Lang::Et), "Sissekandmata faile: 2");
    let p = BlockReason::Unpushed { commits: 3 };
    assert_eq!(p.message(Lang::Et), "Üles lükkamata commit'e: 3");
}

#[test]
fn every_block_reason_is_translated() {
    let all = [
        BlockReason::AppRunning { app: "X".into() },
        BlockReason::Uncommitted { files: 1 },
        BlockReason::Unpushed { commits: 1 },
        BlockReason::InUse { pid: 1 },
        BlockReason::NoAccess,
        BlockReason::NotWritable,
        BlockReason::Protected,
        BlockReason::ProcessCheckUnavailable,
        BlockReason::RuleMismatch,
        BlockReason::ChangedSinceScan,
    ];
    for b in all {
        let en = b.message(Lang::En);
        assert_ne!(en, b.message(Lang::Ru), "{b:?}");
        assert_ne!(en, b.message(Lang::Et), "{b:?}");
    }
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
    let item = |p: &Path| {
        let m = fs::symlink_metadata(p).ok();
        TrashedItem {
            finding_id: "f".into(),
            original: PathBuf::from("/orig"),
            in_trash: p.to_path_buf(),
            bytes: 1,
            dev: m.as_ref().map(|m| m.dev()),
            ino: m.as_ref().map(|m| m.ino()),
        }
    };
    let expected = allocated_size(&inside).bytes + allocated_size(&inside_link).bytes;
    let mut journal = Journal::create(&tmp.path().join("logs")).unwrap();
    let report = purge_trashed(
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
    assert_eq!(report.bytes, expected);
    assert_eq!(report.removed.len(), 2);
    assert_eq!(report.skipped.len(), 4);
    assert!(report.failed.is_empty());
    let text = fs::read_to_string(journal.path()).unwrap();
    assert_eq!(text.matches(r#""event":"purged""#).count(), 2, "{text}");
}

#[test]
fn purge_requires_matching_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Trash");
    let (swapped, unknown) = (root.join("swapped"), root.join("unknown"));
    blob(&swapped, 4096);
    blob(&unknown, 4096);
    let m = fs::symlink_metadata(&swapped).unwrap();
    let item = |p: &Path, dev: Option<u64>, ino: Option<u64>| TrashedItem {
        finding_id: "f".into(),
        original: PathBuf::from("/orig"),
        in_trash: p.to_path_buf(),
        bytes: 1,
        dev,
        ino,
    };
    let mut journal = Journal::create(&tmp.path().join("logs")).unwrap();
    let report = purge_trashed(
        &[
            // Same name, different inode: not the item Tidyroot trashed.
            item(&swapped, Some(m.dev()), Some(m.ino() + 1)),
            // Older journal line without identity.
            item(&unknown, None, None),
        ],
        &root,
        &mut journal,
    );
    assert_eq!(report.bytes, 0);
    assert_eq!(report.skipped.len(), 2);
    assert!(purgeable(&[item(&swapped, Some(m.dev()), Some(m.ino() + 1))], &root).is_empty());
    assert!(swapped.join("data").exists());
    assert!(unknown.join("data").exists());
}

#[test]
fn trashed_item_records_identity() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target, 4096);
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let r = run(&[f], &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(r.report.trashed.len(), 1);
    let t = &r.report.trashed[0];
    let m = fs::symlink_metadata(&t.in_trash).unwrap();
    assert_eq!((t.dev, t.ino), (Some(m.dev()), Some(m.ino())));
}

#[test]
fn main_worktree_as_path_is_rule_mismatch() {
    let fx = git_setup();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let f = finding(
        "wt:repo",
        "wt",
        Action::Worktree {
            repo: fx.repo.clone(),
            path: fx.repo.clone(),
        },
        4096,
    );
    let r = run(&[f], &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::RuleMismatch)]
    );
    assert!(fx.repo.join(".git").is_dir());
    assert!(r.report.trashed.is_empty());
}

#[test]
fn worktree_under_wrong_rule_kind_is_rule_mismatch() {
    let fx = git_setup();
    let cat = rules(&paths_rule("c", "~/src/wt", ""));
    let env = env(fx.h());
    let cfg = fx.config();
    let f = finding(
        "c:wt",
        "c",
        Action::Worktree {
            repo: fx.repo.clone(),
            path: fx.wt.clone(),
        },
        4096,
    );
    let r = run(&[f], &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::RuleMismatch)]
    );
    assert!(fx.wt.exists());
}

#[test]
fn worktree_locked_after_scan_is_blocked() {
    let fx = git_setup();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    assert_eq!(findings.len(), 1);
    git(
        fx.h(),
        &fx.repo,
        &["worktree", "lock", fx.wt.to_str().unwrap()],
    );
    let r = run(&findings, &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::RuleMismatch)]
    );
    assert!(fx.wt.exists());
}

#[test]
fn command_not_matching_rule_is_not_run() {
    let home = tempfile::tempdir().unwrap();
    let victim = home.path().join("victim");
    blob(&victim, 4096);
    let env = docker_env(home.path())
        .with_which("rm")
        .with_command("docker", &[], out(true, "", ""))
        .with_command("rm", &[], out(true, "", ""));
    let cat = rules(&format!(
        "{}{}",
        docker_rule(),
        paths_rule("c", "~/victim", "")
    ));
    let cfg = Config::default_for(home.path());
    let cmd = |program: &str, args: &[&str]| Action::Command {
        program: program.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        env: Vec::new(),
    };
    let fs_ = [
        finding(
            "a",
            "docker",
            cmd("rm", &["-rf", victim.to_str().unwrap()]),
            5,
        ),
        finding(
            "b",
            "docker",
            cmd("docker", &["system", "prune", "-a", "-f"]),
            4,
        ),
        finding("c", "c", docker_cmd(), 3),
    ];
    let r = run(&fs_, &cat, &env, &cfg, false);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::RuleMismatch); 3]
    );
    assert!(!r.journal.contains("command_run"), "{}", r.journal);
    assert_eq!(r.report.freed_bytes, 0);
}

#[test]
fn commands_of_each_strategy_are_accepted() {
    let home = tempfile::tempdir().unwrap();
    let env = docker_env(home.path())
        .with_which("brew")
        .with_which("ollama");
    let cat = rules(&format!(
        "{}{}{}",
        rule_toml("brew", "", r#"{ type = "brew" }"#),
        rule_toml("ollama", "", r#"{ type = "ollama" }"#),
        docker_rule()
    ));
    let cfg = Config::default_for(home.path());
    let ctx = ScanCtx {
        env: &env,
        config: &cfg,
    };
    let check_env = |rule: &str, program: &str, args: &[&str], vars: &[(&str, &str)]| {
        let a = Action::Command {
            program: program.into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            env: vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        revalidate(&finding("x", rule, a, 1), cat.get(rule).unwrap(), &ctx)
    };
    let check = |rule: &str, program: &str, args: &[&str]| {
        let vars: &[(&str, &str)] = if program == "brew" { &BREW_ENV } else { &[] };
        check_env(rule, program, args, vars)
    };
    let mismatch = Err(SkipReason::Blocked(BlockReason::RuleMismatch));
    assert_eq!(check("brew", "brew", &BREW_CLEANUP), Ok(()));
    assert_eq!(check("brew", "brew", &["uninstall", "git"]), mismatch);
    // The environment is part of the binding: autoremove must stay off.
    assert_eq!(check_env("brew", "brew", &BREW_CLEANUP, &[]), mismatch);
    assert_eq!(
        check_env(
            "brew",
            "brew",
            &BREW_CLEANUP,
            &[("HOMEBREW_NO_AUTOREMOVE", "0")]
        ),
        mismatch
    );
    assert_eq!(
        check_env(
            "brew",
            "brew",
            &BREW_CLEANUP,
            &[BREW_ENV[0], ("HOMEBREW_PREFIX", "/tmp")]
        ),
        mismatch
    );
    assert_eq!(check("docker", "docker", &DOCKER_BUILD), Ok(()));
    assert_eq!(
        check_env("docker", "docker", &DOCKER_BUILD, &[("DOCKER_HOST", "x")]),
        mismatch
    );
    assert_eq!(check("ollama", "ollama", &["rm", "llama3:8b"]), Ok(()));
    assert_eq!(
        check_env("ollama", "ollama", &["rm", "llama3:8b"], &BREW_ENV),
        mismatch
    );
    assert_eq!(check("ollama", "ollama", &["rm", "-f"]), mismatch);
    assert_eq!(check("ollama", "ollama", &["rm", ""]), mismatch);
    assert_eq!(check("ollama", "ollama", &["rm", "a", "b"]), mismatch);
    assert_eq!(check("ollama", "brew", &BREW_CLEANUP), mismatch);
}

const BREW_CLEANUP: [&str; 3] = ["cleanup", "--prune=all", "-s"];
const BREW_ENV: [(&str, &str); 1] = [("HOMEBREW_NO_AUTOREMOVE", "1")];

#[test]
fn brew_cleanup_runs_with_autoremove_off() {
    let home = tempfile::tempdir().unwrap();
    let env = env(home.path())
        .with_which("brew")
        .with_command("brew", &[], out(true, "", ""));
    let cat = rules(&rule_toml("brew", "", r#"{ type = "brew" }"#));
    let cfg = Config::default_for(home.path());
    let a = Action::Command {
        program: "brew".into(),
        args: BREW_CLEANUP.map(String::from).to_vec(),
        env: vec![("HOMEBREW_NO_AUTOREMOVE".into(), "1".into())],
    };
    let r = run(
        &[finding("brew:cache", "brew", a, 10)],
        &cat,
        &env,
        &cfg,
        false,
    );
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert!(r.report.skipped.is_empty(), "{:?}", r.report.skipped);
    let brew: Vec<_> = env
        .runs()
        .into_iter()
        .filter(|x| x.program == "brew")
        .collect();
    assert_eq!(brew.len(), 1, "{brew:?}");
    assert_eq!(brew[0].args, BREW_CLEANUP);
    assert_eq!(
        brew[0].env,
        [("HOMEBREW_NO_AUTOREMOVE".to_string(), "1".to_string())]
    );
}

#[test]
fn trash_path_outside_rule_scope_is_rule_mismatch() {
    let home = tempfile::tempdir().unwrap();
    let (a, b) = (home.path().join("a"), home.path().join("b"));
    blob(&a, 4096);
    blob(&b, 4096);
    let cat = rules(&format!("{}{}", paths_rule("c", "~/a", ""), docker_rule()));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let fs_ = [
        finding("c:ab", "c", trash_action(&[&a, &b]), 2),
        finding("docker:b", "docker", trash_action(&[&b]), 1),
    ];
    let r = run(&fs_, &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::RuleMismatch); 2]
    );
    assert!(a.exists() && b.exists());
}

/// Delegates to `FakeEnv`, but creates `appear` when lsof runs, which happens
/// inside revalidation, after the existing paths were vetted.
struct AppearDuringCheck {
    inner: FakeEnv,
    appear: PathBuf,
}

impl Env for AppearDuringCheck {
    fn home(&self) -> &Path {
        self.inner.home()
    }
    fn which(&self, cmd: &str) -> Option<PathBuf> {
        self.inner.which(cmd)
    }
    fn run(&self, program: &str, args: &[&str], cwd: Option<&Path>) -> io::Result<CmdOutput> {
        self.run_env(program, args, cwd, &[])
    }
    fn run_env(
        &self,
        program: &str,
        args: &[&str],
        cwd: Option<&Path>,
        envs: &[(&str, &str)],
    ) -> io::Result<CmdOutput> {
        self.run_clean_env(program, args, cwd, envs, &[])
    }
    fn run_clean_env(
        &self,
        program: &str,
        args: &[&str],
        cwd: Option<&Path>,
        envs: &[(&str, &str)],
        remove: &[&str],
    ) -> io::Result<CmdOutput> {
        if program == LSOF {
            blob(&self.appear, 4096);
        }
        self.inner.run_clean_env(program, args, cwd, envs, remove)
    }
    fn processes(&self) -> io::Result<Vec<ProcessInfo>> {
        self.inner.processes()
    }
    fn raw_app_last_used(&self, app: &Path) -> LastUsed {
        self.inner.raw_app_last_used(app)
    }
    fn now(&self) -> SystemTime {
        self.inner.now()
    }
    fn applications_dirs(&self) -> Vec<PathBuf> {
        self.inner.applications_dirs()
    }
    fn var(&self, name: &str) -> Option<String> {
        self.inner.var(name)
    }
}

#[test]
fn path_appearing_after_revalidation_is_untouched() {
    let home = tempfile::tempdir().unwrap();
    let (a, b) = (home.path().join("a"), home.path().join("b"));
    blob(&a, 4096);
    let env = AppearDuringCheck {
        inner: env(home.path()),
        appear: b.clone(),
    };
    let cat = rules(&paths_rule_n("c", &["~/a", "~/b"], ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:ab", "c", trash_action(&[&a, &b]), 1);
    let mut journal = Journal::create(&home.path().join("logs")).unwrap();
    let ctx = ScanCtx {
        env: &env,
        config: &cfg,
    };
    let r = clean(
        &[f],
        &cat,
        &ctx,
        &CleanOptions { permanent: true },
        &mut journal,
        &mut |_| {},
    );
    assert!(r.failed.is_empty(), "{:?}", r.failed);
    assert!(!a.exists());
    assert!(
        b.join("data").exists(),
        "a path not vetted must not be touched"
    );
}

/// `revalidate` of a one-path Trash finding under `rule`.
fn check_path(
    cat: &Catalog,
    rule: &str,
    env: &FakeEnv,
    cfg: &Config,
    p: &Path,
) -> Result<(), SkipReason> {
    let ctx = ScanCtx { env, config: cfg };
    revalidate(
        &finding("x", rule, trash_action(&[p]), 1),
        cat.get(rule).unwrap(),
        &ctx,
    )
}

/// Like [`check_path`] for an unused-apps finding: revalidation re-checks the
/// app's last use, so the finding lists its `.app` (`bundle`) along with `p`.
fn check_app_path(
    cat: &Catalog,
    env: &FakeEnv,
    cfg: &Config,
    bundle: &Path,
    p: &Path,
) -> Result<(), SkipReason> {
    let ctx = ScanCtx { env, config: cfg };
    let paths: Vec<&Path> = if p == bundle {
        vec![p]
    } else {
        vec![bundle, p]
    };
    revalidate(
        &finding("x", "apps", trash_action(&paths), 1),
        cat.get("apps").unwrap(),
        &ctx,
    )
}

/// An `env` whose Spotlight indexes every volume, so `(null)` means "never used".
fn indexed_env(home: &Path) -> FakeEnv {
    env(home).with_command(
        "/usr/bin/mdutil",
        &["-s"],
        out(true, "/:\n\tIndexing enabled. \n", ""),
    )
}

const MISMATCH: Result<(), SkipReason> = Err(SkipReason::Blocked(BlockReason::RuleMismatch));

#[test]
fn artifacts_scope() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let src = h.join("src");
    let (p, q, other) = (src.join("p"), src.join("q"), h.join("other/p"));
    for d in [&p, &other] {
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("Cargo.toml"), "").unwrap();
    }
    for t in [
        p.join("target"),
        p.join("build"),
        q.join("target"),
        other.join("target"),
    ] {
        blob(&t, 4096);
    }
    let cat = rules(&rule_toml(
        "art",
        "",
        r#"{ type = "project_artifacts", artifacts = [{ dir = "target", markers = ["Cargo.toml"] }] }"#,
    ));
    let env = env(h);
    let cfg = Config {
        project_roots: vec![src.clone()],
        unused_app_days: 60,
        permanent_delete: false,
        language: None,
    };
    let c = |path: &Path| check_path(&cat, "art", &env, &cfg, path);
    assert_eq!(c(&p.join("target")), Ok(()));
    assert_eq!(c(&p.join("build")), MISMATCH, "not an artifact name");
    assert_eq!(c(&q.join("target")), MISMATCH, "no marker");
    assert_eq!(c(&other.join("target")), MISMATCH, "outside project roots");
}

#[test]
fn versioned_scope() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let versions = h.join(".sdk/versions");
    for v in ["1.0", "2.0"] {
        blob(&versions.join(v), 4096);
    }
    std::os::unix::fs::symlink(versions.join("2.0"), h.join(".sdk/current")).unwrap();
    blob(&h.join(".other/1.0"), 4096);
    let cat = rules(&rule_toml(
        "ver",
        "",
        r#"{ type = "versioned", parents = ["~/.sdk/versions"], keep = "current_symlink" }"#,
    ));
    let env = env(h);
    let cfg = Config::default_for(h);
    blob(&versions.join("1.0/inner"), 4096);
    let c = |path: &Path| check_path(&cat, "ver", &env, &cfg, path);
    assert_eq!(c(&versions.join("1.0")), Ok(()));
    assert_eq!(c(&versions.join("2.0")), MISMATCH, "current version");
    assert_eq!(
        c(&versions.join("1.0/inner")),
        MISMATCH,
        "not a direct child"
    );
    assert_eq!(c(&h.join(".other/1.0")), MISMATCH, "other parent");
}

#[test]
fn vscode_scope() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let ext = h.join(".vscode/extensions");
    blob(&ext.join("used-1.0"), 4096);
    blob(&ext.join("old-0.9"), 4096);
    blob(&ext.join("unlisted-0.1"), 4096);
    fs::write(ext.join(".obsolete"), r#"{"old-0.9":true}"#).unwrap();
    fs::write(
        ext.join("extensions.json"),
        r#"[{"relativeLocation":"used-1.0"}]"#,
    )
    .unwrap();
    let cat = rules(&rule_toml(
        "vsc",
        "",
        r#"{ type = "vscode_obsolete", extensions_dir = "~/.vscode/extensions" }"#,
    ));
    let env = env(h);
    let cfg = Config::default_for(h);
    let c = |path: &Path| check_path(&cat, "vsc", &env, &cfg, path);
    assert_eq!(c(&ext.join("old-0.9")), Ok(()));
    assert_eq!(c(&ext.join("used-1.0")), MISMATCH, "referenced");
    assert_eq!(c(&ext.join("unlisted-0.1")), MISMATCH, "not obsolete");
    assert_eq!(c(&ext.join("old-0.9/data")), MISMATCH, "not a direct child");
}

#[test]
fn unused_apps_scope() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let apps = h.join("Applications");
    for b in ["Foo.app", "Bar.app"] {
        fs::create_dir_all(apps.join(b).join("Contents")).unwrap();
        fs::write(apps.join(b).join("Contents/Info.plist"), "").unwrap();
    }
    blob(&h.join("Library/Foo/cache"), 4096);
    blob(&h.join("Library/Bar"), 4096);
    let cat = rules(&rule_toml(
        "apps",
        "",
        r#"{ type = "unused_apps", apps = [{ name = "Foo", bundle = "Foo.app", leftovers = ["~/Library/Foo"] }] }"#,
    ));
    let env = indexed_env(h).with_applications_dir(&apps);
    let cfg = Config::default_for(h);
    let c = |path: &Path| check_app_path(&cat, &env, &cfg, &apps.join("Foo.app"), path);
    assert_eq!(c(&apps.join("Foo.app")), Ok(()));
    assert_eq!(c(&h.join("Library/Foo")), Ok(()));
    assert_eq!(c(&h.join("Library/Foo/cache")), Ok(()));
    assert_eq!(c(&apps.join("Bar.app")), MISMATCH, "other bundle");
    assert_eq!(c(&h.join("Library/Bar")), MISMATCH, "other leftover");
}

#[test]
fn purge_failure_is_journaled() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Trash");
    let stuck = root.join("stuck");
    fs::create_dir_all(&stuck).unwrap();
    fs::write(stuck.join("data"), "x").unwrap();
    let m = fs::symlink_metadata(&stuck).unwrap();
    let item = TrashedItem {
        finding_id: "f".into(),
        original: PathBuf::from("/orig"),
        in_trash: stuck.clone(),
        bytes: 1,
        dev: Some(m.dev()),
        ino: Some(m.ino()),
    };
    let mut journal = Journal::create(&tmp.path().join("logs")).unwrap();
    // A read-only dir: its entries cannot be removed.
    fs::set_permissions(&stuck, fs::Permissions::from_mode(0o555)).unwrap();
    let report = purge_trashed(std::slice::from_ref(&item), &root, &mut journal);
    fs::set_permissions(&stuck, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(report.bytes, 0);
    assert!(report.removed.is_empty());
    assert_eq!(report.failed.len(), 1);
    assert!(report.failed[0].1.contains("purge"), "{:?}", report.failed);
    let text = fs::read_to_string(journal.path()).unwrap();
    assert!(text.contains(r#""event":"failed""#), "{text}");
}

#[test]
fn unused_apps_leftover_symlink_traversal_is_rule_mismatch() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let apps = h.join("Applications");
    fs::create_dir_all(apps.join("Foo.app/Contents")).unwrap();
    fs::write(apps.join("Foo.app/Contents/Info.plist"), "").unwrap();
    let projects = h.join("projects");
    blob(&projects.join("x"), 4096);
    let leftover = h.join("Library/Foo");
    blob(&leftover.join("cache"), 4096);
    std::os::unix::fs::symlink(&projects, leftover.join("data")).unwrap();
    std::os::unix::fs::symlink(projects.join("x"), leftover.join("link")).unwrap();
    // Points back inside the leftover: only the component walk rejects it.
    std::os::unix::fs::symlink(leftover.join("cache"), leftover.join("alias")).unwrap();
    let cat = rules(&rule_toml(
        "apps",
        "",
        r#"{ type = "unused_apps", apps = [{ name = "Foo", bundle = "Foo.app", leftovers = ["~/Library/Foo"] }] }"#,
    ));
    let env = indexed_env(h).with_applications_dir(&apps);
    let cfg = Config::default_for(h);
    let c = |path: &Path| check_app_path(&cat, &env, &cfg, &apps.join("Foo.app"), path);
    assert_eq!(c(&leftover.join("cache/data")), Ok(()));
    assert_eq!(
        c(&leftover.join("data/x")),
        MISMATCH,
        "through a symlinked dir"
    );
    assert_eq!(
        c(&leftover.join("link")),
        MISMATCH,
        "symlink not produced by the scan"
    );
    assert_eq!(
        c(&leftover.join("alias/data")),
        MISMATCH,
        "through a symlink inside the leftover"
    );
    let forged = leftover.join("data/x");
    let r = run(
        &[finding("apps:x", "apps", trash_action(&[&forged]), 1)],
        &cat,
        &env,
        &cfg,
        true,
    );
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::RuleMismatch)]
    );
    assert!(projects.join("x/data").exists());
}

fn artifacts_fixture() -> (tempfile::TempDir, Catalog, Config) {
    let home = tempfile::tempdir().unwrap();
    let src = home.path().join("src");
    fs::create_dir_all(&src).unwrap();
    let cat = rules(&rule_toml(
        "art",
        "",
        r#"{ type = "project_artifacts", artifacts = [{ dir = "target", markers = ["Cargo.toml"] }, { dir = "node_modules", markers = ["package.json"] }] }"#,
    ));
    let cfg = Config {
        project_roots: vec![src],
        unused_app_days: 60,
        permanent_delete: false,
        language: None,
    };
    (home, cat, cfg)
}

/// A project dir `p` with `marker` and an artifact dir `art` in it.
fn project(p: &Path, marker: &str, art: &str) {
    fs::create_dir_all(p).unwrap();
    fs::write(p.join(marker), "").unwrap();
    blob(&p.join(art), 4096);
}

#[test]
fn artifacts_root_symlink_traversal_is_rule_mismatch() {
    let (home, cat, cfg) = artifacts_fixture();
    let h = home.path();
    let elsewhere = h.join("elsewhere");
    project(&elsewhere.join("p"), "Cargo.toml", "target");
    std::os::unix::fs::symlink(&elsewhere, h.join("src/ext")).unwrap();
    let env = env(h);
    let forged = h.join("src/ext/p/target");
    assert_eq!(check_path(&cat, "art", &env, &cfg, &forged), MISMATCH);
    // A symlink pointing back inside the root: only the component walk rejects it.
    project(&h.join("src/real/p"), "Cargo.toml", "target");
    std::os::unix::fs::symlink(h.join("src/real"), h.join("src/alias")).unwrap();
    assert_eq!(
        check_path(&cat, "art", &env, &cfg, &h.join("src/alias/p/target")),
        MISMATCH
    );
    assert_eq!(
        check_path(&cat, "art", &env, &cfg, &h.join("src/real/p/target")),
        Ok(())
    );
    let r = run(
        &[finding("art:x", "art", trash_action(&[&forged]), 1)],
        &cat,
        &env,
        &cfg,
        true,
    );
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::RuleMismatch)]
    );
    assert!(elsewhere.join("p/target/data").exists());
}

#[test]
fn artifacts_scope_matches_scan_depth_and_node_modules() {
    let (home, cat, cfg) = artifacts_fixture();
    let h = home.path();
    let src = h.join("src");
    let env = env(h);
    let c = |path: &Path| check_path(&cat, "art", &env, &cfg, path);
    // The scan reports artifacts of dirs up to 8 levels below a root.
    let deep8 = src.join("1/2/3/4/5/6/7/8");
    let deep9 = src.join("1/2/3/4/5/6/7/8/9");
    project(&deep8, "Cargo.toml", "target");
    project(&deep9, "Cargo.toml", "target");
    assert_eq!(c(&deep8.join("target")), Ok(()));
    assert_eq!(c(&deep9.join("target")), MISMATCH, "deeper than the scan");
    // The scan never descends into node_modules, but reports node_modules itself.
    let p = src.join("p");
    project(&p, "package.json", "node_modules");
    project(&p.join("node_modules/q"), "Cargo.toml", "target");
    assert_eq!(c(&p.join("node_modules")), Ok(()));
    assert_eq!(
        c(&p.join("node_modules/q/target")),
        MISMATCH,
        "inside node_modules"
    );
}

#[test]
fn purgeable_matches_what_purge_removes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Trash");
    let (ok, gone, nested) = (root.join("ok"), root.join("gone"), root.join("d/nested"));
    blob(&ok, 4096);
    blob(&nested, 4096);
    let item = |p: &Path, identity: bool| {
        let m = fs::symlink_metadata(p).ok();
        TrashedItem {
            finding_id: "f".into(),
            original: PathBuf::from("/orig"),
            in_trash: p.to_path_buf(),
            bytes: 1,
            dev: m.as_ref().filter(|_| identity).map(|m| m.dev()),
            ino: m.as_ref().filter(|_| identity).map(|m| m.ino()),
        }
    };
    let items = [
        item(&ok, true),
        item(&gone, true),
        item(&nested, true),
        item(&ok, false),
    ];
    let p: Vec<_> = purgeable(&items, &root);
    assert_eq!(p, vec![&items[0]]);
    let mut journal = Journal::create(&tmp.path().join("logs")).unwrap();
    let report = purge_trashed(&items, &root, &mut journal);
    assert_eq!(report.removed, vec![items[0].clone()]);
    assert_eq!(report.skipped.len(), 3);
    assert!(!ok.exists());
}

// ---------- lsof locale, nested repos, scoped prune ----------

#[test]
fn lsof_runs_with_utf8_locale() {
    let home = tempfile::tempdir().unwrap();
    let env = env(home.path());
    open_files(&env).unwrap();
    let runs = env.runs();
    let lsof = runs.iter().find(|r| r.program == LSOF).unwrap();
    assert_eq!(lsof.args, ["-n", "-P", "-F", "pn"]);
    for var in ["LC_ALL", "LANG"] {
        assert!(
            lsof.env.iter().any(|(k, v)| k == var && v == "en_US.UTF-8"),
            "{var} not set to en_US.UTF-8: {:?}",
            lsof.env
        );
    }
}

#[test]
fn escaped_lsof_path_blocks_deletion() {
    let home = tempfile::tempdir().unwrap();
    // "tool-ф": lsof without a UTF-8 locale prints the Cyrillic bytes escaped.
    let target = home.path().join("tool-ф");
    blob(&target, 4096);
    let lsof = format!("p42\nf3\nn{}/tool-\\xd1\\x84/data\n", home.path().display());
    let env = FakeEnv::new(home.path()).with_command(LSOF, &[], out(true, &lsof, ""));
    // The real path is unknown: only the folder that surely holds it is kept.
    let open = open_files(&env).unwrap();
    assert!(open.files.is_empty(), "{open:?}");
    assert_eq!(open.unreadable, vec![home.path().to_path_buf()]);
    let cat = rules(&paths_rule("c", "~/tool-ф", ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let r = run(&[f], &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ProcessCheckUnavailable)]
    );
    assert!(target.exists());
}

/// A clone of the fixture's origin at `dir` (its `main` is pushed).
fn nested_clone(fx: &Fx, dir: &Path) {
    fs::create_dir_all(dir.parent().unwrap()).unwrap();
    git(
        fx.h(),
        dir.parent().unwrap(),
        &[
            "clone",
            fx.src.join("origin.git").to_str().unwrap(),
            dir.file_name().unwrap().to_str().unwrap(),
        ],
    );
}

/// The finding for the fixture's worktree `wt`.
fn wt_finding(findings: &[Finding], fx: &Fx) -> Finding {
    findings
        .iter()
        .find(|f| matches!(&f.action, Action::Worktree { path, .. } if path == &fx.wt))
        .cloned()
        .unwrap_or_else(|| panic!("no finding for {}: {findings:?}", fx.wt.display()))
}

#[test]
fn nested_dirty_worktree_blocks_outer() {
    let fx = git_setup();
    // `target/` is ignored build output for the outer worktree, so the outer
    // `git status` does not see anything inside it.
    let inner = fx.wt.join("target/deep/inner");
    fs::create_dir_all(inner.parent().unwrap()).unwrap();
    git(
        fx.h(),
        &fx.repo,
        &["worktree", "add", inner.to_str().unwrap(), "-b", "inner"],
    );
    git(fx.h(), &inner, &["push", "-u", "origin", "inner"]);
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    // Clean nested worktree: the outer one is offered.
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    assert_eq!(outer.blocked, None, "{:?}", outer.detail);

    // Dirtied after the scan: revalidation blocks the outer worktree.
    fs::write(inner.join("work.txt"), "work").unwrap();
    let r = run(std::slice::from_ref(&outer), &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::Uncommitted { files: 1 })]
    );
    assert!(r.report.trashed.is_empty());
    assert!(inner.join("work.txt").exists());

    // Dirty at scan: the outer worktree is blocked, and the detail names the nested path.
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    assert_eq!(
        outer.blocked,
        Some(BlockReason::Uncommitted { files: 1 }),
        "{:?}",
        outer.detail
    );
    let shown = inner.display().to_string();
    for lang in [Lang::En, Lang::Ru, Lang::Et] {
        assert!(
            outer.detail.iter().any(|d| d.get(lang).contains(&shown)),
            "{lang:?}: {:?}",
            outer.detail
        );
    }
}

/// Restores a directory's mode on drop, so a failed assertion cannot leave a
/// temp dir that cannot be cleaned up.
struct ModeGuard(PathBuf, u32);

impl Drop for ModeGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
    }
}

#[test]
fn trash_path_unreadable_after_scan_is_blocked() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target.join("data"), 4096);
    let cat = rules(&paths_rule("c", "~/tool", ""));
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let found = scan(&cat, &env, &cfg);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].blocked, None);

    let _g = ModeGuard(target.clone(), 0o755);
    fs::set_permissions(&target, fs::Permissions::from_mode(0o000)).unwrap();
    let ctx = ScanCtx {
        env: &env,
        config: &cfg,
    };
    assert_eq!(
        revalidate(&found[0], cat.get("c").unwrap(), &ctx),
        Err(SkipReason::Blocked(BlockReason::NoAccess))
    );

    let r = run(&found, &cat, &env, &cfg, false);
    let _t = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::NoAccess)]
    );
    assert!(r.report.trashed.is_empty());
    assert!(fs::symlink_metadata(&target).is_ok());
}

#[test]
fn nested_git_that_cannot_be_checked_blocks_worktree() {
    use std::os::unix::fs::PermissionsExt;
    let fx = git_setup();
    // `sub/` is ignored build output for the outer worktree.
    let sub = fx.wt.join("target/sub");
    nested_clone(&fx, &sub);
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let before = wt_finding(&scan(&cat, &env, &cfg), &fx);
    assert_eq!(before.blocked, None, "{:?}", before.detail);

    // Readable but not searchable: `lstat(sub/.git)` fails with EACCES.
    let _g = ModeGuard(sub.clone(), 0o755);
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o600)).unwrap();
    let after = wt_finding(&scan(&cat, &env, &cfg), &fx);
    assert_eq!(
        after.blocked,
        Some(BlockReason::NoAccess),
        "{:?}",
        after.detail
    );

    let r = run(std::slice::from_ref(&before), &cat, &env, &cfg, false);
    let _t = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::NoAccess)]
    );
    assert!(r.report.trashed.is_empty());
}

#[test]
fn nested_clean_repo_does_not_block() {
    let fx = git_setup();
    let inner = fx.wt.join("target/vendor/inner");
    nested_clone(&fx, &inner);
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    assert_eq!(outer.blocked, None, "{:?}", outer.detail);
    let r = run(&[outer], &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert!(r.report.skipped.is_empty(), "{:?}", r.report.skipped);
    assert_eq!(r.report.trashed.len(), 1);
    // The nested repo was really inspected.
    let inner = inner.to_str().unwrap();
    assert!(
        env.runs()
            .iter()
            .any(|x| x.program == "git" && x.args.windows(2).any(|w| w == ["-C", inner])),
        "{:?}",
        env.runs()
    );
}

/// Whether `git worktree list` of the fixture repo still lists `path` (which may
/// be gone; its parent must exist).
fn listed(fx: &Fx, path: &Path) -> bool {
    let canon = path
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join(path.file_name().unwrap());
    let list = git(fx.h(), &fx.repo, &["worktree", "list", "--porcelain"]);
    list.lines()
        .filter_map(|l| l.strip_prefix("worktree "))
        .any(|p| Path::new(p) == path || Path::new(p) == canon)
}

fn dry_run_ran(env: &FakeEnv) -> bool {
    env.runs().iter().any(|x| {
        x.program == "git"
            && x.args
                .ends_with(&["prune".into(), "--dry-run".into(), "--verbose".into()])
    })
}

fn real_prune_ran(env: &FakeEnv) -> bool {
    env.runs()
        .iter()
        .any(|x| x.program == "git" && x.args.last().is_some_and(|a| a == "prune"))
}

#[test]
fn prune_skipped_when_other_entries_would_go() {
    let fx = git_setup();
    // Another worktree whose folder is missing (e.g. on an unmounted disk).
    let other = fx.src.join("other");
    git(
        fx.h(),
        &fx.repo,
        &["worktree", "add", other.to_str().unwrap(), "-b", "other"],
    );
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    fs::remove_dir_all(&other).unwrap();
    let r = run(std::slice::from_ref(&outer), &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert_eq!(r.report.trashed.len(), 1);
    assert!(!fx.wt.exists());
    assert!(dry_run_ran(&env), "{:?}", env.runs());
    assert!(!real_prune_ran(&env), "{:?}", env.runs());
    // Nothing was pruned: the other worktree's entry and our own stale one remain.
    assert!(listed(&fx, &other));
    assert!(listed(&fx, &fx.wt));
    assert_eq!(r.report.notices.len(), 1, "{:?}", r.report.notices);
    let (id, msg) = &r.report.notices[0];
    assert_eq!(id, &outer.id);
    for lang in [Lang::En, Lang::Ru, Lang::Et] {
        assert!(!msg.get(lang).is_empty());
    }
    assert_ne!(msg.get(Lang::En), msg.get(Lang::Ru));
    assert_ne!(msg.get(Lang::En), msg.get(Lang::Et));
    assert!(r.journal.contains(r#""event":"notice""#), "{}", r.journal);
    assert!(r.journal.contains(msg.get(Lang::Ru)), "{}", r.journal);
}

#[test]
fn prune_runs_when_only_own_entry() {
    let fx = git_setup();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    let r = run(&[outer], &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert!(r.report.notices.is_empty(), "{:?}", r.report.notices);
    assert_eq!(r.report.trashed.len(), 1);
    assert!(dry_run_ran(&env), "{:?}", env.runs());
    assert!(real_prune_ran(&env), "{:?}", env.runs());
    assert!(!listed(&fx, &fx.wt));
}

#[test]
fn prune_skipped_when_dry_run_lists_nothing() {
    let fx = git_setup();
    let cat = rules(WT_RULE);
    let repo = fx.repo.to_str().unwrap();
    let env = with_git(
        env(fx.h()),
        repo,
        &["worktree", "prune", "--dry-run", "--verbose"],
        out(true, "", ""),
    );
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    let r = run(&[outer], &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(r.report.trashed.len(), 1);
    assert!(dry_run_ran(&env), "{:?}", env.runs());
    assert!(!real_prune_ran(&env), "{:?}", env.runs());
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert!(r.report.notices.is_empty(), "{:?}", r.report.notices);
}

#[test]
fn failed_dry_run_after_trash_is_a_notice() {
    let fx = git_setup();
    let cat = rules(WT_RULE);
    let repo = fx.repo.to_str().unwrap();
    let env = with_git(
        env(fx.h()),
        repo,
        &["worktree", "prune", "--dry-run", "--verbose"],
        out(false, "", "dry run broke"),
    );
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    let r = run(std::slice::from_ref(&outer), &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(r.report.trashed.len(), 1);
    assert!(!fx.wt.exists());
    assert!(!real_prune_ran(&env), "{:?}", env.runs());
    assert!(r.report.failed.is_empty(), "{:?}", r.report.failed);
    assert_eq!(r.report.notices.len(), 1, "{:?}", r.report.notices);
    let (id, msg) = &r.report.notices[0];
    assert_eq!(id, &outer.id);
    assert!(
        msg.get(Lang::En).contains("git worktree prune was not run"),
        "{msg:?}"
    );
    assert_ne!(msg.get(Lang::En), msg.get(Lang::Ru));
    assert_ne!(msg.get(Lang::En), msg.get(Lang::Et));
}

/// Both paths of a finding exist; the first sits in a read-only directory, so
/// moving or deleting it fails.
fn failure_stops_remaining_paths(permanent: bool) {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let ro = home.path().join("ro");
    let (a, b) = (ro.join("a"), home.path().join("b"));
    blob(&a, 4096);
    blob(&b, 4096);
    let cat = rules(&paths_rule_n("c", &["~/ro/a", "~/b"], ""));
    let f = finding("c:x", "c", trash_action(&[&a, &b]), 8192);
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
    let env = env(home.path());
    let cfg = Config::default_for(home.path());
    let r = run(&[f], &cat, &env, &cfg, permanent);
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).unwrap();
    let _guard = TrashGuard::of(&r.report);
    assert!(a.exists(), "the failed path stays");
    assert!(b.exists(), "the remaining path must not be touched");
    assert!(r.report.trashed.is_empty());
    assert_eq!(r.report.failed.len(), 1, "{:?}", r.report.failed);
    assert_eq!(r.report.notices.len(), 1, "{:?}", r.report.notices);
    let n = &r.report.notices[0].1;
    assert!(n.get(Lang::En).contains("remaining 1 path"), "{n:?}");
    assert!(n.get(Lang::Ru).contains("1"), "{n:?}");
    assert!(n.get(Lang::Et).contains("1"), "{n:?}");
    assert!(r.journal.contains("remaining 1 path"), "{}", r.journal);
}

#[test]
fn failure_stops_remaining_paths_of_finding() {
    failure_stops_remaining_paths(false);
    failure_stops_remaining_paths(true);
}

#[test]
fn nested_repo_ignored_files_are_shown_and_revalidated() {
    let fx = git_setup();
    let inner = fx.wt.join("target/vendor/inner");
    nested_clone(&fx, &inner);
    fs::write(inner.join(".git/info/exclude"), "*.secret\n").unwrap();
    fs::write(inner.join("a.secret"), "SECRET=1").unwrap();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    assert_eq!(outer.blocked, None, "{:?}", outer.detail);
    // Shown like the outer worktree's own ignored files, relative to it.
    for lang in [Lang::En, Lang::Ru, Lang::Et] {
        assert!(
            outer
                .detail
                .iter()
                .any(|d| d.get(lang).ends_with(": target/vendor/inner/a.secret")),
            "{lang:?}: {:?}",
            outer.detail
        );
    }
    // A nested ignored file not shown at scan blocks the clean.
    fs::write(inner.join("b.secret"), "SECRET=2").unwrap();
    let r = run(std::slice::from_ref(&outer), &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ChangedSinceScan)]
    );
    assert!(inner.join("b.secret").exists());
    // Once both were shown, the worktree is cleaned.
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    let r = run(&[outer], &cat, &env, &cfg, false);
    let _g2 = TrashGuard::of(&r.report);
    assert!(r.report.skipped.is_empty(), "{:?}", r.report.skipped);
    assert_eq!(r.report.trashed.len(), 1);
}

#[test]
fn repo_inside_nested_repos_ignored_folder_is_revalidated() {
    let fx = git_setup();
    // `vendor/` is ignored by the outer worktree, `build/` by the nested `a`.
    let common = fx.repo.join(".git/info/exclude");
    fs::write(&common, "vendor\n").unwrap();
    let a = fx.wt.join("vendor/a");
    nested_clone(&fx, &a);
    fs::write(a.join(".git/info/exclude"), "build\n").unwrap();
    let b = a.join("build/b");
    nested_clone(&fx, &b);
    fs::write(b.join(".git/info/exclude"), "*.secret\n").unwrap();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    assert_eq!(outer.blocked, None, "{:?}", outer.detail);
    // An ignored file of the deeper repository not shown at scan blocks the clean.
    fs::write(b.join("k.secret"), "SECRET=1").unwrap();
    let r = run(std::slice::from_ref(&outer), &cat, &env, &cfg, false);
    let _g = TrashGuard::of(&r.report);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ChangedSinceScan)]
    );
    assert!(r.report.trashed.is_empty());
    assert!(b.join("k.secret").exists());
}

#[test]
fn nested_walk_skipped_when_outer_already_blocked() {
    let fx = git_setup();
    let inner = fx.wt.join("target/vendor/inner");
    nested_clone(&fx, &inner);
    fs::write(fx.wt.join("dirty.txt"), "work").unwrap();
    let cat = rules(WT_RULE);
    let env = env(fx.h());
    let cfg = fx.config();
    let findings = scan(&cat, &env, &cfg);
    let outer = wt_finding(&findings, &fx);
    assert_eq!(outer.blocked, Some(BlockReason::Uncommitted { files: 1 }));
    let inner = inner.to_str().unwrap();
    assert!(
        !env.runs()
            .iter()
            .any(|x| x.program == "git" && x.args.windows(2).any(|w| w == ["-C", inner])),
        "{:?}",
        env.runs()
    );
}

#[test]
fn escaped_path_elsewhere_does_not_block() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("a/tool");
    blob(&target, 4096);
    // An escaped name in an unrelated folder says nothing about `target`.
    let lsof = format!("p42\nn{}/b/\\xd1\\x84/data\n", home.path().display());
    let env = FakeEnv::new(home.path()).with_command(LSOF, &[], out(true, &lsof, ""));
    let cat = rules(&paths_rule("c", "~/a/tool", ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let r = run(std::slice::from_ref(&f), &cat, &env, &cfg, true);
    assert!(r.report.skipped.is_empty(), "{:?}", r.report.skipped);
    assert!(!target.exists());

    // An escape in the first path component could be anywhere: it blocks everything.
    blob(&target, 4096);
    let env =
        FakeEnv::new(home.path()).with_command(LSOF, &[], out(true, "p42\nn/\\xd1\\x84/x\n", ""));
    let r = run(&[f], &cat, &env, &cfg, true);
    assert_eq!(
        skipped(&r.report),
        vec![SkipReason::Blocked(BlockReason::ProcessCheckUnavailable)]
    );
    assert!(target.exists());
}

#[test]
fn caret_escaped_path_blocks_its_folder() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target.join("sub/x"), 4096);
    // lsof prints a control character as `^A`, with no backslash.
    let lsof = format!("p42\nn{}/tool/sub/a^Ab\n", home.path().display());
    let env = FakeEnv::new(home.path()).with_command(LSOF, &[], out(true, &lsof, ""));
    let open = open_files(&env).unwrap();
    assert!(open.files.is_empty(), "{open:?}");
    assert_eq!(open.unreadable, vec![home.path().join("tool/sub")]);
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
fn caret_elsewhere_does_not_block() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("a/tool");
    blob(&target, 4096);
    let lsof = format!("p42\nn{}/b/x^Ay\n", home.path().display());
    let env = FakeEnv::new(home.path()).with_command(LSOF, &[], out(true, &lsof, ""));
    let cat = rules(&paths_rule("c", "~/a/tool", ""));
    let cfg = Config::default_for(home.path());
    let f = finding("c:tool", "c", trash_action(&[&target]), 4096);
    let r = run(&[f], &cat, &env, &cfg, true);
    assert!(r.report.skipped.is_empty(), "{:?}", r.report.skipped);
    assert!(!target.exists());
}

#[test]
fn escaped_path_inside_finding_blocks() {
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("tool");
    blob(&target.join("sub/x"), 4096);
    let lsof = format!("p42\nn{}/tool/sub/\\xd1\\x84.txt\n", home.path().display());
    let env = FakeEnv::new(home.path()).with_command(LSOF, &[], out(true, &lsof, ""));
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
