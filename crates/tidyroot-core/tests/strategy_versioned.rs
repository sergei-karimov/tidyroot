use std::fs;
use std::path::Path;
use tidyroot_core::i18n::Lang;
use tidyroot_core::rules::{Rule, parse_rules};
use tidyroot_core::strategies::versioned::{self, compare_versions};
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{
    BlockReason, CmdOutput, Config, Finding, ScanCtx, ScanEvent, SkipReason, revalidate,
};

/// The detail lines of `f` in `lang`.
fn lines(f: &Finding, lang: Lang) -> Vec<String> {
    f.detail.iter().map(|d| d.get(lang).to_string()).collect()
}

fn rule(parents: &str, keep: &str, group_by: Option<&str>) -> Rule {
    let gb = group_by
        .map(|g| format!(", group_by = '{g}'"))
        .unwrap_or_default();
    let src = format!(
        r#"[[rule]]
id = "v"
category = "tool_caches"
risk = "green"
title = {{ en = "t" }}
description = {{ en = "d" }}
after_delete = {{ en = "a" }}
kind = {{ type = "versioned", parents = ["{parents}"], keep = "{keep}"{gb} }}
"#
    );
    parse_rules(&src).unwrap().remove(0)
}

fn scan(rule: &Rule, env: &FakeEnv) -> Vec<Finding> {
    let config = Config::default_for(tidyroot_core::Env::home(env));
    let ctx = ScanCtx {
        env,
        config: &config,
    };
    let mut out = Vec::new();
    versioned::scan(rule, &ctx, &mut |e| {
        if let ScanEvent::Finding(f) = e {
            out.push(f)
        }
    });
    out
}

fn mkver(dir: &Path, name: &str) {
    let d = dir.join(name);
    fs::create_dir_all(d.join("bin")).unwrap();
    fs::write(d.join("bin/tool"), vec![1u8; 64 * 1024]).unwrap();
}

fn ids(f: &[Finding]) -> Vec<String> {
    let mut v: Vec<String> = f.iter().map(|f| f.id.clone()).collect();
    v.sort();
    v
}

const A: &str = "0.171.0-aarch64-apple-darwin";
const B: &str = "0.174.0-aarch64-apple-darwin";

fn codex(home: &Path) -> std::path::PathBuf {
    let rel = home.join(".codex/packages/standalone/releases");
    mkver(&rel, A);
    mkver(&rel, B);
    rel
}

#[test]
fn keeps_current_symlink_target() {
    let home = tempfile::tempdir().unwrap();
    let rel = codex(home.path());
    std::os::unix::fs::symlink(rel.join(B), rel.parent().unwrap().join("current")).unwrap();
    let env = FakeEnv::new(home.path());
    let r = rule(
        "~/.codex/packages/standalone/releases",
        "current_symlink",
        None,
    );
    let f = scan(&r, &env);
    assert_eq!(
        ids(&f),
        vec![format!("v:.codex/packages/standalone/releases/{A}")]
    );
    assert_eq!(lines(&f[0], Lang::En), [format!("Kept: {B}")]);
    assert_eq!(lines(&f[0], Lang::Ru), [format!("Остаётся: {B}")]);
    assert_eq!(lines(&f[0], Lang::Et), [format!("Jääb alles: {B}")]);
    assert!(f[0].bytes > 0);
}

#[test]
fn current_may_point_to_older() {
    let home = tempfile::tempdir().unwrap();
    let rel = codex(home.path());
    std::os::unix::fs::symlink(rel.join(A), rel.parent().unwrap().join("current")).unwrap();
    let env = FakeEnv::new(home.path());
    let r = rule(
        "~/.codex/packages/standalone/releases",
        "current_symlink",
        None,
    );
    assert_eq!(
        ids(&scan(&r, &env)),
        vec![format!("v:.codex/packages/standalone/releases/{B}")]
    );
}

#[test]
fn no_current_link_keeps_newest() {
    let home = tempfile::tempdir().unwrap();
    codex(home.path());
    let env = FakeEnv::new(home.path());
    let r = rule(
        "~/.codex/packages/standalone/releases",
        "current_symlink",
        None,
    );
    assert_eq!(
        ids(&scan(&r, &env)),
        vec![format!("v:.codex/packages/standalone/releases/{A}")]
    );
}

#[test]
fn dangling_current_keeps_newest() {
    let home = tempfile::tempdir().unwrap();
    let rel = codex(home.path());
    std::os::unix::fs::symlink(rel.join("gone"), rel.parent().unwrap().join("current")).unwrap();
    let env = FakeEnv::new(home.path());
    let r = rule(
        "~/.codex/packages/standalone/releases",
        "current_symlink",
        None,
    );
    assert_eq!(scan(&r, &env).len(), 1);
    assert!(scan(&r, &env)[0].id.ends_with(A));
}

#[test]
fn newest_numeric_not_lexical() {
    let home = tempfile::tempdir().unwrap();
    let d = home.path().join(".local/share/claude/versions");
    mkver(&d, "2.1.9");
    mkver(&d, "2.1.353");
    let env = FakeEnv::new(home.path());
    let r = rule("~/.local/share/claude/versions", "newest", None);
    assert_eq!(
        ids(&scan(&r, &env)),
        vec!["v:.local/share/claude/versions/2.1.9".to_string()]
    );
}

#[test]
fn groups_jetbrains_by_ide() {
    let home = tempfile::tempdir().unwrap();
    let d = home.path().join("Library/JetBrains");
    for n in [
        "RustRover2026.2",
        "RustRover2026.3",
        "PyCharm2026.3",
        "Daemon",
    ] {
        mkver(&d, n);
    }
    let env = FakeEnv::new(home.path());
    let r = rule(
        "~/Library/JetBrains",
        "newest",
        Some(r"^(?P<name>[A-Za-z]+)(?P<version>\d{4}\.\d+)$"),
    );
    assert_eq!(
        ids(&scan(&r, &env)),
        vec!["v:Library/JetBrains/RustRover2026.2".to_string()]
    );
}

#[test]
fn invalid_group_by_yields_nothing() {
    let home = tempfile::tempdir().unwrap();
    let d = home.path().join("v");
    mkver(&d, "1.0");
    mkver(&d, "2.0");
    let env = FakeEnv::new(home.path());
    let r = rule("~/v", "newest", Some("(unclosed"));
    assert!(scan(&r, &env).is_empty());
}

#[test]
fn running_process_keeps_version() {
    let home = tempfile::tempdir().unwrap();
    let rel = codex(home.path());
    std::os::unix::fs::symlink(rel.join(B), rel.parent().unwrap().join("current")).unwrap();
    let env = FakeEnv::new(home.path()).with_process(rel.join(A).join("bin/tool"));
    let r = rule(
        "~/.codex/packages/standalone/releases",
        "current_symlink",
        None,
    );
    assert!(scan(&r, &env).is_empty());
}

#[test]
fn symlinked_and_file_children_are_ignored() {
    let home = tempfile::tempdir().unwrap();
    let d = home.path().join("v");
    mkver(&d, "1.0");
    mkver(&d, "2.0");
    fs::write(d.join("3.0"), "x").unwrap();
    std::os::unix::fs::symlink(d.join("2.0"), d.join("4.0")).unwrap();
    let env = FakeEnv::new(home.path());
    let r = rule("~/v", "newest", None);
    assert_eq!(ids(&scan(&r, &env)), vec!["v:v/1.0".to_string()]);
}

#[test]
fn single_version_yields_nothing() {
    let home = tempfile::tempdir().unwrap();
    mkver(&home.path().join("v"), "1.0");
    let env = FakeEnv::new(home.path());
    assert!(scan(&rule("~/v", "newest", None), &env).is_empty());
}

#[test]
fn process_error_does_not_suppress_findings() {
    let home = tempfile::tempdir().unwrap();
    let d = home.path().join("v");
    mkver(&d, "1.0");
    mkver(&d, "2.0");
    let env = FakeEnv::new(home.path()).with_process_error();
    assert_eq!(scan(&rule("~/v", "newest", None), &env).len(), 1);
}

#[test]
fn compare_versions_cases() {
    use std::cmp::Ordering::*;
    assert_eq!(compare_versions("2.1.353", "2.1.352"), Greater);
    assert_eq!(compare_versions("2.1.9", "2.1.353"), Less);
    assert_eq!(compare_versions("2026.3", "2026.2"), Greater);
    assert_eq!(
        compare_versions(
            "0.178.0-aarch64-apple-darwin",
            "0.177.4-aarch64-apple-darwin"
        ),
        Greater
    );
    assert_eq!(compare_versions("1.0", "1.0.0"), Equal);
    assert_eq!(compare_versions("1.0.1", "1.0"), Greater);
    assert_eq!(compare_versions("abc", "def"), Equal);
}

#[test]
fn current_points_inside_older_version() {
    let home = tempfile::tempdir().unwrap();
    let rel = codex(home.path());
    std::os::unix::fs::symlink(
        rel.join(A).join("bin"),
        rel.parent().unwrap().join("current"),
    )
    .unwrap();
    let env = FakeEnv::new(home.path());
    let r = rule(
        "~/.codex/packages/standalone/releases",
        "current_symlink",
        None,
    );
    assert_eq!(
        ids(&scan(&r, &env)),
        vec![format!("v:.codex/packages/standalone/releases/{B}")]
    );
}

#[test]
fn compare_versions_overflowing_segment_is_huge() {
    use std::cmp::Ordering::*;
    assert_eq!(
        compare_versions("99999999999999999999999.0", "1.0"),
        Greater
    );
}

fn set_mtime(p: &Path, secs: u64) {
    let f = fs::File::open(p).unwrap();
    f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
        .unwrap();
}

#[test]
fn equal_versions_newest_mtime_wins_then_name() {
    let home = tempfile::tempdir().unwrap();
    let d = home.path().join("v");
    mkver(&d, "a-1.0");
    mkver(&d, "b-1.0");
    let r = rule("~/v", "newest", Some(r"^[a-z]-(?P<version>[\d.]+)$"));
    let env = FakeEnv::new(home.path());
    set_mtime(&d.join("a-1.0"), 2000);
    set_mtime(&d.join("b-1.0"), 1000);
    assert_eq!(ids(&scan(&r, &env)), vec!["v:v/b-1.0".to_string()]);
    set_mtime(&d.join("b-1.0"), 2000);
    assert_eq!(ids(&scan(&r, &env)), vec!["v:v/a-1.0".to_string()]);
}

/// A FakeEnv whose `lsof` reports no files under the test paths.
fn quiet_env(home: &Path) -> FakeEnv {
    FakeEnv::new(home).with_command(
        "/usr/sbin/lsof",
        &[],
        CmdOutput {
            success: true,
            stdout: "p1\nf3\nn/dev/null\n".into(),
            stderr: String::new(),
        },
    )
}

fn revalidate_with(f: &Finding, r: &Rule, env: &FakeEnv) -> Result<(), SkipReason> {
    let config = Config::default_for(tidyroot_core::Env::home(env));
    let ctx = ScanCtx {
        env,
        config: &config,
    };
    revalidate(f, r, &ctx)
}

const CHANGED: Result<(), SkipReason> = Err(SkipReason::Blocked(BlockReason::ChangedSinceScan));

fn jetbrains_like(home: &Path) -> (std::path::PathBuf, Rule) {
    let d = home.join("Library/JetBrains");
    for n in ["RustRover2026.2", "RustRover2026.3"] {
        mkver(&d, n);
    }
    let r = rule(
        "~/Library/JetBrains",
        "newest",
        Some(r"^(?P<name>[A-Za-z]+)(?P<version>\d{4}\.\d+)$"),
    );
    (d, r)
}

#[test]
fn revalidate_accepts_offered_old_version() {
    let home = tempfile::tempdir().unwrap();
    let (_d, r) = jetbrains_like(home.path());
    let env = quiet_env(home.path());
    let f = scan(&r, &env).remove(0);
    assert_eq!(revalidate_with(&f, &r, &env), Ok(()));
}

#[test]
fn revalidate_skips_when_kept_newer_version_is_gone() {
    let home = tempfile::tempdir().unwrap();
    let (d, r) = jetbrains_like(home.path());
    let env = quiet_env(home.path());
    let f = scan(&r, &env).remove(0);
    fs::remove_dir_all(d.join("RustRover2026.3")).unwrap();
    assert_eq!(revalidate_with(&f, &r, &env), CHANGED);
}

#[test]
fn revalidate_skips_when_item_became_newest() {
    let home = tempfile::tempdir().unwrap();
    let (d, r) = jetbrains_like(home.path());
    let env = quiet_env(home.path());
    let f = scan(&r, &env).remove(0);
    assert!(f.id.ends_with("RustRover2026.2"));
    // The newer version is replaced by an older one: the offered item is now the newest.
    fs::remove_dir_all(d.join("RustRover2026.3")).unwrap();
    mkver(&d, "RustRover2026.1");
    assert_eq!(revalidate_with(&f, &r, &env), CHANGED);
}
