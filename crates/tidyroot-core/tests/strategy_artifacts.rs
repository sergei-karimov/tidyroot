use std::fs;
use std::path::Path;
use tidyroot_core::i18n::Lang;
use tidyroot_core::rules::{Rule, parse_rules};
use tidyroot_core::strategies::artifacts;
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{Config, Finding, ScanCtx, ScanEvent};

/// The detail lines of `f` in `lang`.
fn lines(f: &Finding, lang: Lang) -> Vec<String> {
    f.detail.iter().map(|d| d.get(lang).to_string()).collect()
}

fn rule(specs: &str) -> Rule {
    let src = format!(
        r#"[[rule]]
id = "proj"
category = "projects"
risk = "green"
title = {{ en = "t" }}
description = {{ en = "d" }}
after_delete = {{ en = "a" }}
kind = {{ type = "project_artifacts", artifacts = [{specs}] }}
"#
    );
    parse_rules(&src).unwrap().remove(0)
}

const RUST: &str = r#"{ dir = "target", markers = ["Cargo.toml"] }"#;
const NODE: &str = r#"{ dir = "node_modules", markers = ["package.json"] }"#;

fn scan_roots(r: &Rule, home: &Path, roots: &[&str]) -> Vec<Finding> {
    let env = FakeEnv::new(home);
    let config = Config {
        project_roots: roots.iter().map(|p| home.join(p)).collect(),
        unused_app_days: 60,
        permanent_delete: false,
        language: None,
    };
    let ctx = ScanCtx {
        env: &env,
        config: &config,
    };
    let mut out = Vec::new();
    artifacts::scan(r, &ctx, &mut |e| {
        if let ScanEvent::Finding(f) = e {
            out.push(f)
        }
    });
    out
}

fn scan(r: &Rule, home: &Path) -> Vec<Finding> {
    scan_roots(r, home, &["source"])
}

fn touch(home: &Path, rel: &str) {
    let p = home.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, vec![1u8; 8192]).unwrap();
}

#[test]
fn finds_rust_target_with_marker() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/repos/demo/Cargo.toml");
    touch(home.path(), "source/repos/demo/target/x");
    let found = scan(&rule(RUST), home.path());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, "proj:source/repos/demo/target");
    assert_eq!(lines(&found[0], Lang::Et), ["source/repos/demo"]);
    assert!(found[0].bytes > 0);
    assert!(found[0].last_modified.is_some());
}

#[test]
fn ignores_dir_without_marker() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/x/target/y");
    assert!(scan(&rule(RUST), home.path()).is_empty());
}

#[test]
fn glob_marker_csproj() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/app/App.csproj");
    touch(home.path(), "source/app/bin/a");
    touch(home.path(), "source/app/obj/b");
    let r =
        rule(r#"{ dir = "bin", markers = ["*.csproj"] }, { dir = "obj", markers = ["*.csproj"] }"#);
    assert_eq!(scan(&r, home.path()).len(), 2);
}

#[test]
fn no_nested_node_modules() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/web/package.json");
    touch(home.path(), "source/web/node_modules/dep/package.json");
    touch(home.path(), "source/web/node_modules/dep/node_modules/x");
    assert_eq!(scan(&rule(NODE), home.path()).len(), 1);
}

#[test]
fn finds_inside_hidden_claude_worktrees() {
    let home = tempfile::tempdir().unwrap();
    touch(
        home.path(),
        "source/demo/.claude/worktrees/lexer/Cargo.toml",
    );
    touch(home.path(), "source/demo/.claude/worktrees/lexer/target/x");
    let found = scan(&rule(RUST), home.path());
    assert_eq!(found.len(), 1);
}

#[test]
fn artifacts_in_path_with_spaces() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/repos/Finch machine/Cargo.toml");
    touch(home.path(), "source/repos/Finch machine/target/x");
    let found = scan(&rule(RUST), home.path());
    assert_eq!(found.len(), 1);
    assert!(found[0].id.contains("Finch machine"));
}

#[test]
fn overlapping_roots_yield_one_finding() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/repos/P/Cargo.toml");
    touch(home.path(), "source/repos/P/target/x");
    let found = scan_roots(&rule(RUST), home.path(), &["source", "source/repos"]);
    assert_eq!(found.len(), 1);
}

#[test]
fn nested_roots_produce_no_duplicate_findings() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/repos/P/Cargo.toml");
    touch(home.path(), "source/repos/P/target/x");
    let found = scan_roots(
        &rule(RUST),
        home.path(),
        &["source/repos", "source", "source/repos/P"],
    );
    assert_eq!(found.len(), 1);
}

#[test]
fn case_spellings_of_one_root_produce_no_duplicates() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/repos/P/Cargo.toml");
    touch(home.path(), "source/repos/P/target/x");
    if !home.path().join("SOURCE").exists() {
        return; // case-sensitive volume: the spellings are different folders
    }
    let found = scan_roots(
        &rule(RUST),
        home.path(),
        &["source", "SOURCE", "Source/Repos"],
    );
    assert_eq!(
        found.len(),
        1,
        "{:?}",
        found.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
}

#[test]
fn tilde_root_owns_its_artifacts() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/P/Cargo.toml");
    touch(home.path(), "source/P/target/x");
    let env = FakeEnv::new(home.path());
    let config = Config {
        project_roots: vec!["~/source".into()],
        unused_app_days: 60,
        permanent_delete: false,
        language: None,
    };
    let ctx = ScanCtx {
        env: &env,
        config: &config,
    };
    let r = rule(RUST);
    let target = home.path().join("source/P/target");
    assert!(tidyroot_core::strategies::owns_path(&r, &target, &ctx));
}

#[test]
fn skips_zero_byte_and_git_and_symlinks() {
    let home = tempfile::tempdir().unwrap();
    touch(home.path(), "source/empty/Cargo.toml");
    fs::create_dir_all(home.path().join("source/empty/target")).unwrap();
    touch(home.path(), "source/p/.git/q/Cargo.toml");
    touch(home.path(), "source/p/.git/q/target/x");
    touch(home.path(), "outside/Cargo.toml");
    touch(home.path(), "outside/target/x");
    std::os::unix::fs::symlink(home.path().join("outside"), home.path().join("source/link"))
        .unwrap();
    assert!(scan(&rule(RUST), home.path()).is_empty());
}

#[test]
fn depth_limit_is_eight_from_root() {
    let home = tempfile::tempdir().unwrap();
    // project dir at depth 8 is found, at depth 9 is not
    touch(home.path(), "source/1/2/3/4/5/6/7/8/Cargo.toml");
    touch(home.path(), "source/1/2/3/4/5/6/7/8/target/x");
    touch(home.path(), "source/1/2/3/4/5/6/7/8/9/Cargo.toml");
    touch(home.path(), "source/1/2/3/4/5/6/7/8/9/target/x");
    let found = scan(&rule(RUST), home.path());
    assert_eq!(found.len(), 1);
    assert!(found[0].id.ends_with("7/8/target"));
}
