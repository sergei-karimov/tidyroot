use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use tidyroot_core::catalog::Catalog;
use tidyroot_core::i18n::Localized;
use tidyroot_core::rules::{Category, Risk, parse_rules};
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{
    Action, BlockReason, Config, Finding, ScanCtx, ScanEvent, scan_collect, selected_total,
};

fn catalog(rules: &[(&str, &str, &str, &str)]) -> Catalog {
    // (id, category, extra rule keys, path)
    let mut src = String::new();
    for (id, cat, extra, path) in rules {
        src.push_str(&format!(
            r#"[[rule]]
id = "{id}"
category = "{cat}"
risk = "green"
title = {{ en = "t" }}
description = {{ en = "d" }}
after_delete = {{ en = "a" }}
{extra}
kind = {{ type = "paths", paths = ["{path}"] }}
"#
        ));
    }
    Catalog {
        rules: parse_rules(&src).unwrap(),
        warnings: Vec::new(),
    }
}

fn blob(path: &Path, bytes: usize) {
    fs::create_dir_all(path).unwrap();
    fs::write(path.join("data"), vec![1u8; bytes]).unwrap();
}

fn run(catalog: &Catalog, env: &FakeEnv) -> (Vec<Finding>, Vec<ScanEvent>) {
    let config = Config::default_for(tidyroot_core::Env::home(env));
    let ctx = ScanCtx {
        env,
        config: &config,
    };
    scan_collect(catalog, &ctx)
}

#[test]
fn running_app_blocks_rule_findings() {
    let home = tempfile::tempdir().unwrap();
    blob(&home.path().join(".vsc/cache"), 4096);
    let env = FakeEnv::new(home.path())
        .with_process("/Applications/Visual Studio Code.app/Contents/MacOS/Electron");
    let cat = catalog(&[(
        "vsc",
        "ide_editors",
        r#"running_apps = ["Visual Studio Code"]"#,
        "~/.vsc/cache",
    )]);
    let (findings, _) = run(&cat, &env);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].blocked,
        Some(BlockReason::AppRunning {
            app: "Visual Studio Code".into()
        })
    );
}

#[test]
fn undetected_rule_not_run() {
    let home = tempfile::tempdir().unwrap();
    blob(&home.path().join(".x/cache"), 4096);
    let env = FakeEnv::new(home.path());
    let cat = catalog(&[(
        "x",
        "tool_caches",
        r#"detect = { paths = ["~/.not-installed"] }"#,
        "~/.x/cache",
    )]);
    let (findings, notices) = run(&cat, &env);
    assert!(findings.is_empty());
    assert!(notices.is_empty());
}

#[test]
fn process_list_failure_blocks_everything() {
    let home = tempfile::tempdir().unwrap();
    blob(&home.path().join(".a/cache"), 4096);
    blob(&home.path().join(".b/cache"), 4096);
    let env = FakeEnv::new(home.path()).with_process_error();
    let cat = catalog(&[
        ("a", "tool_caches", "", "~/.a/cache"),
        ("b", "projects", "", "~/.b/cache"),
    ]);
    let (findings, notices) = run(&cat, &env);
    assert_eq!(findings.len(), 2);
    for f in &findings {
        assert_eq!(f.blocked, Some(BlockReason::ProcessCheckUnavailable));
    }
    assert_eq!(notices.len(), 1);
    assert!(matches!(notices[0], ScanEvent::Notice { .. }));
}

#[test]
fn running_paths_block() {
    let home = tempfile::tempdir().unwrap();
    let emu = home.path().join("sdk/emulator");
    blob(&emu.join("cache"), 4096);
    fs::create_dir_all(emu.join("qemu")).unwrap();
    let env = FakeEnv::new(home.path()).with_process(emu.join("qemu/qemu-system-aarch64"));
    let cat = catalog(&[(
        "emu",
        "mobile",
        r#"running_paths = ["~/sdk/emulator"]"#,
        "~/sdk/emulator/cache",
    )]);
    let (findings, _) = run(&cat, &env);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].blocked, Some(BlockReason::InUse { pid: 1 }));
}

#[test]
fn process_inside_action_path_blocks_in_use() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".tool/cache");
    blob(&dir, 4096);
    let env = FakeEnv::new(home.path()).with_process(dir.join("server"));
    let cat = catalog(&[("tool", "tool_caches", "", "~/.tool/cache")]);
    let (findings, _) = run(&cat, &env);
    assert_eq!(findings[0].blocked, Some(BlockReason::InUse { pid: 1 }));
}

#[test]
fn unrelated_process_does_not_block() {
    let home = tempfile::tempdir().unwrap();
    blob(&home.path().join(".tool/cache"), 4096);
    let env = FakeEnv::new(home.path()).with_process("/usr/bin/other");
    let cat = catalog(&[("tool", "tool_caches", "", "~/.tool/cache")]);
    let (findings, _) = run(&cat, &env);
    assert_eq!(findings[0].blocked, None);
}

fn finding(id: &str, cat: Category, bytes: u64, action: Action) -> Finding {
    Finding {
        id: id.into(),
        rule_id: "r".into(),
        category: cat,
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

fn trash(p: &str) -> Action {
    Action::Trash {
        paths: vec![PathBuf::from(p)],
    }
}

fn sel(ids: &[&str]) -> HashSet<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

#[test]
fn selected_total_dedupes_nested() {
    const MB: u64 = 1024 * 1024;
    let findings = vec![
        finding(
            "wt",
            Category::Projects,
            10 * MB,
            Action::Worktree {
                repo: "/r".into(),
                path: "/r/wt".into(),
            },
        ),
        finding("art", Category::Projects, 4 * MB, trash("/r/wt/target")),
    ];
    assert_eq!(selected_total(&findings, &sel(&["wt", "art"])), 10 * MB);
    assert_eq!(selected_total(&findings, &sel(&["art"])), 4 * MB);
}

#[test]
fn selected_total_equal_paths_count_once_and_commands_always() {
    let findings = vec![
        finding("a", Category::Projects, 5, trash("/x/y")),
        finding("b", Category::Projects, 5, trash("/x/y")),
        finding(
            "c",
            Category::DockerVm,
            7,
            Action::Command {
                program: "docker".into(),
                args: vec![],
                env: Vec::new(),
            },
        ),
    ];
    assert_eq!(selected_total(&findings, &sel(&["a", "b", "c"])), 12);
}

#[test]
fn selected_total_partial_overlap_is_not_excluded() {
    let findings = vec![
        finding("p", Category::Projects, 10, trash("/x")),
        Finding {
            action: Action::Trash {
                paths: vec!["/x/a".into(), "/elsewhere".into()],
            },
            ..finding("q", Category::Projects, 6, trash("/x"))
        },
    ];
    assert_eq!(selected_total(&findings, &sel(&["p", "q"])), 16);
}

#[test]
fn findings_sorted_by_category_then_size() {
    let home = tempfile::tempdir().unwrap();
    blob(&home.path().join(".m"), 4096);
    blob(&home.path().join(".t1"), 3 * 4096);
    blob(&home.path().join(".t2"), 8 * 4096);
    blob(&home.path().join(".p"), 4096);
    let env = FakeEnv::new(home.path());
    let cat = catalog(&[
        ("m", "mobile", "", "~/.m"),
        ("t1", "tool_caches", "", "~/.t1"),
        ("t2", "tool_caches", "", "~/.t2"),
        ("p", "projects", "", "~/.p"),
    ]);
    let (findings, _) = run(&cat, &env);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(ids, ["p", "t2", "t1", "m"]);
}
