use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};
use tidyroot_core::i18n::Lang;
use tidyroot_core::rules::{Risk, Rule, parse_rules};
use tidyroot_core::strategies::{unused_apps, vscode};
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{Action, BlockReason, Config, Finding, ScanCtx, ScanEvent};

/// The detail lines of `f` in `lang`.
fn lines(f: &Finding, lang: Lang) -> Vec<String> {
    f.detail.iter().map(|d| d.get(lang).to_string()).collect()
}

const DAY: Duration = Duration::from_secs(86400);

fn rule(kind: &str) -> Rule {
    let src = format!(
        r#"[[rule]]
id = "r1"
category = "ide_editors"
risk = "green"
title = {{ en = "t" }}
description = {{ en = "d" }}
after_delete = {{ en = "a" }}
detect = {{}}
kind = {{ {kind} }}
"#
    );
    parse_rules(&src).unwrap().remove(0)
}

fn run(f: fn(&Rule, &ScanCtx, &mut dyn FnMut(ScanEvent)), r: &Rule, env: &FakeEnv) -> Vec<Finding> {
    let config = Config::default_for(tidyroot_core::Env::home(env));
    let ctx = ScanCtx {
        env,
        config: &config,
    };
    let mut out = Vec::new();
    f(r, &ctx, &mut |e| {
        if let ScanEvent::Finding(f) = e {
            out.push(f)
        }
    });
    out
}

fn mkext(dir: &Path, name: &str) {
    fs::create_dir_all(dir.join(name)).unwrap();
    fs::write(dir.join(name).join("f"), vec![1u8; 64 * 1024]).unwrap();
}

fn vscode_setup(manifest: Option<&str>, obsolete: Option<&str>) -> (tempfile::TempDir, FakeEnv) {
    let home = tempfile::tempdir().unwrap();
    let ext = home.path().join(".vscode/extensions");
    for n in ["a-1.0", "a-2.0", "b-1.0"] {
        mkext(&ext, n);
    }
    if let Some(m) = manifest {
        fs::write(ext.join("extensions.json"), m).unwrap();
    }
    if let Some(o) = obsolete {
        fs::write(ext.join(".obsolete"), o).unwrap();
    }
    let env = FakeEnv::new(home.path());
    (home, env)
}

const MANIFEST: &str = r#"[{"relativeLocation":"a-2.0"},{"relativeLocation":"b-1.0"}]"#;
const VS: &str = r#"type = "vscode_obsolete", extensions_dir = "~/.vscode/extensions""#;

#[test]
fn vscode_stale_versions_listed_in_obsolete_and_unreferenced() {
    let (home, env) = vscode_setup(Some(MANIFEST), Some(r#"{"a-1.0":true}"#));
    let found = run(vscode::scan, &rule(VS), &env);
    assert_eq!(found.len(), 1);
    let f = &found[0];
    assert_eq!(f.id, "r1:.vscode/extensions");
    assert_eq!(lines(f, Lang::En), ["a-1.0"]);
    assert!(f.bytes > 0);
    assert_eq!(f.risk, Risk::Green);
    assert_eq!(
        f.action,
        Action::Trash {
            paths: vec![home.path().join(".vscode/extensions/a-1.0")]
        }
    );
}

#[test]
fn vscode_unreferenced_dir_is_stale_without_obsolete_file() {
    let (_h, env) = vscode_setup(Some(r#"[{"relativeLocation":"a-2.0"}]"#), None);
    let found = run(vscode::scan, &rule(VS), &env);
    assert_eq!(lines(&found[0], Lang::En), ["a-1.0", "b-1.0"]);
}

#[test]
fn vscode_never_trashes_referenced_even_if_obsolete() {
    let (_h, env) = vscode_setup(Some(MANIFEST), Some(r#"{"b-1.0":true,"a-1.0":true}"#));
    let found = run(vscode::scan, &rule(VS), &env);
    assert_eq!(lines(&found[0], Lang::En), ["a-1.0"]);
}

#[test]
fn vscode_missing_manifest_no_finding() {
    let (_h, env) = vscode_setup(None, Some(r#"{"a-1.0":true}"#));
    assert!(run(vscode::scan, &rule(VS), &env).is_empty());
}

#[test]
fn vscode_invalid_manifest_no_finding() {
    let (_h, env) = vscode_setup(Some("not json"), None);
    assert!(run(vscode::scan, &rule(VS), &env).is_empty());
}

#[test]
fn vscode_ignores_symlinks_and_dot_entries() {
    let (home, env) = vscode_setup(Some(MANIFEST), None);
    let ext = home.path().join(".vscode/extensions");
    mkext(&ext, ".hidden-1.0");
    std::os::unix::fs::symlink(ext.join("a-2.0"), ext.join("link-1.0")).unwrap();
    let f = &run(vscode::scan, &rule(VS), &env)[0];
    assert_eq!(lines(f, Lang::En), ["a-1.0"]);
}

const APP_RULE: &str = r#"type = "unused_apps", apps = [{ name = "GoLand", bundle = "GoLand.app", leftovers = ["~/Library/Logs/JetBrains/GoLand*"] }]"#;

fn app_setup(last_used_days: Option<u64>) -> (tempfile::TempDir, tempfile::TempDir, FakeEnv) {
    let home = tempfile::tempdir().unwrap();
    let apps = tempfile::tempdir().unwrap();
    let app = apps.path().join("GoLand.app");
    mkext(apps.path(), "GoLand.app");
    fs::create_dir_all(app.join("Contents")).unwrap();
    fs::write(app.join("Contents/Info.plist"), "x").unwrap();
    let log = home.path().join("Library/Logs/JetBrains/GoLand2024");
    fs::create_dir_all(&log).unwrap();
    fs::write(log.join("idea.log"), vec![1u8; 64 * 1024]).unwrap();
    let now = SystemTime::UNIX_EPOCH + DAY * 20_000;
    let mut env = FakeEnv::new(home.path())
        .with_now(now)
        .with_applications_dir(apps.path());
    if let Some(d) = last_used_days {
        env = env.with_last_used(&app, now - DAY * d as u32);
    }
    (home, apps, env)
}

#[test]
fn unused_app_older_than_threshold() {
    let (home, apps, env) = app_setup(Some(90));
    let found = run(unused_apps::scan, &rule(APP_RULE), &env);
    assert_eq!(found.len(), 1);
    let f = &found[0];
    assert_eq!(f.risk, Risk::Yellow);
    assert_eq!(f.id, "r1:GoLand.app");
    assert_eq!(f.blocked, None);
    assert!(f.last_modified.is_some());
    assert_eq!(f.detail.len(), 1);
    assert!(
        f.detail[0].en.starts_with("Last used: 20"),
        "{:?}",
        f.detail
    );
    assert!(
        f.detail[0]
            .get(Lang::Ru)
            .starts_with("Последний запуск: 20"),
        "{:?}",
        f.detail
    );
    assert!(
        f.detail[0]
            .get(Lang::Et)
            .starts_with("Viimati kasutatud: 20"),
        "{:?}",
        f.detail
    );
    assert_eq!(
        f.action,
        Action::Trash {
            paths: vec![
                apps.path().join("GoLand.app"),
                home.path().join("Library/Logs/JetBrains/GoLand2024")
            ]
        }
    );
}

#[test]
fn recently_used_app_skipped() {
    let (_h, _a, env) = app_setup(Some(10));
    assert!(run(unused_apps::scan, &rule(APP_RULE), &env).is_empty());
}

#[test]
fn never_used_app_is_unused() {
    let (_h, _a, env) = app_setup(None);
    let found = run(unused_apps::scan, &rule(APP_RULE), &env);
    assert_eq!(lines(&found[0], Lang::En), ["Last used: never"]);
    assert_eq!(lines(&found[0], Lang::Ru), ["Последний запуск: никогда"]);
    assert_eq!(
        lines(&found[0], Lang::Et),
        ["Viimati kasutatud: mitte kunagi"]
    );
    assert_eq!(found[0].last_modified, None);
}

#[test]
fn missing_app_no_finding() {
    let home = tempfile::tempdir().unwrap();
    let apps = tempfile::tempdir().unwrap();
    let env = FakeEnv::new(home.path()).with_applications_dir(apps.path());
    assert!(run(unused_apps::scan, &rule(APP_RULE), &env).is_empty());
}

#[test]
fn app_in_unwritable_dir_is_blocked() {
    use std::os::unix::fs::PermissionsExt;
    let (_h, apps, env) = app_setup(None);
    fs::set_permissions(apps.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let found = run(unused_apps::scan, &rule(APP_RULE), &env);
    fs::set_permissions(apps.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(found[0].blocked, Some(BlockReason::NotWritable));
}

#[test]
fn vscode_location_only_manifest_keeps_referenced() {
    let (_h, env) = vscode_setup(
        Some(
            r#"[{"location":{"path":"/x/.vscode/extensions/a-2.0"}},{"relativeLocation":"b-1.0"}]"#,
        ),
        None,
    );
    let found = run(vscode::scan, &rule(VS), &env);
    assert_eq!(lines(&found[0], Lang::En), ["a-1.0"]);
}

#[test]
fn vscode_element_without_location_no_finding() {
    let (_h, env) = vscode_setup(Some(r#"[{"relativeLocation":"a-2.0"},{"id":"x"}]"#), None);
    assert!(run(vscode::scan, &rule(VS), &env).is_empty());
}

#[test]
fn app_at_exact_threshold_is_not_unused() {
    let (_h, _a, env) = app_setup(Some(60));
    assert!(run(unused_apps::scan, &rule(APP_RULE), &env).is_empty());
    let (_h, _a, env) = app_setup(Some(61));
    assert_eq!(run(unused_apps::scan, &rule(APP_RULE), &env).len(), 1);
}

#[test]
fn protected_leftover_is_filtered() {
    let (home, apps, env) = app_setup(None);
    fs::create_dir_all(home.path().join(".ssh")).unwrap();
    fs::write(home.path().join(".ssh/id"), "k").unwrap();
    let r = rule(
        r#"type = "unused_apps", apps = [{ name = "GoLand", bundle = "GoLand.app", leftovers = ["~/.ssh"] }]"#,
    );
    let found = run(unused_apps::scan, &r, &env);
    assert_eq!(
        found[0].action,
        Action::Trash {
            paths: vec![apps.path().join("GoLand.app")]
        }
    );
}

#[test]
fn nested_leftover_is_deduped_by_ancestry() {
    let (home, apps, env) = app_setup(None);
    let r = rule(
        r#"type = "unused_apps", apps = [{ name = "GoLand", bundle = "GoLand.app", leftovers = ["~/Library/Logs/JetBrains/GoLand*", "~/Library/Logs/JetBrains"] }]"#,
    );
    let found = run(unused_apps::scan, &r, &env);
    assert_eq!(
        found[0].action,
        Action::Trash {
            paths: vec![
                apps.path().join("GoLand.app"),
                home.path().join("Library/Logs/JetBrains")
            ]
        }
    );
}

#[test]
fn symlinked_bundle_no_finding() {
    let home = tempfile::tempdir().unwrap();
    let apps = tempfile::tempdir().unwrap();
    let real = tempfile::tempdir().unwrap();
    mkext(real.path(), "X.app");
    fs::create_dir_all(real.path().join("X.app/Contents")).unwrap();
    fs::write(real.path().join("X.app/Contents/Info.plist"), "x").unwrap();
    std::os::unix::fs::symlink(real.path().join("X.app"), apps.path().join("GoLand.app")).unwrap();
    let env = FakeEnv::new(home.path()).with_applications_dir(apps.path());
    assert!(run(unused_apps::scan, &rule(APP_RULE), &env).is_empty());
}

#[test]
fn bundle_without_info_plist_no_finding() {
    let (_h, apps, env) = app_setup(None);
    fs::remove_file(apps.path().join("GoLand.app/Contents/Info.plist")).unwrap();
    assert!(run(unused_apps::scan, &rule(APP_RULE), &env).is_empty());
}

#[test]
fn unwritable_bundle_dir_is_blocked() {
    use std::os::unix::fs::PermissionsExt;
    let (_h, apps, env) = app_setup(None);
    let b = apps.path().join("GoLand.app");
    fs::set_permissions(&b, fs::Permissions::from_mode(0o555)).unwrap();
    let found = run(unused_apps::scan, &rule(APP_RULE), &env);
    fs::set_permissions(&b, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(found[0].blocked, Some(BlockReason::NotWritable));
}
