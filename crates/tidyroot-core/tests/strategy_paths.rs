use std::fs;
use std::os::unix::fs::PermissionsExt;
use tidyroot_core::i18n::Lang;
use tidyroot_core::rules::{Kind, Rule, parse_rules};
use tidyroot_core::strategies::paths;
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{Action, BlockReason, Config, Finding, ScanCtx, ScanEvent, rule_detected};

fn rule(paths_toml: &str, detect: &str) -> Rule {
    let src = format!(
        r#"[[rule]]
id = "gradle-caches"
category = "tool_caches"
risk = "green"
title = {{ en = "t" }}
description = {{ en = "d" }}
after_delete = {{ en = "a" }}
detect = {{ {detect} }}
kind = {{ type = "paths", paths = [{paths_toml}] }}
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
    paths::scan(rule, &ctx, &mut |e| {
        if let ScanEvent::Finding(f) = e {
            out.push(f)
        }
    });
    out
}

#[test]
fn paths_rule_yields_finding() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".gradle/caches");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("big"), vec![1u8; 2 * 1024 * 1024]).unwrap();
    let env = FakeEnv::new(home.path());
    let r = rule("\"~/.gradle/caches\"", "");
    assert!(matches!(r.kind, Kind::Paths { .. }));
    let found = scan(&r, &env);
    assert_eq!(found.len(), 1);
    let f = &found[0];
    assert_eq!(f.id, "gradle-caches:.gradle/caches");
    assert!(f.bytes >= 2 * 1024 * 1024);
    assert_eq!(
        f.action,
        Action::Trash {
            paths: vec![dir.clone()]
        }
    );
    assert!(f.default_selected());
    assert!(f.last_modified.is_some());
}

#[test]
fn rule_not_detected_yields_nothing() {
    let home = tempfile::tempdir().unwrap();
    let env = FakeEnv::new(home.path());
    let config = Config::default_for(home.path());
    let ctx = ScanCtx {
        env: &env,
        config: &config,
    };
    assert!(!rule_detected(
        &rule("\"~/.gradle\"", "paths = [\"~/.gradle\"]"),
        &ctx
    ));
    fs::create_dir(home.path().join(".gradle")).unwrap();
    assert!(rule_detected(
        &rule("\"~/.gradle\"", "paths = [\"~/.gradle\"]"),
        &ctx
    ));
    assert!(rule_detected(&rule("\"~/x\"", ""), &ctx));
}

#[test]
fn detect_commands_and_apps() {
    let home = tempfile::tempdir().unwrap();
    let apps = tempfile::tempdir().unwrap();
    fs::create_dir(apps.path().join("Docker.app")).unwrap();
    let env = FakeEnv::new(home.path())
        .with_which("brew")
        .with_applications_dir(apps.path());
    let config = Config::default_for(home.path());
    let ctx = ScanCtx {
        env: &env,
        config: &config,
    };
    assert!(rule_detected(
        &rule("\"~/x\"", "commands = [\"brew\"]"),
        &ctx
    ));
    assert!(!rule_detected(
        &rule("\"~/x\"", "commands = [\"nope\"]"),
        &ctx
    ));
    assert!(rule_detected(
        &rule("\"~/x\"", "apps = [\"Docker.app\"]"),
        &ctx
    ));
    assert!(!rule_detected(
        &rule("\"~/x\"", "apps = [\"Other.app\"]"),
        &ctx
    ));
}

#[test]
fn protected_path_in_rule_is_skipped() {
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    fs::create_dir(&ssh).unwrap();
    fs::write(ssh.join("id"), vec![1u8; 8192]).unwrap();
    let env = FakeEnv::new(home.path());
    assert!(scan(&rule("\"~/.ssh\"", ""), &env).is_empty());
}

#[test]
fn zero_byte_path_is_skipped() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".empty")).unwrap();
    let env = FakeEnv::new(home.path());
    assert!(scan(&rule("\"~/.empty\"", ""), &env).is_empty());
}

#[test]
fn unreadable_dir_is_blocked_no_access() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".locked");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("f"), vec![1u8; 8192]).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let env = FakeEnv::new(home.path());
    let found = scan(&rule("\"~/.locked\"", ""), &env);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].blocked, Some(BlockReason::NoAccess));
    assert_eq!(found[0].bytes, 0);
    assert!(!found[0].default_selected());
}

#[test]
fn block_reason_messages_localized() {
    assert_eq!(
        BlockReason::AppRunning {
            app: "VS Code".into()
        }
        .message(Lang::Ru),
        "Закройте VS Code"
    );
    assert_eq!(
        BlockReason::Uncommitted { files: 3 }.message(Lang::Ru),
        "Незакоммиченных файлов: 3"
    );
    assert_eq!(
        BlockReason::Unpushed { commits: 2 }.message(Lang::En),
        "Unpushed commits: 2"
    );
    assert_eq!(
        BlockReason::Unpushed { commits: 2 }.message(Lang::Ru),
        "Не отправлено коммитов: 2"
    );
    assert_eq!(
        BlockReason::Unpushed { commits: 2 }.message(Lang::Et),
        "Üles lükkamata commit'e: 2"
    );
    assert_eq!(
        BlockReason::AppRunning { app: "X".into() }.message(Lang::Et),
        "Sulgege X"
    );
    for l in [Lang::En, Lang::Ru, Lang::Et] {
        for b in [
            BlockReason::InUse { pid: 1 },
            BlockReason::NoAccess,
            BlockReason::NotWritable,
            BlockReason::Protected,
            BlockReason::ProcessCheckUnavailable,
        ] {
            assert!(!b.message(l).is_empty());
        }
    }
}

#[test]
fn config_defaults_only_existing_roots() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join("source")).unwrap();
    let c = Config::default_for(home.path());
    assert_eq!(c.project_roots, vec![home.path().join("source")]);
    assert_eq!(c.unused_app_days, 60);
    assert!(!c.permanent_delete);
    assert_eq!(c.language, None);
}

#[test]
fn config_save_load_roundtrip_and_fallback() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("cfg/config.toml");
    let c = Config {
        project_roots: vec![home.path().join("a")],
        unused_app_days: 30,
        permanent_delete: true,
        language: Some(Lang::Et),
    };
    c.save(&path).unwrap();
    assert_eq!(Config::load(&path, home.path()), c);
    fs::write(&path, "not [valid").unwrap();
    assert_eq!(
        Config::load(&path, home.path()),
        Config::default_for(home.path())
    );
    assert_eq!(
        Config::load(&home.path().join("missing.toml"), home.path()),
        Config::default_for(home.path())
    );
}

#[test]
fn partial_config_fills_defaults() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join("source")).unwrap();
    let path = home.path().join("config.toml");
    fs::write(&path, "unused_app_days = 30\n").unwrap();
    let c = Config::load(&path, home.path());
    assert_eq!(c.project_roots, vec![home.path().join("source")]);
    assert_eq!(c.unused_app_days, 30);
}

#[test]
fn explicit_empty_roots_kept() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join("source")).unwrap();
    let path = home.path().join("config.toml");
    fs::write(&path, "project_roots = []\n").unwrap();
    assert!(Config::load(&path, home.path()).project_roots.is_empty());
}

#[test]
fn duplicate_patterns_one_finding() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".gradle/caches");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("f"), vec![1u8; 8192]).unwrap();
    let env = FakeEnv::new(home.path());
    let found = scan(&rule("\"~/.gradle/caches\", \"~/.gradle/*\"", ""), &env);
    assert_eq!(found.len(), 1);
}

#[test]
fn roots_differing_only_in_case_are_one_root() {
    use tidyroot_core::config::normalize_roots;
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join("Projects")).unwrap();
    let (upper, lower) = (home.path().join("Projects"), home.path().join("projects"));
    // One folder on a case-insensitive volume (APFS default); on a
    // case-sensitive one the second spelling is a missing root with the
    // same name ignoring case, so it is dropped as well.
    let roots = normalize_roots(&[upper.clone(), lower], home.path());
    assert_eq!(roots, vec![upper.clone()]);
    // Missing roots are compared as written, case-insensitively, after `~`.
    let missing = normalize_roots(
        &[
            home.path().join("Nope"),
            "~/nope".into(),
            home.path().join("nope"),
        ],
        home.path(),
    );
    assert_eq!(missing, vec![home.path().join("Nope")]);
    // The defaults list a folder once even when two spellings resolve to it.
    let c = Config::default_for(home.path());
    assert_eq!(c.project_roots, vec![upper]);
}

#[test]
fn nested_root_is_dropped() {
    use tidyroot_core::config::normalize_roots;
    let home = tempfile::tempdir().unwrap();
    let outer = home.path().join("src");
    let inner = outer.join("app");
    fs::create_dir_all(&inner).unwrap();
    let other = home.path().join("code");
    fs::create_dir(&other).unwrap();
    let roots = normalize_roots(&[inner.clone(), other.clone(), outer.clone()], home.path());
    assert_eq!(roots, vec![other, outer]);
}

#[test]
fn case_differing_nested_root_is_dropped() {
    use tidyroot_core::config::normalize_roots;
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join("Projects/app")).unwrap();
    let (outer, inner) = (
        home.path().join("Projects"),
        home.path().join("projects/app"),
    );
    assert_eq!(
        normalize_roots(&[outer.clone(), inner.clone()], home.path()),
        vec![outer.clone()]
    );
    // Missing roots are compared lowercased.
    let (m_outer, m_inner) = (home.path().join("Gone"), home.path().join("gone/app"));
    assert_eq!(
        normalize_roots(&[m_outer.clone(), m_inner], home.path()),
        vec![m_outer]
    );
}
