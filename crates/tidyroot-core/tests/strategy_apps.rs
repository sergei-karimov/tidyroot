use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tidyroot_core::i18n::Lang;
use tidyroot_core::rules::{Risk, Rule, parse_rules};
use tidyroot_core::strategies::{unused_apps, vscode};
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{
    Action, BlockReason, CmdOutput, Config, Finding, LastUsed, ScanCtx, ScanEvent, SkipReason,
    revalidate,
};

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

/// Findings and notices of one vscode scan.
fn vscode_events(env: &FakeEnv) -> (Vec<Finding>, Vec<tidyroot_core::i18n::Localized>) {
    let config = Config::default_for(tidyroot_core::Env::home(env));
    let ctx = ScanCtx {
        env,
        config: &config,
    };
    let (mut found, mut notices) = (Vec::new(), Vec::new());
    vscode::scan(&rule(VS), &ctx, &mut |e| match e {
        ScanEvent::Finding(f) => found.push(f),
        ScanEvent::Notice { message, .. } => notices.push(message),
    });
    (found, notices)
}

fn profile_list(home: &std::path::Path, name: &str, json: &str) {
    let p = home
        .join("Library/Application Support/Code/User/profiles")
        .join(name);
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join("extensions.json"), json).unwrap();
}

#[test]
fn unlisted_unreferenced_dir_is_not_offered() {
    // a-1.0 and b-1.0 are unreferenced by the manifest but not in .obsolete.
    let (_h, env) = vscode_setup(Some(r#"[{"relativeLocation":"a-2.0"}]"#), None);
    assert!(run(vscode::scan, &rule(VS), &env).is_empty());
    let (_h, env) = vscode_setup(Some(MANIFEST), Some(r#"{"a-1.0":false}"#));
    assert!(
        run(vscode::scan, &rule(VS), &env).is_empty(),
        "false is not obsolete"
    );
}

#[test]
fn obsolete_dir_is_offered() {
    let (_h, env) = vscode_setup(Some(MANIFEST), Some(r#"{"a-1.0":true}"#));
    let found = run(vscode::scan, &rule(VS), &env);
    assert_eq!(lines(&found[0], Lang::En), ["a-1.0"]);
}

#[test]
fn obsolete_dir_used_by_other_profile_is_not_offered() {
    let (h, env) = vscode_setup(Some(MANIFEST), Some(r#"{"a-1.0":true}"#));
    profile_list(h.path(), "p1", r#"[{"relativeLocation":"a-1.0"}]"#);
    assert!(run(vscode::scan, &rule(VS), &env).is_empty());
    // Revalidate path: the candidate is no longer owned.
    let ext = h.path().join(".vscode/extensions");
    assert!(!vscode::owns_path(&rule(VS), &ext.join("a-1.0"), h.path()));
}

#[test]
fn unreadable_profile_list_blocks_rule() {
    let (h, env) = vscode_setup(Some(MANIFEST), Some(r#"{"a-1.0":true}"#));
    profile_list(h.path(), "p1", "not json");
    let (found, notices) = vscode_events(&env);
    assert!(found.is_empty());
    assert_eq!(notices.len(), 1);
    assert!(notices[0].ru.is_some() && notices[0].et.is_some());
    let ext = h.path().join(".vscode/extensions");
    assert!(!vscode::owns_path(&rule(VS), &ext.join("a-1.0"), h.path()));
}

#[test]
fn ds_store_in_profiles_does_not_block_rule() {
    let (h, env) = vscode_setup(Some(MANIFEST), Some(r#"{"a-1.0":true}"#));
    let profiles = h
        .path()
        .join("Library/Application Support/Code/User/profiles");
    fs::create_dir_all(&profiles).unwrap();
    fs::write(profiles.join(".DS_Store"), "x").unwrap();
    let found = run(vscode::scan, &rule(VS), &env);
    assert_eq!(lines(&found[0], Lang::En), ["a-1.0"]);
}

#[test]
fn symlinked_profile_blocks_rule() {
    for target in ["real-profile", "missing-profile"] {
        let (h, env) = vscode_setup(Some(MANIFEST), Some(r#"{"a-1.0":true}"#));
        // A profile kept elsewhere that still uses a-1.0.
        let real = h.path().join("real-profile");
        fs::create_dir_all(&real).unwrap();
        fs::write(
            real.join("extensions.json"),
            r#"[{"relativeLocation":"a-1.0"}]"#,
        )
        .unwrap();
        let profiles = h
            .path()
            .join("Library/Application Support/Code/User/profiles");
        fs::create_dir_all(&profiles).unwrap();
        std::os::unix::fs::symlink(h.path().join(target), profiles.join("p1")).unwrap();
        let (found, notices) = vscode_events(&env);
        assert!(found.is_empty(), "{target}: {found:?}");
        assert_eq!(notices.len(), 1, "{target}");
        assert!(notices[0].ru.is_some() && notices[0].et.is_some());
        let ext = h.path().join(".vscode/extensions");
        assert!(
            !vscode::owns_path(&rule(VS), &ext.join("a-1.0"), h.path()),
            "{target}"
        );
    }
}

#[test]
fn profile_dir_without_extensions_json_references_nothing() {
    let (h, env) = vscode_setup(Some(MANIFEST), Some(r#"{"a-1.0":true}"#));
    let p = h
        .path()
        .join("Library/Application Support/Code/User/profiles/empty");
    fs::create_dir_all(&p).unwrap();
    let found = run(vscode::scan, &rule(VS), &env);
    assert_eq!(lines(&found[0], Lang::En), ["a-1.0"]);
}

#[test]
fn unparsable_obsolete_blocks_rule_with_notice() {
    let (_h, env) = vscode_setup(Some(MANIFEST), Some("not json"));
    let (found, notices) = vscode_events(&env);
    assert!(found.is_empty());
    assert_eq!(notices.len(), 1);
    assert!(notices[0].ru.is_some() && notices[0].et.is_some());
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
    let (home, env) = vscode_setup(
        Some(MANIFEST),
        Some(r#"{"a-1.0":true,".hidden-1.0":true,"link-1.0":true}"#),
    );
    let ext = home.path().join(".vscode/extensions");
    mkext(&ext, ".hidden-1.0");
    std::os::unix::fs::symlink(ext.join("a-2.0"), ext.join("link-1.0")).unwrap();
    let f = &run(vscode::scan, &rule(VS), &env)[0];
    assert_eq!(lines(f, Lang::En), ["a-1.0"]);
}

const APP_RULE: &str = r#"type = "unused_apps", apps = [{ name = "GoLand", bundle = "GoLand.app", leftovers = ["~/Library/Logs/JetBrains/GoLand*"] }]"#;

const NOW_DAYS: u32 = 20_000;
const MDUTIL: &str = "/usr/bin/mdutil";
const PLUTIL: &str = "/usr/bin/plutil";
const LSOF: &str = "/usr/sbin/lsof";
const INDEXING_ON: &str = "/System/Volumes/Data:\n\tIndexing enabled. \n";
const INDEXING_OFF: &str = "/System/Volumes/Data:\n\tIndexing disabled.\n";

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + DAY * NOW_DAYS
}

fn ok(stdout: &str) -> CmdOutput {
    CmdOutput {
        success: true,
        stdout: stdout.into(),
        stderr: String::new(),
    }
}

/// Creates a deletable `GoLand.app` in `dir`.
fn mkapp(dir: &Path) -> PathBuf {
    let app = dir.join("GoLand.app");
    mkext(dir, "GoLand.app");
    fs::create_dir_all(app.join("Contents")).unwrap();
    fs::write(app.join("Contents/Info.plist"), "x").unwrap();
    app
}

/// A FakeEnv over `home` with Spotlight answering `mdutil -s` with `indexing`
/// and lsof reporting no open files under the test paths.
fn app_env(home: &Path, indexing: &str) -> FakeEnv {
    FakeEnv::new(home)
        .with_now(now())
        .with_command(MDUTIL, &["-s"], ok(indexing))
        .with_command(LSOF, &[], ok("p1\nf3\nn/dev/null\n"))
}

/// Registers `id` as the `CFBundleIdentifier` of `app`.
fn with_bundle_id(env: FakeEnv, app: &Path, id: &str) -> FakeEnv {
    let plist = app.join("Contents/Info.plist");
    env.with_command(
        PLUTIL,
        &[
            "-extract",
            "CFBundleIdentifier",
            "raw",
            "-o",
            "-",
            plist.to_str().unwrap(),
        ],
        ok(&format!("{id}\n")),
    )
}

fn app_setup(last_used_days: Option<u64>) -> (tempfile::TempDir, tempfile::TempDir, FakeEnv) {
    app_setup_with(
        last_used_days.map_or(LastUsed::Never, |d| LastUsed::At(now() - DAY * d as u32)),
        INDEXING_ON,
    )
}

fn app_setup_with(
    last: LastUsed,
    indexing: &str,
) -> (tempfile::TempDir, tempfile::TempDir, FakeEnv) {
    let home = tempfile::tempdir().unwrap();
    let apps = tempfile::tempdir().unwrap();
    let app = mkapp(apps.path());
    let log = home.path().join("Library/Logs/JetBrains/GoLand2024");
    fs::create_dir_all(&log).unwrap();
    fs::write(log.join("idea.log"), vec![1u8; 64 * 1024]).unwrap();
    let env = app_env(home.path(), indexing)
        .with_applications_dir(apps.path())
        .with_last_use(&app, last);
    (home, apps, env)
}

/// Findings and notice texts (en) of one scan.
fn run_events(r: &Rule, env: &FakeEnv) -> (Vec<Finding>, Vec<tidyroot_core::i18n::Localized>) {
    let config = Config::default_for(tidyroot_core::Env::home(env));
    let ctx = ScanCtx {
        env,
        config: &config,
    };
    let (mut found, mut notices) = (Vec::new(), Vec::new());
    unused_apps::scan(r, &ctx, &mut |e| match e {
        ScanEvent::Finding(f) => found.push(f),
        ScanEvent::Notice { message, .. } => notices.push(message),
    });
    (found, notices)
}

fn revalidate_with(f: &Finding, r: &Rule, env: &FakeEnv) -> Result<(), SkipReason> {
    let config = Config::default_for(tidyroot_core::Env::home(env));
    let ctx = ScanCtx {
        env,
        config: &config,
    };
    revalidate(f, r, &ctx)
}

#[test]
fn unknown_last_use_is_not_unused() {
    let (_h, _a, env) = app_setup_with(LastUsed::Unknown, INDEXING_ON);
    let (found, notices) = run_events(&rule(APP_RULE), &env);
    assert!(found.is_empty(), "{found:?}");
    assert_eq!(notices.len(), 1, "{notices:?}");
}

#[test]
fn spotlight_off_emits_notice_and_no_findings() {
    // mdls says `(null)`, but the volume is not indexed: unknown, not "never".
    let (_h, _a, env) = app_setup_with(LastUsed::Never, INDEXING_OFF);
    let (found, notices) = run_events(&rule(APP_RULE), &env);
    assert!(found.is_empty(), "{found:?}");
    assert_eq!(notices.len(), 1, "{notices:?}");
    let n = &notices[0];
    assert_eq!(
        n.get(Lang::En),
        "Spotlight could not say when apps were last used, so those apps are not offered"
    );
    assert_eq!(
        n.get(Lang::Ru),
        "Spotlight не смог сказать, когда приложения запускались в последний раз, \
         поэтому эти приложения не предложены"
    );
    assert_eq!(
        n.get(Lang::Et),
        "Spotlight ei osanud öelda, millal rakendusi viimati kasutati, \
         seega neid rakendusi ei pakuta"
    );
}

#[test]
fn spotlight_state_unreadable_is_unknown() {
    let home = tempfile::tempdir().unwrap();
    let apps = tempfile::tempdir().unwrap();
    mkapp(apps.path());
    // No mdutil registered: the call fails.
    let env = FakeEnv::new(home.path())
        .with_now(now())
        .with_applications_dir(apps.path());
    let (found, notices) = run_events(&rule(APP_RULE), &env);
    assert!(found.is_empty(), "{found:?}");
    assert_eq!(notices.len(), 1);
}

#[test]
fn indexing_is_read_once_per_scan() {
    let home = tempfile::tempdir().unwrap();
    let (a1, a2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    mkapp(a1.path());
    mkapp(a2.path());
    let env = app_env(home.path(), INDEXING_ON)
        .with_applications_dir(a1.path())
        .with_applications_dir(a2.path());
    run_events(&rule(APP_RULE), &env);
    let mdutil = env.runs().iter().filter(|r| r.program == MDUTIL).count();
    assert_eq!(mdutil, 1);
}

#[test]
fn revalidate_skips_app_used_since_scan() {
    let (home, apps, env) = app_setup(Some(90));
    let r = rule(APP_RULE);
    let (found, _) = run_events(&r, &env);
    assert_eq!(found.len(), 1);
    assert_eq!(revalidate_with(&found[0], &r, &env), Ok(()));
    let app = apps.path().join("GoLand.app");
    let live = app_env(home.path(), INDEXING_ON)
        .with_applications_dir(apps.path())
        .with_last_used(&app, now() - DAY);
    assert_eq!(
        revalidate_with(&found[0], &r, &live),
        Err(SkipReason::Blocked(BlockReason::ChangedSinceScan))
    );
}

#[test]
fn revalidate_skips_app_whose_last_use_became_unknown() {
    let (home, apps, env) = app_setup(None);
    let r = rule(APP_RULE);
    let (found, _) = run_events(&r, &env);
    assert_eq!(found.len(), 1);
    let app = apps.path().join("GoLand.app");
    let unknown = app_env(home.path(), INDEXING_ON)
        .with_applications_dir(apps.path())
        .with_last_use(&app, LastUsed::Unknown);
    assert_eq!(
        revalidate_with(&found[0], &r, &unknown),
        Err(SkipReason::Blocked(BlockReason::NoAccess))
    );
    // Spotlight switched off: `(null)` no longer means "never".
    let off = app_env(home.path(), INDEXING_OFF).with_applications_dir(apps.path());
    assert_eq!(
        revalidate_with(&found[0], &r, &off),
        Err(SkipReason::Blocked(BlockReason::NoAccess))
    );
}

/// Two copies of GoLand (`old` first in the search order), the shared log folder.
fn two_copies(
    old_last: LastUsed,
    other_last: LastUsed,
    ids: [Option<&str>; 2],
) -> (tempfile::TempDir, [tempfile::TempDir; 2], FakeEnv) {
    let home = tempfile::tempdir().unwrap();
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let log = home.path().join("Library/Logs/JetBrains/GoLand2024");
    fs::create_dir_all(&log).unwrap();
    fs::write(log.join("idea.log"), vec![1u8; 64 * 1024]).unwrap();
    let mut env = app_env(home.path(), INDEXING_ON);
    for (i, last) in [old_last, other_last].into_iter().enumerate() {
        let app = mkapp(dirs[i].path());
        env = env
            .with_applications_dir(dirs[i].path())
            .with_last_use(&app, last);
        if let Some(id) = ids[i] {
            env = with_bundle_id(env, &app, id);
        }
    }
    (home, dirs, env)
}

const GOLAND_ID: &str = "com.jetbrains.goland";

/// The detail line of a copy whose shared data is left out (another copy is live or unknown).
fn left_out() -> [&'static str; 3] {
    [
        "Shared settings and caches are left out: another copy of this app is in use, \
         or Spotlight cannot say when it was last used",
        "Общие настройки и кэши не включены: другая копия этого приложения используется \
         или Spotlight не знает, когда её запускали",
        "Jagatud seaded ja vahemälud on välja jäetud: rakenduse teine koopia on kasutusel \
         või Spotlight ei tea, millal seda viimati kasutati",
    ]
}

/// The detail line of a copy whose shared data goes with another copy's finding.
fn with_other() -> [&'static str; 3] {
    [
        "Shared settings and caches are offered with another copy of this app",
        "Общие настройки и кэши предложены вместе с другой копией этого приложения",
        "Jagatud seaded ja vahemälud on pakutud koos rakenduse teise koopiaga",
    ]
}

/// True iff `f` has a detail line equal to `note` in en, ru and et.
fn has_note(f: &Finding, note: [&str; 3]) -> bool {
    f.detail.iter().any(|d| {
        [Lang::En, Lang::Ru, Lang::Et]
            .iter()
            .zip(note)
            .all(|(l, n)| d.get(*l) == n)
    })
}

fn left_out_note(f: &Finding) -> bool {
    has_note(f, left_out())
}

#[test]
fn old_copy_does_not_take_live_copys_data() {
    let old = LastUsed::At(now() - DAY * 400);
    for live in [LastUsed::At(now() - DAY), LastUsed::Unknown] {
        let (_h, dirs, env) = two_copies(old, live, [Some(GOLAND_ID), Some(GOLAND_ID)]);
        let (found, _) = run_events(&rule(APP_RULE), &env);
        assert_eq!(found.len(), 1, "{live:?}: {found:?}");
        assert_eq!(
            found[0].action,
            Action::Trash {
                paths: vec![dirs[0].path().join("GoLand.app")]
            },
            "{live:?}"
        );
        assert!(left_out_note(&found[0]), "{:?}", found[0].detail);
    }
}

#[test]
fn copy_with_unreadable_bundle_id_does_not_take_siblings_data() {
    let old = LastUsed::At(now() - DAY * 400);
    let live = LastUsed::At(now() - DAY);
    // Either side's id unreadable: the copies cannot be told apart, so the old one
    // must not take the shared data.
    for ids in [
        [None, Some(GOLAND_ID)],
        [Some(GOLAND_ID), None],
        [None, None],
    ] {
        let (_h, dirs, env) = two_copies(old, live, ids);
        let (found, _) = run_events(&rule(APP_RULE), &env);
        assert_eq!(found.len(), 1, "{ids:?}: {found:?}");
        assert_eq!(
            found[0].action,
            Action::Trash {
                paths: vec![dirs[0].path().join("GoLand.app")]
            },
            "{ids:?}"
        );
        assert!(left_out_note(&found[0]), "{ids:?}");
    }
}

#[test]
fn single_copy_with_unreadable_bundle_id_keeps_shared_data() {
    let (home, apps, env) = app_setup(Some(90));
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert_eq!(
        found[0].action,
        Action::Trash {
            paths: vec![
                apps.path().join("GoLand.app"),
                home.path().join("Library/Logs/JetBrains/GoLand2024")
            ]
        }
    );
}

#[test]
fn all_copies_unused_keep_shared_data() {
    let old = LastUsed::At(now() - DAY * 400);
    let (home, dirs, env) = two_copies(old, LastUsed::Never, [Some(GOLAND_ID), Some(GOLAND_ID)]);
    let r = rule(APP_RULE);
    let (found, _) = run_events(&r, &env);
    assert_eq!(found.len(), 2, "{found:?}");
    // The shared data goes with one copy only, so it is sized and trashed once.
    assert_eq!(
        found[0].action,
        Action::Trash {
            paths: vec![
                dirs[0].path().join("GoLand.app"),
                home.path().join("Library/Logs/JetBrains/GoLand2024")
            ]
        }
    );
    assert_eq!(
        found[1].action,
        Action::Trash {
            paths: vec![dirs[1].path().join("GoLand.app")]
        }
    );
    assert_ne!(found[0].id, found[1].id);
    assert_eq!(found[0].detail.len(), 1, "{:?}", found[0].detail);
    assert!(has_note(&found[1], with_other()), "{:?}", found[1].detail);
    assert!(!left_out_note(&found[1]));
    assert_eq!(revalidate_with(&found[0], &r, &env), Ok(()));
    assert_eq!(revalidate_with(&found[1], &r, &env), Ok(()));
}

#[test]
fn blocked_copy_does_not_carry_shared_data() {
    use std::os::unix::fs::PermissionsExt;
    let old = LastUsed::At(now() - DAY * 400);
    let (home, dirs, env) = two_copies(old, old, [Some(GOLAND_ID), Some(GOLAND_ID)]);
    let d0 = dirs[0].path();
    fs::set_permissions(d0, fs::Permissions::from_mode(0o555)).unwrap();
    let (found, _) = run_events(&rule(APP_RULE), &env);
    fs::set_permissions(d0, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0].blocked, Some(BlockReason::NotWritable));
    assert_eq!(
        found[0].action,
        Action::Trash {
            paths: vec![d0.join("GoLand.app")]
        }
    );
    assert!(has_note(&found[0], with_other()), "{:?}", found[0].detail);
    assert_eq!(found[1].blocked, None);
    assert_eq!(
        found[1].action,
        Action::Trash {
            paths: vec![
                dirs[1].path().join("GoLand.app"),
                home.path().join("Library/Logs/JetBrains/GoLand2024")
            ]
        }
    );
    assert_eq!(found[1].detail.len(), 1, "{:?}", found[1].detail);
}

#[test]
fn unknown_copy_that_is_not_offerable_emits_no_notice() {
    let home = tempfile::tempdir().unwrap();
    let apps = tempfile::tempdir().unwrap();
    let real = tempfile::tempdir().unwrap();
    // A symlinked copy is read at its resolved target.
    let target = fs::canonicalize(mkapp(real.path())).unwrap();
    let link = apps.path().join("GoLand.app");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let env = app_env(home.path(), INDEXING_ON)
        .with_applications_dir(apps.path())
        .with_last_use(&target, LastUsed::Unknown);
    let (found, notices) = run_events(&rule(APP_RULE), &env);
    assert!(found.is_empty(), "{found:?}");
    assert!(notices.is_empty(), "{notices:?}");
}

#[test]
fn revalidate_drops_shared_data_when_sibling_became_live() {
    let old = LastUsed::At(now() - DAY * 400);
    let (home, dirs, env) = two_copies(old, old, [Some(GOLAND_ID), Some(GOLAND_ID)]);
    let r = rule(APP_RULE);
    let (found, _) = run_events(&r, &env);
    assert_eq!(found.len(), 2);
    let mut live = app_env(home.path(), INDEXING_ON);
    for (i, last) in [old, LastUsed::At(now() - DAY)].into_iter().enumerate() {
        let app = dirs[i].path().join("GoLand.app");
        live = with_bundle_id(
            live.with_applications_dir(dirs[i].path())
                .with_last_use(&app, last),
            &app,
            GOLAND_ID,
        );
    }
    assert_eq!(
        revalidate_with(&found[0], &r, &live),
        Err(SkipReason::Blocked(BlockReason::ChangedSinceScan))
    );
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
    let env = app_env(home.path(), INDEXING_ON).with_applications_dir(apps.path());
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
        Some(r#"{"a-1.0":true,"a-2.0":true}"#),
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
    let env = app_env(home.path(), INDEXING_ON).with_applications_dir(apps.path());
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

// ---------- other bundles of the same app (renamed, in a subfolder, running) ----------

/// Creates a bundle `rel` (e.g. `GoLand EAP.app`, `JetBrains/GoLand.app`) under `dir`.
fn mkbundle(dir: &Path, rel: &str) -> PathBuf {
    let app = dir.join(rel);
    fs::create_dir_all(app.join("Contents")).unwrap();
    fs::write(app.join("Contents/Info.plist"), "x").unwrap();
    app
}

const OLD_DAYS: u32 = 400;

/// An old `GoLand.app` (id GOLAND_ID) in one applications dir, plus the shared log.
fn old_goland() -> (tempfile::TempDir, tempfile::TempDir, PathBuf, FakeEnv) {
    let home = tempfile::tempdir().unwrap();
    let apps = tempfile::tempdir().unwrap();
    let log = home.path().join("Library/Logs/JetBrains/GoLand2024");
    fs::create_dir_all(&log).unwrap();
    fs::write(log.join("idea.log"), vec![1u8; 64 * 1024]).unwrap();
    let app = mkapp(apps.path());
    let env = with_bundle_id(
        app_env(home.path(), INDEXING_ON)
            .with_applications_dir(apps.path())
            .with_last_used(&app, now() - DAY * OLD_DAYS),
        &app,
        GOLAND_ID,
    );
    (home, apps, app, env)
}

fn only_bundle(f: &Finding, app: &Path) -> bool {
    f.action
        == Action::Trash {
            paths: vec![app.to_path_buf()],
        }
}

fn with_shared(f: &Finding, home: &Path, app: &Path) -> bool {
    f.action
        == Action::Trash {
            paths: vec![
                app.to_path_buf(),
                home.join("Library/Logs/JetBrains/GoLand2024"),
            ],
        }
}

#[test]
fn renamed_live_copy_keeps_shared_data() {
    // Live, or unknown last use: the old copy must not take the shared data.
    for last in [LastUsed::At(now() - DAY), LastUsed::Unknown] {
        let (_h, apps, app, env) = old_goland();
        let eap = mkbundle(apps.path(), "GoLand EAP.app");
        let env = with_bundle_id(env.with_last_use(&eap, last), &eap, GOLAND_ID);
        let (found, _) = run_events(&rule(APP_RULE), &env);
        assert_eq!(found.len(), 1, "{last:?}: {found:?}");
        assert!(only_bundle(&found[0], &app), "{last:?}: {found:?}");
        assert!(left_out_note(&found[0]), "{:?}", found[0].detail);
    }
    // Its id unreadable, but its name starts with the app's: cannot be told apart.
    let (_h, apps, app, env) = old_goland();
    let eap = mkbundle(apps.path(), "GoLand EAP.app");
    let env = env.with_last_use(&eap, LastUsed::At(now() - DAY * OLD_DAYS));
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert!(only_bundle(&found[0], &app), "{found:?}");
}

#[test]
fn renamed_unused_copy_and_unrelated_live_app_keep_shared_data_with_old_copy() {
    let (home, apps, app, env) = old_goland();
    let eap = mkbundle(apps.path(), "GoLand EAP.app");
    let other = mkbundle(apps.path(), "Other.app");
    let env = with_bundle_id(
        env.with_last_used(&eap, now() - DAY * OLD_DAYS),
        &eap,
        GOLAND_ID,
    );
    let env = with_bundle_id(env.with_last_used(&other, now() - DAY), &other, "x.other");
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(with_shared(&found[0], home.path(), &app), "{found:?}");
}

#[test]
fn live_copy_in_subfolder_keeps_shared_data() {
    let (_h, apps, app, env) = old_goland();
    let sub = mkbundle(apps.path(), "JetBrains/GoLand.app");
    let env = with_bundle_id(env.with_last_used(&sub, now() - DAY), &sub, GOLAND_ID);
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(only_bundle(&found[0], &app), "{found:?}");
    assert!(left_out_note(&found[0]));
}

#[test]
fn symlinked_subfolder_is_not_followed() {
    let (home, apps, app, env) = old_goland();
    let elsewhere = tempfile::tempdir().unwrap();
    let hidden = mkbundle(elsewhere.path(), "GoLand.app");
    std::os::unix::fs::symlink(elsewhere.path(), apps.path().join("Linked")).unwrap();
    let linked = apps.path().join("Linked/GoLand.app");
    let env = with_bundle_id(env.with_last_used(&linked, now() - DAY), &linked, GOLAND_ID);
    let env = with_bundle_id(env.with_last_used(&hidden, now() - DAY), &hidden, GOLAND_ID);
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert!(with_shared(&found[0], home.path(), &app), "{found:?}");
    let plist_reads: Vec<_> = env
        .runs()
        .into_iter()
        .filter(|r| r.program == PLUTIL && r.args.iter().any(|a| a.contains("Linked")))
        .collect();
    assert!(plist_reads.is_empty(), "{plist_reads:?}");
}

#[test]
fn running_copy_elsewhere_keeps_shared_data() {
    let (_h, _apps, app, env) = old_goland();
    let elsewhere = tempfile::tempdir().unwrap();
    let nightly = mkbundle(elsewhere.path(), "Toolbox/GoLand Nightly.app");
    let env = with_bundle_id(env, &nightly, GOLAND_ID)
        .with_process(nightly.join("Contents/MacOS/goland"));
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(only_bundle(&found[0], &app), "{found:?}");
    assert!(left_out_note(&found[0]));
}

#[test]
fn revalidate_drops_shared_data_when_renamed_copy_became_live() {
    let (home, apps, app, env) = old_goland();
    let eap = mkbundle(apps.path(), "GoLand EAP.app");
    let scan_env = with_bundle_id(
        env.with_last_used(&eap, now() - DAY * OLD_DAYS),
        &eap,
        GOLAND_ID,
    );
    let r = rule(APP_RULE);
    let (found, _) = run_events(&r, &scan_env);
    assert!(with_shared(&found[0], home.path(), &app), "{found:?}");
    assert_eq!(revalidate_with(&found[0], &r, &scan_env), Ok(()));
    let live = with_bundle_id(
        with_bundle_id(
            app_env(home.path(), INDEXING_ON)
                .with_applications_dir(apps.path())
                .with_last_used(&app, now() - DAY * OLD_DAYS)
                .with_last_used(&eap, now() - DAY),
            &app,
            GOLAND_ID,
        ),
        &eap,
        GOLAND_ID,
    );
    assert_eq!(
        revalidate_with(&found[0], &r, &live),
        Err(SkipReason::Blocked(BlockReason::ChangedSinceScan))
    );
}

#[test]
fn live_eap_copy_with_other_id_keeps_shared_data() {
    // EAP builds have their own id but share the versioned support folders.
    let (_h, apps, app, env) = old_goland();
    let eap = mkbundle(apps.path(), "goland eap.app");
    let env = with_bundle_id(
        env.with_last_used(&eap, now() - DAY),
        &eap,
        "com.jetbrains.goland-EAP",
    );
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(only_bundle(&found[0], &app), "{found:?}");
    assert!(left_out_note(&found[0]));
}

#[test]
fn unreadable_process_list_keeps_shared_data() {
    let (_h, _apps, app, env) = old_goland();
    let (found, _) = run_events(&rule(APP_RULE), &env.with_process_error());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(only_bundle(&found[0], &app), "{found:?}");
    assert!(left_out_note(&found[0]));
}

#[test]
fn own_id_unreadable_and_name_matched_live_bundle_keeps_shared_data() {
    let home = tempfile::tempdir().unwrap();
    let apps = tempfile::tempdir().unwrap();
    let log = home.path().join("Library/Logs/JetBrains/GoLand2024");
    fs::create_dir_all(&log).unwrap();
    fs::write(log.join("idea.log"), vec![1u8; 64 * 1024]).unwrap();
    // No id registered for the old copy: plutil fails for it.
    let app = mkapp(apps.path());
    let eap = mkbundle(apps.path(), "GoLand EAP.app");
    let env = with_bundle_id(
        app_env(home.path(), INDEXING_ON)
            .with_applications_dir(apps.path())
            .with_last_used(&app, now() - DAY * OLD_DAYS)
            .with_last_used(&eap, now() - DAY),
        &eap,
        GOLAND_ID,
    );
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(only_bundle(&found[0], &app), "{found:?}");
    assert!(left_out_note(&found[0]));
}

// ---------- same-name copies, symlinked copies, unindexed bundles ----------

#[test]
fn same_name_copy_with_other_id_protects_shared_data() {
    // Two `GoLand.app` copies under different ids (say, a repackaged build):
    // still one app by name, so the old copy must not take the shared data.
    let old = LastUsed::At(now() - DAY * OLD_DAYS);
    let live = LastUsed::At(now() - DAY);
    let (_h, dirs, env) = two_copies(old, live, [Some(GOLAND_ID), Some("com.example.goland")]);
    let r = rule(APP_RULE);
    let (found, _) = run_events(&r, &env);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        only_bundle(&found[0], &dirs[0].path().join("GoLand.app")),
        "{found:?}"
    );
    assert!(left_out_note(&found[0]), "{:?}", found[0].detail);
    assert_eq!(revalidate_with(&found[0], &r, &env), Ok(()));
}

#[test]
fn same_name_copies_with_other_ids_all_unused_share_data_once() {
    let old = LastUsed::At(now() - DAY * OLD_DAYS);
    let (home, dirs, env) = two_copies(old, old, [Some(GOLAND_ID), Some("com.example.goland")]);
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(
        with_shared(&found[0], home.path(), &dirs[0].path().join("GoLand.app")),
        "{found:?}"
    );
    assert!(
        only_bundle(&found[1], &dirs[1].path().join("GoLand.app")),
        "{found:?}"
    );
    assert!(has_note(&found[1], with_other()), "{:?}", found[1].detail);
}

#[test]
fn symlinked_live_copy_protects_shared_data() {
    let (_h, _apps, app, env) = old_goland();
    let other_dir = tempfile::tempdir().unwrap();
    let real = tempfile::tempdir().unwrap();
    // Canonical, as the link resolves (`/var` is itself a link to `/private/var`).
    let target = fs::canonicalize(mkapp(real.path())).unwrap();
    let link = other_dir.path().join("GoLand.app");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    // The last use is recorded on the target, not on the link.
    let env = with_bundle_id(
        env.with_applications_dir(other_dir.path())
            .with_last_used(&target, now() - DAY),
        &link,
        GOLAND_ID,
    );
    let r = rule(APP_RULE);
    let (found, _) = run_events(&r, &env);
    // The link itself is never offered.
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(only_bundle(&found[0], &app), "{found:?}");
    assert!(left_out_note(&found[0]), "{:?}", found[0].detail);
    assert_eq!(revalidate_with(&found[0], &r, &env), Ok(()));
}

#[test]
fn dangling_symlinked_copy_is_unknown_and_protects_shared_data() {
    let (_h, _apps, app, env) = old_goland();
    let other_dir = tempfile::tempdir().unwrap();
    let link = other_dir.path().join("GoLand.app");
    std::os::unix::fs::symlink(other_dir.path().join("gone/GoLand.app"), &link).unwrap();
    // Its id is canned, so only its unresolvable target makes it unknown.
    let env = with_bundle_id(
        env.with_applications_dir(other_dir.path()),
        &link,
        GOLAND_ID,
    );
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(only_bundle(&found[0], &app), "{found:?}");
    assert!(left_out_note(&found[0]), "{:?}", found[0].detail);
}

#[test]
fn null_last_use_on_unindexed_bundle_is_unknown() {
    // The volume is indexed, but Spotlight has not indexed this bundle.
    let (_h, apps, env) = app_setup(None);
    let app = apps.path().join("GoLand.app");
    let r = rule(APP_RULE);
    let (found, _) = run_events(&r, &env);
    assert_eq!(found.len(), 1, "{found:?}");
    let env = env.with_unindexed_bundle(&app);
    let (none, notices) = run_events(&r, &env);
    assert!(none.is_empty(), "{none:?}");
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(
        revalidate_with(&found[0], &r, &env),
        Err(SkipReason::Blocked(BlockReason::NoAccess))
    );
}

#[test]
fn recently_added_app_is_not_unused() {
    let r = rule(APP_RULE);
    // Never used, or used long ago, but added (installed) recently.
    for last in [None, Some(u64::from(OLD_DAYS))] {
        let (_h, apps, env) = app_setup(last);
        let app = apps.path().join("GoLand.app");
        let (found, _) = run_events(&r, &env);
        assert_eq!(found.len(), 1, "{last:?}: {found:?}");
        let env = env.with_date_added(&app, now() - DAY * 5);
        let (none, notices) = run_events(&r, &env);
        assert!(none.is_empty(), "{last:?}: {none:?}");
        assert!(notices.is_empty(), "{last:?}: {notices:?}");
        assert_eq!(
            revalidate_with(&found[0], &r, &env),
            Err(SkipReason::Blocked(BlockReason::ChangedSinceScan))
        );
    }
}

#[test]
fn indexed_never_used_old_app_is_unused() {
    let (home, apps, env) = app_setup(None);
    let app = apps.path().join("GoLand.app");
    let env = env.with_date_added(&app, now() - DAY * OLD_DAYS);
    let r = rule(APP_RULE);
    let (found, notices) = run_events(&r, &env);
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(with_shared(&found[0], home.path(), &app), "{found:?}");
    // An old date added does not stand in for the last use.
    assert_eq!(found[0].detail[0].get(Lang::En), "Last used: never");
    assert_eq!(found[0].last_modified, None);
    assert_eq!(revalidate_with(&found[0], &r, &env), Ok(()));
    // The bundle's own indexing and date added were read through `Env::run`.
    let app_s = app.to_str().unwrap();
    let runs = env.runs();
    let ran = |program: &str, args: &[&str]| {
        runs.iter()
            .any(|run| run.program == program && run.args == args)
    };
    assert!(
        ran(
            MDFIND,
            &[
                "-onlyin",
                apps.path().to_str().unwrap(),
                "kMDItemFSName == \"GoLand.app\""
            ]
        ),
        "{runs:?}"
    );
    assert!(
        ran(MDLS, &["-raw", "-name", "kMDItemDateAdded", app_s]),
        "{runs:?}"
    );
}

const MDFIND: &str = "/usr/bin/mdfind";
const MDLS: &str = "/usr/bin/mdls";

#[test]
fn bundle_is_indexed_only_if_mdfind_lists_its_path() {
    let r = rule(APP_RULE);
    let failed = CmdOutput {
        success: false,
        stdout: String::new(),
        stderr: "mdfind: error".into(),
    };
    // Nothing, only another bundle, only a path inside the bundle, a failure.
    for case in 0..4 {
        let (_h, apps, env) = app_setup(None);
        let app = apps.path().join("GoLand.app");
        let answer = match case {
            0 => ok(""),
            1 => ok(&format!("{}/Old/GoLand.app\n", apps.path().display())),
            2 => ok(&format!("{}/Contents/GoLand.app\n", app.display())),
            _ => failed.clone(),
        };
        let env = env.with_command(MDFIND, &[], answer.clone());
        let (found, notices) = run_events(&r, &env);
        assert!(found.is_empty(), "{answer:?}: {found:?}");
        assert_eq!(notices.len(), 1, "{answer:?}: {notices:?}");
    }
    // Listed among other hits: indexed.
    let (_h, apps, env) = app_setup(None);
    let app = apps.path().join("GoLand.app");
    let both = format!(
        "{}/Old/GoLand.app\n{}\n",
        apps.path().display(),
        app.display()
    );
    let env = env.with_command(MDFIND, &[], ok(&both));
    let (found, _) = run_events(&r, &env);
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn bundle_name_with_quote_or_backslash_is_not_indexed() {
    for name in ["Go\"Land.app", "Go\\Land.app"] {
        let home = tempfile::tempdir().unwrap();
        let apps = tempfile::tempdir().unwrap();
        let app = mkbundle(apps.path(), name);
        let toml_name = name.replace('\\', "\\\\").replace('"', "\\\"");
        let r = rule(&format!(
            r#"type = "unused_apps", apps = [{{ name = "G", bundle = "{toml_name}", leftovers = [] }}]"#
        ));
        let env = app_env(home.path(), INDEXING_ON)
            .with_applications_dir(apps.path())
            .with_last_use(&app, LastUsed::Never);
        let (found, notices) = run_events(&r, &env);
        assert!(found.is_empty(), "{name}: {found:?}");
        assert_eq!(notices.len(), 1, "{name}: {notices:?}");
        let mdfind: Vec<_> = env
            .runs()
            .into_iter()
            .filter(|run| run.program == MDFIND)
            .collect();
        assert!(mdfind.is_empty(), "{name}: {mdfind:?}");
    }
}

#[test]
fn holder_that_must_leave_shared_data_out_leaves_it_out_for_its_group() {
    // Both old `GoLand.app` copies are offered; a live bundle under the first
    // copy's id keeps the first from taking the data. The second must not then
    // claim the data goes with the first.
    let old = LastUsed::At(now() - DAY * OLD_DAYS);
    let (_h, dirs, env) = two_copies(old, old, [Some(GOLAND_ID), Some("com.example.goland")]);
    let other = mkbundle(dirs[0].path(), "Other.app");
    let env = with_bundle_id(env.with_last_used(&other, now() - DAY), &other, GOLAND_ID);
    let (found, _) = run_events(&rule(APP_RULE), &env);
    assert_eq!(found.len(), 2, "{found:?}");
    for (f, d) in found.iter().zip(&dirs) {
        assert!(only_bundle(f, &d.path().join("GoLand.app")), "{found:?}");
        assert!(left_out_note(f), "{:?}", f.detail);
    }
}

// ---------- copies outside the applications dirs (JetBrains Toolbox) ----------

const IDEA_RULE: &str = r#"type = "unused_apps", apps = [{ name = "IntelliJ IDEA", bundle = "IntelliJ IDEA.app", leftovers = ["~/Library/Logs/JetBrains/IntelliJIdea*"] }]"#;
const IDEA_ID: &str = "com.jetbrains.intellij";
const TOOLBOX: &str = "Library/Application Support/JetBrains/Toolbox";

/// An old unused `~/Applications/IntelliJ IDEA.app` (id IDEA_ID), plus its shared log.
fn old_idea() -> (tempfile::TempDir, PathBuf, FakeEnv) {
    let home = tempfile::tempdir().unwrap();
    let apps = home.path().join("Applications");
    let log = home
        .path()
        .join("Library/Logs/JetBrains/IntelliJIdea2024.3");
    fs::create_dir_all(&log).unwrap();
    fs::write(log.join("idea.log"), vec![1u8; 64 * 1024]).unwrap();
    let app = mkbundle(&apps, "IntelliJ IDEA.app");
    let env = with_bundle_id(
        app_env(home.path(), INDEXING_ON)
            .with_applications_dir(&apps)
            .with_last_used(&app, now() - DAY * OLD_DAYS),
        &app,
        IDEA_ID,
    );
    (home, app, env)
}

/// A recently used, not running copy of IDEA at `bundle` (same id).
fn recent_idea(env: FakeEnv, bundle: &Path) -> FakeEnv {
    let copy = mkbundle(bundle.parent().unwrap(), "IntelliJ IDEA.app");
    with_bundle_id(env.with_last_used(&copy, now() - DAY), &copy, IDEA_ID)
}

fn idea_with_shared(f: &Finding, home: &Path, app: &Path) -> bool {
    f.action
        == Action::Trash {
            paths: vec![
                app.to_path_buf(),
                home.join("Library/Logs/JetBrains/IntelliJIdea2024.3"),
            ],
        }
}

/// The one finding of an IDEA scan offers only the old bundle, no shared data.
fn assert_no_shared_data(env: &FakeEnv, app: &Path) {
    let (found, _) = run_events(&rule(IDEA_RULE), env);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(only_bundle(&found[0], app), "{found:?}");
    assert!(left_out_note(&found[0]), "{:?}", found[0].detail);
}

/// Restores a folder's mode when dropped, so the temp dir can be removed.
struct ModeGuard(PathBuf, u32);

impl ModeGuard {
    fn set(path: &Path, mode: u32) -> ModeGuard {
        use std::os::unix::fs::PermissionsExt;
        let old = fs::metadata(path).unwrap().permissions().mode();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        ModeGuard(path.to_path_buf(), old)
    }
}

impl Drop for ModeGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
    }
}

#[test]
fn old_idea_alone_keeps_shared_data() {
    let (home, app, env) = old_idea();
    let (found, _) = run_events(&rule(IDEA_RULE), &env);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(idea_with_shared(&found[0], home.path(), &app), "{found:?}");
}

#[test]
fn deep_toolbox_copy_in_use_keeps_shared_data() {
    let (home, app, env) = old_idea();
    let deep = home
        .path()
        .join(TOOLBOX)
        .join("apps/IDEA-U/ch-0/243.1/IntelliJ IDEA.app");
    let env = recent_idea(env, &deep);
    assert_no_shared_data(&env, &app);
}

#[test]
fn toolbox_install_location_is_inventoried() {
    let (home, app, env) = old_idea();
    let tmp = tempfile::tempdir().unwrap();
    let tools = tmp.path().join("Tools");
    let settings = home.path().join(TOOLBOX).join(".settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(
        &settings,
        serde_json::json!({ "install_location": tools }).to_string(),
    )
    .unwrap();
    let env = recent_idea(env, &tools.join("IntelliJ IDEA.app"));
    assert_no_shared_data(&env, &app);
}

#[test]
fn unreadable_toolbox_dir_withholds_shared_data() {
    let (home, app, env) = old_idea();
    let product = home.path().join(TOOLBOX).join("apps/IDEA-U");
    fs::create_dir_all(&product).unwrap();
    let _guard = ModeGuard::set(&product, 0o000);
    assert_no_shared_data(&env, &app);
}

#[test]
fn bad_toolbox_settings_withholds_shared_data() {
    for text in ["not json", r#"{"install_location": 5}"#] {
        let (home, app, env) = old_idea();
        let settings = home.path().join(TOOLBOX).join(".settings.json");
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        fs::write(&settings, text).unwrap();
        assert_no_shared_data(&env, &app);
    }
}

#[test]
fn toolbox_settings_without_install_location_keeps_shared_data() {
    let (home, app, env) = old_idea();
    let settings = home.path().join(TOOLBOX).join(".settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(&settings, r#"{"shell_scripts": {"enabled": false}}"#).unwrap();
    let (found, _) = run_events(&rule(IDEA_RULE), &env);
    assert!(idea_with_shared(&found[0], home.path(), &app), "{found:?}");
}

#[test]
fn unreadable_applications_dir_withholds_shared_data() {
    let (home, app, env) = old_idea();
    let sub = home.path().join("Applications/JetBrains");
    fs::create_dir_all(&sub).unwrap();
    let _guard = ModeGuard::set(&sub, 0o000);
    assert_no_shared_data(&env, &app);
}

#[test]
fn revalidate_drops_shared_data_when_deep_copy_appears() {
    let (home, app, env) = old_idea();
    let r = rule(IDEA_RULE);
    let (found, _) = run_events(&r, &env);
    assert!(idea_with_shared(&found[0], home.path(), &app), "{found:?}");
    let deep = home
        .path()
        .join(TOOLBOX)
        .join("apps/IDEA-U/ch-0/243.1/IntelliJ IDEA.app");
    let env = recent_idea(env, &deep);
    assert_eq!(
        revalidate_with(&found[0], &r, &env),
        Err(SkipReason::Blocked(BlockReason::ChangedSinceScan))
    );
}
