use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};

const GRADLE_ID: &str = "gradle-caches:.gradle/caches";

/// The only way tests start the binary: `HOME` always points at a temp dir.
fn tidyroot(home: &Path) -> Command {
    let mut cmd = Command::cargo_bin("tidyroot").unwrap();
    cmd.env("HOME", home);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("TIDYROOT_") {
            cmd.env_remove(k);
        }
    }
    cmd
}

/// A temp HOME with a 1 MiB Gradle cache.
fn home_with_gradle() -> (tempfile::TempDir, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let caches = home.path().join(".gradle/caches");
    fs::create_dir_all(&caches).unwrap();
    fs::write(caches.join("blob"), vec![7u8; 1 << 20]).unwrap();
    (home, caches)
}

/// A temp HOME with a user rule over a uniquely named directory, so parallel tests
/// never collide on names in the shared real Trash. Returns `(home, id, dir)`.
fn home_with_unique() -> (tempfile::TempDir, String, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let name = format!(
        "tr-{}",
        home.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .trim_start_matches('.')
    );
    let dir = home.path().join(&name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("blob"), vec![7u8; 1 << 20]).unwrap();
    let rules = home.path().join(".config/tidyroot/rules.d");
    fs::create_dir_all(&rules).unwrap();
    fs::write(
        rules.join("u.toml"),
        format!(
            r#"[[rule]]
id = "uniq"
category = "tool_caches"
risk = "green"
title = {{ en = "Unique" }}
description = {{ en = "d" }}
after_delete = {{ en = "a" }}

[rule.kind]
type = "paths"
paths = ["~/{name}"]
"#
        ),
    )
    .unwrap();
    let id = format!("uniq:{name}");
    (home, id, dir)
}

/// Purges whatever the session in `home` moved to the real Trash, even when an assertion fails.
struct PurgeGuard<'a>(&'a Path);

impl Drop for PurgeGuard<'_> {
    fn drop(&mut self) {
        match tidyroot(self.0)
            .args(["purge-trash", "--last", "--yes"])
            .output()
        {
            Ok(out) if out.status.success() => {}
            Ok(out) => eprintln!(
                "PurgeGuard: purge-trash failed in {}: {}",
                self.0.display(),
                String::from_utf8_lossy(&out.stderr)
            ),
            Err(e) => eprintln!("PurgeGuard: cannot run purge-trash: {e}"),
        }
    }
}

fn journal_in_trash(home: &Path) -> Vec<PathBuf> {
    let dir = home.join("Library/Logs/Tidyroot");
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        for line in fs::read_to_string(e.unwrap().path()).unwrap().lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            if v["event"] == "trashed" {
                out.push(PathBuf::from(v["in_trash"].as_str().unwrap()));
            }
        }
    }
    out
}

#[test]
fn scan_json_lists_gradle() {
    let (home, _) = home_with_gradle();
    let out = tidyroot(home.path())
        .args(["scan", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&GRADLE_ID), "{ids:?}");
    assert!(v["notices"].is_array());
}

#[test]
fn scan_human_shows_size_and_footer() {
    let (home, _) = home_with_gradle();
    tidyroot(home.path())
        .args(["scan", "--lang", "en"])
        .assert()
        .success()
        .stdout(predicate::str::contains("1.0 MB"))
        .stdout(predicate::str::contains("Gradle caches"))
        .stdout(predicate::str::contains(GRADLE_ID))
        .stdout(predicate::str::contains("Default selection"));
}

#[test]
fn clean_without_yes_and_no_answer_deletes_nothing() {
    let (home, caches) = home_with_gradle();
    tidyroot(home.path())
        .args(["clean", GRADLE_ID, "--lang", "en"])
        .write_stdin("n\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("Nothing deleted"));
    assert!(caches.join("blob").exists());
}

#[test]
fn clean_with_eof_deletes_nothing() {
    let (home, caches) = home_with_gradle();
    tidyroot(home.path())
        .args(["clean", GRADLE_ID, "--lang", "en"])
        .write_stdin("")
        .assert()
        .success()
        .stdout(predicate::str::contains("Nothing deleted"));
    assert!(caches.join("blob").exists());
}

#[test]
fn clean_yes_moves_to_trash() {
    let (home, id, dir) = home_with_unique();
    let _guard = PurgeGuard(home.path());
    tidyroot(home.path())
        .args(["clean", &id, "--yes", "--lang", "en"])
        .assert()
        .success()
        .stdout(predicate::str::contains("purge-trash"));
    assert!(!dir.exists());
    let trashed = journal_in_trash(home.path());
    assert_eq!(trashed.len(), 1);
    assert!(trashed[0].exists());

    tidyroot(home.path())
        .args(["purge-trash", "--last", "--yes", "--lang", "en"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Permanently deleted: 1"));
    assert!(!trashed[0].exists());

    // Everything is gone now: a repeat is a clean no-op, not an error.
    tidyroot(home.path())
        .args(["purge-trash", "--last", "--yes", "--lang", "en"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Nothing to delete permanently"));
}

#[test]
fn purge_trash_no_answer_keeps_item() {
    let (home, id, _) = home_with_unique();
    let _guard = PurgeGuard(home.path());
    tidyroot(home.path())
        .args(["clean", &id, "--yes"])
        .assert()
        .success();
    let trashed = journal_in_trash(home.path());
    tidyroot(home.path())
        .args(["purge-trash", "--last", "--lang", "en"])
        .write_stdin("n\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("Nothing deleted"));
    assert!(trashed[0].exists());
}

#[test]
fn purge_reports_item_that_left_the_trash() {
    let (home, id, _) = home_with_unique();
    let _guard = PurgeGuard(home.path());
    tidyroot(home.path())
        .args(["clean", &id, "--yes"])
        .assert()
        .success();
    let trashed = journal_in_trash(home.path());
    let back = home.path().join("put-back");
    fs::rename(&trashed[0], &back).unwrap();
    tidyroot(home.path())
        .args(["purge-trash", "--last", "--yes", "--lang", "en"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Nothing to delete permanently"))
        .stdout(predicate::str::contains("Not removed"));
    assert!(back.join("blob").exists());
}

#[test]
fn russian_yes_answer_proceeds() {
    let (home, id, dir) = home_with_unique();
    let _guard = PurgeGuard(home.path());
    tidyroot(home.path())
        .args(["clean", &id, "--lang", "ru"])
        .write_stdin("да\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("Освобождено"));
    assert!(!dir.exists());
}

#[test]
fn blocked_id_mixed_with_valid_id_cleans_the_valid_one() {
    use std::os::unix::fs::PermissionsExt;
    let (home, id, dir) = home_with_unique();
    let _guard = PurgeGuard(home.path());
    let locked = home.path().join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::write(locked.join("f"), "k").unwrap();
    let _unlock = Unlock(locked.clone());
    fs::write(
        home.path().join(".config/tidyroot/rules.d/l.toml"),
        r#"[[rule]]
id = "locked-test"
category = "tool_caches"
risk = "green"
title = { en = "Locked test" }
description = { en = "d" }
after_delete = { en = "a" }

[rule.kind]
type = "paths"
paths = ["~/locked"]
"#,
    )
    .unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let out = tidyroot(home.path())
        .args(["clean", &id, "locked-test:locked", "--yes", "--lang", "en"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout.contains("No access"), "{stdout}");
    assert!(!dir.exists(), "valid id must be cleaned: {stdout}");
    assert_eq!(journal_in_trash(home.path()).len(), 1);
}

#[test]
fn purge_trash_without_sessions_is_ok() {
    let home = tempfile::tempdir().unwrap();
    tidyroot(home.path())
        .args(["purge-trash", "--last", "--yes", "--lang", "en"])
        .assert()
        .success();
}

#[test]
fn unknown_id_errors() {
    let (home, caches) = home_with_gradle();
    tidyroot(home.path())
        .args(["clean", "no-such-id", "--yes"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no-such-id"));
    assert!(caches.join("blob").exists());
}

#[test]
fn russian_output() {
    let (home, _) = home_with_gradle();
    tidyroot(home.path())
        .args(["scan", "--lang", "ru"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Кэш Gradle"));
}

#[test]
fn config_language_is_used() {
    let (home, _) = home_with_gradle();
    let cfg = home.path().join(".config/tidyroot");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(cfg.join("config.toml"), "language = \"et\"\n").unwrap();
    tidyroot(home.path())
        .args(["scan"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Gradle'i vahemälu"));
}

/// Restores permissions so the temp dir can be removed.
struct Unlock(PathBuf);

impl Drop for Unlock {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755)) {
            eprintln!("could not restore permissions of {}: {e}", self.0.display());
        }
    }
}

#[test]
fn blocked_only_selection_exits_without_prompt() {
    use std::os::unix::fs::PermissionsExt;
    // An unreadable directory is reported by the core as blocked (no access).
    let (home, caches) = home_with_gradle();
    let locked = home.path().join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::write(locked.join("f"), "k").unwrap();
    let _unlock = Unlock(locked.clone());
    let rules = home.path().join(".config/tidyroot/rules.d");
    fs::create_dir_all(&rules).unwrap();
    fs::write(
        rules.join("x.toml"),
        r#"[[rule]]
id = "locked-test"
category = "tool_caches"
risk = "green"
title = { en = "Locked test" }
description = { en = "d" }
after_delete = { en = "a" }

[rule.kind]
type = "paths"
paths = ["~/locked"]
"#,
    )
    .unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let out = tidyroot(home.path())
        .args(["clean", "locked-test:locked", "--lang", "en"])
        .write_stdin("y\n")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout.contains("No access"), "{stdout}");
    assert!(!stdout.contains("Delete?"), "{stdout}");
    assert!(caches.join("blob").exists());
}

/// Starts the binary with `HOME` set to `home` (`None`: unset), from a temp cwd,
/// running only the read-only `scan`.
fn scan_with_home(home: Option<&str>, lang: &str) -> std::process::Output {
    let cwd = tempfile::tempdir().unwrap();
    let mut cmd = Command::cargo_bin("tidyroot").unwrap();
    cmd.current_dir(cwd.path());
    match home {
        Some(h) => cmd.env("HOME", h),
        None => cmd.env_remove("HOME"),
    };
    cmd.args(["scan", "--lang", lang]).output().unwrap()
}

#[test]
fn refuses_to_start_without_a_usable_home() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let missing = tempfile::tempdir().unwrap().path().join("gone");
    let cases = [
        None,
        Some(String::new()),
        Some("relative/home".to_string()),
        Some(missing.display().to_string()),
        Some(file.path().display().to_string()),
    ];
    for home in &cases {
        let out = scan_with_home(home.as_deref(), "en");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{home:?}: {out:?}");
        assert!(stderr.contains("HOME"), "{home:?}: {stderr}");
        assert!(stderr.contains("will not start"), "{home:?}: {stderr}");
        assert!(out.stdout.is_empty(), "{home:?}: {out:?}");
    }
    let ru = scan_with_home(None, "ru");
    assert!(String::from_utf8_lossy(&ru.stderr).contains("не запущен"));
    let et = scan_with_home(None, "et");
    assert!(String::from_utf8_lossy(&et.stderr).contains("ei käivitu"));
}

#[test]
fn clean_prompt_shows_finding_detail() {
    let home = tempfile::tempdir().unwrap();
    for v in ["tool-1.0", "tool-2.0"] {
        let d = home.path().join("vers").join(v);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("blob"), vec![7u8; 1 << 16]).unwrap();
    }
    let rules = home.path().join(".config/tidyroot/rules.d");
    fs::create_dir_all(&rules).unwrap();
    fs::write(
        rules.join("v.toml"),
        r#"[[rule]]
id = "vers"
category = "tool_caches"
risk = "green"
title = { en = "Old tool versions" }
description = { en = "d" }
after_delete = { en = "a" }
kind = { type = "versioned", parents = ["~/vers"], keep = "newest" }
"#,
    )
    .unwrap();
    let out = tidyroot(home.path())
        .args(["clean", "vers:vers/tool-1.0", "--lang", "ru"])
        .write_stdin("n\n")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout.contains("Удалить?"), "{stdout}");
    assert!(stdout.contains("Остаётся: tool-2.0"), "{stdout}");
    assert!(home.path().join("vers/tool-1.0/blob").exists());
}

#[test]
fn clean_prompt_lists_every_path() {
    let home = tempfile::tempdir().unwrap();
    let ext = home.path().join("ext");
    for d in ["used-1.0", "old-0.9", "older-0.8"] {
        fs::create_dir_all(ext.join(d)).unwrap();
        fs::write(ext.join(d).join("blob"), vec![7u8; 1 << 16]).unwrap();
    }
    fs::write(
        ext.join(".obsolete"),
        r#"{"old-0.9":true,"older-0.8":true}"#,
    )
    .unwrap();
    fs::write(
        ext.join("extensions.json"),
        r#"[{"relativeLocation":"used-1.0"}]"#,
    )
    .unwrap();
    let rules = home.path().join(".config/tidyroot/rules.d");
    fs::create_dir_all(&rules).unwrap();
    fs::write(
        rules.join("x.toml"),
        r#"[[rule]]
id = "exts"
category = "ide_editors"
risk = "green"
title = { en = "Old extensions" }
description = { en = "d" }
after_delete = { en = "a" }
kind = { type = "vscode_obsolete", extensions_dir = "~/ext" }
"#,
    )
    .unwrap();
    let out = tidyroot(home.path())
        .args(["clean", "exts:ext", "--lang", "en"])
        .write_stdin("n\n")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    for d in ["old-0.9", "older-0.8"] {
        let line = format!("      {}", ext.join(d).display());
        assert!(stdout.lines().any(|l| l == line), "{d} missing: {stdout}");
    }
    assert!(!stdout.contains("used-1.0"), "{stdout}");
    assert!(ext.join("old-0.9/blob").exists());
}
