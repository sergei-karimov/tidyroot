use std::fs;
use std::path::{Path, PathBuf};
use tidyroot_core::{expand, is_protected};

fn setup() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    fs::create_dir_all(&home).unwrap();
    (t, home)
}

fn ex(home: &Path, p: &str) -> PathBuf {
    match p.strip_prefix('~') {
        Some(rest) => PathBuf::from(format!("{}{}", home.display(), rest)),
        None => PathBuf::from(p),
    }
}

#[test]
fn expands_tilde_and_glob() {
    let (_t, home) = setup();
    for d in ["RustRover2026.3", "RustRover2026.2", "Other"] {
        fs::create_dir_all(home.join("Library/Caches/JetBrains").join(d)).unwrap();
    }
    let got = expand("~/Library/Caches/JetBrains/RustRover*", &home);
    let base = home.join("Library/Caches/JetBrains");
    assert_eq!(
        got,
        vec![base.join("RustRover2026.2"), base.join("RustRover2026.3")]
    );
}

#[test]
fn expand_with_spaces() {
    let (_t, home) = setup();
    fs::create_dir_all(home.join("Library/Application Support/Claude/Cache.noindex")).unwrap();
    assert_eq!(
        expand("~/Library/Application Support/Claude/Cache.noindex", &home).len(),
        1
    );
}

#[test]
fn expand_escapes_home_and_skips_missing() {
    let (t, _) = setup();
    let home = t.path().join("we[ir]d*home");
    fs::create_dir_all(home.join("x")).unwrap();
    assert_eq!(expand("~/x", &home), vec![home.join("x")]);
    assert!(expand("~/nope*", &home).is_empty());
}

#[test]
fn tilde_only_leading() {
    let (_t, home) = setup();
    fs::create_dir_all(home.join("a")).unwrap();
    assert_eq!(expand("~", &home), vec![home.clone()]);
    assert!(expand("/nonexistent-zzz/~/a", &home).is_empty());
}

#[test]
fn protects_listed_and_ancestors() {
    let (_t, home) = setup();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    for p in [
        "~/.ssh",
        "~/.ssh/id_ed25519",
        "~/.gnupg",
        "~/.android",
        "~/.android/adbkey.pub",
        "~/.android/debug.keystore",
        "~/.claude",
        "~/.claude/projects/x",
        "~/.codex/sessions",
        "~/.codex",
        "~",
        "/etc",
        "~/proj/.git",
        "~/a/../b",
    ] {
        assert!(is_protected(&ex(&home, p), &home), "{p}");
    }
    for p in [
        "~/.android/avd",
        "~/.gradle/caches",
        "~/.codex/cache",
        "~/proj/target",
    ] {
        assert!(!is_protected(&ex(&home, p), &home), "{p}");
    }
}

#[test]
fn protects_home_ancestor() {
    let (_t, home) = setup();
    assert!(is_protected(home.parent().unwrap(), &home));
}

#[test]
fn symlink_into_protected_is_protected() {
    let (_t, home) = setup();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    std::os::unix::fs::symlink(home.join(".ssh"), home.join("link")).unwrap();
    assert!(is_protected(&home.join("link"), &home));
}

#[test]
fn symlink_to_outside_home_is_protected() {
    let (t, home) = setup();
    let out = t.path().join("outside");
    fs::create_dir_all(&out).unwrap();
    std::os::unix::fs::symlink(&out, home.join("link")).unwrap();
    assert!(is_protected(&home.join("link"), &home));
}

#[test]
fn protected_entry_behind_symlink_is_protected() {
    let (_t, home) = setup();
    fs::create_dir_all(home.join("dotfiles/gnupg")).unwrap();
    fs::write(home.join("dotfiles/gnupg/secring"), "x").unwrap();
    std::os::unix::fs::symlink(home.join("dotfiles/gnupg"), home.join(".gnupg")).unwrap();
    for p in ["dotfiles", "dotfiles/gnupg", "dotfiles/gnupg/secring"] {
        assert!(is_protected(&home.join(p), &home), "{p}");
    }
    assert!(!is_protected(&home.join("other"), &home));
}

#[test]
fn adbkey_behind_symlink_is_protected() {
    let (_t, home) = setup();
    fs::create_dir_all(home.join(".android")).unwrap();
    fs::create_dir_all(home.join("keys")).unwrap();
    fs::write(home.join("keys/real"), "x").unwrap();
    std::os::unix::fs::symlink(home.join("keys/real"), home.join(".android/adbkey")).unwrap();
    assert!(is_protected(&home.join("keys/real"), &home));
}

struct Restore(PathBuf);
impl Drop for Restore {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755)) {
            eprintln!("could not restore permissions of {}: {e}", self.0.display());
        }
    }
}

#[test]
fn unreadable_ancestor_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let (t, home) = setup();
    let out = t.path().join("outside");
    fs::create_dir_all(&out).unwrap();
    let locked = home.join("locked");
    fs::create_dir_all(&locked).unwrap();
    std::os::unix::fs::symlink(&out, locked.join("esc")).unwrap();
    let _guard = Restore(locked.clone());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    assert!(is_protected(&locked.join("esc"), &home));
    assert!(is_protected(&locked.join("esc/x"), &home));
}

#[test]
fn symlink_loop_fails_closed() {
    let (_t, home) = setup();
    std::os::unix::fs::symlink(home.join("b"), home.join("a")).unwrap();
    std::os::unix::fs::symlink(home.join("a"), home.join("b")).unwrap();
    assert!(is_protected(&home.join("a/x"), &home));
}

#[test]
fn inside_git_is_protected() {
    let (_t, home) = setup();
    fs::create_dir_all(home.join("proj/.git/objects")).unwrap();
    assert!(is_protected(&home.join("proj/.git/objects"), &home));
    assert!(is_protected(&home.join("proj/.git/not/yet"), &home));
}

#[test]
fn expand_requires_absolute() {
    let (_t, home) = setup();
    assert!(expand("Cargo.toml", &home).is_empty());
    assert!(expand("~nobody/x", &home).is_empty());
}

#[test]
fn intermediate_symlink_trailing_slash_and_case() {
    let (_t, home) = setup();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::write(home.join(".ssh/id_ed25519"), "x").unwrap();
    std::os::unix::fs::symlink(home.join(".ssh"), home.join("l")).unwrap();
    assert!(is_protected(&home.join("l/id_ed25519"), &home));
    assert!(is_protected(
        &PathBuf::from(format!("{}/.ssh/", home.display())),
        &home
    ));
    let upper = home.join(".SSH");
    if upper.canonicalize().ok() == home.join(".ssh").canonicalize().ok() {
        assert!(is_protected(&upper, &home));
        assert!(is_protected(&upper.join("id_ed25519"), &home));
    }
}

#[test]
fn dangling_protected_entry_is_scoped() {
    let (_t, home) = setup();
    std::os::unix::fs::symlink(home.join("nowhere"), home.join(".gnupg")).unwrap();
    assert!(!is_protected(&home.join("proj/target"), &home));
    assert!(is_protected(&home.join("nowhere"), &home));
    assert!(is_protected(&home.join(".gnupg"), &home));
}

#[test]
fn dangling_adbkey_is_scoped() {
    let (_t, home) = setup();
    fs::create_dir_all(home.join(".android/avd")).unwrap();
    std::os::unix::fs::symlink(home.join("gone"), home.join(".android/adbkey")).unwrap();
    assert!(!is_protected(&home.join("proj/target"), &home));
    assert!(!is_protected(&home.join(".android/avd"), &home));
    assert!(is_protected(&home.join(".android"), &home));
    assert!(is_protected(&home.join("gone"), &home));
}

#[test]
fn deletable_app_bundle_rules() {
    use tidyroot_core::is_deletable_app_bundle;
    let t = tempfile::tempdir().unwrap();
    let apps = t.path().join("Applications");
    fs::create_dir_all(apps.join("X.app/Contents")).unwrap();
    fs::write(apps.join("X.app/Contents/Info.plist"), "x").unwrap();
    fs::create_dir_all(apps.join("NoPlist.app/Contents")).unwrap();
    fs::create_dir_all(apps.join("plain")).unwrap();
    std::os::unix::fs::symlink(apps.join("X.app"), apps.join("Link.app")).unwrap();
    let dirs = vec![apps.clone()];
    assert!(is_deletable_app_bundle(&apps.join("X.app"), &dirs));
    assert!(!is_deletable_app_bundle(&apps.join("Link.app"), &dirs));
    assert!(!is_deletable_app_bundle(
        &apps.join("X.app/Contents"),
        &dirs
    ));
    assert!(!is_deletable_app_bundle(&apps.join("plain"), &dirs));
    assert!(!is_deletable_app_bundle(&apps.join("NoPlist.app"), &dirs));
    assert!(!is_deletable_app_bundle(
        &apps.join("X.app"),
        &[t.path().to_path_buf()]
    ));
    assert!(!is_deletable_app_bundle(&apps.join("sub/../X.app"), &dirs));
    fs::create_dir_all(apps.join("sub")).unwrap();
    let dotted = vec![apps.join("sub/..")];
    assert!(!is_deletable_app_bundle(
        &apps.join("sub/../X.app"),
        &dotted
    ));
}
