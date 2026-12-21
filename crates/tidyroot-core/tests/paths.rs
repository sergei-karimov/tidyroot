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
