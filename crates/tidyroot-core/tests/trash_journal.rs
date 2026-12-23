use std::fs;
use std::path::{Path, PathBuf};

use tidyroot_core::{
    Journal, JournalEvent, TrashedItem, latest_session, latest_trash_session, move_to_trash,
    trash_dir, trashed_in_session,
};

/// Removes what a test put into the real Trash, even when an assertion fails.
struct TrashGuard(Option<PathBuf>);

impl TrashGuard {
    fn new() -> Self {
        TrashGuard(None)
    }
    fn set(&mut self, p: &Path) {
        self.0 = Some(p.to_path_buf());
    }
}

impl Drop for TrashGuard {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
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

fn item(id: &str) -> TrashedItem {
    TrashedItem {
        finding_id: id.into(),
        original: PathBuf::from("/tmp/x"),
        in_trash: PathBuf::from("/tmp/trash/x"),
        bytes: 42,
        dev: Some(1),
        ino: Some(2),
    }
}

#[test]
fn trash_dir_is_absolute_and_exists() {
    let t = trash_dir().unwrap();
    assert!(t.is_absolute());
    assert!(t.is_dir());
}

#[test]
fn trash_returns_path_in_trash() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("tidyroot-test-file.txt");
    fs::write(&f, "hi").unwrap();
    let mut guard = TrashGuard::new();
    let res = move_to_trash(&f).unwrap();
    guard.set(&res);
    assert!(res.exists());
    assert!(res.starts_with(trash_dir().unwrap()));
    assert!(!f.exists());
}

#[test]
fn trash_symlink_moves_link_only() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("target.txt");
    fs::write(&target, "t").unwrap();
    let link = tmp.path().join("tidyroot-test-link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut guard = TrashGuard::new();
    let res = move_to_trash(&link).unwrap();
    guard.set(&res);
    assert!(target.exists());
    assert!(fs::symlink_metadata(&link).is_err());
    assert!(fs::symlink_metadata(&res).unwrap().file_type().is_symlink());
}

#[test]
fn trash_missing_path_errors() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(move_to_trash(&tmp.path().join("nope")).is_err());
}

#[test]
fn trash_relative_path_errors() {
    let e = move_to_trash(Path::new("relative/thing")).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn journal_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("logs/nested");
    let mut j = Journal::create(&dir).unwrap();
    j.record(&JournalEvent::Trashed(item("a"))).unwrap();
    j.record(&JournalEvent::Skipped {
        finding_id: "b".into(),
        reason: "busy".into(),
    })
    .unwrap();
    let items = trashed_in_session(j.path()).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].finding_id, "a");
    assert_eq!(items[0].bytes, 42);
    let text = fs::read_to_string(j.path()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(v["event"], "trashed");
    let ts = v["ts"].as_str().unwrap();
    assert!(ts.ends_with('Z') && ts.contains('T'), "ts: {ts}");
}

#[test]
fn journal_file_name_and_no_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    let mut paths = Vec::new();
    for _ in 0..3 {
        let j = Journal::create(tmp.path()).unwrap();
        paths.push(j.path().to_path_buf());
    }
    let mut uniq = paths.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), 3);
    for p in &paths {
        let n = p.file_name().unwrap().to_str().unwrap();
        assert!(n.starts_with("session-") && n.ends_with(".jsonl"), "{n}");
        assert!(
            n[8..23].chars().enumerate().all(|(i, c)| if i == 8 {
                c == '-'
            } else {
                c.is_ascii_digit()
            }),
            "{n}"
        );
    }
}

#[test]
fn trashed_in_session_skips_malformed_and_errors_on_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let mut j = Journal::create(tmp.path()).unwrap();
    j.record(&JournalEvent::Trashed(item("a"))).unwrap();
    drop(j);
    let p = latest_session(tmp.path()).unwrap();
    let mut text = fs::read_to_string(&p).unwrap();
    text.push_str("not json\n{\"event\":\"trashed\"}\n");
    fs::write(&p, text).unwrap();
    assert_eq!(trashed_in_session(&p).unwrap().len(), 1);
    assert!(trashed_in_session(&tmp.path().join("missing.jsonl")).is_err());
}

#[test]
fn latest_session_picks_newest() {
    let tmp = tempfile::tempdir().unwrap();
    for n in [
        "session-20260101-000000.jsonl",
        "session-20261221-101500.jsonl",
        "session-20260601-000000.jsonl",
        "zzz.jsonl",
        "session-29990101-000000.txt",
    ] {
        fs::write(tmp.path().join(n), "").unwrap();
    }
    let p = latest_session(tmp.path()).unwrap();
    assert_eq!(p.file_name().unwrap(), "session-20261221-101500.jsonl");
    assert!(latest_session(&tmp.path().join("none")).is_none());
}

#[test]
fn latest_session_orders_collision_suffixes_numerically() {
    let tmp = tempfile::tempdir().unwrap();
    for n in [
        "session-20261221-101010.jsonl",
        "session-20261221-101010-2.jsonl",
        "session-20261221-101010-10.jsonl",
    ] {
        fs::write(tmp.path().join(n), "").unwrap();
    }
    let p = latest_session(tmp.path()).unwrap();
    assert_eq!(p.file_name().unwrap(), "session-20261221-101010-10.jsonl");

    fs::write(tmp.path().join("session-20261221-101011.jsonl"), "").unwrap();
    let p = latest_session(tmp.path()).unwrap();
    assert_eq!(p.file_name().unwrap(), "session-20261221-101011.jsonl");
}

#[test]
fn latest_session_unsuffixed_beats_nothing_and_ignores_unparsable() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("session-20261221-101010.jsonl"), "").unwrap();
    fs::write(tmp.path().join("session-zzzz.jsonl"), "").unwrap();
    fs::write(tmp.path().join("session-20261221-101010-x.jsonl"), "").unwrap();
    let p = latest_session(tmp.path()).unwrap();
    assert_eq!(p.file_name().unwrap(), "session-20261221-101010.jsonl");
}

#[test]
fn trashed_in_session_returns_io_error_on_unreadable_content() {
    let tmp = tempfile::tempdir().unwrap();
    // A directory opens fine on Unix but reading it fails; must be an Err, not Ok(empty).
    assert!(trashed_in_session(tmp.path()).is_err());
}

#[test]
fn trashed_in_session_skips_invalid_utf8_lines() {
    let tmp = tempfile::tempdir().unwrap();
    let mut j = Journal::create(tmp.path()).unwrap();
    j.record(&JournalEvent::Trashed(item("a"))).unwrap();
    let p = j.path().to_path_buf();
    drop(j);
    let mut bytes = fs::read(&p).unwrap();
    bytes.extend_from_slice(b"\xff\xfe bad\n");
    fs::write(&p, bytes).unwrap();
    assert_eq!(trashed_in_session(&p).unwrap().len(), 1);
}

#[test]
fn trash_symlink_to_directory_moves_link_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("realdir");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("keep.txt"), "k").unwrap();
    let link = tmp.path().join("tidyroot-test-dirlink");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    let mut guard = TrashGuard::new();
    let res = move_to_trash(&link).unwrap();
    guard.set(&res);
    assert!(dir.join("keep.txt").exists());
    assert!(fs::symlink_metadata(&link).is_err());
    assert!(fs::symlink_metadata(&res).unwrap().file_type().is_symlink());
}

#[test]
fn trash_dangling_symlink_moves_link() {
    let tmp = tempfile::tempdir().unwrap();
    let link = tmp.path().join("tidyroot-test-dangling");
    std::os::unix::fs::symlink(tmp.path().join("gone"), &link).unwrap();
    let mut guard = TrashGuard::new();
    let res = move_to_trash(&link).unwrap();
    guard.set(&res);
    assert!(fs::symlink_metadata(&link).is_err());
    assert!(fs::symlink_metadata(&res).unwrap().file_type().is_symlink());
}

#[test]
fn trashed_line_without_identity_still_parses() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("session-20261221-120000.jsonl");
    fs::write(
        &p,
        r#"{"ts":"2026-12-21T12:00:00Z","event":"trashed","finding_id":"a","original":"/o","in_trash":"/t","bytes":1}
"#,
    )
    .unwrap();
    let items = trashed_in_session(&p).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!((items[0].dev, items[0].ino), (None, None));
}

#[test]
fn latest_trash_session_skips_newer_sessions_without_trashed_items() {
    let tmp = tempfile::tempdir().unwrap();
    let line = |name: &str| {
        let mut j = Journal::create(&tmp.path().join("scratch")).unwrap();
        j.record(&JournalEvent::Trashed(item(name))).unwrap();
        fs::read_to_string(j.path()).unwrap()
    };
    fs::write(tmp.path().join("session-20260101-000000.jsonl"), line("a")).unwrap();
    fs::write(
        tmp.path().join("session-20260301-000000.jsonl"),
        "{\"event\":\"purged\",\"path\":\"/x\"}\n",
    )
    .unwrap();
    fs::write(tmp.path().join("session-20260401-000000.jsonl"), "").unwrap();
    let p = latest_trash_session(tmp.path()).unwrap().unwrap();
    assert_eq!(p.file_name().unwrap(), "session-20260101-000000.jsonl");
    assert!(
        latest_trash_session(&tmp.path().join("none"))
            .unwrap()
            .is_none()
    );
}
