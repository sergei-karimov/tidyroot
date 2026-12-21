use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tidyroot_core::allocated_size;

fn write_mib(path: &Path, mib: usize) {
    let mut f = File::create(path).unwrap();
    // Non-zero data so it is really allocated.
    f.write_all(&vec![0xAB; mib << 20]).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn sparse_file_counts_allocated() {
    let dir = tempfile::tempdir().unwrap();
    let f = File::create(dir.path().join("sparse")).unwrap();
    f.set_len(1 << 30).unwrap();
    let r = allocated_size(dir.path());
    assert!(r.bytes < 1 << 20, "bytes = {}", r.bytes);
    assert!(!r.partial);
}

#[test]
fn hardlinks_counted_once() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    write_mib(&a, 1);
    let single = allocated_size(&a).bytes;
    fs::hard_link(&a, dir.path().join("b")).unwrap();
    let r = allocated_size(dir.path());
    assert!(
        r.bytes.abs_diff(single) <= 64 * 1024,
        "bytes = {}, single = {single}",
        r.bytes
    );
}

#[test]
fn size_does_not_follow_symlinks() {
    let outside = tempfile::tempdir().unwrap();
    write_mib(&outside.path().join("big"), 10);
    let dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
    let r = allocated_size(dir.path());
    assert!(r.bytes < 1 << 20, "bytes = {}", r.bytes);
    // A symlink path itself is not traversed either.
    let r = allocated_size(&dir.path().join("link"));
    assert!(r.bytes < 1 << 20, "bytes = {}", r.bytes);
}

struct Restore(PathBuf);
impl Drop for Restore {
    fn drop(&mut self) {
        if let Err(e) = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755)) {
            eprintln!("could not restore permissions of {}: {e}", self.0.display());
        }
    }
}

#[test]
fn unreadable_subdir_marks_partial() {
    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    write_mib(&locked.join("f"), 1);
    let _guard = Restore(locked.clone());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let r = allocated_size(dir.path());
    assert!(r.partial);
}

#[test]
fn path_with_spaces_and_unicode() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("Finch machine").join("Ünïcode dir");
    fs::create_dir_all(&sub).unwrap();
    write_mib(&sub.join("f"), 1);
    let r = allocated_size(dir.path());
    assert!(r.bytes >= 1 << 20, "bytes = {}", r.bytes);
}

#[test]
fn missing_path_is_zero() {
    let dir = tempfile::tempdir().unwrap();
    let r = allocated_size(&dir.path().join("nope"));
    assert_eq!((r.bytes, r.partial), (0, false));
}
