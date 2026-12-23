use crate::paths::{canonicalize_lenient, expand};
use std::ffi::OsStr;
use std::path::{Component, Path};
use std::sync::LazyLock;

/// Protected entries relative to home; components may contain `*` globs.
const PROTECTED: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".android/debug.keystore",
    ".android/adbkey*",
    ".claude/projects",
    ".codex/sessions",
];

/// `PROTECTED` with every component compiled once; a broken constant panics.
static PATTERNS: LazyLock<Vec<Vec<glob::Pattern>>> = LazyLock::new(|| {
    PROTECTED
        .iter()
        .map(|entry| {
            entry
                .split('/')
                .map(|c| glob::Pattern::new(c).expect("invalid protected pattern"))
                .collect()
        })
        .collect()
});

/// True if deleting `path` could touch user data that must never be removed.
///
/// Checks the lexical and the canonical form of the path, and also the
/// resolved targets of protected entries that are symlinks. Fails closed when
/// the path cannot be resolved. The verdict is point-in-time: callers must
/// re-check immediately before deleting.
pub fn is_protected(path: &Path, home: &Path) -> bool {
    if path.components().any(|c| c == Component::ParentDir) {
        return true;
    }
    let (Some(canon_home), Some(canon)) = (canonicalize_lenient(home), canonicalize_lenient(path))
    else {
        return true;
    };
    violates(path, home) || violates(&canon, &canon_home) || hits_resolved_entry(&canon, home)
}

fn violates(path: &Path, home: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(home) else {
        // Outside home (this also covers ancestors of home).
        return true;
    };
    if rel.as_os_str().is_empty() || rel.iter().any(|c| c == OsStr::new(".git")) {
        return true;
    }
    let rel: Vec<_> = rel.iter().map(|c| c.to_string_lossy()).collect();
    PATTERNS.iter().any(|pats| {
        // Equal / inside the entry, or an ancestor of it: one is a prefix of the other.
        pats.iter().zip(&rel).all(|(p, r)| p.matches(r))
    })
}

/// Protected entries that exist on disk (even as dangling symlinks), resolved
/// through symlinks, compared with the canonical candidate (equal, inside, or
/// ancestor). An entry that cannot be resolved only protects paths related to it.
fn hits_resolved_entry(canon: &Path, home: &Path) -> bool {
    let related = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
    PROTECTED.iter().any(|entry| {
        expand(&format!("~/{entry}"), home).iter().any(|e| {
            if let Ok(target) = e.canonicalize() {
                return related(canon, &target);
            }
            // Dangling or otherwise unresolvable: resolve the link target leniently.
            let target = std::fs::read_link(e)
                .ok()
                .and_then(|l| canonicalize_lenient(&e.parent().unwrap_or(e).join(l)));
            if let Some(t) = target {
                return related(canon, &t);
            }
            // Cannot resolve at all: protect only what relates to the entry itself.
            let by_parent = e
                .parent()
                .and_then(canonicalize_lenient)
                .zip(e.file_name())
                .map(|(p, n)| p.join(n));
            related(canon, e) || by_parent.is_some_and(|p| related(canon, &p))
        })
    })
}

/// True iff `path` is a real (non-symlink) `*.app` directory with `Contents/Info.plist` sitting directly
/// inside one of `app_dirs`. Such bundles are deletable even though they live
/// outside home. Lexical check; callers must re-check right before deleting.
pub fn is_deletable_app_bundle(path: &Path, app_dirs: &[std::path::PathBuf]) -> bool {
    if path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return false;
    };
    name.to_string_lossy().ends_with(".app")
        && app_dirs.iter().any(|d| d.as_path() == parent)
        && std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
        && std::fs::symlink_metadata(path.join("Contents/Info.plist")).is_ok_and(|m| m.is_file())
}
