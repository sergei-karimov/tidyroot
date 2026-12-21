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

/// Protected entries that exist on disk, resolved through symlinks, compared
/// with the canonical candidate (equal, inside, or ancestor).
fn hits_resolved_entry(canon: &Path, home: &Path) -> bool {
    PROTECTED.iter().any(|entry| {
        expand(&format!("~/{entry}"), home)
            .iter()
            .any(|e| match e.canonicalize() {
                Ok(target) => canon.starts_with(&target) || target.starts_with(canon),
                Err(_) => true,
            })
    })
}
