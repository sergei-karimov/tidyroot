use crate::paths::canonicalize_lenient;
use std::ffi::OsStr;
use std::path::{Component, Path};

/// Protected entries relative to home; components may contain `*` globs.
const PROTECTED: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".android/debug.keystore",
    ".android/adbkey*",
    ".claude/projects",
    ".codex/sessions",
];

/// True if deleting `path` could touch user data that must never be removed.
/// Checks both the lexical and the canonical form of the path.
pub fn is_protected(path: &Path, home: &Path) -> bool {
    if path.components().any(|c| c == Component::ParentDir) {
        return true;
    }
    let canon_home = canonicalize_lenient(home);
    let canon = canonicalize_lenient(path);
    violates(path, home) || violates(&canon, &canon_home)
}

fn violates(path: &Path, home: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(home) else {
        // Outside home (this also covers ancestors of home).
        return true;
    };
    if rel.as_os_str().is_empty() || path.file_name() == Some(OsStr::new(".git")) {
        return true;
    }
    let rel: Vec<&OsStr> = rel.iter().collect();
    PROTECTED.iter().any(|entry| {
        let pats: Vec<&str> = entry.split('/').collect();
        // Equal / inside the entry, or an ancestor of it: one is a prefix of the other.
        pats.iter()
            .zip(&rel)
            .all(|(p, r)| glob::Pattern::new(p).is_ok_and(|pat| pat.matches(&r.to_string_lossy())))
    })
}
