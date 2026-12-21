use std::path::{Path, PathBuf};

/// Expands a leading `~` and glob metacharacters; returns existing paths, sorted and deduped.
pub fn expand(pattern: &str, home: &Path) -> Vec<PathBuf> {
    let full = if pattern == "~" {
        glob::Pattern::escape(&home.to_string_lossy())
    } else if let Some(rest) = pattern.strip_prefix("~/") {
        format!(
            "{}/{}",
            glob::Pattern::escape(&home.to_string_lossy()),
            rest
        )
    } else {
        pattern.to_string()
    };
    if !Path::new(&full).is_absolute() {
        return Vec::new();
    }
    let Ok(paths) = glob::glob_with(&full, glob::MatchOptions::default()) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = paths.filter_map(Result::ok).collect();
    out.sort();
    out.dedup();
    out
}

/// Canonicalizes the longest existing ancestor and appends the rest lexically.
/// Only "not found" falls back to the parent; any other error (permissions,
/// symlink loop, ...) yields `None` so callers can fail closed.
pub(crate) fn canonicalize_lenient(path: &Path) -> Option<PathBuf> {
    let mut rest = Vec::new();
    let mut cur = path;
    loop {
        match cur.canonicalize() {
            Ok(c) => return Some(rest.iter().rev().fold(c, |acc, p| acc.join(p))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let (parent, name) = (cur.parent()?, cur.file_name()?);
                rest.push(name.to_owned());
                cur = parent;
            }
            Err(_) => return None,
        }
    }
}
