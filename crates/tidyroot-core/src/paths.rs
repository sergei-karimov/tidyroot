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

/// True iff `path` lies strictly inside `root` without following a symlink:
/// no `..`, every component strictly between `root` and the final component is
/// a real directory (checked with `symlink_metadata`), and the canonical parent
/// of `path` lies under the canonical `root`. The final component is not
/// inspected; callers decide whether it may be a symlink.
pub(crate) fn inside_without_symlinks(path: &Path, root: &Path) -> bool {
    use std::path::Component;
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    let comps: Vec<Component> = rel.components().collect();
    let Some((_, between)) = comps.split_last() else {
        return false;
    };
    if comps.iter().any(|c| !matches!(c, Component::Normal(_))) {
        return false;
    }
    let mut cur = root.to_path_buf();
    for c in between {
        cur.push(c);
        if !std::fs::symlink_metadata(&cur).is_ok_and(|m| m.is_dir()) {
            return false;
        }
    }
    match (path.parent().map(Path::canonicalize), root.canonicalize()) {
        (Some(Ok(parent)), Ok(root)) => parent.starts_with(root),
        _ => false,
    }
}
