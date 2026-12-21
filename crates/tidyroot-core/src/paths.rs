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
    let Ok(paths) = glob::glob_with(&full, glob::MatchOptions::default()) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = paths.filter_map(Result::ok).collect();
    out.sort();
    out.dedup();
    out
}

/// Canonicalizes the longest existing ancestor and appends the rest lexically.
pub(crate) fn canonicalize_lenient(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(c) = cur.canonicalize() {
            return rest.iter().rev().fold(c, |acc, p| acc.join(p));
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                cur = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}
