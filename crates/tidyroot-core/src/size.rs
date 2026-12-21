//! Real allocated size of a path (blocks, not apparent length). Never follows symlinks.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use jwalk::WalkDir;

/// Result of measuring a path. `partial` is set when something could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SizeResult {
    pub bytes: u64,
    pub partial: bool,
}

/// Sums allocated bytes (`blocks * 512`) under `path`.
///
/// Uses `lstat` semantics only: a symlink counts its own blocks and is never
/// traversed. Files with `nlink > 1` are counted once per `(dev, ino)`.
/// A missing path yields `{ bytes: 0, partial: false }`.
pub fn allocated_size(path: &Path) -> SizeResult {
    let root = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SizeResult::default(),
        Err(_) => {
            return SizeResult {
                bytes: 0,
                partial: true,
            };
        }
    };
    if !root.is_dir() {
        return SizeResult {
            bytes: root.blocks() * 512,
            partial: false,
        };
    }

    let mut result = SizeResult::default();
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    for entry in WalkDir::new(path).follow_links(false).skip_hidden(false) {
        let Ok(entry) = entry else {
            result.partial = true;
            continue;
        };
        // jwalk reports a failed `read_dir` on the directory entry itself.
        if entry
            .read_children
            .as_ref()
            .is_some_and(|c| c.error().is_some())
        {
            result.partial = true;
        }
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            result.partial = true;
            continue;
        };
        if !meta.is_dir() && meta.nlink() > 1 && !seen.insert((meta.dev(), meta.ino())) {
            continue;
        }
        result.bytes += meta.blocks() * 512;
    }
    result
}
