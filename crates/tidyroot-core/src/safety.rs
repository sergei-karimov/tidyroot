//! Running-app and in-use safety checks.

use crate::env::{ProcessInfo, is_app_running};
use crate::finding::BlockReason;
use crate::paths::{canonicalize_lenient, expand};
use crate::rules::Rule;
use std::path::{Path, PathBuf};

/// `AppRunning` if any of `rule.running_apps` runs; `InUse` if a process executable
/// lies under any of `rule.running_paths`.
pub fn running_app_block(rule: &Rule, procs: &[ProcessInfo], home: &Path) -> Option<BlockReason> {
    if let Some(app) = rule.running_apps.iter().find(|a| is_app_running(procs, a)) {
        return Some(BlockReason::AppRunning { app: app.clone() });
    }
    let roots: Vec<PathBuf> = rule
        .running_paths
        .iter()
        .flat_map(|p| expand(p, home))
        .collect();
    in_use_block(&roots, procs)
}

/// `InUse` if some process executable lies under (or equals) any of `paths`.
/// Both sides are compared as given and canonicalized (when possible), so
/// symlinks such as `/var` -> `/private/var` cannot hide a running process.
pub fn in_use_block(paths: &[PathBuf], procs: &[ProcessInfo]) -> Option<BlockReason> {
    let roots: Vec<PathBuf> = paths
        .iter()
        .flat_map(|p| [Some(p.clone()), canonicalize_lenient(p)])
        .flatten()
        .collect();
    if roots.is_empty() {
        return None;
    }
    procs.iter().find_map(|p| {
        let canon = p.exe.canonicalize().ok();
        let hit = roots
            .iter()
            .any(|r| p.exe.starts_with(r) || canon.as_ref().is_some_and(|c| c.starts_with(r)));
        hit.then_some(BlockReason::InUse { pid: p.pid })
    })
}
