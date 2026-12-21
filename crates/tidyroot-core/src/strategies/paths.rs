//! Fixed-path strategy: one finding per existing expanded path.

use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent};
use crate::paths::expand;
use crate::protected::is_protected;
use crate::rules::{Kind, Rule};
use crate::size::allocated_size;
use std::io::ErrorKind;
use std::path::Path;

/// True iff `path` is one of the rule's expanded paths.
pub fn owns_path(rule: &Rule, path: &Path, home: &Path) -> bool {
    let Kind::Paths { paths } = &rule.kind else {
        return false;
    };
    paths
        .iter()
        .any(|p| expand(p, home).iter().any(|e| e == path))
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let Kind::Paths { paths } = &rule.kind else {
        return;
    };
    let home = ctx.env.home();
    let mut seen = std::collections::HashSet::new();
    for pattern in paths {
        for path in expand(pattern, home) {
            if !seen.insert(path.clone()) || is_protected(&path, home) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path);
            let denied = match &meta {
                Err(e) => e.kind() == ErrorKind::PermissionDenied,
                Ok(m) if m.is_dir() => std::fs::read_dir(&path)
                    .err()
                    .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied),
                Ok(_) => false,
            };
            let (bytes, size_partial, blocked) = if denied {
                (0, false, Some(BlockReason::NoAccess))
            } else {
                let s = allocated_size(&path);
                if s.bytes == 0 {
                    continue;
                }
                (s.bytes, s.partial, None)
            };
            let key = path.strip_prefix(home).unwrap_or(&path);
            out(ScanEvent::Finding(Finding {
                id: format!("{}:{}", rule.id, key.display()),
                rule_id: rule.id.clone(),
                category: rule.category,
                risk: rule.risk,
                title: rule.title.clone(),
                description: rule.description.clone(),
                after_delete: rule.after_delete.clone(),
                detail: Vec::new(),
                bytes,
                size_partial,
                blocked,
                action: Action::Trash {
                    paths: vec![path.clone()],
                },
                last_modified: meta.ok().and_then(|m| m.modified().ok()),
            }));
        }
    }
}
