//! Applications not opened for a long time, plus their leftovers.

use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent};
use crate::i18n::{Localized, never};
use crate::paths::{expand, inside_without_symlinks};
use crate::protected::{is_deletable_app_bundle, is_protected};
use crate::rules::{Kind, Risk, Rule};
use crate::size::allocated_size;
use crate::strategies::worktrees::format_date;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

fn writable(dir: &Path) -> bool {
    CString::new(dir.as_os_str().as_bytes())
        // SAFETY: `c` is a valid NUL-terminated string for the duration of the call.
        .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0)
}

/// True iff `path` is the deletable bundle of one of the rule's apps, or one of
/// its expanded leftovers (or inside one).
pub fn owns_path(rule: &Rule, path: &Path, home: &Path, app_dirs: &[PathBuf]) -> bool {
    let Kind::UnusedApps { apps } = &rule.kind else {
        return false;
    };
    if path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    apps.iter().any(|app| {
        let bundle = app_dirs.iter().any(|d| d.join(&app.bundle) == path)
            && is_deletable_app_bundle(path, app_dirs);
        // A leftover itself (as expanded, possibly a symlink), or a real
        // (non-symlink) entry inside one reached without following symlinks.
        let inside = || {
            std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink())
                && app.leftovers.iter().any(|pat| {
                    expand(pat, home)
                        .iter()
                        .any(|q| inside_without_symlinks(path, q))
                })
        };
        let leftover = || {
            app.leftovers
                .iter()
                .any(|pat| expand(pat, home).iter().any(|q| q == path))
        };
        bundle || leftover() || inside()
    })
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let Kind::UnusedApps { apps } = &rule.kind else {
        return;
    };
    let home = ctx.env.home();
    let dirs = ctx.env.applications_dirs();
    let now = ctx.env.now();
    let limit = Duration::from_secs(u64::from(ctx.config.unused_app_days) * 86400);
    for app in apps {
        let Some(bundle) = dirs
            .iter()
            .map(|d| d.join(&app.bundle))
            .find(|p| std::fs::symlink_metadata(p).is_ok())
        else {
            continue;
        };
        let last_used = ctx.env.app_last_used(&bundle);
        let unused = last_used.is_none_or(|t| now.duration_since(t).is_ok_and(|age| age > limit));
        if !unused || !is_deletable_app_bundle(&bundle, &dirs) {
            continue;
        }
        let mut paths = vec![bundle.clone()];
        for pattern in &app.leftovers {
            for p in expand(pattern, home) {
                if !paths.contains(&p) && !is_protected(&p, home) {
                    paths.push(p);
                }
            }
        }
        // Drop paths lying inside another selected path: sized and trashed once.
        let all = paths.clone();
        paths.retain(|p| !all.iter().any(|q| q != p && p.starts_with(q)));
        let (mut bytes, mut partial) = (0, false);
        for p in &paths {
            let s = allocated_size(p);
            bytes += s.bytes;
            partial |= s.partial;
        }
        let blocked = bundle
            .parent()
            .is_some_and(|d| !writable(d) || !writable(&bundle))
            .then_some(BlockReason::NotWritable);
        out(ScanEvent::Finding(Finding {
            id: format!("{}:{}", rule.id, app.bundle),
            rule_id: rule.id.clone(),
            category: rule.category,
            risk: Risk::Yellow,
            title: rule.title.clone(),
            description: rule.description.clone(),
            after_delete: rule.after_delete.clone(),
            detail: vec![Localized::labeled(
                &Localized::new("Last used", "Последний запуск", "Viimati kasutatud"),
                &last_used.map_or_else(never, |t| Localized::plain(format_date(t))),
            )],
            bytes,
            size_partial: partial,
            blocked,
            action: Action::Trash { paths },
            last_modified: last_used,
        }));
    }
}
