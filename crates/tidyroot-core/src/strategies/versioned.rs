//! Versioned strategy: keep the current/newest version of each group, trash the rest.

use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent};
use crate::i18n::Localized;
use crate::paths::expand;
use crate::protected::is_protected;
use crate::rules::{Keep, Kind, Rule};
use crate::size::allocated_size;
use regex::Regex;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

/// Compares leading numeric version prefixes segment by segment (missing = 0).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (a, b) = (segments(a), segments(b));
    (0..a.len().max(b.len()))
        .map(|i| {
            let x = a.get(i).copied().unwrap_or(0);
            let y = b.get(i).copied().unwrap_or(0);
            x.cmp(&y)
        })
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

fn segments(v: &str) -> Vec<u64> {
    let end = v
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(v.len());
    if end == 0 {
        return Vec::new();
    }
    v[..end]
        .split('.')
        .map(|s| match s.parse::<u64>() {
            Ok(n) => n,
            Err(_) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => u64::MAX,
            Err(_) => 0,
        })
        .collect()
}

struct Child {
    path: PathBuf,
    canonical: PathBuf,
    name: String,
    version: String,
    mtime: SystemTime,
}

fn newest(children: &[Child]) -> usize {
    (0..children.len())
        .max_by(|&i, &j| {
            compare_versions(&children[i].version, &children[j].version)
                .then(children[i].mtime.cmp(&children[j].mtime))
                .then(children[i].name.cmp(&children[j].name))
        })
        .unwrap_or(0)
}

/// True iff `path` is a real directory directly inside one of the rule's
/// parents, matching `group_by` when set, and not the `current` version.
pub fn owns_path(rule: &Rule, path: &Path, home: &Path) -> bool {
    let Kind::Versioned {
        parents,
        keep,
        group_by,
    } = &rule.kind
    else {
        return false;
    };
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return false;
    };
    if path.components().any(|c| c == Component::ParentDir)
        || !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
        || !parents
            .iter()
            .any(|p| expand(p, home).iter().any(|e| e == parent))
    {
        return false;
    }
    let grouped = match group_by.as_deref().map(Regex::new) {
        Some(Ok(re)) => re.is_match(&name.to_string_lossy()),
        Some(Err(_)) => false,
        None => true,
    };
    let is_current = *keep == Keep::CurrentSymlink
        && parent
            .parent()
            .and_then(|p| std::fs::canonicalize(p.join("current")).ok())
            .zip(std::fs::canonicalize(path).ok())
            .is_some_and(|(cur, me)| cur.starts_with(me));
    grouped && !is_current
}

/// The directories directly in `parent`, grouped by the rule's `group_by`.
fn group_children(parent: &Path, regex: Option<&Regex>) -> BTreeMap<String, Vec<Child>> {
    let mut groups: BTreeMap<String, Vec<Child>> = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(parent) else {
        return groups;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let (group, version) = match regex {
            Some(re) => {
                let Some(caps) = re.captures(&name) else {
                    continue;
                };
                let group = caps.name("name").map_or("", |m| m.as_str()).to_string();
                let version = caps
                    .name("version")
                    .map_or(name.as_str(), |m| m.as_str())
                    .to_string();
                (group, version)
            }
            None => (String::new(), name.clone()),
        };
        let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        groups.entry(group).or_default().push(Child {
            path,
            canonical,
            name,
            version,
            mtime: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        });
    }
    groups
}

/// Index of the version to keep in one group of `parent`.
fn kept_index(children: &[Child], keep: Keep, parent: &Path) -> usize {
    let current = match keep {
        Keep::CurrentSymlink => parent
            .parent()
            .map(|p| p.join("current"))
            .and_then(|link| std::fs::canonicalize(link).ok()),
        Keep::Newest => None,
    };
    current
        .and_then(|cur| children.iter().position(|c| cur.starts_with(&c.canonical)))
        .unwrap_or_else(|| newest(children))
}

/// Live re-check of what `scan` required: each path's group still has another
/// version to keep, and the path is not that kept one. `ChangedSinceScan` otherwise.
pub fn revalidate(rule: &Rule, existing: &[PathBuf]) -> Option<BlockReason> {
    let Kind::Versioned { keep, group_by, .. } = &rule.kind else {
        return None;
    };
    let regex = match group_by.as_deref().map(Regex::new) {
        Some(Ok(r)) => Some(r),
        Some(Err(_)) => return Some(BlockReason::ChangedSinceScan),
        None => None,
    };
    for path in existing {
        let Some(parent) = path.parent() else {
            return Some(BlockReason::ChangedSinceScan);
        };
        let groups = group_children(parent, regex.as_ref());
        let offered = groups.values().any(|children| {
            children.len() >= 2
                && children
                    .iter()
                    .position(|c| c.path == *path)
                    .is_some_and(|i| i != kept_index(children, *keep, parent))
        });
        if !offered {
            return Some(BlockReason::ChangedSinceScan);
        }
    }
    None
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let Kind::Versioned {
        parents,
        keep,
        group_by,
    } = &rule.kind
    else {
        return;
    };
    let regex = match group_by.as_deref().map(Regex::new) {
        Some(Ok(r)) => Some(r),
        Some(Err(_)) => return,
        None => None,
    };
    let home = ctx.env.home();
    // On Err, proceed without the in-use exclusion: the scan layer blocks every
    // finding with ProcessCheckUnavailable in that case.
    let exes: Vec<PathBuf> = ctx
        .env
        .processes()
        .unwrap_or_default()
        .into_iter()
        .flat_map(|p| {
            let canon = std::fs::canonicalize(&p.exe).ok();
            std::iter::once(p.exe).chain(canon)
        })
        .collect();

    let mut seen = std::collections::HashSet::new();
    for pattern in parents {
        for parent in expand(pattern, home) {
            if !seen.insert(parent.clone()) {
                continue;
            }
            scan_parent(rule, &parent, *keep, regex.as_ref(), &exes, ctx, out);
        }
    }
}

fn scan_parent(
    rule: &Rule,
    parent: &Path,
    keep: Keep,
    regex: Option<&Regex>,
    exes: &[PathBuf],
    ctx: &ScanCtx,
    out: &mut dyn FnMut(ScanEvent),
) {
    let home = ctx.env.home();
    let groups = group_children(parent, regex);

    for children in groups.values() {
        if children.len() < 2 {
            continue;
        }
        let kept = kept_index(children, keep, parent);
        let kept_name = &children[kept].name;
        for (i, child) in children.iter().enumerate() {
            if i == kept
                || is_protected(&child.path, home)
                || exes
                    .iter()
                    .any(|e| e.starts_with(&child.canonical) || e.starts_with(&child.path))
            {
                continue;
            }
            let denied = std::fs::read_dir(&child.path)
                .err()
                .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);
            let (bytes, size_partial, blocked) = if denied {
                (0, false, Some(BlockReason::NoAccess))
            } else {
                let s = allocated_size(&child.path);
                if s.bytes == 0 {
                    continue;
                }
                (s.bytes, s.partial, None)
            };
            let key = child.path.strip_prefix(home).unwrap_or(&child.path);
            out(ScanEvent::Finding(Finding {
                id: format!("{}:{}", rule.id, key.display()),
                rule_id: rule.id.clone(),
                category: rule.category,
                risk: rule.risk,
                title: rule.title.clone(),
                description: rule.description.clone(),
                after_delete: rule.after_delete.clone(),
                detail: vec![Localized::labeled(
                    &Localized::new("Kept", "Остаётся", "Jääb alles"),
                    &Localized::plain(kept_name.as_str()),
                )],
                bytes,
                size_partial,
                blocked,
                action: Action::Trash {
                    paths: vec![child.path.clone()],
                },
                last_modified: Some(child.mtime),
            }));
        }
    }
}
