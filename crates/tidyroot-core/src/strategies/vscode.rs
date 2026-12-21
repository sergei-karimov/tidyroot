//! VS Code extension directories that are obsolete or unreferenced.

use crate::finding::{Action, Finding, ScanCtx, ScanEvent};
use crate::i18n::Localized;
use crate::paths::expand;
use crate::protected::is_protected;
use crate::rules::{Kind, Rule};
use crate::size::allocated_size;
use std::collections::HashSet;
use std::path::{Component, Path};

/// Directory names referenced by `extensions.json`. Each element names its dir
/// via `relativeLocation` or (older VS Code, forks) the last component of
/// `location.path`. `None` when the manifest is unreadable or any element names
/// nothing: then nothing is known to be unused (fail safe).
fn referenced(dir: &Path) -> Option<HashSet<String>> {
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("extensions.json")).ok()?).ok()?;
    v.as_array()?
        .iter()
        .map(|e| {
            if let Some(r) = e.get("relativeLocation").and_then(|r| r.as_str()) {
                return Some(r.to_string());
            }
            let path = e.get("location")?.get("path")?.as_str()?;
            Some(Path::new(path).file_name()?.to_string_lossy().into_owned())
        })
        .collect()
}

/// True iff `path` is a real, non-hidden directory directly inside the rule's
/// extensions dir that its readable manifest does not reference.
pub fn owns_path(rule: &Rule, path: &Path, home: &Path) -> bool {
    let Kind::VscodeObsolete { extensions_dir } = &rule.kind else {
        return false;
    };
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return false;
    };
    let name = name.to_string_lossy();
    !name.starts_with('.')
        && !path.components().any(|c| c == Component::ParentDir)
        && std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
        && expand(extensions_dir, home).iter().any(|d| d == parent)
        && referenced(parent).is_some_and(|r| !r.contains(name.as_ref()))
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let Kind::VscodeObsolete { extensions_dir } = &rule.kind else {
        return;
    };
    let home = ctx.env.home();
    for dir in expand(extensions_dir, home) {
        // Fail safe: without a readable manifest nothing is known to be unused.
        let Some(referenced) = referenced(&dir) else {
            continue;
        };
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        // Stale = (keys of `.obsolete`) ∪ (unreferenced dirs), minus referenced. Every
        // obsolete key that exists as a dir and is unreferenced is already an
        // unreferenced dir, so `.obsolete` adds nothing and is not parsed.
        let mut stale: Vec<_> = entries
            .flatten()
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                !name.starts_with('.')
                    && !referenced.contains(&name)
                    && e.file_type().is_ok_and(|t| t.is_dir())
                    && !is_protected(&e.path(), home)
            })
            .map(|e| e.path())
            .collect();
        stale.sort();
        let (mut bytes, mut partial) = (0, false);
        for p in &stale {
            let s = allocated_size(p);
            bytes += s.bytes;
            partial |= s.partial;
        }
        if bytes == 0 {
            continue;
        }
        let key = dir.strip_prefix(home).unwrap_or(&dir);
        let mut names: Vec<String> = stale
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        names.sort();
        let detail = names.into_iter().map(Localized::plain).collect();
        out(ScanEvent::Finding(Finding {
            id: format!("{}:{}", rule.id, key.display()),
            rule_id: rule.id.clone(),
            category: rule.category,
            risk: rule.risk,
            title: rule.title.clone(),
            description: rule.description.clone(),
            after_delete: rule.after_delete.clone(),
            detail,
            bytes,
            size_partial: partial,
            blocked: None,
            action: Action::Trash { paths: stale },
            last_modified: None,
        }));
    }
}
