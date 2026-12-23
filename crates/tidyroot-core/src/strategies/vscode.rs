//! VS Code extension directories listed in `.obsolete` and used by no profile.

use crate::finding::{Action, Finding, ScanCtx, ScanEvent};
use crate::i18n::Localized;
use crate::paths::expand;
use crate::protected::is_protected;
use crate::rules::{Kind, Rule};
use crate::size::allocated_size;
use std::collections::HashSet;
use std::path::{Component, Path};

/// Directory names referenced by one `extensions.json`. Each element names its dir
/// via `relativeLocation` or (older VS Code, forks) the last component of
/// `location.path`. `None` when the file is unreadable or any element names
/// nothing: then nothing is known to be unused (fail safe).
fn referenced_in(file: &Path) -> Option<HashSet<String>> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file).ok()?).ok()?;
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

/// Where VS Code keeps per-profile extension lists.
fn profiles_dir(home: &Path) -> std::path::PathBuf {
    home.join("Library/Application Support/Code/User/profiles")
}

/// Names referenced by the default `extensions.json` in `dir` and by every
/// profile's `extensions.json`. `None` when any list that exists cannot be read
/// or parsed, a profile entry is a symlink, or the default list is missing. A
/// missing profiles directory, a stray file, or a profile without a list
/// contributes nothing.
fn referenced(dir: &Path, home: &Path) -> Option<HashSet<String>> {
    let mut all = referenced_in(&dir.join("extensions.json"))?;
    let profiles = profiles_dir(home);
    let entries = match std::fs::read_dir(&profiles) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(all),
        Err(_) => return None,
    };
    for entry in entries {
        let profile = entry.ok()?.path();
        let ty = std::fs::symlink_metadata(&profile).ok()?.file_type();
        // A symlinked profile is not followed, so its references are unknown:
        // block the rule (fail closed).
        if ty.is_symlink() {
            return None;
        }
        // Stray files (`.DS_Store`) are not profiles.
        if !ty.is_dir() {
            continue;
        }
        let list = profile.join("extensions.json");
        match std::fs::symlink_metadata(&list) {
            Ok(_) => all.extend(referenced_in(&list)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    Some(all)
}

/// Directory names VS Code marked obsolete (`.obsolete`: name -> true).
/// A missing file means none; an unparsable one is `None`.
fn obsolete(dir: &Path) -> Option<HashSet<String>> {
    let text = match std::fs::read_to_string(dir.join(".obsolete")) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(HashSet::new()),
        Err(_) => return None,
    };
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    Some(
        v.as_object()?
            .iter()
            .filter(|(_, v)| v.as_bool() == Some(true))
            .map(|(k, _)| k.clone())
            .collect(),
    )
}

/// Obsolete names in `dir` that no profile references. `None` when a list cannot
/// be read (nothing may be offered).
fn offerable(dir: &Path, home: &Path) -> Option<HashSet<String>> {
    let referenced = referenced(dir, home)?;
    let mut names = obsolete(dir)?;
    names.retain(|n| !referenced.contains(n));
    Some(names)
}

/// True iff `path` is a real, non-hidden directory directly inside the rule's
/// extensions dir that `.obsolete` lists and no profile references.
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
        && offerable(parent, home).is_some_and(|o| o.contains(name.as_ref()))
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let Kind::VscodeObsolete { extensions_dir } = &rule.kind else {
        return;
    };
    let home = ctx.env.home();
    for dir in expand(extensions_dir, home) {
        if !dir.is_dir() {
            continue;
        }
        // Fail safe: without readable lists nothing is known to be unused.
        let Some(offerable) = offerable(&dir, home) else {
            out(ScanEvent::Notice {
                rule_id: rule.id.clone(),
                category: rule.category,
                message: Localized {
                    en: "VS Code extension lists could not be read".into(),
                    ru: Some("Не удалось прочитать списки расширений VS Code".into()),
                    et: Some("VS Code'i laienduste nimekirju ei saanud lugeda".into()),
                },
            });
            continue;
        };
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut stale: Vec<_> = entries
            .flatten()
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                !name.starts_with('.')
                    && offerable.contains(&name)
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
