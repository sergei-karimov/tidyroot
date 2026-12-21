//! VS Code extension directories that are obsolete or unreferenced.

use crate::finding::{Action, Finding, ScanCtx, ScanEvent};
use crate::paths::expand;
use crate::protected::is_protected;
use crate::rules::{Kind, Rule};
use crate::size::allocated_size;
use std::collections::HashSet;
use std::path::Path;

fn referenced(dir: &Path) -> Option<HashSet<String>> {
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("extensions.json")).ok()?).ok()?;
    Some(
        v.as_array()?
            .iter()
            .filter_map(|e| e.get("relativeLocation")?.as_str().map(str::to_string))
            .collect(),
    )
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
        let mut detail: Vec<String> = stale
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        detail.sort();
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
