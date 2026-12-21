//! Homebrew strategy: the download cache, cleaned by `brew cleanup`.

use crate::finding::{Action, Finding, ScanCtx, ScanEvent};
use crate::protected::is_protected;
use crate::rules::{Risk, Rule};
use crate::size::allocated_size;
use std::path::PathBuf;

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let Some(o) = ctx
        .env
        .run("brew", &["--cache"], None)
        .ok()
        .filter(|o| o.success)
    else {
        return;
    };
    let line = o.stdout.trim();
    if line.is_empty() {
        return;
    }
    let path = PathBuf::from(line);
    if !path.exists() || is_protected(&path, ctx.env.home()) {
        return;
    }
    let size = allocated_size(&path);
    if size.bytes == 0 {
        return;
    }
    out(ScanEvent::Finding(Finding {
        id: format!("{}:cache", rule.id),
        rule_id: rule.id.clone(),
        category: rule.category,
        risk: Risk::Green,
        title: rule.title.clone(),
        description: rule.description.clone(),
        after_delete: rule.after_delete.clone(),
        detail: vec![path.display().to_string()],
        bytes: size.bytes,
        size_partial: size.partial,
        blocked: None,
        action: Action::Command {
            program: "brew".into(),
            args: ["cleanup", "--prune=all", "-s"].map(String::from).to_vec(),
        },
        last_modified: std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok()),
    }));
}
