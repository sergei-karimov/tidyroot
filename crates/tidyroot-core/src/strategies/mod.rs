pub mod artifacts;
pub mod brew;
pub mod docker;
pub mod ollama;
pub mod paths;
pub mod unused_apps;
pub mod versioned;
pub mod vscode;
pub mod worktrees;

use crate::finding::{ScanCtx, ScanEvent};
use crate::rules::{Kind, Rule};

/// Runs the strategy matching `rule.kind`.
pub fn run(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    match rule.kind {
        Kind::Paths { .. } => paths::scan(rule, ctx, out),
        Kind::ProjectArtifacts { .. } => artifacts::scan(rule, ctx, out),
        Kind::Versioned { .. } => versioned::scan(rule, ctx, out),
        Kind::GitWorktrees => worktrees::scan(rule, ctx, out),
        Kind::Docker => docker::scan(rule, ctx, out),
        Kind::Brew => brew::scan(rule, ctx, out),
        Kind::Ollama => ollama::scan(rule, ctx, out),
        Kind::VscodeObsolete { .. } => vscode::scan(rule, ctx, out),
        Kind::UnusedApps { .. } => unused_apps::scan(rule, ctx, out),
    }
}
