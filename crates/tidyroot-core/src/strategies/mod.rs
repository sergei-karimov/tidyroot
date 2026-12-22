pub mod artifacts;
pub mod brew;
pub mod docker;
pub mod ollama;
pub mod paths;
pub mod unused_apps;
pub mod versioned;
pub mod vscode;
pub mod worktrees;

use crate::config::normalize_roots;
use crate::env::Env;
use crate::finding::{BlockReason, ScanCtx, ScanEvent};
use crate::i18n::Localized;
use crate::rules::{Kind, Rule};
use std::path::{Path, PathBuf};

/// True iff the strategy of `rule.kind` could have emitted `program args` with
/// exactly the environment `env`.
pub fn owns_command(rule: &Rule, program: &str, args: &[String], env: &[(String, String)]) -> bool {
    match rule.kind {
        Kind::Docker => env.is_empty() && docker::is_own_command(program, args),
        Kind::Brew => brew::is_own_command(program, args, env),
        Kind::Ollama => env.is_empty() && ollama::is_own_command(program, args),
        _ => false,
    }
}

/// Live re-check of a command the rule owns, against what the scan showed
/// (`detail`); `Some` refuses to run it.
pub fn revalidate_command(
    rule: &Rule,
    env: &dyn Env,
    program: &str,
    args: &[String],
    detail: &[Localized],
) -> Option<BlockReason> {
    match rule.kind {
        Kind::Docker if program == "docker" => docker::revalidate_command(env, args, detail),
        Kind::Ollama if program == "ollama" => ollama::revalidate_command(env),
        _ => None,
    }
}

/// Live re-check of a Trash finding beyond path ownership: `paths` as the scan
/// listed them, `existing` those still present. `Some` refuses the finding.
pub fn revalidate_paths(
    rule: &Rule,
    ctx: &ScanCtx,
    paths: &[PathBuf],
    existing: &[PathBuf],
) -> Option<BlockReason> {
    match rule.kind {
        Kind::UnusedApps { .. } => unused_apps::revalidate(rule, ctx, paths, existing),
        Kind::Versioned { .. } => versioned::revalidate(rule, existing),
        _ => None,
    }
}

/// True iff the strategy of `rule.kind` could have offered `path` for the Trash now.
pub fn owns_path(rule: &Rule, path: &Path, ctx: &ScanCtx) -> bool {
    let home = ctx.env.home();
    match rule.kind {
        Kind::Paths { .. } => paths::owns_path(rule, path, home),
        Kind::ProjectArtifacts { .. } => artifacts::owns_path(
            rule,
            path,
            &normalize_roots(&ctx.config.project_roots, home),
        ),
        Kind::Versioned { .. } => versioned::owns_path(rule, path, home),
        Kind::VscodeObsolete { .. } => vscode::owns_path(rule, path, home),
        Kind::UnusedApps { .. } => {
            unused_apps::owns_path(rule, path, home, &ctx.env.applications_dirs())
        }
        Kind::GitWorktrees | Kind::Docker | Kind::Brew | Kind::Ollama => false,
    }
}

/// True iff `rule` is the worktrees rule and `path` is an offerable linked worktree of `repo`.
pub fn owns_worktree(rule: &Rule, repo: &Path, path: &Path, ctx: &ScanCtx) -> bool {
    matches!(rule.kind, Kind::GitWorktrees) && worktrees::is_offered_worktree(ctx.env, repo, path)
}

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
