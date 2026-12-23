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

/// `NoAccess` when `path` cannot be inspected (any error but `NotFound`) or is a
/// directory (not a symlink) that cannot be listed (any error but `NotFound`).
/// Fails closed: only a definite `NotFound` counts as nothing to block on.
pub(crate) fn access_block(path: &Path) -> Option<BlockReason> {
    let denied = match std::fs::symlink_metadata(path) {
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        Ok(m) if m.is_dir() => std::fs::read_dir(path)
            .err()
            .is_some_and(|e| e.kind() != std::io::ErrorKind::NotFound),
        Ok(_) => false,
    };
    denied.then_some(BlockReason::NoAccess)
}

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

#[cfg(test)]
mod tests {
    use super::access_block;
    use crate::finding::BlockReason;
    use std::os::unix::fs::PermissionsExt;

    struct ModeGuard(std::path::PathBuf);
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }

    #[test]
    fn access_block_fails_closed_except_for_not_found() {
        let t = tempfile::tempdir().unwrap();
        let readable = t.path().join("r");
        std::fs::create_dir(&readable).unwrap();
        let file = t.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let locked = t.path().join("l");
        std::fs::create_dir(&locked).unwrap();
        let _g = ModeGuard(locked.clone());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(access_block(&readable), None);
        assert_eq!(access_block(&t.path().join("missing")), None);
        assert_eq!(access_block(&file), None);
        assert_eq!(access_block(&locked), Some(BlockReason::NoAccess));
        // A child of a non-searchable dir fails with EACCES, not NotFound.
        assert_eq!(access_block(&locked.join("x")), Some(BlockReason::NoAccess));
    }
}
