//! Running-app and in-use safety checks.

use crate::env::{Env, ProcessInfo, is_app_running};
use crate::finding::{Action, BlockReason, Finding, ScanCtx};
use crate::i18n::Lang;
use crate::paths::{canonicalize_lenient, expand};
use crate::protected::{is_deletable_app_bundle, is_protected};
use crate::rules::Rule;
use crate::strategies::{
    self,
    worktrees::{block_for, ignored_detail, nested_state, worktree_status},
};
use std::cell::OnceCell;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

/// `AppRunning` if any of `rule.running_apps` runs; `InUse` if a process executable
/// lies under any of `rule.running_paths`.
pub fn running_app_block(rule: &Rule, procs: &[ProcessInfo], home: &Path) -> Option<BlockReason> {
    if let Some(app) = rule.running_apps.iter().find(|a| is_app_running(procs, a)) {
        return Some(BlockReason::AppRunning { app: app.clone() });
    }
    let roots: Vec<PathBuf> = rule
        .running_paths
        .iter()
        .flat_map(|p| expand(p, home))
        .collect();
    in_use_block(&roots, procs)
}

/// `InUse` if some process executable lies under (or equals) any of `paths`.
/// Both sides are compared as given and canonicalized (when possible), so
/// symlinks such as `/var` -> `/private/var` cannot hide a running process.
pub fn in_use_block(paths: &[PathBuf], procs: &[ProcessInfo]) -> Option<BlockReason> {
    let roots: Vec<PathBuf> = paths
        .iter()
        .flat_map(|p| [Some(p.clone()), canonicalize_lenient(p)])
        .flatten()
        .collect();
    if roots.is_empty() {
        return None;
    }
    procs.iter().find_map(|p| {
        let canon = p.exe.canonicalize().ok();
        let hit = roots
            .iter()
            .any(|r| p.exe.starts_with(r) || canon.as_ref().is_some_and(|c| c.starts_with(r)));
        hit.then_some(BlockReason::InUse { pid: p.pid })
    })
}

/// Why a finding was not executed at clean time.
#[derive(Debug, Clone, PartialEq)]
pub enum SkipReason {
    /// Nothing the finding refers to exists any more.
    Gone,
    Blocked(BlockReason),
}

impl SkipReason {
    pub fn message(&self, lang: Lang) -> String {
        match (self, lang) {
            (SkipReason::Gone, Lang::En) => "No longer exists".into(),
            (SkipReason::Gone, Lang::Ru) => "Больше не существует".into(),
            (SkipReason::Gone, Lang::Et) => "Enam ei eksisteeri".into(),
            (SkipReason::Blocked(b), _) => b.message(lang),
        }
    }
}

/// Absolute, so a PATH without `/usr/sbin` (GUI launches) cannot hide it.
const LSOF: &str = "/usr/sbin/lsof";

/// A UTF-8 locale makes lsof print non-ASCII names as they are; without it
/// every non-ASCII byte comes out as a `\xNN` escape.
const LSOF_LOCALE: [(&str, &str); 2] = [("LC_ALL", "en_US.UTF-8"), ("LANG", "en_US.UTF-8")];

/// What one lsof call says about open files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenFiles {
    /// `(pid, absolute path)` of every readable name.
    pub files: Vec<(u32, PathBuf)>,
    /// For each name lsof escaped (its real path is unknown): the folder that
    /// surely contains it, the name cut back to the last `/` before its first
    /// `\` or `^`. `/` when the escape is in the first component.
    pub unreadable: Vec<PathBuf>,
}

/// Files open by running processes, from one `/usr/sbin/lsof -n -P -F pn` call
/// run in a UTF-8 locale.
///
/// Only absolute `n` paths are kept. A name lsof escaped (any `\` or `^` in it) is
/// recorded only as the folder that contains it, see [`OpenFiles::unreadable`].
/// A non-zero exit with output is normal for lsof (permission noise); a spawn
/// failure, empty output or a malformed record is an error, so callers fail closed.
pub fn open_files(env: &dyn Env) -> io::Result<OpenFiles> {
    let out = env.run_env(LSOF, &["-n", "-P", "-F", "pn"], None, &LSOF_LOCALE)?;
    if out.stdout.trim().is_empty() {
        return Err(io::Error::other(format!(
            "lsof produced no output: {}",
            out.stderr.trim()
        )));
    }
    let mut pid = None;
    let mut open = OpenFiles::default();
    for line in out.stdout.lines() {
        if let Some(p) = line.strip_prefix('p') {
            pid = Some(
                p.parse::<u32>()
                    .map_err(|_| io::Error::other(format!("bad lsof pid line: {line:?}")))?,
            );
        } else if let Some(name) = line.strip_prefix('n') {
            let pid = pid.ok_or_else(|| io::Error::other("lsof file before any pid"))?;
            if !Path::new(name).is_absolute() {
                continue;
            }
            // lsof escapes with `\xNN` (bytes) or `^X` (control characters).
            match name.find(['\\', '^']) {
                Some(at) => {
                    // The head starts with `/`, so a `/` is always found.
                    let head = &name[..at];
                    let dir = &head[..head.rfind('/').unwrap_or(0)];
                    open.unreadable
                        .push(PathBuf::from(if dir.is_empty() { "/" } else { dir }));
                }
                None => open.files.push((pid, PathBuf::from(name))),
            }
        }
    }
    Ok(open)
}

/// Adds the canonical form of each path (when it differs), so lookups stay lexical.
fn with_canonical<T: Clone>(items: Vec<(T, PathBuf)>) -> Vec<(T, PathBuf)> {
    let mut canon: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    let mut all = Vec::with_capacity(items.len());
    for (t, p) in items {
        let c = canon
            .entry(p.clone())
            .or_insert_with(|| p.canonicalize().ok().filter(|c| c != &p))
            .clone();
        all.push((t.clone(), p));
        all.extend(c.map(|c| (t, c)));
    }
    all
}

/// Live system state read for revalidation: the process list once, and the
/// open-file list once, on first need (each `clean` call builds one).
pub(crate) struct LiveState<'a> {
    env: &'a dyn Env,
    procs: io::Result<Vec<ProcessInfo>>,
    /// Open files and unreadable folders with their canonical forms added.
    open: OnceCell<io::Result<OpenFiles>>,
}

impl<'a> LiveState<'a> {
    pub(crate) fn new(env: &'a dyn Env) -> Self {
        LiveState {
            env,
            procs: env.processes(),
            open: OnceCell::new(),
        }
    }

    fn open(&self) -> &io::Result<OpenFiles> {
        self.open.get_or_init(|| {
            open_files(self.env).map(|o| OpenFiles {
                files: with_canonical(o.files),
                unreadable: with_canonical(o.unreadable.into_iter().map(|p| ((), p)).collect())
                    .into_iter()
                    .map(|(_, p)| p)
                    .collect(),
            })
        })
    }
}

/// `ProcessCheckUnavailable` if an escaped open file could lie in `paths`: an
/// unreadable folder is under one of them, or one of them is under it.
fn unreadable_open_block(paths: &[PathBuf], unreadable: &[PathBuf]) -> Option<BlockReason> {
    let roots: Vec<PathBuf> = paths
        .iter()
        .flat_map(|p| [Some(p.clone()), canonicalize_lenient(p)])
        .flatten()
        .collect();
    unreadable
        .iter()
        .any(|u| roots.iter().any(|r| u.starts_with(r) || r.starts_with(u)))
        .then_some(BlockReason::ProcessCheckUnavailable)
}

/// `InUse` if an open file equals or lies under any of `paths` (given or canonical).
fn open_file_block(paths: &[PathBuf], open: &[(u32, PathBuf)]) -> Option<BlockReason> {
    let roots: Vec<PathBuf> = paths
        .iter()
        .flat_map(|p| [Some(p.clone()), canonicalize_lenient(p)])
        .flatten()
        .collect();
    open.iter()
        .find(|(_, f)| roots.iter().any(|r| f.starts_with(r)))
        .map(|(pid, _)| BlockReason::InUse { pid: *pid })
}

/// Paths of a Trash action that still exist (a dangling symlink counts).
pub(crate) fn existing_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths
        .iter()
        .filter(|p| {
            // Only a definite NotFound means gone; other errors fail closed
            // (the access check then blocks the finding).
            !matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        })
        .cloned()
        .collect()
}

/// Re-checks `f` against the live system immediately before its action.
/// Reads the process and open-file lists itself; `clean` shares one read per call.
pub fn revalidate(f: &Finding, rule: &Rule, ctx: &ScanCtx) -> Result<(), SkipReason> {
    revalidate_in(f, rule, ctx, &LiveState::new(ctx.env)).map(|_| ())
}

/// First failing check wins: process list, existence, binding of the action to
/// its rule, protection, access, the rule's own live conditions (unused apps), worktree
/// state (its own and that of repositories nested in it), running apps / in-use
/// executables, open files. On success returns the vetted paths to act on
/// (empty for a Command); the caller must act on exactly these and nothing else.
pub(crate) fn revalidate_in(
    f: &Finding,
    rule: &Rule,
    ctx: &ScanCtx,
    live: &LiveState,
) -> Result<Vec<PathBuf>, SkipReason> {
    let env = ctx.env;
    let home = env.home();
    let blocked = |b: BlockReason| Err(SkipReason::Blocked(b));
    let Ok(procs) = &live.procs else {
        return blocked(BlockReason::ProcessCheckUnavailable);
    };
    let targets = match &f.action {
        Action::Trash { paths } => {
            let existing = existing_paths(paths);
            if existing.is_empty() {
                return Err(SkipReason::Gone);
            }
            if !existing.iter().all(|p| strategies::owns_path(rule, p, ctx)) {
                return blocked(BlockReason::RuleMismatch);
            }
            let apps = env.applications_dirs();
            if existing
                .iter()
                .any(|p| is_protected(p, home) && !is_deletable_app_bundle(p, &apps))
            {
                return blocked(BlockReason::Protected);
            }
            if let Some(b) = existing.iter().find_map(|p| strategies::access_block(p)) {
                return blocked(b);
            }
            if let Some(b) = strategies::revalidate_paths(rule, ctx, paths, &existing) {
                return blocked(b);
            }
            existing
        }
        Action::Worktree { repo, path } => {
            if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
                return Err(SkipReason::Gone);
            }
            if !strategies::owns_worktree(rule, repo, path, ctx) {
                return blocked(BlockReason::RuleMismatch);
            }
            if is_protected(path, home) {
                return blocked(BlockReason::Protected);
            }
            let status = match worktree_status(env, path, repo) {
                Ok(status) => status,
                // Cannot verify the worktree is safe: fail closed.
                Err(_) => return blocked(BlockReason::NoAccess),
            };
            if let Some(b) = block_for(&status) {
                return blocked(b);
            }
            // Work in a repository nested inside would go with the worktree.
            let nested = nested_state(env, path);
            if let Some((_, b)) = nested.block {
                return blocked(b);
            }
            // An ignored file (its own or a nested repository's) the user was
            // not shown would be lost unseen.
            if status
                .ignored_non_artifacts
                .iter()
                .chain(&nested.ignored_non_artifacts)
                .any(|p| !f.detail.contains(&ignored_detail(p)))
            {
                return blocked(BlockReason::ChangedSinceScan);
            }
            vec![path.clone()]
        }
        Action::Command {
            program,
            args,
            env: vars,
        } => {
            if env.which(program).is_none() {
                return Err(SkipReason::Gone);
            }
            if !strategies::owns_command(rule, program, args, vars) {
                return blocked(BlockReason::RuleMismatch);
            }
            if let Some(b) = strategies::revalidate_command(rule, env, program, args, &f.detail) {
                return blocked(b);
            }
            return match running_app_block(rule, procs, home) {
                Some(b) => blocked(b),
                None => Ok(Vec::new()),
            };
        }
    };
    if let Some(b) = running_app_block(rule, procs, home).or_else(|| in_use_block(&targets, procs))
    {
        return blocked(b);
    }
    match live.open() {
        Ok(open) => match open_file_block(&targets, &open.files)
            .or_else(|| unreadable_open_block(&targets, &open.unreadable))
        {
            Some(b) => blocked(b),
            None => Ok(targets),
        },
        Err(_) => blocked(BlockReason::ProcessCheckUnavailable),
    }
}
