//! Executes selected findings. Every finding is re-checked (`revalidate`)
//! immediately before its action; anything that changed is skipped.

use crate::catalog::Catalog;
use crate::finding::{Action, Finding, ScanCtx};
use crate::i18n::Lang;
use crate::journal::{Journal, JournalEvent, TrashedItem};
use crate::safety::{LiveState, SkipReason, existing_paths, revalidate_in};
use crate::size::allocated_size;
use crate::strategies::docker;
use crate::trash::move_to_trash;
use std::cmp::Reverse;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanOptions {
    /// Delete instead of moving to the Trash (Trash actions only; a worktree
    /// always goes to the Trash so it can be restored).
    pub permanent: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CleanReport {
    pub freed_bytes: u64,
    pub trashed: Vec<TrashedItem>,
    /// `(finding id, reason)`.
    pub skipped: Vec<(String, SkipReason)>,
    /// `(finding id, error)`.
    pub failed: Vec<(String, String)>,
}

/// Commands first, then worktrees, then Trash paths (so items inside a
/// worktree come after it); largest first within each group, except that
/// docker prunes keep their fixed order (volumes first, containers last).
fn rank(f: &Finding) -> (u8, usize, Reverse<u64>) {
    match &f.action {
        Action::Command { program, args, .. } => {
            (0, docker::clean_order(program, args), Reverse(f.bytes))
        }
        Action::Worktree { .. } => (1, 0, Reverse(f.bytes)),
        Action::Trash { .. } => (2, 0, Reverse(f.bytes)),
    }
}

struct Run<'a> {
    report: CleanReport,
    journal: &'a mut Journal,
}

impl Run<'_> {
    /// Journals `event`; a journal write failure is reported against `id`.
    fn log(&mut self, id: &str, event: JournalEvent) {
        if let Err(e) = self.journal.record(&event) {
            self.report
                .failed
                .push((id.to_string(), format!("journal write failed: {e}")));
        }
    }

    fn skip(&mut self, f: &Finding, reason: SkipReason) {
        self.log(
            &f.id,
            JournalEvent::Skipped {
                finding_id: f.id.clone(),
                reason: reason.message(Lang::En),
            },
        );
        self.report.skipped.push((f.id.clone(), reason));
    }

    fn fail(&mut self, f: &Finding, error: String) {
        self.log(
            &f.id,
            JournalEvent::Failed {
                finding_id: f.id.clone(),
                error: error.clone(),
            },
        );
        self.report.failed.push((f.id.clone(), error));
    }

    fn trash(&mut self, f: &Finding, path: &Path, bytes: u64) -> bool {
        match move_to_trash(path) {
            Ok(in_trash) => {
                let id = std::fs::symlink_metadata(&in_trash).ok();
                let item = TrashedItem {
                    finding_id: f.id.clone(),
                    original: path.to_path_buf(),
                    dev: id.as_ref().map(|m| m.dev()),
                    ino: id.as_ref().map(|m| m.ino()),
                    in_trash,
                    bytes,
                };
                self.log(&f.id, JournalEvent::Trashed(item.clone()));
                self.report.trashed.push(item);
                self.report.freed_bytes += bytes;
                true
            }
            Err(e) => {
                self.fail(f, format!("{}: {e}", path.display()));
                false
            }
        }
    }

    fn delete(&mut self, f: &Finding, path: &Path, bytes: u64) {
        match remove_path(path) {
            Ok(()) => {
                self.log(
                    &f.id,
                    JournalEvent::Deleted {
                        finding_id: f.id.clone(),
                        path: path.to_path_buf(),
                        bytes,
                    },
                );
                self.report.freed_bytes += bytes;
            }
            Err(e) => self.fail(f, format!("{}: {e}", path.display())),
        }
    }

    /// Runs a command, journals it; `Ok(())` only on a successful exit.
    fn command(
        &mut self,
        f: &Finding,
        ctx: &ScanCtx,
        program: &str,
        args: &[&str],
        envs: &[(&str, &str)],
    ) -> Result<(), String> {
        let (success, stderr) = match ctx.env.run_env(program, args, None, envs) {
            Ok(out) => (out.success, out.stderr),
            Err(e) => (false, e.to_string()),
        };
        self.log(
            &f.id,
            JournalEvent::CommandRun {
                finding_id: f.id.clone(),
                program: program.to_string(),
                args: args.iter().map(|a| a.to_string()).collect(),
                env: envs
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                success,
                stderr: stderr.clone(),
            },
        );
        if success {
            Ok(())
        } else {
            let stderr = stderr.trim();
            Err(format!(
                "{program} {} failed: {}",
                args.join(" "),
                if stderr.is_empty() {
                    "non-zero exit"
                } else {
                    stderr
                }
            ))
        }
    }
}

/// Removes `path` without following a symlink at `path` itself.
fn remove_path(path: &Path) -> io::Result<()> {
    if std::fs::symlink_metadata(path)?.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Executes `selected`. A finding blocked at scan time is never executed; every
/// other one is revalidated immediately before its action. Every outcome is journaled.
pub fn clean(
    selected: &[Finding],
    catalog: &Catalog,
    ctx: &ScanCtx,
    opts: &CleanOptions,
    journal: &mut Journal,
    progress: &mut dyn FnMut(&Finding),
) -> CleanReport {
    let mut order: Vec<&Finding> = selected.iter().collect();
    order.sort_by_key(|f| rank(f));
    let live = LiveState::new(ctx.env);
    let mut run = Run {
        report: CleanReport::default(),
        journal,
    };
    for f in order {
        progress(f);
        if let Some(b) = &f.blocked {
            run.skip(f, SkipReason::Blocked(b.clone()));
            continue;
        }
        let Some(rule) = catalog.get(&f.rule_id) else {
            run.fail(
                f,
                format!("rule {} not in catalog; not executed", f.rule_id),
            );
            continue;
        };
        // Sizes are measured before the re-check, so nothing slow runs between
        // the re-check and the action.
        let sizes: Vec<(PathBuf, u64)> = match &f.action {
            Action::Trash { paths } => existing_paths(paths),
            Action::Worktree { path, .. } => vec![path.clone()],
            Action::Command { .. } => Vec::new(),
        }
        .into_iter()
        .map(|p| {
            let bytes = allocated_size(&p).bytes;
            (p, bytes)
        })
        .collect();
        let size_of = |p: &Path| sizes.iter().find(|(q, _)| q == p).map_or(0, |(_, b)| *b);
        let targets = match revalidate_in(f, rule, ctx, &live) {
            Ok(targets) => targets,
            Err(reason) => {
                run.skip(f, reason);
                continue;
            }
        };
        match &f.action {
            Action::Trash { .. } => {
                // Exactly the vetted paths, never re-derived.
                for path in &targets {
                    if opts.permanent {
                        run.delete(f, path, size_of(path));
                    } else {
                        run.trash(f, path, size_of(path));
                    }
                }
            }
            Action::Worktree { repo, .. } => {
                let [path] = targets.as_slice() else {
                    run.fail(f, "worktree revalidation returned no single path".into());
                    continue;
                };
                if !run.trash(f, path, size_of(path)) {
                    continue;
                }
                let Some(repo) = repo.to_str() else {
                    run.fail(f, "git worktree prune: non-UTF-8 repo path".into());
                    continue;
                };
                if let Err(e) = run.command(f, ctx, "git", &["-C", repo, "worktree", "prune"], &[])
                {
                    run.fail(f, e);
                }
            }
            Action::Command { program, args, env } => {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let envs: Vec<(&str, &str)> =
                    env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                match run.command(f, ctx, program, &args, &envs) {
                    Ok(()) => run.report.freed_bytes += f.bytes,
                    Err(e) => run.fail(f, e),
                }
            }
        }
    }
    run.report
}

/// True iff `p` is an entry directly inside `trash_root`, judged lexically
/// (no `..`, both absolute), so nothing outside the Trash can match.
fn in_trash_root(p: &Path, trash_root: &Path) -> bool {
    let clean = |x: &Path| x.is_absolute() && !x.components().any(|c| c == Component::ParentDir);
    clean(p) && clean(trash_root) && p.parent() == Some(trash_root)
}

/// True iff `m` describes the very file system object Tidyroot trashed as `item`.
fn same_identity(item: &TrashedItem, m: &std::fs::Metadata) -> bool {
    item.dev == Some(m.dev()) && item.ino == Some(m.ino())
}

/// Outcome of [`purge_trashed`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeReport {
    pub removed: Vec<TrashedItem>,
    /// Not purgeable: outside the Trash root, gone, or no longer the item Tidyroot moved.
    pub skipped: Vec<TrashedItem>,
    pub failed: Vec<(TrashedItem, String)>,
    /// Bytes (allocated size) of the removed items.
    pub bytes: u64,
}

/// The items that [`purge_trashed`] would remove: directly inside `trash_root`
/// (callers pass `trash_dir()`), still existing, and with the `(dev, ino)`
/// recorded when they were trashed. An item without a recorded identity never qualifies.
pub fn purgeable<'a>(items: &'a [TrashedItem], trash_root: &Path) -> Vec<&'a TrashedItem> {
    items
        .iter()
        .filter(|item| {
            in_trash_root(&item.in_trash, trash_root)
                && std::fs::symlink_metadata(&item.in_trash).is_ok_and(|m| same_identity(item, &m))
        })
        .collect()
}

/// Permanently removes the purgeable items (qualification
/// in [`purgeable`]); the identity is re-checked right before each removal.
/// Every removal and failure is journaled; after a journal write failure no
/// further item is removed (the rest are reported as failed), so nothing is removed unrecorded.
pub fn purge_trashed(
    items: &[TrashedItem],
    trash_root: &Path,
    journal: &mut Journal,
) -> PurgeReport {
    let mut report = PurgeReport::default();
    let mut journal_broken = false;
    for item in items {
        if journal_broken {
            report
                .failed
                .push((item.clone(), "not attempted: journal write failed".into()));
            continue;
        }
        let p = &item.in_trash;
        if !in_trash_root(p, trash_root) {
            report.skipped.push(item.clone());
            continue;
        }
        // Measured first: only the identity check runs right before the removal.
        let bytes = allocated_size(p).bytes;
        match std::fs::symlink_metadata(p) {
            Ok(m) if same_identity(item, &m) => {}
            _ => {
                report.skipped.push(item.clone());
                continue;
            }
        }
        let event = match remove_path(p) {
            Ok(()) => {
                report.bytes += bytes;
                report.removed.push(item.clone());
                JournalEvent::Purged { path: p.clone() }
            }
            Err(e) => {
                let error = format!("purge {}: {e}", p.display());
                report.failed.push((item.clone(), error.clone()));
                JournalEvent::Failed {
                    finding_id: item.finding_id.clone(),
                    error,
                }
            }
        };
        if journal.record(&event).is_err() {
            journal_broken = true;
        }
    }
    report
}
