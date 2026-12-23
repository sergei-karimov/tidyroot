//! Executes selected findings. Every finding is re-checked (`revalidate`)
//! immediately before its action; anything that changed is skipped.

use crate::catalog::Catalog;
use crate::env::CmdOutput;
use crate::finding::{Action, Finding, ScanCtx};
use crate::git::{git_env, run_git, safe_git_args};
use crate::i18n::{Lang, Localized};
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
    /// `(finding id, message)`: something the user should know about an
    /// action that otherwise completed.
    pub notices: Vec<(String, Localized)>,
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

    fn notice(&mut self, f: &Finding, message: Localized) {
        self.log(
            &f.id,
            JournalEvent::Notice {
                finding_id: f.id.clone(),
                message: message.clone(),
            },
        );
        self.report.notices.push((f.id.clone(), message));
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

    fn delete(&mut self, f: &Finding, path: &Path, bytes: u64) -> bool {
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
                true
            }
            Err(e) => {
                self.fail(f, format!("{}: {e}", path.display()));
                false
            }
        }
    }

    /// Runs a command, journals it; `Ok` (with its output) only on a successful exit.
    fn command(
        &mut self,
        f: &Finding,
        ctx: &ScanCtx,
        program: &str,
        args: &[&str],
        envs: &[(&str, &str)],
    ) -> Result<CmdOutput, String> {
        let out = ctx.env.run_env(program, args, None, envs);
        self.finish(f, program, args, envs, out)
    }

    /// Runs git through [`run_git`] (hardened; `args` from [`safe_git_args`])
    /// with `extra_env` also set, and journals it like [`Run::command`].
    fn git(
        &mut self,
        f: &Finding,
        ctx: &ScanCtx,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Result<CmdOutput, String> {
        let out = run_git(ctx.env, args, None, extra_env);
        self.finish(f, "git", args, &git_env(extra_env), out)
    }

    /// Journals a finished command; `Ok` (with its output) only on a successful exit.
    fn finish(
        &mut self,
        f: &Finding,
        program: &str,
        args: &[&str],
        envs: &[(&str, &str)],
        out: io::Result<CmdOutput>,
    ) -> Result<CmdOutput, String> {
        let out = out.unwrap_or_else(|e| CmdOutput {
            success: false,
            stdout: String::new(),
            stderr: e.to_string(),
        });
        let (success, stderr) = (out.success, out.stderr.clone());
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
            Ok(out)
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

/// The name of a linked worktree's admin entry in its repository
/// (`<repo>/.git/worktrees/<name>`), from the `gitdir:` line of `<wt>/.git`.
/// `None` when that file is missing or does not point into a `worktrees` dir.
fn worktree_admin_name(wt: &Path) -> Option<String> {
    let text = std::fs::read_to_string(wt.join(".git")).ok()?;
    let gitdir = Path::new(
        text.strip_prefix("gitdir: ")?
            .trim_end_matches(['\n', '\r']),
    );
    let name = gitdir.file_name()?.to_str()?;
    (gitdir.parent()?.file_name()? == "worktrees").then(|| name.to_string())
}

/// Locale-independent git messages, so the dry-run output can be parsed.
const GIT_C_LOCALE: [(&str, &str); 1] = [("LC_ALL", "C")];

/// After the worktree was trashed, runs `git worktree prune` only if its
/// dry run lists this worktree's admin entry `admin` and nothing else. A dry
/// run that lists nothing means there is nothing to prune. Otherwise (other
/// entries would go, `admin` is unknown, or the dry run failed) every entry is
/// left and the reason recorded as a notice: the worktree is already in the Trash.
fn prune_own_entry(run: &mut Run, f: &Finding, ctx: &ScanCtx, repo: &str, admin: Option<&str>) {
    let Some(admin) = admin else {
        run.notice(f, prune_left_notice(PruneLeft::UnknownEntry));
        return;
    };
    let dry = match run.git(
        f,
        ctx,
        &safe_git_args(repo, &["worktree", "prune", "--dry-run", "--verbose"]),
        &GIT_C_LOCALE,
    ) {
        Ok(out) => out,
        Err(_) => return run.notice(f, prune_left_notice(PruneLeft::DryRunFailed)),
    };
    // "Removing worktrees/<name>: <why>" per entry; any other line is not understood.
    let own = format!("Removing worktrees/{admin}: ");
    let lines: Vec<&str> = dry
        .stdout
        .lines()
        .chain(dry.stderr.lines())
        .filter(|l| !l.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return;
    }
    if !lines.iter().all(|l| l.starts_with(&own)) {
        run.notice(f, prune_left_notice(PruneLeft::OthersWouldGo));
        return;
    }
    if let Err(e) = run.git(f, ctx, &safe_git_args(repo, &["worktree", "prune"]), &[]) {
        run.fail(f, e);
    }
}

/// Why `git worktree prune` was not run after a worktree was trashed.
enum PruneLeft {
    /// It would also have removed other entries.
    OthersWouldGo,
    /// This worktree's own entry is unknown.
    UnknownEntry,
    /// Its dry run could not be run.
    DryRunFailed,
}

fn prune_left_notice(why: PruneLeft) -> Localized {
    let (en, ru, et) = match why {
        PruneLeft::OthersWouldGo => (
            "git worktree prune would also remove entries of other worktrees whose folders are missing",
            "git worktree prune удалил бы и записи других worktree, чьих папок нет на месте",
            "git worktree prune eemaldaks ka teiste worktree'de kirjed, mille kaustad puuduvad",
        ),
        PruneLeft::UnknownEntry => (
            "could not tell which repository entry belongs to this worktree",
            "не удалось определить, какая запись репозитория относится к этому worktree",
            "ei õnnestunud kindlaks teha, milline repositooriumi kirje kuulub sellele worktree'le",
        ),
        PruneLeft::DryRunFailed => (
            "could not check what it would remove",
            "не удалось проверить, что он удалил бы",
            "ei õnnestunud kontrollida, mida see eemaldaks",
        ),
    };
    Localized::new(
        format!(
            "The worktree is in the Trash, but git worktree prune was not run: {en}. \
             The repository's stale entry for this worktree was left; other worktrees \
             with missing folders were not touched."
        ),
        format!(
            "Worktree в Корзине, но git worktree prune не запускался: {ru}. \
             Устаревшая запись репозитория об этом worktree оставлена; другие worktree \
             с отсутствующими папками не тронуты."
        ),
        format!(
            "Worktree on prügikastis, kuid git worktree prune'i ei käivitatud: {et}. \
             Repositooriumi aegunud kirje selle worktree kohta jäeti alles; teisi \
             puuduvate kaustadega worktree'sid ei puudutatud."
        ),
    )
}

/// After a path of a finding failed: the others were left as they are.
fn remaining_untouched_notice(rest: usize) -> Localized {
    let en = if rest == 1 {
        "the remaining 1 path was not touched".to_string()
    } else {
        format!("the remaining {rest} paths were not touched")
    };
    Localized::new(
        format!("Stopped at the failure: {en}"),
        format!("Остановлено после ошибки: остальные пути ({rest}) не тронуты"),
        format!("Peatatud tõrke tõttu: ülejäänud teed ({rest}) jäeti puutumata"),
    )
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
                // In listed order; the first failure leaves the rest untouched.
                for (i, path) in targets.iter().enumerate() {
                    let ok = if opts.permanent {
                        run.delete(f, path, size_of(path))
                    } else {
                        run.trash(f, path, size_of(path))
                    };
                    if !ok {
                        let rest = targets.len() - i - 1;
                        if rest > 0 {
                            run.notice(f, remaining_untouched_notice(rest));
                        }
                        break;
                    }
                }
            }
            Action::Worktree { repo, .. } => {
                let [path] = targets.as_slice() else {
                    run.fail(f, "worktree revalidation returned no single path".into());
                    continue;
                };
                // Read before trashing: the `.git` file goes with the worktree.
                let admin = worktree_admin_name(path);
                if !run.trash(f, path, size_of(path)) {
                    continue;
                }
                let Some(repo) = repo.to_str() else {
                    run.fail(f, "git worktree prune: non-UTF-8 repo path".into());
                    continue;
                };
                prune_own_entry(&mut run, f, ctx, repo, admin.as_deref());
            }
            Action::Command { program, args, env } => {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let envs: Vec<(&str, &str)> =
                    env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                match run.command(f, ctx, program, &args, &envs) {
                    Ok(_) => run.report.freed_bytes += f.bytes,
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
    /// Failed removals and journal write failures. After a journal write failure
    /// an item can be in both `removed` (it is gone, its bytes stay counted) and `failed`.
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
        if let Err(e) = journal.record(&event) {
            report
                .failed
                .push((item.clone(), format!("journal write failed: {e}")));
            journal_broken = true;
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::{purge_trashed, worktree_admin_name};
    use crate::journal::{Journal, TrashedItem};
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn purge_journal_failure_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let trash = dir.path().join("trash");
        fs::create_dir(&trash).unwrap();
        let mk = |name: &str| {
            let p = trash.join(name);
            fs::write(&p, b"data").unwrap();
            let m = fs::symlink_metadata(&p).unwrap();
            TrashedItem {
                finding_id: name.into(),
                original: dir.path().join("orig").join(name),
                in_trash: p,
                bytes: 4,
                dev: Some(m.dev()),
                ino: Some(m.ino()),
            }
        };
        let (a, b) = (mk("a"), mk("b"));
        let jpath = dir.path().join("journal.jsonl");
        fs::write(&jpath, b"").unwrap();
        let mut journal = Journal::unwritable(&jpath).unwrap();

        let report = purge_trashed(&[a.clone(), b.clone()], &trash, &mut journal);

        assert_eq!(report.removed, vec![a.clone()]);
        assert!(!a.in_trash.exists());
        assert_eq!(report.failed.len(), 2);
        assert_eq!(report.failed[0].0, a);
        assert!(report.failed[0].1.starts_with("journal write failed"));
        assert_eq!(report.failed[1].0, b);
        assert_eq!(report.failed[1].1, "not attempted: journal write failed");
        assert!(b.in_trash.exists());
    }

    #[test]
    fn admin_name_from_absolute_gitdir() {
        let wt = tempfile::tempdir().unwrap();
        fs::write(
            wt.path().join(".git"),
            "gitdir: /repo/.git/worktrees/feat\n",
        )
        .unwrap();
        assert_eq!(worktree_admin_name(wt.path()).as_deref(), Some("feat"));
    }

    #[test]
    fn admin_name_from_relative_gitdir() {
        let wt = tempfile::tempdir().unwrap();
        fs::write(
            wt.path().join(".git"),
            "gitdir: ../repo/.git/worktrees/feat-2\n",
        )
        .unwrap();
        assert_eq!(worktree_admin_name(wt.path()).as_deref(), Some("feat-2"));
    }

    #[test]
    fn admin_name_none_when_parent_is_not_worktrees() {
        let wt = tempfile::tempdir().unwrap();
        fs::write(wt.path().join(".git"), "gitdir: /repo/.git/modules/feat\n").unwrap();
        assert_eq!(worktree_admin_name(wt.path()), None);
    }

    #[test]
    fn admin_name_none_without_git_file() {
        let wt = tempfile::tempdir().unwrap();
        assert_eq!(worktree_admin_name(wt.path()), None);
        // A `.git` directory (a main worktree) is not a linked worktree either.
        fs::create_dir(wt.path().join(".git")).unwrap();
        assert_eq!(worktree_admin_name(wt.path()), None);
    }
}
