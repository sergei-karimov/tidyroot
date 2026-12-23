//! Git worktrees strategy. A worktree is offered only when nothing in it can be lost:
//! every uncertain or failed check omits the worktree (fail closed).

use crate::config::normalize_roots;
use crate::env::Env;
use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent};
use crate::git::{run_git, safe_git_args};
use crate::i18n::{Lang, Localized, never, unknown};
use crate::protected::is_protected;
use crate::rules::{Kind, Risk, Rule};
use crate::size::allocated_size;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const MAX_DEPTH: usize = 4;
const SKIP_DIRS: [&str; 3] = [".git", "node_modules", "target"];
/// Directory names of plain build output. `--ignored=matching` reports an ignored
/// directory as one `dir/` entry, so an entry whose last component is such a name
/// is build output; a file inside a tracked `bin/` folder is still listed.
const ARTIFACT_DIRS: [&str; 10] = [
    "target",
    "node_modules",
    "build",
    ".dart_tool",
    ".venv",
    ".gradle",
    "bin",
    "obj",
    "dist",
    ".next",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeStatus {
    /// `None` with `branch_known` is a detached HEAD.
    pub branch: Option<String>,
    pub branch_known: bool,
    pub uncommitted: usize,
    pub unpushed: usize,
    pub merged_into_base: Option<bool>,
    /// `None` with `last_fetch_known` means the repository was never fetched.
    pub last_fetch: Option<SystemTime>,
    pub last_fetch_known: bool,
    pub ignored_non_artifacts: Vec<String>,
}

/// Directories containing a `.git` directory (not a `.git` file), at most 4 levels below a root.
/// A repository reached from several roots is listed once, under the first path found.
pub fn find_repos(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        walk(root, 0, &mut seen, &mut out);
    }
    out
}

fn walk(dir: &Path, depth: usize, seen: &mut HashSet<PathBuf>, out: &mut Vec<PathBuf>) {
    let is_repo = std::fs::symlink_metadata(dir.join(".git")).is_ok_and(|m| m.is_dir());
    if is_repo && seen.insert(dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf())) {
        out.push(dir.to_path_buf());
    }
    if depth >= MAX_DEPTH {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.filter_map(Result::ok) {
        let name = e.file_name();
        let skip = SKIP_DIRS.iter().any(|s| OsStr::new(s) == name);
        if !skip && e.file_type().is_ok_and(|t| t.is_dir()) {
            walk(&e.path(), depth + 1, seen, out);
        }
    }
}

/// Runs `git --no-optional-locks -C dir <hardened> args...` (see [`crate::git`]);
/// a spawn error or non-zero exit is an error.
fn git(env: &dyn Env, dir: &Path, args: &[&str]) -> io::Result<String> {
    let (ok, stdout, stderr) = git_raw(env, dir, args)?;
    if ok {
        Ok(stdout)
    } else {
        Err(io::Error::other(format!(
            "git {} failed: {}",
            args.join(" "),
            stderr.trim()
        )))
    }
}

fn git_raw(env: &dyn Env, dir: &Path, args: &[&str]) -> io::Result<(bool, String, String)> {
    let dir = dir
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 path"))?;
    // Every call here only reads; without optional locks `status` never takes
    // `index.lock`, so a concurrent git operation (e.g. in an IDE) cannot fail.
    let mut full = vec!["--no-optional-locks"];
    full.extend(safe_git_args(dir, args));
    let out = run_git(env, &full, None, &[])?;
    Ok((out.success, out.stdout, out.stderr))
}

/// Status flags forced on every read so the user's git config cannot hide changes.
const STATUS_FLAGS: [&str; 3] = [
    "--porcelain",
    "--untracked-files=all",
    "--ignore-submodules=none",
];

/// Gitdir entries that mean an operation is in progress.
const IN_PROGRESS: [&str; 6] = [
    "rebase-merge",
    "rebase-apply",
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "BISECT_LOG",
];

fn unsafe_state(msg: String) -> io::Error {
    io::Error::other(msg)
}

/// Why a config entry outside the user's global config makes a repository
/// uninspectable, or `None` when it does not. `key` is as `git config --list`
/// prints it (section and variable lowercased).
fn foreign_config_risk(key: &str) -> Option<&'static str> {
    if key.starts_with("filter.") {
        // `status` runs the clean filter of any file whose stat data changed,
        // and a driver's name is arbitrary, so no `-c` override switches it off.
        Some("defines a git filter driver")
    } else if key == "extensions.partialclone"
        || (key.starts_with("remote.") && key.ends_with(".promisor"))
    {
        // A missing object would be fetched lazily, running the repository's
        // remote commands. `GIT_NO_LAZY_FETCH` stops that too; this refuses
        // the repository before git is asked to read it.
        Some("is a partial clone")
    } else {
        None
    }
}

/// Refuses a repository whose config, anywhere but in the user's own global
/// config (its `.git/config`, a file that one includes, a per-worktree config
/// or the environment), sets an entry [`foreign_config_risk`] names. Reading
/// config runs nothing.
fn check_repo_config(env: &dyn Env, wt: &Path) -> io::Result<()> {
    // Exits 0 whether or not such entries exist: any failure refuses (fail closed).
    let out = git(env, wt, &["config", "--show-scope", "--list", "-z"])?;
    // NUL-terminated `scope`, `key[\nvalue]` pairs.
    let fields: Vec<&str> = out.split_terminator('\0').collect();
    if !fields.len().is_multiple_of(2) {
        return Err(unsafe_state(
            "unexpected git config output; not inspected".to_string(),
        ));
    }
    let foreign = fields.chunks(2).find_map(|p| {
        let key = p[1].split('\n').next().unwrap_or(p[1]);
        let why = foreign_config_risk(key).filter(|_| p[0] != "global")?;
        Some((key, why))
    });
    match foreign {
        Some((key, why)) => Err(unsafe_state(format!(
            "the repository {why} ({key}); not inspected"
        ))),
        None => Ok(()),
    }
}

/// Refuses worktrees whose state this tool does not inspect.
fn check_inspectable(env: &dyn Env, wt: &Path) -> io::Result<()> {
    check_repo_config(env, wt)?;
    let top = git(env, wt, &["rev-parse", "--show-toplevel"])?;
    let top = PathBuf::from(top.trim_end_matches('\n'));
    match (top.canonicalize(), wt.canonicalize()) {
        (Ok(a), Ok(b)) if a == b => {}
        _ => {
            return Err(unsafe_state(format!(
                "git top-level {} differs from the worktree path",
                top.display()
            )));
        }
    }
    let gitdir = git(env, wt, &["rev-parse", "--git-dir"])?;
    let gitdir = wt.join(gitdir.trim_end_matches('\n'));
    if let Some(name) = IN_PROGRESS.iter().find(|n| gitdir.join(n).exists()) {
        return Err(unsafe_state(format!(
            "an operation is in progress ({name}); not inspected"
        )));
    }
    if wt.join(".gitmodules").exists() || !git(env, wt, &["submodule", "status"])?.trim().is_empty()
    {
        return Err(unsafe_state(
            "contains submodules — not inspected".to_string(),
        ));
    }
    Ok(())
}

/// Tracked files hidden from `status` via `--skip-worktree` / `--assume-unchanged`.
fn hidden_tracked(env: &dyn Env, wt: &Path) -> io::Result<usize> {
    let out = git(env, wt, &["ls-files", "-v", "-z"])?;
    Ok(out
        .split('\0')
        .filter_map(|r| r.chars().next())
        .filter(|c| *c == 'S' || c.is_ascii_lowercase())
        .count())
}

pub fn worktree_status(env: &dyn Env, wt: &Path, repo: &Path) -> io::Result<WorktreeStatus> {
    check_inspectable(env, wt)?;
    let mut args = vec!["status"];
    args.extend(STATUS_FLAGS);
    let uncommitted = git(env, wt, &args)?.lines().count() + hidden_tracked(env, wt)?;
    let count = git(
        env,
        wt,
        &["rev-list", "--count", "HEAD", "--not", "--remotes"],
    )?;
    let unpushed = count
        .trim()
        .parse()
        .map_err(|_| io::Error::other(format!("unexpected rev-list output: {count:?}")))?;
    // `-z` avoids path quoting; records are NUL-separated.
    args.extend(["-z", "--ignored=matching"]);
    let status = git(env, wt, &args)?;
    let ignored_non_artifacts = status
        .split('\0')
        .filter_map(|r| r.strip_prefix("!! "))
        .map(|p| p.strip_suffix('/').unwrap_or(p))
        .filter(|p| !ARTIFACT_DIRS.contains(&p.rsplit('/').next().unwrap_or(p)))
        .map(str::to_string)
        .collect();
    // Display only: a failure here never affects safety.
    let branch = git(env, wt, &["branch", "--show-current"])
        .ok()
        .map(|s| s.trim().to_string());
    let last_fetch = last_fetch(env, wt);
    Ok(WorktreeStatus {
        branch_known: branch.is_some(),
        branch: branch.filter(|s| !s.is_empty()),
        uncommitted,
        unpushed,
        merged_into_base: merged_into_base(env, wt, repo),
        last_fetch_known: last_fetch.is_some(),
        last_fetch: last_fetch.flatten(),
        ignored_non_artifacts,
    })
}

fn base_ref(env: &dyn Env, repo: &Path) -> Option<String> {
    if let Ok(s) = git(
        env,
        repo,
        &["symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
    ) {
        let s = s.trim();
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    ["origin/main", "origin/master", "main", "master"]
        .into_iter()
        .find(|r| git(env, repo, &["rev-parse", "--verify", "--quiet", r]).is_ok())
        .map(str::to_string)
}

/// Informational only: `None` whenever it cannot be determined.
fn merged_into_base(env: &dyn Env, wt: &Path, repo: &Path) -> Option<bool> {
    let base = base_ref(env, repo)?;
    let (ok, _, stderr) = git_raw(env, wt, &["merge-base", "--is-ancestor", "HEAD", &base]).ok()?;
    // Exit 1 means "not an ancestor" (silent); other failures print an error.
    (ok || stderr.trim().is_empty()).then_some(ok)
}

/// Outer `None`: could not be determined. Inner `None`: `FETCH_HEAD` does not exist.
fn last_fetch(env: &dyn Env, wt: &Path) -> Option<Option<SystemTime>> {
    let common = git(env, wt, &["rev-parse", "--git-common-dir"]).ok()?;
    let common = wt.join(common.trim_end_matches('\n'));
    match std::fs::metadata(common.join("FETCH_HEAD")) {
        Ok(m) => m.modified().ok().map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

pub fn block_for(status: &WorktreeStatus) -> Option<BlockReason> {
    if status.uncommitted > 0 {
        Some(BlockReason::Uncommitted {
            files: status.uncommitted,
        })
    } else if status.unpushed > 0 {
        Some(BlockReason::Unpushed {
            commits: status.unpushed,
        })
    } else {
        None
    }
}

/// How deep below a worktree's top level nested repositories are looked for.
const NESTED_MAX_DEPTH: usize = 8;

/// Directories below `wt` (not `wt` itself) that hold a `.git` entry (file or
/// directory), at most 8 levels below `wt`, in path order. Symlinks are not
/// followed. The walk goes on below a nested repository too: a repository in
/// its ignored folders is seen by no `status` but its own. A directory reached
/// twice (same device and inode) is listed once. `Err` names a directory or a
/// `.git` entry that could not be read or checked (any error but `NotFound`).
fn nested_repos(wt: &Path) -> Result<Vec<PathBuf>, PathBuf> {
    fn walk(
        dir: &Path,
        depth: usize,
        seen: &mut HashSet<(u64, u64)>,
        out: &mut Vec<PathBuf>,
    ) -> Result<(), PathBuf> {
        let entries: io::Result<Vec<_>> = std::fs::read_dir(dir).and_then(|rd| rd.collect());
        let mut entries = entries.map_err(|_| dir.to_path_buf())?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            // The `.git` of `dir` itself: its repository is checked as a whole.
            if e.file_name() == ".git" {
                continue;
            }
            // From the directory entry (no extra syscall where the file system
            // reports the type), not following symlinks: a link to a directory
            // is not a directory here.
            let is_dir = e.file_type().map_err(|_| e.path())?.is_dir();
            if !is_dir {
                continue;
            }
            // `lstat` only for directories, for their identity.
            let meta = e.metadata().map_err(|_| e.path())?;
            let sub = e.path();
            // Safety net for a directory reachable twice (bind mounts, nullfs);
            // not expected to fire on APFS, where directories cannot be hardlinked.
            if !seen.insert((meta.dev(), meta.ino())) {
                continue;
            }
            // Only `NotFound` means "not a repository"; any other error (for
            // instance a directory that cannot be searched) fails closed.
            match std::fs::symlink_metadata(sub.join(".git")) {
                Ok(_) => out.push(sub.clone()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(sub.join(".git")),
            }
            if depth + 1 < NESTED_MAX_DEPTH {
                walk(&sub, depth + 1, seen, out)?;
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(wt, 0, &mut HashSet::new(), &mut out)?;
    Ok(out)
}

/// What the repositories and worktrees nested in a worktree hold.
#[derive(Debug, Default)]
pub(crate) struct NestedState {
    /// The first nested repository that blocks deleting the worktree, with the
    /// reason: uncommitted or unpushed work (the same check as for the worktree
    /// itself), or `NoAccess` when it, or a directory on the way, cannot be checked.
    /// The check stops there: the worktree cannot be deleted anyway.
    pub(crate) block: Option<(PathBuf, BlockReason)>,
    /// Ignored, non-artifact files of the nested repositories, relative to the
    /// outer worktree (lost with it, like its own). Empty when `block` is set.
    pub(crate) ignored_non_artifacts: Vec<String>,
}

/// Checks the repositories and worktrees nested in `wt` (see [`nested_repos`])
/// in path order, up to the first one that blocks.
pub(crate) fn nested_state(env: &dyn Env, wt: &Path) -> NestedState {
    let repos = match nested_repos(wt) {
        Ok(r) => r,
        Err(dir) => {
            return NestedState {
                block: Some((dir, BlockReason::NoAccess)),
                ..NestedState::default()
            };
        }
    };
    let blocked = |r: PathBuf, b: BlockReason| NestedState {
        block: Some((r, b)),
        ..NestedState::default()
    };
    let mut state = NestedState::default();
    for r in repos {
        let status = match worktree_status(env, &r, &r) {
            Ok(s) => s,
            Err(_) => return blocked(r, BlockReason::NoAccess),
        };
        if let Some(b) = block_for(&status) {
            return blocked(r, b);
        }
        let rel = r.strip_prefix(wt).unwrap_or(&r).display().to_string();
        state.ignored_non_artifacts.extend(
            status
                .ignored_non_artifacts
                .iter()
                .map(|p| format!("{rel}/{p}")),
        );
    }
    state
}

/// The detail line naming the nested repository at `p` that blocks its worktree.
fn nested_detail(p: &Path, reason: &BlockReason) -> Localized {
    let p = p.display();
    Localized::new(
        format!("Nested repository {p}: {}", reason.message(Lang::En)),
        format!("Вложенный репозиторий {p}: {}", reason.message(Lang::Ru)),
        format!("Sisemine repositoorium {p}: {}", reason.message(Lang::Et)),
    )
}

/// True iff `path` is currently one of the linked worktrees of `repo` that the
/// scan would offer (not main, bare, prunable or locked). Compared canonically.
pub fn is_offered_worktree(env: &dyn Env, repo: &Path, path: &Path) -> bool {
    let Ok(me) = path.canonicalize() else {
        return false;
    };
    list_worktrees(env, repo)
        .is_ok_and(|list| list.iter().any(|w| w.canonicalize().is_ok_and(|w| w == me)))
}

/// Linked worktrees of `repo` that may be offered: not main, bare, prunable or locked.
fn list_worktrees(env: &dyn Env, repo: &Path) -> io::Result<Vec<PathBuf>> {
    let out = git(env, repo, &["worktree", "list", "--porcelain", "-z"])?;
    // NUL-separated fields; an empty field ends a record.
    let mut paths = Vec::new();
    let (mut path, mut skip, mut first) = (None, false, true);
    for field in out.split('\0') {
        if field.is_empty() {
            if !first && let (Some(p), false) = (path.take(), skip) {
                paths.push(p);
            }
            // The first record is the main worktree.
            first = false;
            (path, skip) = (None, false);
            continue;
        }
        match field.split(' ').next().unwrap_or(field) {
            "worktree" => path = field.strip_prefix("worktree ").map(PathBuf::from),
            "bare" | "prunable" | "locked" => skip = true,
            _ => {}
        }
    }
    Ok(paths)
}

/// `YYYY-MM-DD` (UTC) of `t`.
pub(crate) fn format_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let z = (secs / 86400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The detail line listing an ignored, non-artifact file `p` (lost with the worktree).
pub(crate) fn ignored_detail(p: &str) -> Localized {
    Localized::labeled(
        &Localized::new(
            "Ignored by git",
            "Игнорируется git",
            "Giti poolt ignoreeritud",
        ),
        &Localized::plain(p),
    )
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    if !matches!(rule.kind, Kind::GitWorktrees) {
        return;
    }
    let env = ctx.env;
    let home = env.home();
    let canon_home = home.canonicalize().ok();
    let rel = |p: &Path| -> String {
        let r = p
            .strip_prefix(home)
            .ok()
            .or_else(|| canon_home.as_deref().and_then(|h| p.strip_prefix(h).ok()))
            .unwrap_or(p);
        r.display().to_string()
    };
    let notice = |out: &mut dyn FnMut(ScanEvent), message: Localized| {
        out(ScanEvent::Notice {
            rule_id: rule.id.clone(),
            category: rule.category,
            message,
        });
    };
    let mut seen = HashSet::new();
    for repo in find_repos(&normalize_roots(&ctx.config.project_roots, env.home())) {
        let worktrees = match list_worktrees(env, &repo) {
            Ok(w) => w,
            Err(e) => {
                let r = repo.display();
                notice(
                    out,
                    Localized::new(
                        format!("Skipped worktrees of {r}: {e}"),
                        format!("Пропущены worktree репозитория {r}: {e}"),
                        format!("Repositooriumi {r} worktree'd jäeti vahele: {e}"),
                    ),
                );
                continue;
            }
        };
        for wt in worktrees {
            // git prints canonical paths; keep them under `home` as the user knows it.
            let wt = match canon_home.as_deref().and_then(|h| wt.strip_prefix(h).ok()) {
                Some(r) if !wt.starts_with(home) => home.join(r),
                _ => wt,
            };
            // Keyed by canonical path: roots may reach one worktree under other spellings.
            let canonical = wt.canonicalize().unwrap_or_else(|_| wt.clone());
            if !seen.insert(canonical) || is_protected(&wt, home) {
                continue;
            }
            let status = match worktree_status(env, &wt, &repo) {
                Ok(s) => s,
                Err(e) => {
                    let w = wt.display();
                    notice(
                        out,
                        Localized::new(
                            format!("Skipped worktree {w}: cannot verify it is safe ({e})"),
                            format!(
                                "Worktree {w} пропущен: не удалось проверить, что удаление безопасно ({e})"
                            ),
                            format!(
                                "Worktree {w} jäeti vahele: ei saa kontrollida, et kustutamine on ohutu ({e})"
                            ),
                        ),
                    );
                    continue;
                }
            };
            let mut detail = vec![
                Localized::labeled(
                    &Localized::new("Branch", "Ветка", "Haru"),
                    &match (&status.branch, status.branch_known) {
                        (Some(b), _) => Localized::plain(b.as_str()),
                        (None, true) => Localized::new(
                            "(detached HEAD)",
                            "(отсоединённый HEAD)",
                            "(lahtine HEAD)",
                        ),
                        (None, false) => unknown(),
                    },
                ),
                Localized::labeled(
                    &Localized::new(
                        "Merged into base",
                        "Влита в основную ветку",
                        "Ühendatud põhiharuga",
                    ),
                    &match status.merged_into_base {
                        Some(true) => Localized::new("yes", "да", "jah"),
                        Some(false) => Localized::new("no", "нет", "ei"),
                        None => unknown(),
                    },
                ),
                Localized::labeled(
                    &Localized::new("Last fetch", "Последний git fetch", "Viimane git fetch"),
                    &match (status.last_fetch, status.last_fetch_known) {
                        (Some(t), _) => Localized::plain(format_date(t)),
                        (None, true) => never(),
                        (None, false) => unknown(),
                    },
                ),
            ];
            detail.extend(
                status
                    .ignored_non_artifacts
                    .iter()
                    .map(|p| ignored_detail(p)),
            );
            // Already blocked by its own state: nested repositories cannot unblock it.
            let blocked = block_for(&status).or_else(|| {
                let nested = nested_state(env, &wt);
                detail.extend(
                    nested
                        .ignored_non_artifacts
                        .iter()
                        .map(|p| ignored_detail(p)),
                );
                let (p, b) = nested.block?;
                detail.push(nested_detail(&p, &b));
                Some(b)
            });
            let size = allocated_size(&wt);
            out(ScanEvent::Finding(Finding {
                id: format!("{}:{}", rule.id, rel(&wt)),
                rule_id: rule.id.clone(),
                category: rule.category,
                risk: Risk::Red,
                title: rule.title.clone(),
                description: rule.description.clone(),
                after_delete: rule.after_delete.clone(),
                detail,
                bytes: size.bytes,
                size_partial: size.partial,
                blocked,
                action: Action::Worktree {
                    repo: repo.clone(),
                    path: wt.clone(),
                },
                last_modified: std::fs::metadata(&wt).and_then(|m| m.modified()).ok(),
            }));
        }
    }
}
