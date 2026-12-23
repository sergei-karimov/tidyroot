//! Applications not opened for a long time, plus their leftovers.

use crate::env::{Env, LastUsed, Spotlight};
use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent};
use crate::i18n::{Localized, never};
use crate::paths::{expand, inside_without_symlinks};
use crate::protected::{is_deletable_app_bundle, is_protected};
use crate::rules::{AppSpec, Kind, Risk, Rule};
use crate::size::allocated_size;
use crate::strategies::worktrees::format_date;
use std::collections::HashMap;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

fn writable(dir: &Path) -> bool {
    CString::new(dir.as_os_str().as_bytes())
        // SAFETY: `c` is a valid NUL-terminated string for the duration of the call.
        .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0)
}

/// True iff `path` is the deletable bundle of one of the rule's apps, or one of
/// its expanded leftovers (or inside one).
pub fn owns_path(rule: &Rule, path: &Path, home: &Path, app_dirs: &[PathBuf]) -> bool {
    let Kind::UnusedApps { apps } = &rule.kind else {
        return false;
    };
    if path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    apps.iter().any(|app| {
        let bundle = app_dirs.iter().any(|d| d.join(&app.bundle) == path)
            && is_deletable_app_bundle(path, app_dirs);
        // A leftover itself (as expanded, possibly a symlink), or a real
        // (non-symlink) entry inside one reached without following symlinks.
        let inside = || {
            std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink())
                && app.leftovers.iter().any(|pat| {
                    expand(pat, home)
                        .iter()
                        .any(|q| inside_without_symlinks(path, q))
                })
        };
        let leftover = || {
            app.leftovers
                .iter()
                .any(|pat| expand(pat, home).iter().any(|q| q == path))
        };
        bundle || leftover() || inside()
    })
}

/// Absolute, so a PATH without `/usr/bin` (GUI launches) cannot hide it.
const PLUTIL: &str = "/usr/bin/plutil";

/// `CFBundleIdentifier` from the bundle's `Contents/Info.plist`; `None` if it cannot be read.
fn bundle_id(env: &dyn Env, bundle: &Path) -> Option<String> {
    let plist = bundle.join("Contents/Info.plist");
    let args = [
        "-extract",
        "CFBundleIdentifier",
        "raw",
        "-o",
        "-",
        plist.to_str()?,
    ];
    let out = env.run(PLUTIL, &args, None).ok()?;
    let id = out.stdout.trim();
    (out.success && !id.is_empty() && !id.contains('\n')).then(|| id.to_string())
}

/// One copy of a rule app found in an applications dir.
struct AppCopy<'a> {
    app: &'a AppSpec,
    bundle: PathBuf,
    last_used: LastUsed,
    id: Option<String>,
    /// First copy of this bundle name in the applications-dir order.
    first_of_name: bool,
}

/// Where the app's shared support, cache and preference paths go.
#[derive(Clone, Copy, PartialEq)]
enum Shared {
    /// With this copy's finding.
    Own,
    /// Nowhere: another copy is used recently, has an unknown last use, or
    /// cannot be told apart from this one.
    LeftOut,
    /// With the finding of an earlier unused copy of the same app.
    WithOther,
}

/// What the rule offers for one copy.
struct Offer {
    paths: Vec<PathBuf>,
    shared: Shared,
    blocked: Option<BlockReason>,
}

/// System state read for one scan (or one revalidation): bundle ids, last
/// uses, installed bundles and running apps, each read at most once.
struct Survey<'a> {
    env: &'a dyn Env,
    dirs: Vec<PathBuf>,
    spotlight: Spotlight<'a>,
    ids: HashMap<PathBuf, Option<String>>,
    /// Installed bundles; `Err` if they cannot all be listed.
    installed: Option<Result<Vec<PathBuf>, ()>>,
    /// Bundles that running processes execute from; `Err` if processes cannot be listed.
    running: Option<Result<Vec<PathBuf>, ()>>,
}

impl<'a> Survey<'a> {
    /// `limit`: an app added this recently counts as recently used.
    fn new(env: &'a dyn Env, limit: Duration) -> Self {
        Survey {
            env,
            dirs: env.applications_dirs(),
            spotlight: Spotlight::new(env, limit),
            ids: HashMap::new(),
            installed: None,
            running: None,
        }
    }

    fn bundle_id(&mut self, bundle: &Path) -> Option<String> {
        let env = self.env;
        self.ids
            .entry(bundle.to_path_buf())
            .or_insert_with(|| bundle_id(env, bundle))
            .clone()
    }

    /// Every installed `.app` that may be a copy of a rule app
    /// ([`inventory`]); `Err` if the inventory cannot be completed.
    fn installed(&mut self) -> Result<Vec<PathBuf>, ()> {
        let (env, dirs) = (self.env, &self.dirs);
        self.installed
            .get_or_insert_with(|| inventory(env, dirs))
            .clone()
    }

    fn running(&mut self) -> Result<Vec<PathBuf>, ()> {
        let env = self.env;
        self.running
            .get_or_insert_with(|| {
                let procs = env.processes().map_err(|_| ())?;
                let mut apps: Vec<PathBuf> = procs.iter().filter_map(|p| app_of(&p.exe)).collect();
                apps.sort();
                apps.dedup();
                Ok(apps)
            })
            .clone()
    }

    /// True if a bundle other than the rule's copies may be the same app as `c`
    /// and may be live. Such a bundle may be using the shared data, so `c` must
    /// not take it. A bundle counts as the same app if its id equals `c`'s or
    /// its file name starts with the rule bundle's stem (case-insensitive),
    /// even under another id: JetBrains EAP builds have their own id but share
    /// the versioned support folders. A same-id bundle is judged by its last
    /// use; a name-only match, or a running one, always counts as live.
    fn other_bundle_is_live(
        &mut self,
        c: &AppCopy,
        copies: &[AppCopy],
        is_unused: &impl Fn(LastUsed) -> bool,
    ) -> bool {
        let stem = c.app.bundle.trim_end_matches(".app").to_lowercase();
        let name_matches = |p: &Path| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.to_lowercase().starts_with(&stem))
        };
        let same_id = |survey: &mut Self, p: &Path| c.id.is_some() && survey.bundle_id(p) == c.id;
        let same_app = |survey: &mut Self, p: &Path| name_matches(p) || same_id(survey, p);
        let Ok(running) = self.running() else {
            return true;
        };
        if running.iter().any(|p| *p == c.bundle || same_app(self, p)) {
            return true;
        }
        // An inventory that cannot be completed may hide a live copy.
        let Ok(installed) = self.installed() else {
            return true;
        };
        for p in installed {
            if copies.iter().any(|o| o.bundle == p) || !same_app(self, &p) {
                continue;
            }
            // Only a readable id equal to ours is decided by its last use.
            if !same_id(self, &p) || !is_unused(self.spotlight.last_used(&p)) {
                return true;
            }
        }
        false
    }
}

/// Folder levels entered below a Toolbox apps root: Toolbox 1.x keeps
/// `apps/<Product>/ch-0/<build>/<Name>.app`.
const TOOLBOX_LEVELS: usize = 6;

/// Every `.app` directly in an applications dir or in one of its subfolders,
/// plus every `.app` up to [`TOOLBOX_LEVELS`] folders below the JetBrains
/// Toolbox apps root and below the Toolbox custom install location. Symlinks
/// are not followed and bundles are not entered. A missing root is fine; any
/// other error reading a folder that has to be entered, or a Toolbox
/// `.settings.json` that cannot be read or understood, is `Err`.
fn inventory(env: &dyn Env, dirs: &[PathBuf]) -> Result<Vec<PathBuf>, ()> {
    let mut found = Vec::new();
    for dir in dirs {
        collect_root(dir, 1, &mut found)?;
    }
    let toolbox = env
        .home()
        .join("Library/Application Support/JetBrains/Toolbox");
    collect_root(&toolbox.join("apps"), TOOLBOX_LEVELS, &mut found)?;
    if let Some(location) = toolbox_install_location(&toolbox.join(".settings.json"))? {
        collect_root(&location, TOOLBOX_LEVELS, &mut found)?;
    }
    Ok(found)
}

/// [`collect_bundles`] for a root folder that may not exist.
fn collect_root(root: &Path, levels: usize, found: &mut Vec<PathBuf>) -> Result<(), ()> {
    match read_dir_sorted(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        entries => collect_bundles(entries.map_err(|_| ())?, levels, found),
    }
}

/// Adds the bundles among `entries` to `found`, entering real (non-symlink)
/// folders that are not bundles down to `levels` more levels.
fn collect_bundles(
    entries: Vec<PathBuf>,
    levels: usize,
    found: &mut Vec<PathBuf>,
) -> Result<(), ()> {
    for entry in entries {
        if is_bundle_name(&entry) {
            found.push(entry);
        } else if levels > 0 && std::fs::symlink_metadata(&entry).map_err(|_| ())?.is_dir() {
            collect_bundles(read_dir_sorted(&entry).map_err(|_| ())?, levels - 1, found)?;
        }
    }
    Ok(())
}

/// The `install_location` of Toolbox's `.settings.json`; `None` if the file
/// does not exist or names none. `Err` if it cannot be read or parsed, is not
/// an object, or its `install_location` is not an absolute path string.
fn toolbox_install_location(settings: &Path) -> Result<Option<PathBuf>, ()> {
    let text = match std::fs::read_to_string(settings) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|_| ())?;
    let object = value.as_object().ok_or(())?;
    match object.get("install_location") {
        None => Ok(None),
        Some(serde_json::Value::String(s)) if Path::new(s).is_absolute() => {
            Ok(Some(PathBuf::from(s)))
        }
        Some(_) => Err(()),
    }
}

/// Entries of `dir`, sorted.
fn read_dir_sorted(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut v = std::fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<Vec<PathBuf>>>()?;
    v.sort();
    Ok(v)
}

fn is_bundle_name(p: &Path) -> bool {
    p.extension().is_some_and(|e| e == "app")
}

/// The outermost `.app` bundle an executable lies in.
fn app_of(exe: &Path) -> Option<PathBuf> {
    exe.ancestors()
        .filter(|a| is_bundle_name(a))
        .last()
        .map(Path::to_path_buf)
}

/// Every copy of every rule app, symlinked or not, in rule and dir order.
fn find_copies<'a>(apps: &'a [AppSpec], survey: &mut Survey) -> Vec<AppCopy<'a>> {
    let mut copies = Vec::new();
    for app in apps {
        let mut first_of_name = true;
        for dir in survey.dirs.clone() {
            let bundle = dir.join(&app.bundle);
            if std::fs::symlink_metadata(&bundle).is_err() {
                continue;
            }
            copies.push(AppCopy {
                app,
                last_used: survey.spotlight.last_used(&bundle),
                id: survey.bundle_id(&bundle),
                bundle,
                first_of_name,
            });
            first_of_name = false;
        }
    }
    copies
}

/// The offer for each copy (`None`: not offered). Copies of the same bundle
/// name are one group whatever their ids, and so are copies sharing a readable
/// bundle id: a copy may hold the shared data only if every other copy in its
/// groups is unused (known and past the threshold). Within a name group the
/// first unblocked offered copy holds it. A copy also leaves the shared data
/// out if a bundle outside the rule's copies may be the same app and is live
/// ([`Survey::other_bundle_is_live`]). A symlinked copy is never offered, but
/// its last use (that of its target) counts like any other copy's.
fn offers(
    copies: &[AppCopy],
    home: &Path,
    survey: &mut Survey,
    is_unused: impl Fn(LastUsed) -> bool,
) -> Vec<Option<Offer>> {
    let dirs = survey.dirs.clone();
    let dirs = &dirs;
    let offered: Vec<bool> = copies
        .iter()
        .map(|c| offerable(c, &is_unused, dirs))
        .collect();
    let blocked: Vec<Option<BlockReason>> =
        copies.iter().map(|c| not_writable(&c.bundle)).collect();
    // Whether copy `i` may hold the shared data at all.
    let safe: Vec<bool> = copies
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let same_name = |o: &AppCopy| o.app.bundle == c.app.bundle;
            let same_id = |o: &AppCopy| c.id.is_some() && o.id == c.id;
            copies
                .iter()
                .enumerate()
                .filter(|(j, o)| *j != i && (same_name(o) || same_id(o)))
                .all(|(_, o)| is_unused(o.last_used))
        })
        .collect();
    // Only copies that could hold the shared data look further: it costs reads.
    let safe: Vec<bool> = copies
        .iter()
        .enumerate()
        .map(|(i, c)| {
            safe[i] && !(offered[i] && survey.other_bundle_is_live(c, copies, &is_unused))
        })
        .collect();
    copies
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if !offered[i] {
                return None;
            }
            // Offered copies of the same bundle name. The first unblocked one holds
            // the shared data (the first one, if all are blocked), so the data never
            // rides on a blocked finding while an unblocked one exists.
            let peers: Vec<usize> = (0..copies.len())
                .filter(|&j| j == i || (offered[j] && copies[j].app.bundle == c.app.bundle))
                .collect();
            let holder = peers
                .iter()
                .copied()
                .find(|&j| blocked[j].is_none())
                .unwrap_or(peers[0]);
            // A holder that may not take the data leaves it out for the whole group.
            let shared = if !safe[i] || !safe[holder] {
                Shared::LeftOut
            } else if holder != i {
                Shared::WithOther
            } else {
                Shared::Own
            };
            let mut paths = vec![c.bundle.clone()];
            if shared == Shared::Own {
                for pattern in &c.app.leftovers {
                    for p in expand(pattern, home) {
                        if !paths.contains(&p) && !is_protected(&p, home) {
                            paths.push(p);
                        }
                    }
                }
            }
            // Drop paths lying inside another selected path: sized and trashed once.
            let all = paths.clone();
            paths.retain(|p| !all.iter().any(|q| q != p && p.starts_with(q)));
            Some(Offer {
                paths,
                shared,
                blocked: blocked[i].clone(),
            })
        })
        .collect()
}

/// Offered when unused and deletable, before the shared-data split.
fn offerable(c: &AppCopy, is_unused: impl Fn(LastUsed) -> bool, dirs: &[PathBuf]) -> bool {
    is_unused(c.last_used) && is_deletable_app_bundle(&c.bundle, dirs)
}

/// `NotWritable` if the bundle or its parent dir cannot be written.
fn not_writable(bundle: &Path) -> Option<BlockReason> {
    bundle
        .parent()
        .is_some_and(|d| !writable(d) || !writable(bundle))
        .then_some(BlockReason::NotWritable)
}

/// Unused: last used longer than `limit` before `now`, or never. Unknown is not unused.
fn unused_since(now: SystemTime, limit: Duration) -> impl Fn(LastUsed) -> bool {
    move |last| match last {
        LastUsed::At(t) => now.duration_since(t).is_ok_and(|age| age > limit),
        LastUsed::Never => true,
        LastUsed::Unknown => false,
    }
}

fn limit(ctx: &ScanCtx) -> Duration {
    Duration::from_secs(u64::from(ctx.config.unused_app_days) * 86400)
}

fn shared_note(shared: Shared) -> Option<Localized> {
    match shared {
        Shared::Own => None,
        Shared::LeftOut => Some(Localized::new(
            "Shared settings and caches are left out: another copy of this app is in use, \
             or Spotlight cannot say when it was last used",
            "Общие настройки и кэши не включены: другая копия этого приложения используется \
             или Spotlight не знает, когда её запускали",
            "Jagatud seaded ja vahemälud on välja jäetud: rakenduse teine koopia on kasutusel \
             või Spotlight ei tea, millal seda viimati kasutati",
        )),
        Shared::WithOther => Some(Localized::new(
            "Shared settings and caches are offered with another copy of this app",
            "Общие настройки и кэши предложены вместе с другой копией этого приложения",
            "Jagatud seaded ja vahemälud on pakutud koos rakenduse teise koopiaga",
        )),
    }
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let Kind::UnusedApps { apps } = &rule.kind else {
        return;
    };
    let home = ctx.env.home();
    let mut survey = Survey::new(ctx.env, limit(ctx));
    let dirs = survey.dirs.clone();
    let copies = find_copies(apps, &mut survey);
    let offers = offers(
        &copies,
        home,
        &mut survey,
        unused_since(ctx.env.now(), limit(ctx)),
    );
    for (c, offer) in copies.iter().zip(offers) {
        let Some(Offer {
            paths,
            shared,
            blocked,
        }) = offer
        else {
            continue;
        };
        let (mut bytes, mut partial) = (0, false);
        for p in &paths {
            let s = allocated_size(p);
            bytes += s.bytes;
            partial |= s.partial;
        }
        let last_used = match c.last_used {
            LastUsed::At(t) => Some(t),
            LastUsed::Never | LastUsed::Unknown => None,
        };
        let mut detail = vec![Localized::labeled(
            &Localized::new("Last used", "Последний запуск", "Viimati kasutatud"),
            &last_used.map_or_else(never, |t| Localized::plain(format_date(t))),
        )];
        detail.extend(shared_note(shared));
        let id = if c.first_of_name {
            format!("{}:{}", rule.id, c.app.bundle)
        } else {
            format!("{}:{}", rule.id, c.bundle.display())
        };
        out(ScanEvent::Finding(Finding {
            id,
            rule_id: rule.id.clone(),
            category: rule.category,
            risk: Risk::Yellow,
            title: rule.title.clone(),
            description: rule.description.clone(),
            after_delete: rule.after_delete.clone(),
            detail,
            bytes,
            size_partial: partial,
            blocked,
            action: Action::Trash { paths },
            last_modified: last_used,
        }));
    }
    // Only copies that would have been offered had their last use been known.
    if copies
        .iter()
        .any(|c| c.last_used == LastUsed::Unknown && is_deletable_app_bundle(&c.bundle, &dirs))
    {
        out(ScanEvent::Notice {
            rule_id: rule.id.clone(),
            category: rule.category,
            message: Localized::new(
                "Spotlight could not say when apps were last used, so those apps are not offered",
                "Spotlight не смог сказать, когда приложения запускались в последний раз, \
                 поэтому эти приложения не предложены",
                "Spotlight ei osanud öelda, millal rakendusi viimati kasutati, \
                 seega neid rakendusi ei pakuta",
            ),
        });
    }
}

/// Re-checks a Trash finding of this rule: its `.app` (exactly one among
/// `paths`) must still be unused, and every `existing` path must still be part
/// of what the scan would offer for it now. `NoAccess` if the app's last use is
/// now unknown; `ChangedSinceScan` otherwise.
pub fn revalidate(
    rule: &Rule,
    ctx: &ScanCtx,
    paths: &[PathBuf],
    existing: &[PathBuf],
) -> Option<BlockReason> {
    let Kind::UnusedApps { apps } = &rule.kind else {
        return None;
    };
    let dirs = ctx.env.applications_dirs();
    let bundles: Vec<&PathBuf> = paths
        .iter()
        .filter(|p| {
            apps.iter()
                .any(|a| dirs.iter().any(|d| d.join(&a.bundle) == **p))
        })
        .collect();
    let [bundle] = bundles[..] else {
        return Some(BlockReason::ChangedSinceScan);
    };
    let mut survey = Survey::new(ctx.env, limit(ctx));
    let copies = find_copies(apps, &mut survey);
    let offers = offers(
        &copies,
        ctx.env.home(),
        &mut survey,
        unused_since(ctx.env.now(), limit(ctx)),
    );
    let Some(i) = copies.iter().position(|c| &c.bundle == bundle) else {
        return Some(BlockReason::ChangedSinceScan);
    };
    match (&offers[i], copies[i].last_used) {
        (_, LastUsed::Unknown) => Some(BlockReason::NoAccess),
        (None, _) => Some(BlockReason::ChangedSinceScan),
        (Some(offer), _) => (!existing
            .iter()
            .all(|p| offer.paths.iter().any(|q| p.starts_with(q))))
        .then_some(BlockReason::ChangedSinceScan),
    }
}
