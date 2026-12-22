//! Applications not opened for a long time, plus their leftovers.

use crate::env::{Env, LastUsed, Spotlight};
use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent};
use crate::i18n::{Localized, never};
use crate::paths::{expand, inside_without_symlinks};
use crate::protected::{is_deletable_app_bundle, is_protected};
use crate::rules::{AppSpec, Kind, Risk, Rule};
use crate::size::allocated_size;
use crate::strategies::worktrees::format_date;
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

/// Every copy of every rule app, symlinked or not, in rule and dir order.
fn find_copies<'a>(
    apps: &'a [AppSpec],
    env: &dyn Env,
    dirs: &[PathBuf],
    spotlight: &mut Spotlight,
) -> Vec<AppCopy<'a>> {
    let mut copies = Vec::new();
    for app in apps {
        let mut first_of_name = true;
        for dir in dirs {
            let bundle = dir.join(&app.bundle);
            if std::fs::symlink_metadata(&bundle).is_err() {
                continue;
            }
            copies.push(AppCopy {
                app,
                last_used: spotlight.last_used(&bundle),
                id: bundle_id(env, &bundle),
                bundle,
                first_of_name,
            });
            first_of_name = false;
        }
    }
    copies
}

/// The offer for each copy (`None`: not offered). Copies sharing a bundle id
/// are one group; a copy whose id cannot be read is its own group, and keeps
/// the shared data only if no other copy has the same bundle name.
fn offers(
    copies: &[AppCopy],
    home: &Path,
    dirs: &[PathBuf],
    is_unused: impl Fn(LastUsed) -> bool,
) -> Vec<Option<Offer>> {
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
            let mut others = copies.iter().enumerate().filter(|(j, _)| *j != i);
            let same_name = |o: &AppCopy| o.app.bundle == c.app.bundle;
            let same_group = |o: &AppCopy| c.id.is_some() && o.id == c.id;
            match c.id {
                Some(_) => others.all(|(_, o)| {
                    (!same_group(o) || is_unused(o.last_used)) && !(same_name(o) && o.id.is_none())
                }),
                None => others.all(|(_, o)| !same_name(o)),
            }
        })
        .collect();
    copies
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if !offered[i] {
                return None;
            }
            // Offered copies of the same app in the same group. The first unblocked
            // one holds the shared data (the first one, if all are blocked), so the
            // data never rides on a blocked finding while an unblocked one exists.
            let peers: Vec<usize> = (0..copies.len())
                .filter(|&j| {
                    j == i
                        || (offered[j]
                            && c.id.is_some()
                            && copies[j].id == c.id
                            && copies[j].app.bundle == c.app.bundle)
                })
                .collect();
            let holder = peers
                .iter()
                .copied()
                .find(|&j| blocked[j].is_none())
                .unwrap_or(peers[0]);
            let shared = if !safe[i] {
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
    let dirs = ctx.env.applications_dirs();
    let mut spotlight = Spotlight::new(ctx.env);
    let copies = find_copies(apps, ctx.env, &dirs, &mut spotlight);
    let offers = offers(
        &copies,
        home,
        &dirs,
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
    let mut spotlight = Spotlight::new(ctx.env);
    let copies = find_copies(apps, ctx.env, &dirs, &mut spotlight);
    let offers = offers(
        &copies,
        ctx.env.home(),
        &dirs,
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
