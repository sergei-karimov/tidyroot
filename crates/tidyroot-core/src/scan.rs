//! Scan orchestration and selection helpers.

use crate::catalog::Catalog;
use crate::env::ProcessInfo;
use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent, rule_detected};
use crate::i18n::Localized;
use crate::rules::Rule;
use crate::safety::{in_use_block, running_app_block};
use crate::strategies;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Runs every detected rule (one thread per rule) and forwards events to `out`.
/// Fails closed: if the process list is unreadable, every finding is blocked.
pub fn scan(catalog: &Catalog, ctx: &ScanCtx, out: impl FnMut(ScanEvent) + Send) {
    let out = Mutex::new(out);
    let emit = |e: ScanEvent| (out.lock().unwrap_or_else(|p| p.into_inner()))(e);
    let procs = ctx.env.processes();
    let rules: Vec<&Rule> = catalog
        .rules
        .iter()
        .filter(|r| rule_detected(r, ctx))
        .collect();
    if procs.is_err() && !rules.is_empty() {
        emit(ScanEvent::Notice {
            rule_id: "processes".into(),
            category: rules[0].category,
            message: Localized {
                en: "Could not read the list of running processes — nothing can be cleaned until this works".into(),
                ru: Some("Не удалось прочитать список запущенных процессов — очистка невозможна, пока это не заработает".into()),
                et: Some("Käimasolevate protsesside loendit ei õnnestunud lugeda — puhastada ei saa enne, kui see töötab".into()),
            },
        });
    }
    let procs = procs.ok();
    std::thread::scope(|s| {
        for rule in rules {
            let (emit, procs) = (&emit, procs.as_deref());
            s.spawn(move || {
                strategies::run(rule, ctx, &mut |e| {
                    emit(match e {
                        ScanEvent::Finding(f) => {
                            ScanEvent::Finding(apply_blocks(f, rule, procs, ctx.env.home()))
                        }
                        n => n,
                    })
                });
            });
        }
    });
}

fn apply_blocks(
    mut f: Finding,
    rule: &Rule,
    procs: Option<&[ProcessInfo]>,
    home: &Path,
) -> Finding {
    if f.blocked.is_some() {
        return f;
    }
    f.blocked = match procs {
        None => Some(BlockReason::ProcessCheckUnavailable),
        Some(procs) => running_app_block(rule, procs, home).or_else(|| match &f.action {
            Action::Trash { paths } => in_use_block(paths, procs),
            Action::Worktree { path, .. } => in_use_block(std::slice::from_ref(path), procs),
            Action::Command { .. } => None,
        }),
    };
    f
}

/// Findings sorted by category, then size descending, then id; notices separately.
pub fn scan_collect(catalog: &Catalog, ctx: &ScanCtx) -> (Vec<Finding>, Vec<ScanEvent>) {
    let (mut findings, mut notices) = (Vec::new(), Vec::new());
    scan(catalog, ctx, |e| match e {
        ScanEvent::Finding(f) => findings.push(f),
        n => notices.push(n),
    });
    findings.sort_by(|a, b| {
        (a.category, std::cmp::Reverse(a.bytes), &a.id).cmp(&(
            b.category,
            std::cmp::Reverse(b.bytes),
            &b.id,
        ))
    });
    (findings, notices)
}

/// Total bytes of the selected findings, skipping those fully covered by another
/// selected finding (nested Trash paths, or inside a selected worktree).
pub fn selected_total(findings: &[Finding], selected: &HashSet<String>) -> u64 {
    let chosen: Vec<&Finding> = findings
        .iter()
        .filter(|f| selected.contains(&f.id))
        .collect();
    chosen
        .iter()
        .filter(|f| !is_covered(f, &chosen))
        .map(|f| f.bytes)
        .sum()
}

fn is_covered(f: &Finding, chosen: &[&Finding]) -> bool {
    let Action::Trash { paths } = &f.action else {
        return false;
    };
    !paths.is_empty()
        && paths.iter().all(|p| {
            chosen
                .iter()
                .filter(|g| g.id != f.id)
                .any(|g| covers(g, p, &f.id))
        })
}

/// True if `g` owns a path that contains `p`; an equal path counts only when
/// `g` has the smaller id, so exactly one of two duplicates is kept.
fn covers(g: &Finding, p: &PathBuf, f_id: &str) -> bool {
    let roots: &[PathBuf] = match &g.action {
        Action::Trash { paths } => paths,
        Action::Worktree { path, .. } => std::slice::from_ref(path),
        Action::Command { .. } => &[],
    };
    roots
        .iter()
        .any(|q| p.starts_with(q) && (p != q || g.id.as_str() < f_id))
}
