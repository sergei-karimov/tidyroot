//! Project artifacts strategy: build output dirs (`target`, `node_modules`, ...) next to project markers.

use crate::config::normalize_roots;
use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent};
use crate::i18n::Localized;
use crate::paths::inside_without_symlinks;
use crate::protected::is_protected;
use crate::rules::{ArtifactSpec, Kind, Rule};
use crate::size::allocated_size;
use glob::Pattern;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

const MAX_DEPTH: usize = 8;

struct Walk<'a> {
    rule: &'a Rule,
    home: &'a Path,
    specs: Vec<(&'a ArtifactSpec, Vec<Pattern>)>,
    /// Canonical paths of the artifact dirs already reported in this scan.
    seen: HashSet<PathBuf>,
    out: &'a mut dyn FnMut(ScanEvent),
}

/// True iff `path` is a real directory named like one of the rule's artifacts,
/// inside a project root, next to one of that artifact's markers.
pub fn owns_path(rule: &Rule, path: &Path, project_roots: &[PathBuf]) -> bool {
    let Kind::ProjectArtifacts { artifacts } = &rule.kind else {
        return false;
    };
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return false;
    };
    // As the walk: reached from a root without following symlinks, never
    // through `node_modules` or `.git`, parent at most MAX_DEPTH levels deep.
    let walked = |root: &PathBuf| {
        let Ok(rel) = parent.strip_prefix(root) else {
            return false;
        };
        rel.components().count() <= MAX_DEPTH
            && !rel
                .iter()
                .any(|c| c == OsStr::new("node_modules") || c == OsStr::new(".git"))
            && inside_without_symlinks(path, root)
    };
    if path.components().any(|c| c == Component::ParentDir)
        || !project_roots.iter().any(walked)
        || !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
    {
        return false;
    }
    let Ok(rd) = std::fs::read_dir(parent) else {
        return false;
    };
    let siblings: Vec<String> = rd
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .collect();
    artifacts.iter().any(|s| {
        s.dir == name
            && s.markers
                .iter()
                .filter_map(|m| Pattern::new(m).ok())
                .any(|p| siblings.iter().any(|n| p.matches(n)))
    })
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let Kind::ProjectArtifacts { artifacts } = &rule.kind else {
        return;
    };
    let specs = artifacts
        .iter()
        .map(|s| {
            let pats = s
                .markers
                .iter()
                .filter_map(|m| Pattern::new(m).ok())
                .collect();
            (s, pats)
        })
        .collect();
    let mut walk = Walk {
        rule,
        home: ctx.env.home(),
        specs,
        seen: HashSet::new(),
        out,
    };
    for root in normalize_roots(&ctx.config.project_roots, ctx.env.home()) {
        walk.dir(&root, 0);
    }
}

impl Walk<'_> {
    fn dir(&mut self, dir: &Path, depth: usize) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        // (name, is real directory) of the direct entries; symlinks are never directories here.
        let entries: Vec<(OsString, bool)> = rd
            .filter_map(Result::ok)
            .map(|e| {
                let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
                (e.file_name(), is_dir)
            })
            .collect();

        let mut matched: HashSet<&OsString> = HashSet::new();
        for (spec, pats) in &self.specs {
            let is_artifact_dir = entries
                .iter()
                .find(|(n, is_dir)| *is_dir && n.to_str() == Some(spec.dir.as_str()));
            let Some((name, _)) = is_artifact_dir else {
                continue;
            };
            let has_marker = entries.iter().any(|(n, _)| {
                n.to_str()
                    .is_some_and(|n| pats.iter().any(|p| p.matches(n)))
            });
            if has_marker {
                matched.insert(name);
            }
        }
        let artifact_names: Vec<OsString> = matched.into_iter().cloned().collect();
        for name in &artifact_names {
            self.report(dir, name, &entries);
        }

        if depth >= MAX_DEPTH {
            return;
        }
        for (name, is_dir) in &entries {
            if !is_dir || name == ".git" || name == "node_modules" || artifact_names.contains(name)
            {
                continue;
            }
            self.dir(&dir.join(name), depth + 1);
        }
    }

    fn report(&mut self, parent: &Path, name: &OsString, entries: &[(OsString, bool)]) {
        let path = parent.join(name);
        // Nested roots and other spellings of a root reach the same folder again.
        let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
        if !self.seen.insert(canonical) || is_protected(&path, self.home) {
            return;
        }
        let denied = std::fs::read_dir(&path)
            .err()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);
        let (bytes, size_partial, blocked) = if denied {
            (0, false, Some(BlockReason::NoAccess))
        } else {
            let s = allocated_size(&path);
            if s.bytes == 0 {
                return;
            }
            (s.bytes, s.partial, None)
        };
        let last_modified = entries
            .iter()
            .filter(|(n, _)| n != name)
            .filter_map(|(n, _)| {
                std::fs::symlink_metadata(parent.join(n))
                    .ok()?
                    .modified()
                    .ok()
            })
            .max();
        let rel = |p: &Path| p.strip_prefix(self.home).unwrap_or(p).to_path_buf();
        let rule = self.rule;
        (self.out)(ScanEvent::Finding(Finding {
            id: format!("{}:{}", rule.id, rel(&path).display()),
            rule_id: rule.id.clone(),
            category: rule.category,
            risk: rule.risk,
            title: rule.title.clone(),
            description: rule.description.clone(),
            after_delete: rule.after_delete.clone(),
            detail: vec![Localized::plain(rel(parent).display().to_string())],
            bytes,
            size_partial,
            blocked,
            action: Action::Trash { paths: vec![path] },
            last_modified,
        }));
    }
}
