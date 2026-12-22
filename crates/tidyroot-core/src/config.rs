//! User configuration (`config.toml`).

use crate::i18n::Lang;
use serde::{Deserialize, Serialize};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const DEFAULT_ROOTS: [&str; 8] = [
    "source",
    "src",
    "Projects",
    "projects",
    "dev",
    "code",
    "Developer",
    "repos",
];

const DEFAULT_DAYS: u32 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub project_roots: Vec<PathBuf>,
    pub unused_app_days: u32,
    pub permanent_delete: bool,
    pub language: Option<Lang>,
}

/// On-disk shape: every key optional; missing keys fall back to the defaults.
#[derive(Deserialize)]
struct ConfigFile {
    project_roots: Option<Vec<PathBuf>>,
    unused_app_days: Option<u32>,
    permanent_delete: Option<bool>,
    language: Option<Lang>,
}

impl Config {
    /// Default project roots are the conventional directories that exist under `home`.
    pub fn default_for(home: &Path) -> Config {
        Config {
            project_roots: normalize_roots(
                &DEFAULT_ROOTS
                    .iter()
                    .map(|r| home.join(r))
                    .filter(|p| p.is_dir())
                    .collect::<Vec<_>>(),
                home,
            ),
            unused_app_days: DEFAULT_DAYS,
            permanent_delete: false,
            language: None,
        }
    }

    /// Missing or invalid files give the defaults; missing keys are filled from them.
    pub fn load(path: &Path, home: &Path) -> Config {
        let default = Config::default_for(home);
        let Some(f) = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| toml::from_str::<ConfigFile>(&s).ok())
        else {
            return default;
        };
        Config {
            project_roots: f
                .project_roots
                .map_or(default.project_roots, |r| normalize_roots(&r, home)),
            unused_app_days: f.unused_app_days.unwrap_or(default.unused_app_days),
            permanent_delete: f.permanent_delete.unwrap_or(default.permanent_delete),
            language: f.language.or(default.language),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let s = toml::to_string_pretty(self).map_err(io::Error::other)?;
        std::fs::write(path, s)
    }
}

/// The roots to walk: `~` expanded, one entry per folder (same `(dev, ino)`, or
/// for roots that do not exist the same text ignoring case), the first
/// spelling kept; then any root lying inside another is dropped.
pub fn normalize_roots(roots: &[PathBuf], home: &Path) -> Vec<PathBuf> {
    let expanded: Vec<PathBuf> = roots
        .iter()
        .map(|r| match r.strip_prefix("~") {
            Ok(rest) => home.join(rest),
            Err(_) => r.clone(),
        })
        .collect();
    let mut seen_ids = std::collections::HashSet::new();
    let mut seen_names = std::collections::HashSet::new();
    let mut unique: Vec<PathBuf> = Vec::new();
    for r in expanded {
        let name = r.to_string_lossy().to_lowercase();
        let fresh = match std::fs::metadata(&r) {
            Ok(m) => seen_ids.insert((m.dev(), m.ino())),
            // A root that does not exist is compared as written.
            Err(_) => !seen_names.contains(&name),
        };
        seen_names.insert(name);
        if fresh {
            unique.push(r);
        }
    }
    // Nesting is judged on the resolved, lowercased path, so spellings that
    // differ only in case (case-insensitive volumes) still nest.
    let key = |r: &Path| {
        let p = std::fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf());
        PathBuf::from(p.to_string_lossy().to_lowercase())
    };
    let keys: Vec<PathBuf> = unique.iter().map(|r| key(r)).collect();
    unique
        .iter()
        .zip(&keys)
        .filter(|(_, k)| !keys.iter().any(|o| o != *k && k.starts_with(o)))
        .map(|(r, _)| r.clone())
        .collect()
}
