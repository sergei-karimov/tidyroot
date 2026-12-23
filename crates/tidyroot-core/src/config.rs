//! User configuration (`config.toml`).

use crate::i18n::Lang;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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
            project_roots: DEFAULT_ROOTS
                .iter()
                .map(|r| home.join(r))
                .filter(|p| p.is_dir())
                .collect(),
            unused_app_days: DEFAULT_DAYS,
            permanent_delete: false,
            language: None,
        }
    }

    /// Missing or invalid files give the defaults; missing keys are filled from them.
    /// `project_roots` is kept as written, so a later `save` writes it back unchanged.
    pub fn load(path: &Path, home: &Path) -> Config {
        let default = Config::default_for(home);
        let Some(f) = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| toml::from_str::<ConfigFile>(&s).ok())
        else {
            return default;
        };
        Config {
            project_roots: f.project_roots.unwrap_or(default.project_roots),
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

/// The roots to walk: `~` expanded, and a root dropped only when it is the same
/// folder as an earlier one (same `(dev, ino)`), or, if it does not exist, the
/// same text. The first spelling is kept. Nested roots stay, since each walk has
/// its own depth limit; strategies drop findings already seen in the scan.
pub fn normalize_roots(roots: &[PathBuf], home: &Path) -> Vec<PathBuf> {
    let mut seen_ids = HashSet::new();
    let mut seen_missing = HashSet::new();
    let mut out = Vec::new();
    for r in roots {
        let r = match r.strip_prefix("~") {
            Ok(rest) => home.join(rest),
            Err(_) => r.clone(),
        };
        let fresh = match std::fs::metadata(&r) {
            Ok(m) => seen_ids.insert((m.dev(), m.ino())),
            Err(_) => seen_missing.insert(r.clone()),
        };
        if fresh {
            out.push(r);
        }
    }
    out
}
