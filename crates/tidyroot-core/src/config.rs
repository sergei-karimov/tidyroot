//! User configuration (`config.toml`).

use crate::i18n::Lang;
use serde::{Deserialize, Serialize};
use std::io;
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

fn default_days() -> u32 {
    60
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub project_roots: Vec<PathBuf>,
    #[serde(default = "default_days")]
    pub unused_app_days: u32,
    #[serde(default)]
    pub permanent_delete: bool,
    #[serde(default)]
    pub language: Option<Lang>,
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
            unused_app_days: default_days(),
            permanent_delete: false,
            language: None,
        }
    }

    /// Missing or invalid files give the defaults.
    pub fn load(path: &Path, home: &Path) -> Config {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_else(|| Config::default_for(home))
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let s = toml::to_string_pretty(self).map_err(io::Error::other)?;
        std::fs::write(path, s)
    }
}
