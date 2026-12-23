use crate::i18n::Localized;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Projects,
    ToolCaches,
    IdeEditors,
    AiTools,
    DockerVm,
    Mobile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Green,
    Yellow,
    Red,
}

/// Installed if any entry matches; all empty means always installed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Detect {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default)]
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppSpec {
    pub name: String,
    /// Bundle directory name, e.g. `GoLand.app`.
    pub bundle: String,
    pub leftovers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSpec {
    pub dir: String,
    /// File-name globs checked in the artifact's parent dir.
    pub markers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Keep {
    CurrentSymlink,
    Newest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", from = "KindRepr")]
pub enum Kind {
    Paths {
        paths: Vec<String>,
    },
    ProjectArtifacts {
        artifacts: Vec<ArtifactSpec>,
    },
    Versioned {
        parents: Vec<String>,
        keep: Keep,
        #[serde(default)]
        group_by: Option<String>,
    },
    GitWorktrees,
    Docker,
    Brew,
    Ollama,
    VscodeObsolete {
        extensions_dir: String,
    },
    UnusedApps {
        apps: Vec<AppSpec>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum KindRepr {
    Paths {
        paths: Vec<String>,
    },
    ProjectArtifacts {
        artifacts: Vec<ArtifactSpec>,
    },
    Versioned {
        parents: Vec<String>,
        keep: Keep,
        #[serde(default)]
        group_by: Option<String>,
    },
    GitWorktrees {},
    Docker {},
    Brew {},
    Ollama {},
    VscodeObsolete {
        extensions_dir: String,
    },
    UnusedApps {
        apps: Vec<AppSpec>,
    },
}

// Unit variants are mirrored as empty struct variants so `deny_unknown_fields` applies to them.
impl From<KindRepr> for Kind {
    fn from(r: KindRepr) -> Kind {
        match r {
            KindRepr::Paths { paths } => Kind::Paths { paths },
            KindRepr::ProjectArtifacts { artifacts } => Kind::ProjectArtifacts { artifacts },
            KindRepr::Versioned {
                parents,
                keep,
                group_by,
            } => Kind::Versioned {
                parents,
                keep,
                group_by,
            },
            KindRepr::GitWorktrees {} => Kind::GitWorktrees,
            KindRepr::Docker {} => Kind::Docker,
            KindRepr::Brew {} => Kind::Brew,
            KindRepr::Ollama {} => Kind::Ollama,
            KindRepr::VscodeObsolete { extensions_dir } => Kind::VscodeObsolete { extensions_dir },
            KindRepr::UnusedApps { apps } => Kind::UnusedApps { apps },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub category: Category,
    pub risk: Risk,
    pub title: Localized,
    pub description: Localized,
    pub after_delete: Localized,
    #[serde(default)]
    pub detect: Detect,
    #[serde(default)]
    pub running_apps: Vec<String>,
    /// Findings are blocked while any process `exe` lies under one of these paths.
    #[serde(default)]
    pub running_paths: Vec<String>,
    pub kind: Kind,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<Rule>,
}

pub fn parse_rules(src: &str) -> Result<Vec<Rule>, toml::de::Error> {
    Ok(toml::from_str::<RuleFile>(src)?.rule)
}
