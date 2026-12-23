//! Findings and events emitted by scan strategies.

use crate::Config;
use crate::env::Env;
use crate::i18n::{Lang, Localized};
use crate::paths::expand;
use crate::rules::{Category, Risk, Rule};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::SystemTime;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Action {
    Trash {
        paths: Vec<PathBuf>,
    },
    /// `env`: variables set for this command only (on top of the inherited environment).
    Command {
        program: String,
        args: Vec<String>,
        #[serde(default)]
        env: Vec<(String, String)>,
    },
    Worktree {
        repo: PathBuf,
        path: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BlockReason {
    AppRunning {
        app: String,
    },
    Uncommitted {
        files: usize,
    },
    Unpushed {
        commits: usize,
    },
    InUse {
        pid: u32,
    },
    NoAccess,
    NotWritable,
    Protected,
    /// The process list could not be read, so running-app/in-use safety cannot be verified.
    ProcessCheckUnavailable,
    /// The action is not one its rule's strategy could have produced.
    RuleMismatch,
    /// The live state now holds more than the scan showed, so acting would remove unseen data.
    ChangedSinceScan,
}

impl BlockReason {
    pub fn message(&self, lang: Lang) -> String {
        use BlockReason::*;
        match (self, lang) {
            (AppRunning { app }, Lang::En) => format!("Close {app}"),
            (AppRunning { app }, Lang::Ru) => format!("Закройте {app}"),
            (AppRunning { app }, Lang::Et) => format!("Sulgege {app}"),
            (Uncommitted { files }, Lang::En) => format!("Uncommitted files: {files}"),
            (Uncommitted { files }, Lang::Ru) => format!("Незакоммиченных файлов: {files}"),
            (Uncommitted { files }, Lang::Et) => format!("Sissekandmata faile: {files}"),
            (Unpushed { commits }, Lang::En) => format!("Unpushed commits: {commits}"),
            (Unpushed { commits }, Lang::Ru) => format!("Не отправлено коммитов: {commits}"),
            (Unpushed { commits }, Lang::Et) => format!("Üles lükkamata commit'e: {commits}"),
            (InUse { pid }, Lang::En) => format!("In use by process {pid}"),
            (InUse { pid }, Lang::Ru) => format!("Используется процессом {pid}"),
            (InUse { pid }, Lang::Et) => format!("Kasutusel protsessis {pid}"),
            (NoAccess, Lang::En) => "No access".into(),
            (NoAccess, Lang::Ru) => "Нет доступа".into(),
            (NoAccess, Lang::Et) => "Juurdepääs puudub".into(),
            (NotWritable, Lang::En) => "Not writable".into(),
            (NotWritable, Lang::Ru) => "Нет прав на запись".into(),
            (NotWritable, Lang::Et) => "Kirjutamine pole lubatud".into(),
            (Protected, Lang::En) => "Protected path".into(),
            (Protected, Lang::Ru) => "Защищённый путь".into(),
            (Protected, Lang::Et) => "Kaitstud tee".into(),
            (ProcessCheckUnavailable, Lang::En) => {
                "Cannot check running processes; skipped for safety".into()
            }
            (ProcessCheckUnavailable, Lang::Ru) => {
                "Не удалось проверить запущенные процессы; пропущено ради безопасности".into()
            }
            (RuleMismatch, Lang::En) => {
                "This item does not match its rule — it was not cleaned".into()
            }
            (RuleMismatch, Lang::Ru) => {
                "Элемент не соответствует своему правилу — он не очищен".into()
            }
            (RuleMismatch, Lang::Et) => {
                "See üksus ei vasta oma reeglile — seda ei puhastatud".into()
            }
            (ChangedSinceScan, Lang::En) => "Changed since the scan — skipped; scan again".into(),
            (ChangedSinceScan, Lang::Ru) => {
                "Изменилось после сканирования — пропущено; просканируйте заново".into()
            }
            (ChangedSinceScan, Lang::Et) => {
                "Muutunud pärast skannimist — vahele jäetud; skannige uuesti".into()
            }
            (ProcessCheckUnavailable, Lang::Et) => {
                "Käimasolevaid protsesse ei saa kontrollida; turvalisuse huvides vahele jäetud"
                    .into()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub category: Category,
    pub risk: Risk,
    pub title: Localized,
    pub description: Localized,
    pub after_delete: Localized,
    /// Extra lines shown under the finding: labels localized, values (paths, names, dates) as is.
    pub detail: Vec<Localized>,
    pub bytes: u64,
    pub size_partial: bool,
    pub blocked: Option<BlockReason>,
    pub action: Action,
    pub last_modified: Option<SystemTime>,
}

impl Finding {
    /// Preselected in the UI: green risk and not blocked.
    pub fn default_selected(&self) -> bool {
        self.risk == Risk::Green && self.blocked.is_none()
    }
}

// Unboxed on purpose: the plan's interface is `Finding(Finding)`; events are short-lived.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ScanEvent {
    Finding(Finding),
    Notice {
        rule_id: String,
        category: Category,
        message: Localized,
    },
}

pub struct ScanCtx<'a> {
    pub env: &'a dyn Env,
    pub config: &'a Config,
}

/// True if the tool behind `rule` appears installed: any detect entry matches, or none are given.
pub fn rule_detected(rule: &Rule, ctx: &ScanCtx) -> bool {
    let d = &rule.detect;
    if d.paths.is_empty() && d.commands.is_empty() && d.apps.is_empty() {
        return true;
    }
    let home = ctx.env.home();
    d.paths.iter().any(|p| !expand(p, home).is_empty())
        || d.commands.iter().any(|c| ctx.env.which(c).is_some())
        || d.apps.iter().any(|a| {
            ctx.env
                .applications_dirs()
                .iter()
                .any(|dir| dir.join(a).exists())
        })
}
