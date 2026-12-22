pub mod catalog;
pub mod clean;
pub mod config;
pub mod env;
pub mod finding;
mod git;
pub mod i18n;
pub mod journal;
pub mod paths;
pub mod protected;
pub mod rules;
pub mod safety;
pub mod scan;
pub mod size;
pub mod strategies;
#[cfg(any(test, feature = "testenv"))]
pub mod testenv;
pub mod trash;

pub use clean::{CleanOptions, CleanReport, PurgeReport, clean, purge_trashed, purgeable};
pub use config::Config;
pub use env::{CmdOutput, Env, LastUsed, ProcessInfo, SystemEnv, is_app_running};
pub use finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent, rule_detected};
pub use journal::{
    Journal, JournalEvent, TrashedItem, latest_session, latest_trash_session, trashed_in_session,
};
pub use paths::expand;
pub use protected::{is_deletable_app_bundle, is_protected};
pub use safety::{OpenFiles, SkipReason, in_use_block, open_files, revalidate, running_app_block};
pub use scan::{scan, scan_collect, selected_total};
pub use size::{SizeResult, allocated_size};
pub use trash::{move_to_trash, trash_dir};
