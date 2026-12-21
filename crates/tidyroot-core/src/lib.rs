pub mod catalog;
pub mod config;
pub mod env;
pub mod finding;
pub mod i18n;
pub mod paths;
pub mod protected;
pub mod rules;
pub mod safety;
pub mod scan;
pub mod size;
pub mod strategies;
#[cfg(any(test, feature = "testenv"))]
pub mod testenv;

pub use config::Config;
pub use env::{CmdOutput, Env, ProcessInfo, SystemEnv, is_app_running};
pub use finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent, rule_detected};
pub use paths::expand;
pub use protected::{is_deletable_app_bundle, is_protected};
pub use safety::{in_use_block, running_app_block};
pub use scan::{scan, scan_collect, selected_total};
pub use size::{SizeResult, allocated_size};
