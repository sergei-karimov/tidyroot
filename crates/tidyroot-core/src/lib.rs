pub mod catalog;
pub mod env;
pub mod i18n;
pub mod rules;
#[cfg(any(test, feature = "testenv"))]
pub mod testenv;

pub use env::{CmdOutput, Env, ProcessInfo, SystemEnv, is_app_running};
