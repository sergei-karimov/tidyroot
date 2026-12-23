//! Hardened git invocations. A repository's own config can name commands git
//! runs during a read (`core.fsmonitor`, hooks, an external diff, a pager), and
//! `scan` reads repositories nested deep inside worktrees (`node_modules`,
//! `.venv`, unpacked archives) that the user never vetted. Every git call made
//! by core goes through [`run_git`] so none of them runs, and so variables
//! inherited from the user's shell cannot point git at another repository or
//! add config.
//! Filter drivers cannot be switched off by name; see `worktrees::check_repo_config`.

use crate::env::{CmdOutput, Env};
use std::io;
use std::path::Path;

/// Config overrides placed before every subcommand; command-line config wins
/// over every config file.
const OVERRIDES: [&str; 11] = [
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.untrackedCache=false",
    "-c",
    "diff.external=",
    "-c",
    "core.pager=cat",
    "--no-pager",
];

/// Environment for every git call: no system config, no credential prompt,
/// no optional locks, no lazy fetch of a partial clone's missing objects, and
/// no transport at all (an empty allow list), so no remote command can run.
const GIT_ENV: [(&str, &str); 5] = [
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_OPTIONAL_LOCKS", "0"),
    ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_ALLOW_PROTOCOL", ""),
];

/// The args for `git -C dir <overrides> args...`.
pub(crate) fn safe_git_args<'a>(dir: &'a str, args: &[&'a str]) -> Vec<&'a str> {
    let mut full = vec!["-C", dir];
    full.extend_from_slice(&OVERRIDES);
    full.extend_from_slice(args);
    full
}

/// Inherited variables that change which repository, index or config git
/// uses; every git call unsets them.
const CLEARED: [&str; 10] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
];

/// At most this many inherited `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n` pairs
/// are unset. Git reads none of them once `GIT_CONFIG_COUNT` is unset, so
/// this only tidies up.
const MAX_CONFIG_PAIRS: usize = 1000;

/// [`CLEARED`] plus the `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n` pairs that the
/// inherited `GIT_CONFIG_COUNT` announces.
fn cleared_vars(env: &dyn Env) -> Vec<String> {
    let mut out: Vec<String> = CLEARED.iter().map(|s| s.to_string()).collect();
    let count = env
        .var("GIT_CONFIG_COUNT")
        .and_then(|c| c.trim().parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_CONFIG_PAIRS);
    for n in 0..count {
        out.push(format!("GIT_CONFIG_KEY_{n}"));
        out.push(format!("GIT_CONFIG_VALUE_{n}"));
    }
    out
}

/// [`GIT_ENV`] followed by `extra`: the variables [`run_git`] sets.
pub(crate) fn git_env<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut envs = GIT_ENV.to_vec();
    envs.extend_from_slice(extra);
    envs
}

/// Runs git with `args` (already built with [`safe_git_args`]), [`GIT_ENV`]
/// plus `extra_env` set, and the inherited git variables unset.
pub(crate) fn run_git(
    env: &dyn Env,
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: &[(&str, &str)],
) -> io::Result<CmdOutput> {
    let envs = git_env(extra_env);
    let cleared = cleared_vars(env);
    let cleared: Vec<&str> = cleared.iter().map(String::as_str).collect();
    env.run_clean_env("git", args, cwd, &envs, &cleared)
}
