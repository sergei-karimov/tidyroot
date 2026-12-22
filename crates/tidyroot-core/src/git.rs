//! Hardened git invocations. A repository's own config can name commands git
//! runs during a read (`core.fsmonitor`, hooks, an external diff, a pager), and
//! `scan` reads repositories nested deep inside worktrees (`node_modules`,
//! `.venv`, unpacked archives) that the user never vetted. Every git call made
//! by core goes through [`safe_git_args`] and [`GIT_ENV`] so none of them runs.
//! Filter drivers cannot be switched off by name; see `worktrees::check_filters`.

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
/// no optional locks.
pub(crate) const GIT_ENV: [(&str, &str); 3] = [
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_OPTIONAL_LOCKS", "0"),
];

/// The args for `git -C dir <overrides> args...`.
pub(crate) fn safe_git_args<'a>(dir: &'a str, args: &[&'a str]) -> Vec<&'a str> {
    let mut full = vec!["-C", dir];
    full.extend_from_slice(&OVERRIDES);
    full.extend_from_slice(args);
    full
}
