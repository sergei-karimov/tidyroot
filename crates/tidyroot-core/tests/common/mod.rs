//! Helpers shared by the integration tests that check core's git calls.

use tidyroot_core::testenv::FakeEnv;

/// Config overrides every git call made by core must carry.
pub const HARDENED: [&str; 11] = [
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

/// Inherited variables every git call made by core must unset.
pub const CLEARED: [&str; 10] = [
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

/// Asserts that every recorded git run carries the hardened config, sets the
/// hardened environment and unsets the inherited git variables.
pub fn assert_all_git_hardened(env: &FakeEnv) {
    let runs: Vec<_> = env
        .runs()
        .into_iter()
        .filter(|r| r.program == "git")
        .collect();
    assert!(!runs.is_empty());
    for r in &runs {
        assert!(
            r.args.windows(HARDENED.len()).any(|w| w == HARDENED),
            "{r:?}"
        );
        for kv in [
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_OPTIONAL_LOCKS", "0"),
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_ALLOW_PROTOCOL", ""),
        ] {
            assert!(
                r.env.iter().any(|(k, v)| (k.as_str(), v.as_str()) == kv),
                "{r:?}"
            );
        }
        for name in CLEARED {
            assert!(r.removed.iter().any(|x| x == name), "{name}: {r:?}");
        }
    }
}
