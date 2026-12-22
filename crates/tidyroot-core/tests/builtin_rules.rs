use std::collections::HashSet;
use tidyroot_core::catalog::Catalog;
use tidyroot_core::is_protected;
use tidyroot_core::rules::{Kind, Risk};

#[test]
fn all_builtin_rules_have_three_languages() {
    for r in Catalog::builtin().rules {
        for l in [&r.title, &r.description, &r.after_delete] {
            assert!(!l.en.trim().is_empty(), "{}", r.id);
            assert!(
                l.ru.as_deref().is_some_and(|s| !s.trim().is_empty()),
                "{}",
                r.id
            );
            assert!(
                l.et.as_deref().is_some_and(|s| !s.trim().is_empty()),
                "{}",
                r.id
            );
        }
    }
}

#[test]
fn builtin_ids_unique() {
    let rules = Catalog::builtin().rules;
    let ids: HashSet<_> = rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids.len(), rules.len());
    assert_eq!(rules.len(), 24);
}

#[test]
fn expected_rule_ids_present() {
    let catalog = Catalog::builtin();
    for id in [
        "build-artifacts",
        "git-worktrees",
        "gradle-caches",
        "konan-deps",
        "nuget-packages",
        "uv-cache",
        "npm-cache",
        "pub-cache",
        "homebrew",
        "jetbrains-old-versions",
        "jetbrains-old-settings",
        "unused-ides",
        "vscode-old-extensions",
        "vscode-caches",
        "claude-desktop-cache",
        "claude-code-old-versions",
        "claude-vm-bundle",
        "codex-updates",
        "codex-old-versions",
        "codex-caches",
        "ollama-models",
        "docker",
        "android-sdk",
        "android-emulators",
    ] {
        assert!(catalog.get(id).is_some(), "{id}");
    }
}

#[test]
fn jetbrains_support_folders_are_yellow() {
    let rules = Catalog::builtin().rules;
    for r in &rules {
        if let Kind::Versioned { parents, .. } = &r.kind
            && parents
                .iter()
                .any(|p| p.contains("Application Support/JetBrains"))
        {
            assert_eq!(r.risk, Risk::Yellow, "{}", r.id);
        }
    }
    let settings = rules
        .iter()
        .find(|r| r.id == "jetbrains-old-settings")
        .unwrap();
    assert_eq!(settings.risk, Risk::Yellow);
    let old = rules
        .iter()
        .find(|r| r.id == "jetbrains-old-versions")
        .unwrap();
    assert_eq!(old.risk, Risk::Green);
}

#[test]
fn no_builtin_path_is_protected() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let concrete = |p: &str| -> std::path::PathBuf {
        let rel = p.strip_prefix("~/").expect(p).replace('*', "x");
        home.join(rel)
    };
    let mut checked = 0;
    for r in Catalog::builtin().rules {
        let paths: Vec<&String> = match &r.kind {
            Kind::Paths { paths } => paths.iter().collect(),
            Kind::Versioned { parents, .. } => parents.iter().collect(),
            Kind::VscodeObsolete { extensions_dir } => vec![extensions_dir],
            Kind::UnusedApps { apps } => apps.iter().flat_map(|a| &a.leftovers).collect(),
            _ => vec![],
        };
        for p in paths {
            assert!(!is_protected(&concrete(p), &home), "{}: {p}", r.id);
            checked += 1;
        }
    }
    assert!(checked > 40, "only {checked} paths checked");
}

#[test]
fn group_by_regexes_compile() {
    let mut found = 0;
    for r in Catalog::builtin().rules {
        if let Kind::Versioned {
            group_by: Some(g), ..
        } = &r.kind
        {
            let re = regex::Regex::new(g).unwrap();
            assert!(re.capture_names().flatten().any(|n| n == "name"));
            assert!(re.capture_names().flatten().any(|n| n == "version"));
            for dir in ["GoLand2025.3", "IntelliJIdea2026.1", "AndroidStudio2024.1"] {
                assert!(re.is_match(dir), "{dir}");
            }
            assert!(!re.is_match("settings"));
            found += 1;
        }
    }
    assert_eq!(found, 2);
}

#[test]
fn rule_risks_and_running_apps_follow_the_table() {
    let c = Catalog::builtin();
    let risk = |id: &str| c.get(id).unwrap().risk;
    assert_eq!(risk("git-worktrees"), Risk::Red);
    assert_eq!(risk("docker"), Risk::Red);
    assert_eq!(risk("build-artifacts"), Risk::Yellow);
    assert_eq!(risk("claude-vm-bundle"), Risk::Yellow);
    assert_eq!(risk("gradle-caches"), Risk::Green);
    assert_eq!(risk("jetbrains-old-versions"), Risk::Green);
    assert_eq!(risk("jetbrains-old-settings"), Risk::Yellow);
    assert_eq!(
        c.get("codex-caches").unwrap().running_apps,
        vec!["ChatGPT", "Codex"]
    );
    assert_eq!(
        c.get("android-emulators").unwrap().running_paths,
        vec!["~/Library/Android/sdk/emulator"]
    );
}

#[test]
fn leftover_globs_do_not_cross_ides() {
    let c = Catalog::builtin();
    let Kind::UnusedApps { apps } = &c.get("unused-ides").unwrap().kind else {
        panic!("unused-ides must be UnusedApps");
    };
    let pycharm = apps.iter().find(|a| a.name == "PyCharm").unwrap();
    assert!(pycharm.leftovers.iter().any(|l| l.ends_with("/PyCharm20*")));
    let ce = apps.iter().find(|a| a.name == "PyCharm CE").unwrap();
    assert!(ce.leftovers.iter().any(|l| l.ends_with("/PyCharmCE*")));
}

#[test]
fn edition_leftover_globs_do_not_overlap() {
    let c = Catalog::builtin();
    let Kind::UnusedApps { apps } = &c.get("unused-ides").unwrap().kind else {
        panic!("unused-ides must be UnusedApps");
    };
    let leftover = |name: &str, suffix: &str| {
        apps.iter()
            .find(|a| a.name == name)
            .unwrap()
            .leftovers
            .iter()
            .any(|l| l.ends_with(suffix))
    };
    assert!(leftover("IntelliJ IDEA", "/IntelliJIdea20*"));
    assert!(leftover("IntelliJ IDEA", "/com.jetbrains.intellij.plist"));
    assert!(leftover(
        "IntelliJ IDEA CE",
        "/com.jetbrains.intellij.ce*.plist"
    ));
    assert!(leftover("PyCharm", "/com.jetbrains.pycharm.plist"));
    assert!(leftover("PyCharm CE", "/com.jetbrains.pycharm.ce*.plist"));
    // No glob of one edition matches a name that belongs to the other.
    for (a, b, name) in [
        ("IntelliJ IDEA", "IntelliJ IDEA CE", "IntelliJIdeaCE2024.1"),
        (
            "IntelliJ IDEA",
            "IntelliJ IDEA CE",
            "com.jetbrains.intellij.ce.plist",
        ),
        ("PyCharm", "PyCharm CE", "PyCharmCE2024.1"),
        ("PyCharm", "PyCharm CE", "com.jetbrains.pycharm.ce.plist"),
    ] {
        let spec = apps.iter().find(|x| x.name == a).unwrap();
        for l in &spec.leftovers {
            let base = l.rsplit('/').next().unwrap();
            assert!(
                !glob::Pattern::new(base).unwrap().matches(name),
                "{a} vs {b}: {l}"
            );
        }
    }
}

/// Estonian words replaced by the one term used everywhere: `tõmmis` (image),
/// `sissekandmata` (uncommitted), `üles lükkamata` (unpushed).
const ET_RETIRED: [&str; 6] = [
    "kujutis",
    "pilt",
    "pildi",
    "sisse kandmata",
    "sisestamata",
    "üleslaadi",
];

#[test]
fn estonian_terms_are_consistent() {
    for r in Catalog::builtin().rules {
        for l in [&r.title, &r.description, &r.after_delete] {
            let et = l.et.as_deref().unwrap_or_default().to_lowercase();
            for w in ET_RETIRED {
                assert!(!et.contains(w), "{}: {w:?} in {et:?}", r.id);
            }
        }
    }
}

#[test]
fn docker_description_matches_image_prune_all() {
    let c = Catalog::builtin();
    let d = &c.get("docker").unwrap().description.en;
    assert!(!d.contains("dangling"), "{d}");
    assert!(d.contains("unused images"), "{d}");
}
