use std::fs;
use tidyroot_core::catalog::Catalog;
use tidyroot_core::rules::{Kind, Risk, parse_rules};

#[test]
fn parses_paths_rule() {
    let r = &parse_rules(
        r#"
[[rule]]
id = "gradle-caches"
category = "tool_caches"
risk = "green"
title = { en = "Gradle caches" }
description = { en = "d" }
after_delete = { en = "a" }
detect = { paths = ["~/.gradle"] }
[rule.kind]
type = "paths"
paths = ["~/.gradle/caches"]
"#,
    )
    .unwrap()[0];
    assert_eq!(r.id, "gradle-caches");
    assert_eq!(r.risk, Risk::Green);
    assert!(
        matches!(&r.kind, Kind::Paths { paths } if paths == &vec!["~/.gradle/caches".to_string()])
    );
}

#[test]
fn user_rule_overrides_builtin() {
    let id = Catalog::builtin().rules[0].id.clone();
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("x.toml"),
        format!(
            "[[rule]]\nid = \"{id}\"\ncategory = \"projects\"\nrisk = \"red\"\ntitle = {{ en = \"Mine\" }}\ndescription = {{ en = \"d\" }}\nafter_delete = {{ en = \"a\" }}\n[rule.kind]\ntype = \"git_worktrees\"\n"
        ),
    )
    .unwrap();
    let c = Catalog::load(dir.path());
    assert_eq!(c.get(&id).unwrap().title.en, "Mine");
    assert_eq!(c.rules.len(), Catalog::builtin().rules.len());
    assert!(c.warnings.is_empty());
}

#[test]
fn malformed_user_rule_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("bad.toml"), "[[rule]]\nid=").unwrap();
    let c = Catalog::load(dir.path());
    assert_eq!(c.warnings.len(), 1);
    assert!(c.warnings[0].contains("bad.toml"));
    assert_eq!(c.rules.len(), Catalog::builtin().rules.len());
}

#[test]
fn missing_user_dir_is_fine() {
    let dir = tempfile::tempdir().unwrap();
    let c = Catalog::load(&dir.path().join("nope"));
    assert_eq!(c.rules.len(), Catalog::builtin().rules.len());
    assert!(c.warnings.is_empty());
}
