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

const HEAD: &str = "[[rule]]\nid = \"{ID}\"\ncategory = \"projects\"\nrisk = \"green\"\ntitle = { en = \"t\" }\ndescription = { en = \"d\" }\nafter_delete = { en = \"a\" }\n";

fn rule(id: &str, extra: &str, kind: &str) -> String {
    format!("{}{extra}\n[rule.kind]\n{kind}\n", HEAD.replace("{ID}", id))
}

#[test]
fn new_user_rule_is_appended() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("a.toml"),
        rule("brand-new", "", "type = \"docker\""),
    )
    .unwrap();
    let c = Catalog::load(dir.path());
    assert_eq!(c.rules.len(), Catalog::builtin().rules.len() + 1);
    assert_eq!(c.rules.last().unwrap().id, "brand-new");
}

#[test]
fn user_files_apply_in_sorted_order_last_wins() {
    let dir = tempfile::tempdir().unwrap();
    let second = rule("dup", "", "type = \"brew\"").replace("\"t\"", "\"second\"");
    fs::write(dir.path().join("b.toml"), second).unwrap();
    fs::write(
        dir.path().join("a.toml"),
        rule("dup", "", "type = \"docker\""),
    )
    .unwrap();
    let c = Catalog::load(dir.path());
    assert_eq!(c.get("dup").unwrap().title.en, "second");
    assert_eq!(c.rules.iter().filter(|r| r.id == "dup").count(), 1);
}

#[test]
fn unit_kinds_parse() {
    for (t, k) in [
        ("docker", Kind::Docker),
        ("brew", Kind::Brew),
        ("ollama", Kind::Ollama),
        ("git_worktrees", Kind::GitWorktrees),
    ] {
        let r = parse_rules(&rule("u", "", &format!("type = \"{t}\""))).unwrap();
        assert_eq!(r[0].kind, k);
    }
}

#[test]
fn unknown_kind_type_is_rejected() {
    assert!(parse_rules(&rule("u", "", "type = \"nope\"")).is_err());
}

#[test]
fn unknown_kind_field_is_rejected() {
    assert!(parse_rules(&rule("u", "", "type = \"paths\"\npaths = []\npathz = []")).is_err());
    assert!(parse_rules(&rule("u", "", "type = \"docker\"\nextra = 1")).is_err());
}

#[test]
fn unknown_rule_field_is_rejected() {
    assert!(parse_rules(&rule("u", "runing_apps = [\"x\"]", "type = \"docker\"")).is_err());
    assert!(
        parse_rules(&rule(
            "u",
            "detect = { pathz = [\"x\"] }",
            "type = \"docker\""
        ))
        .is_err()
    );
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("typo.toml"),
        rule("u", "runing_apps = [\"x\"]", "type = \"docker\""),
    )
    .unwrap();
    let c = Catalog::load(dir.path());
    assert_eq!(c.warnings.len(), 1);
    assert!(c.warnings[0].contains("typo.toml"));
}

#[test]
fn unknown_spec_fields_are_rejected() {
    let a = "type = \"project_artifacts\"\n[[rule.kind.artifacts]]\ndir = \"d\"\nmarkers = []\nmarkerz = []";
    assert!(parse_rules(&rule("u", "", a)).is_err());
    let b = "type = \"unused_apps\"\n[[rule.kind.apps]]\nname = \"n\"\nbundle = \"N.app\"\nleftovers = []\nbogus = 1";
    assert!(parse_rules(&rule("u", "", b)).is_err());
}

#[test]
fn unreadable_user_dir_warns_but_missing_is_silent() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("not-a-dir");
    fs::write(&file, "x").unwrap();
    let c = Catalog::load(&file);
    assert_eq!(c.warnings.len(), 1);
    assert!(c.warnings[0].contains("not-a-dir"));
    assert_eq!(c.rules.len(), Catalog::builtin().rules.len());
}
