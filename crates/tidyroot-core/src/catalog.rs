use crate::rules::{Rule, parse_rules};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

const BUILTIN: &[&str] = &[
    include_str!("../rules/projects.toml"),
    include_str!("../rules/tool_caches.toml"),
    include_str!("../rules/ide_editors.toml"),
    include_str!("../rules/ai_tools.toml"),
    include_str!("../rules/docker_vm.toml"),
    include_str!("../rules/mobile.toml"),
];

#[derive(Debug, Clone)]
pub struct Catalog {
    pub rules: Vec<Rule>,
    pub warnings: Vec<String>,
}

impl Catalog {
    /// Built-in rules; panics on a parse error (covered by tests).
    pub fn builtin() -> Catalog {
        let mut rules = Vec::new();
        for src in BUILTIN {
            let parsed = parse_rules(src).expect("built-in rules must parse");
            for r in parsed {
                insert(&mut rules, r);
            }
        }
        Catalog {
            rules,
            warnings: Vec::new(),
        }
    }

    /// Built-ins plus `*.toml` files from `user_dir` (sorted by name); same id replaces.
    pub fn load(user_dir: &Path) -> Catalog {
        let mut catalog = Catalog::builtin();
        let entries = match fs::read_dir(user_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return catalog,
            Err(e) => {
                catalog
                    .warnings
                    .push(format!("{}: {e}", user_dir.display()));
                return catalog;
            }
        };
        let mut files = Vec::new();
        for entry in entries {
            match entry {
                Ok(e) if e.path().extension().is_some_and(|x| x == "toml") => files.push(e.path()),
                Ok(_) => {}
                Err(e) => catalog
                    .warnings
                    .push(format!("{}: {e}", user_dir.display())),
            }
        }
        files.sort();
        for path in files {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let parsed = fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|s| parse_rules(&s).map_err(|e| e.to_string()));
            match parsed {
                Ok(rules) => rules
                    .into_iter()
                    .for_each(|r| insert(&mut catalog.rules, r)),
                Err(e) => catalog.warnings.push(format!("{name}: {e}")),
            }
        }
        catalog
    }

    pub fn get(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }
}

fn insert(rules: &mut Vec<Rule>, rule: Rule) {
    match rules.iter_mut().find(|r| r.id == rule.id) {
        Some(slot) => *slot = rule,
        None => rules.push(rule),
    }
}
