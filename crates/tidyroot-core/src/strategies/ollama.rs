//! Ollama strategy: one finding per local model, removed with `ollama rm`.

use super::docker::parse_docker_size;
use crate::finding::{Action, Finding, ScanCtx, ScanEvent};
use crate::i18n::Localized;
use crate::rules::{Risk, Rule};

/// Parses one `NAME ID SIZE UNIT MODIFIED...` row; header and malformed rows give `None`.
fn parse_row(line: &str) -> Option<(String, u64)> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 || cols[0] == "NAME" {
        return None;
    }
    let bytes = parse_docker_size(&format!("{}{}", cols[2], cols[3]))?;
    Some((cols[0].to_string(), bytes))
}

/// A name `parse_row` could yield that `ollama rm` cannot read as an option.
fn is_model_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// True iff `program args` is `ollama rm <model>` as this strategy emits it.
pub fn is_own_command(program: &str, args: &[String]) -> bool {
    matches!(args, [rm, name] if program == "ollama" && rm == "rm" && is_model_name(name))
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let Some(o) = ctx
        .env
        .run("ollama", &["list"], None)
        .ok()
        .filter(|o| o.success)
    else {
        out(ScanEvent::Notice {
            rule_id: rule.id.clone(),
            category: rule.category,
            message: Localized {
                en: "Ollama is not running: start it to see models".into(),
                ru: Some("Ollama не запущен — запустите, чтобы увидеть модели".into()),
                et: Some("Ollama ei tööta — käivitage see, et mudeleid näha".into()),
            },
        });
        return;
    };
    for (name, bytes) in o.stdout.lines().filter_map(parse_row) {
        if !is_model_name(&name) {
            continue;
        }
        out(ScanEvent::Finding(Finding {
            id: format!("{}:{name}", rule.id),
            rule_id: rule.id.clone(),
            category: rule.category,
            risk: Risk::Yellow,
            title: Localized {
                en: format!("Ollama model {name}"),
                ru: Some(format!("Модель Ollama {name}")),
                et: Some(format!("Ollama mudel {name}")),
            },
            description: rule.description.clone(),
            after_delete: rule.after_delete.clone(),
            detail: Vec::new(),
            bytes,
            size_partial: false,
            blocked: None,
            action: Action::Command {
                program: "ollama".into(),
                args: vec!["rm".into(), name],
                env: Vec::new(),
            },
            last_modified: None,
        }));
    }
}
