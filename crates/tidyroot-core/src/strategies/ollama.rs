//! Ollama strategy: one finding per local model, removed with `ollama rm`.
//! Only an Ollama server on this Mac is listed or cleaned.

use super::docker::parse_docker_size;
use crate::env::Env;
use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent};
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

/// The host part of an `OLLAMA_HOST` value: scheme, path, port and IPv6
/// brackets removed.
fn host_of(value: &str) -> &str {
    let rest = value.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    let rest = rest.split('/').next().unwrap_or_default();
    if let Some(bracketed) = rest.strip_prefix('[') {
        return bracketed.split(']').next().unwrap_or_default();
    }
    match rest.split_once(':') {
        // More than one colon: a bare IPv6 address.
        Some((_, port)) if port.contains(':') => rest,
        Some((host, _)) => host,
        None => rest,
    }
}

/// The `OLLAMA_HOST` value if it names a host other than this Mac; an unset
/// or empty value means Ollama's local default.
fn remote_host(env: &dyn Env) -> Option<String> {
    let value = env.var("OLLAMA_HOST").filter(|v| !v.trim().is_empty())?;
    let host = host_of(&value).to_ascii_lowercase();
    (!matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1")).then_some(value)
}

/// Re-check of an `ollama` command right before it runs: refused with
/// `NoAccess` when Ollama points at a remote host.
pub fn revalidate_command(env: &dyn Env) -> Option<BlockReason> {
    remote_host(env).map(|_| BlockReason::NoAccess)
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    if let Some(host) = remote_host(ctx.env) {
        out(ScanEvent::Notice {
            rule_id: rule.id.clone(),
            category: rule.category,
            message: Localized {
                en: format!(
                    "Ollama points at a remote host ({host}); Tidyroot only cleans this Mac"
                ),
                ru: Some(format!(
                    "Ollama указывает на удалённый хост ({host}); Tidyroot очищает только этот Mac"
                )),
                et: Some(format!(
                    "Ollama osutab kaugmasinale ({host}); Tidyroot puhastab ainult seda Maci"
                )),
            },
        });
        return;
    }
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
