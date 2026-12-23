//! `tidyroot` command line: a thin shell over `tidyroot-core`.

mod text;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use text::{Text, category_name, is_yes, moved_to_trash, text};
use tidyroot_core::catalog::Catalog;
use tidyroot_core::i18n::{Lang, lang_from_apple_languages};
use tidyroot_core::rules::Risk;
use tidyroot_core::{
    Action, CleanOptions, Config, Env, Finding, Journal, ScanCtx, ScanEvent, SystemEnv,
    allocated_size, latest_trash_session, purge_trashed, purgeable, scan_collect, selected_total,
    trash_dir, trashed_in_session,
};

#[derive(Parser)]
#[command(
    name = "tidyroot",
    version,
    about = "Find and clean developer disk clutter"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List what can be cleaned (read-only)
    Scan {
        #[arg(long)]
        json: bool,
        #[arg(long, value_parser = parse_lang)]
        lang: Option<Lang>,
    },
    /// Clean the given finding ids (moves them to the Trash)
    Clean {
        /// Finding ids as printed by `scan`
        ids: Vec<String>,
        /// Also select everything preselected by default (green, not blocked)
        #[arg(long)]
        defaults: bool,
        /// Do not ask for confirmation
        #[arg(long)]
        yes: bool,
        /// Delete instead of moving to the Trash (the config's permanent_delete is not applied by the CLI)
        #[arg(long)]
        permanent: bool,
        #[arg(long, value_parser = parse_lang)]
        lang: Option<Lang>,
    },
    /// Permanently delete what Tidyroot moved to the Trash
    PurgeTrash {
        /// Items moved by the most recent session
        #[arg(long, required = true)]
        last: bool,
        #[arg(long)]
        yes: bool,
        #[arg(long, value_parser = parse_lang)]
        lang: Option<Lang>,
    },
}

fn parse_lang(s: &str) -> Result<Lang, String> {
    match s {
        "en" | "ru" | "et" => Lang::from_code(s).ok_or_else(|| "unsupported".to_string()),
        _ => Err("expected en, ru or et".to_string()),
    }
}

/// Binary units, one decimal (`6.1 GB`); plain bytes below 1 KB.
fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn mark(risk: Risk) -> &'static str {
    match risk {
        Risk::Green => "●",
        Risk::Yellow => "▲",
        Risk::Red => "■",
    }
}

struct App {
    env: SystemEnv,
    config: Config,
    catalog: Catalog,
    lang: Lang,
    log_dir: PathBuf,
}

/// The macOS UI language, English when it cannot be read.
fn system_lang(env: &dyn Env) -> Lang {
    env.run("defaults", &["read", "-g", "AppleLanguages"], None)
        .ok()
        .filter(|o| o.success)
        .map_or(Lang::En, |o| lang_from_apple_languages(&o.stdout))
}

/// True iff `home` is an absolute path to an existing directory: every path
/// Tidyroot scans, protects or cleans is resolved against it.
fn usable_home(home: &Path) -> bool {
    !home.as_os_str().is_empty() && home.is_absolute() && home.is_dir()
}

/// Exit code when the CLI refuses to start.
const EXIT_UNUSABLE_HOME: i32 = 2;

impl App {
    /// `Err(exit code)` (message printed) when HOME is unusable.
    fn new(lang_flag: Option<Lang>) -> Result<App, i32> {
        let env = SystemEnv::new();
        let home = env.home().to_path_buf();
        if !usable_home(&home) {
            let lang = lang_flag.unwrap_or_else(|| system_lang(&env));
            eprintln!("{}", text(lang).unusable_home);
            return Err(EXIT_UNUSABLE_HOME);
        }
        let config_dir = home.join(".config/tidyroot");
        let config = Config::load(&config_dir.join("config.toml"), &home);
        let catalog = Catalog::load(&config_dir.join("rules.d"));
        let lang = lang_flag
            .or(config.language)
            .unwrap_or_else(|| system_lang(&env));
        Ok(App {
            log_dir: home.join("Library/Logs/Tidyroot"),
            env,
            config,
            catalog,
            lang,
        })
    }

    fn ctx(&self) -> ScanCtx<'_> {
        ScanCtx {
            env: &self.env,
            config: &self.config,
        }
    }

    fn warn_catalog(&self) {
        for w in &self.catalog.warnings {
            eprintln!("warning: {w}");
        }
    }
}

fn main() {
    let code = match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

fn run(cli: Cli) -> Result<i32> {
    let lang = match &cli.command {
        Cmd::Scan { lang, .. } | Cmd::Clean { lang, .. } | Cmd::PurgeTrash { lang, .. } => *lang,
    };
    let app = match App::new(lang) {
        Ok(app) => app,
        Err(code) => return Ok(code),
    };
    match cli.command {
        Cmd::Scan { json, .. } => scan_cmd(&app, json),
        Cmd::Clean {
            ids,
            defaults,
            yes,
            permanent,
            ..
        } => clean_cmd(&app, &ids, defaults, yes, permanent),
        Cmd::PurgeTrash { yes, .. } => purge_cmd(&app, yes),
    }
}

fn scan_cmd(app: &App, json: bool) -> Result<i32> {
    app.warn_catalog();
    let (findings, notices) = scan_collect(&app.catalog, &app.ctx());
    if json {
        let value = serde_json::json!({ "findings": findings, "notices": notices });
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(0);
    }
    let t = text(app.lang);
    if findings.is_empty() {
        println!("{}", t.nothing_found);
    }
    let mut current = None;
    for f in &findings {
        if current != Some(f.category) {
            current = Some(f.category);
            let total: u64 = findings
                .iter()
                .filter(|g| g.category == f.category)
                .map(|g| g.bytes)
                .sum();
            println!(
                "\n== {} — {} ==",
                category_name(f.category, app.lang),
                format_size(total)
            );
        }
        println!(
            "{} {:>9}  {} — {}",
            mark(f.risk),
            format_size(f.bytes),
            f.title.get(app.lang),
            f.id
        );
        for d in &f.detail {
            println!("      {}", d.get(app.lang));
        }
        if let Some(b) = &f.blocked {
            println!("      ⛔ {}", b.message(app.lang));
        }
    }
    let note_lines: Vec<String> = notices
        .iter()
        .filter_map(|n| match n {
            ScanEvent::Notice { message, .. } => Some(message.get(app.lang).to_string()),
            ScanEvent::Finding(_) => None,
        })
        .collect();
    if !note_lines.is_empty() {
        println!("\n{}:", t.notices);
        for n in note_lines {
            println!("  {n}");
        }
    }
    let defaults: HashSet<String> = findings
        .iter()
        .filter(|f| f.default_selected())
        .map(|f| f.id.clone())
        .collect();
    println!(
        "\n{}: {}",
        t.default_selection,
        format_size(selected_total(&findings, &defaults))
    );
    Ok(0)
}

/// Reads one line from stdin; only an affirmative answer proceeds. EOF is "no".
fn confirm(prompt: &str, lang: Lang) -> Result<bool> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    let n = io::stdin().lock().read_line(&mut line)?;
    Ok(n > 0 && is_yes(&line, lang))
}

fn print_item(f: &Finding, lang: Lang) {
    println!(
        "  {} {:>9}  {} — {}",
        mark(f.risk),
        format_size(f.bytes),
        f.title.get(lang),
        f.id
    );
    match &f.action {
        Action::Command { program, args, env } => {
            let vars: String = env.iter().map(|(k, v)| format!("{k}={v} ")).collect();
            println!("      $ {vars}{program} {}", args.join(" "));
        }
        // Everything that will be removed is shown, as in the GUI.
        Action::Trash { paths } if paths.len() > 1 => {
            for p in paths {
                println!("      {}", p.display());
            }
        }
        _ => {}
    }
    for d in &f.detail {
        println!("      {}", d.get(lang));
    }
}

fn print_group(header: &str, items: &[&Finding], lang: Lang) {
    if items.is_empty() {
        return;
    }
    println!("\n{header}:");
    for f in items {
        print_item(f, lang);
    }
}

fn clean_cmd(app: &App, ids: &[String], defaults: bool, yes: bool, permanent: bool) -> Result<i32> {
    app.warn_catalog();
    let t: &Text = text(app.lang);
    let lang = app.lang;
    let ctx = app.ctx();
    let (findings, _) = scan_collect(&app.catalog, &ctx);

    let unknown: Vec<&String> = ids
        .iter()
        .filter(|id| !findings.iter().any(|f| &f.id == *id))
        .collect();
    if !unknown.is_empty() {
        let list: Vec<&str> = unknown.iter().map(|s| s.as_str()).collect();
        eprintln!("{}: {}", t.unknown_ids, list.join(", "));
        return Ok(2);
    }

    let mut wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
    if defaults {
        wanted.extend(
            findings
                .iter()
                .filter(|f| f.default_selected())
                .map(|f| f.id.as_str()),
        );
    }
    let chosen: Vec<&Finding> = findings
        .iter()
        .filter(|f| wanted.contains(f.id.as_str()))
        .collect();
    let (blocked, chosen): (Vec<&Finding>, Vec<&Finding>) =
        chosen.into_iter().partition(|f| f.blocked.is_some());
    for f in &blocked {
        let reason = f
            .blocked
            .as_ref()
            .map(|b| b.message(lang))
            .unwrap_or_default();
        println!(
            "⛔ {}: {} — {} ({reason})",
            t.blocked_excluded,
            f.title.get(lang),
            f.id
        );
    }
    if chosen.is_empty() {
        println!("{}", t.nothing_selected);
        return Ok(0);
    }

    let commands: Vec<&Finding> = chosen
        .iter()
        .copied()
        .filter(|f| matches!(f.action, Action::Command { .. }))
        .collect();
    let paths: Vec<&Finding> = chosen
        .iter()
        .copied()
        .filter(|f| !matches!(f.action, Action::Command { .. }))
        .collect();
    let review: Vec<&Finding> = paths
        .iter()
        .copied()
        .filter(|f| f.risk != Risk::Green)
        .collect();
    let plain: Vec<&Finding> = paths
        .iter()
        .copied()
        .filter(|f| f.risk == Risk::Green)
        .collect();
    print_group(t.will_clean, &plain, lang);
    print_group(t.review_header, &review, lang);
    print_group(t.commands_header, &commands, lang);
    let selected_ids: HashSet<String> = chosen.iter().map(|f| f.id.clone()).collect();
    println!(
        "\n{}: {}",
        t.total,
        format_size(selected_total(&findings, &selected_ids))
    );
    if permanent {
        println!("{}", t.permanent_note);
    }

    if !yes && !confirm(t.prompt_delete, lang)? {
        println!("{}", t.nothing_deleted);
        return Ok(0);
    }

    let selected: Vec<Finding> = chosen.iter().map(|f| (*f).clone()).collect();
    let mut journal = Journal::create(&app.log_dir).context("cannot create the journal")?;
    let report = tidyroot_core::clean(
        &selected,
        &app.catalog,
        &ctx,
        &CleanOptions { permanent },
        &mut journal,
        &mut |_| {},
    );

    let title_of = |id: &str| {
        findings
            .iter()
            .find(|f| f.id == id)
            .map_or(id.to_string(), |f| f.title.get(lang).to_string())
    };
    println!("\n{}: {}", t.freed, format_size(report.freed_bytes));
    if !report.trashed.is_empty() {
        let bytes: u64 = report.trashed.iter().map(|i| i.bytes).sum();
        println!(
            "{}: {} {} ({})",
            t.in_trash,
            report.trashed.len(),
            t.items,
            format_size(bytes)
        );
    }
    for (id, reason) in &report.skipped {
        println!("{}: {} — {}", t.skipped, title_of(id), reason.message(lang));
    }
    for (id, err) in &report.failed {
        println!("{}: {} — {err}", t.failed, title_of(id));
    }
    for (id, msg) in &report.notices {
        println!("{}: {} — {}", t.notices, title_of(id), msg.get(lang));
    }
    if !report.trashed.is_empty() {
        let bytes: u64 = report.trashed.iter().map(|i| i.bytes).sum();
        println!("\n{}", moved_to_trash(lang, &format_size(bytes)));
    }
    Ok(i32::from(!report.failed.is_empty()))
}

fn purge_cmd(app: &App, yes: bool) -> Result<i32> {
    let t = text(app.lang);
    let lang = app.lang;
    let items =
        match latest_trash_session(&app.log_dir).context("cannot read the journal directory")? {
            Some(session) => trashed_in_session(&session)
                .with_context(|| format!("cannot read {}", session.display()))?,
            None => Vec::new(),
        };
    let trash = trash_dir().context("cannot locate the Trash")?;
    let qualifying = purgeable(&items, &trash);
    if qualifying.is_empty() {
        println!("{}", t.nothing_to_purge);
        if !items.is_empty() {
            println!("{}: {}", t.purge_skipped, items.len());
        }
        return Ok(0);
    }
    let bytes: u64 = qualifying
        .iter()
        .map(|i| allocated_size(&i.in_trash).bytes)
        .sum();
    println!(
        "{}: {} {} ({})",
        t.will_purge,
        qualifying.len(),
        t.items,
        format_size(bytes)
    );
    if !yes && !confirm(t.prompt_purge, lang)? {
        println!("{}", t.nothing_deleted);
        return Ok(0);
    }
    let mut journal = Journal::create(&app.log_dir).context("cannot create the journal")?;
    let report = purge_trashed(&items, &trash, &mut journal);
    println!(
        "{}: {} {} ({})",
        t.purged,
        report.removed.len(),
        t.items,
        format_size(report.bytes)
    );
    for item in &report.skipped {
        println!("{}: {}", t.purge_skipped, item.in_trash.display());
    }
    for (item, err) in &report.failed {
        println!("{}: {} — {err}", t.failed, item.in_trash.display());
    }
    Ok(i32::from(!report.failed.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1536), "1.5 KB");
        assert_eq!(format_size((6.1 * (1u64 << 30) as f64) as u64), "6.1 GB");
        assert_eq!(format_size(1 << 20), "1.0 MB");
    }

    #[test]
    fn yes_answers() {
        assert!(is_yes("Y\n", Lang::En));
        assert!(is_yes("YES", Lang::En));
        assert!(is_yes("Да", Lang::Ru));
        assert!(is_yes("jah", Lang::Et));
        assert!(!is_yes("да", Lang::En));
        assert!(!is_yes("", Lang::En));
        assert!(!is_yes("yep", Lang::En));
    }
}
