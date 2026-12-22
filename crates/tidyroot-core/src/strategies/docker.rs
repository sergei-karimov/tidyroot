//! Docker strategy: reclaimable space per `docker system df` group, cleaned by
//! Docker's own commands. Only a Docker on this Mac is scanned or cleaned.

use crate::env::Env;
use crate::finding::{Action, BlockReason, Finding, ScanCtx, ScanEvent};
use crate::i18n::Localized;
use crate::rules::{Risk, Rule};
use crate::size::allocated_size;

const RAW_SLACK: u64 = 5_000_000_000;
const RAW_REL: &str = "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw";

/// Parses a Docker size such as `1.098GB` (decimal units) into bytes.
pub fn parse_docker_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let idx = s.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
    let (num, unit) = s.split_at(idx);
    let mult: f64 = match unit {
        "B" => 1.0,
        "kB" | "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        _ => return None,
    };
    let n: f64 = num.parse().ok()?;
    Some((n * mult).round() as u64)
}

fn loc(en: &str, ru: &str, et: &str) -> Localized {
    Localized {
        en: en.into(),
        ru: Some(ru.into()),
        et: Some(et.into()),
    }
}

/// Notice that `product` (Docker, Ollama) points at `host`, which is not this
/// Mac, so it is neither scanned nor cleaned.
pub(crate) fn remote_host_notice(product: &str, host: &str) -> Localized {
    Localized {
        en: format!("{product} points at a remote host ({host}); Tidyroot only cleans this Mac"),
        ru: Some(format!(
            "{product} указывает на удалённый хост ({host}); Tidyroot очищает только этот Mac"
        )),
        et: Some(format!(
            "{product} osutab kaugmasinale ({host}); Tidyroot puhastab ainult seda Maci"
        )),
    }
}

struct Group {
    ty: &'static str,
    key: &'static str,
    risk: Risk,
    /// The whole command, or for the containers group its prefix: the ids
    /// shown at scan follow it.
    args: &'static [&'static str],
}

/// Listed in clean order: volumes first, containers last, so pruning one group
/// never turns data the user was shown as in use into prunable data of a later one
/// (removing a stopped container would leave its volumes dangling).
const GROUPS: [Group; 4] = [
    Group {
        ty: "Local Volumes",
        key: "volumes",
        risk: Risk::Red,
        args: &VOLUME_PRUNE,
    },
    Group {
        ty: "Images",
        key: "images",
        risk: Risk::Yellow,
        args: &["image", "prune", "-a", "-f"],
    },
    Group {
        ty: "Build Cache",
        key: "build-cache",
        risk: Risk::Green,
        args: &["builder", "prune", "-a", "-f"],
    },
    Group {
        ty: "Containers",
        key: "containers",
        risk: Risk::Red,
        args: &CONTAINER_RM,
    },
];

const VOLUME_PRUNE: [&str; 4] = ["volume", "prune", "-a", "-f"];
const CONTAINER_RM: [&str; 2] = ["container", "rm"];

/// Lists the ids of the stopped containers, as `container rm` takes them.
const STOPPED_IDS: [&str; 10] = [
    "ps",
    "-a",
    "-q",
    "--no-trunc",
    "-f",
    "status=exited",
    "-f",
    "status=created",
    "-f",
    "status=dead",
];
/// Lists the stopped containers as `<id> <names>`, for the detail lines.
const STOPPED_NAMES: [&str; 11] = [
    "ps",
    "-a",
    "--no-trunc",
    "--format",
    "{{.ID}} {{.Names}}",
    "-f",
    "status=exited",
    "-f",
    "status=created",
    "-f",
    "status=dead",
];
/// Prints the endpoint of the active Docker context.
const CONTEXT_HOST: [&str; 4] = [
    "context",
    "inspect",
    "--format",
    "{{.Endpoints.docker.Host}}",
];

/// Where Docker commands would go.
enum Endpoint {
    Local,
    Remote(String),
    /// The endpoint could not be read: treated as not local.
    Unknown,
}

/// Reads the Docker endpoint: `DOCKER_HOST` first (no command run when it is
/// remote), then the active context. Only `unix://` sockets count as local.
fn endpoint(env: &dyn Env) -> Endpoint {
    if let Some(host) = env.var("DOCKER_HOST").filter(|h| !h.is_empty())
        && !host.starts_with("unix://")
    {
        return Endpoint::Remote(host);
    }
    match env.run("docker", &CONTEXT_HOST, None) {
        Ok(o) if o.success => match o.stdout.trim() {
            "" => Endpoint::Unknown,
            h if h.starts_with("unix://") => Endpoint::Local,
            h => Endpoint::Remote(h.to_string()),
        },
        _ => Endpoint::Unknown,
    }
}

/// A full container id as `docker ps -q --no-trunc` prints it: 64 lowercase hex digits.
fn is_container_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The ids after `container rm`, if `args` is that command with at least one
/// full id and nothing else.
fn container_rm_ids(args: &[String]) -> Option<&[String]> {
    let ids = args.strip_prefix(&CONTAINER_RM.map(String::from)[..])?;
    (!ids.is_empty() && ids.iter().all(|id| is_container_id(id))).then_some(ids)
}

fn texts(key: &str) -> (Localized, Localized, Localized) {
    match key {
        "build-cache" => (
            loc(
                "Docker build cache",
                "Кэш сборки Docker",
                "Dockeri ehitusvahemälu",
            ),
            loc(
                "Cached layers from image builds. Docker prunes all of it.",
                "Кэшированные слои сборки образов. Docker удалит весь кэш.",
                "Tõmmiste ehitamisel vahemällu salvestatud kihid. Docker kustutab kogu vahemälu.",
            ),
            loc(
                "The next image build is slower because layers are rebuilt.",
                "Следующая сборка образов будет медленнее: слои пересоберутся.",
                "Järgmine tõmmiste ehitamine on aeglasem, sest kihid ehitatakse uuesti.",
            ),
        ),
        "images" => (
            loc(
                "Unused Docker images",
                "Неиспользуемые образы Docker",
                "Kasutamata Dockeri tõmmised",
            ),
            loc(
                "Images not used by any container. Docker prunes all of them, including tagged ones.",
                "Образы, которые не использует ни один контейнер. Docker удалит все, включая с тегами.",
                "Tõmmised, mida ükski konteiner ei kasuta. Docker kustutab kõik, ka sildistatud.",
            ),
            loc(
                "Images are downloaded or rebuilt again when needed.",
                "Образы скачаются или соберутся заново, когда понадобятся.",
                "Tõmmised laaditakse uuesti alla või ehitatakse uuesti, kui neid vaja on.",
            ),
        ),
        "containers" => (
            loc(
                "Stopped Docker containers",
                "Остановленные контейнеры Docker",
                "Peatatud Dockeri konteinerid",
            ),
            loc(
                "Stopped containers and their writable layers.",
                "Остановленные контейнеры и их слои записи.",
                "Peatatud konteinerid ja nende kirjutatavad kihid.",
            ),
            loc(
                "Data stored only inside these containers is lost.",
                "Данные, хранившиеся только внутри этих контейнеров, будут потеряны.",
                "Andmed, mis olid ainult nendes konteinerites, lähevad kaotsi.",
            ),
        ),
        _ => (
            loc(
                "Unused Docker volumes",
                "Неиспользуемые тома Docker",
                "Kasutamata Dockeri andmemahud",
            ),
            loc(
                "Volumes not used by any container. They may hold databases and other data.",
                "Тома, которые не использует ни один контейнер. В них могут быть базы данных и другие данные.",
                "Andmemahud, mida ükski konteiner ei kasuta. Neis võivad olla andmebaasid ja muud andmed.",
            ),
            loc(
                "The data in these volumes is lost permanently.",
                "Данные в этих томах будут потеряны безвозвратно.",
                "Nende andmemahtude andmed lähevad jäädavalt kaotsi.",
            ),
        ),
    }
}

/// True iff `args` is exactly the fixed command of `g`.
fn is_fixed_command(g: &Group, args: &[String]) -> bool {
    g.args.iter().copied().eq(args.iter().map(String::as_str))
}

/// True iff `program args` is one of the commands this strategy emits: a fixed
/// prune, or `container rm` followed by full container ids only.
pub fn is_own_command(program: &str, args: &[String]) -> bool {
    program == "docker"
        && (container_rm_ids(args).is_some()
            || GROUPS
                .iter()
                .any(|g| g.args != CONTAINER_RM && is_fixed_command(g, args)))
}

/// Position of `program args` in the docker clean order (see [`GROUPS`]); 0 for
/// any other command. Any `container rm …` takes the containers' place.
pub fn clean_order(program: &str, args: &[String]) -> usize {
    if program != "docker" {
        return 0;
    }
    GROUPS
        .iter()
        .position(|g| {
            if g.args == CONTAINER_RM {
                args.starts_with(&CONTAINER_RM.map(String::from))
            } else {
                is_fixed_command(g, args)
            }
        })
        .unwrap_or(0)
}

/// Non-empty trimmed lines of a successful `docker args` run; `None` if it failed.
fn list(env: &dyn Env, args: &[&str]) -> Option<Vec<String>> {
    env.run("docker", args, None)
        .ok()
        .filter(|o| o.success)
        .map(|o| {
            o.stdout
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect()
        })
}

/// Ids of the stopped containers; `None` if unreadable or any line is not a full id.
fn stopped_containers(env: &dyn Env) -> Option<Vec<String>> {
    list(env, &STOPPED_IDS).filter(|ids| ids.iter().all(|id| is_container_id(id)))
}

/// One detail line per stopped container: `<id> (<names>)`, or the bare id
/// when its names cannot be read.
fn container_lines(env: &dyn Env, ids: &[String]) -> Vec<Localized> {
    let names = list(env, &STOPPED_NAMES).unwrap_or_default();
    ids.iter()
        .map(|id| {
            let name = names.iter().find_map(|l| {
                let (lid, n) = l.split_once(' ')?;
                (lid == id && !n.trim().is_empty()).then(|| n.trim())
            });
            Localized::plain(match name {
                Some(n) => format!("{id} ({n})"),
                None => id.clone(),
            })
        })
        .collect()
}

/// The container id a detail line shows (its first word).
fn shown_id(line: &Localized) -> &str {
    line.en.split(' ').next().unwrap_or_default()
}

/// Names of the volumes `docker volume prune -a` would remove now; `None` if unreadable.
fn dangling_volumes(env: &dyn Env) -> Option<Vec<String>> {
    list(env, &["volume", "ls", "-q", "-f", "dangling=true"])
}

/// Re-check of a docker command right before it runs. Every command is refused
/// with `NoAccess` unless Docker still points at this Mac. The volume prune is
/// refused if any volume it would remove now was not shown at scan (`shown`);
/// `container rm` unless its ids are exactly the shown ones and all still
/// stopped. A list that cannot be read refuses with `NoAccess`.
pub fn revalidate_command(
    env: &dyn Env,
    args: &[String],
    shown: &[Localized],
) -> Option<BlockReason> {
    if !matches!(endpoint(env), Endpoint::Local) {
        return Some(BlockReason::NoAccess);
    }
    if let Some(ids) = container_rm_ids(args) {
        let shown_ids: Vec<&str> = shown.iter().map(shown_id).collect();
        let same = ids.len() == shown_ids.len()
            && ids.iter().all(|id| shown_ids.contains(&id.as_str()))
            && shown_ids.iter().all(|s| ids.iter().any(|id| id == s));
        if !same {
            return Some(BlockReason::ChangedSinceScan);
        }
        return match stopped_containers(env) {
            None => Some(BlockReason::NoAccess),
            Some(live) if ids.iter().any(|id| !live.contains(id)) => {
                Some(BlockReason::ChangedSinceScan)
            }
            Some(_) => None,
        };
    }
    if !VOLUME_PRUNE
        .iter()
        .copied()
        .eq(args.iter().map(String::as_str))
    {
        return None;
    }
    match dangling_volumes(env) {
        None => Some(BlockReason::NoAccess),
        Some(live) if live.iter().any(|v| !shown.iter().any(|s| s.en == *v)) => {
            Some(BlockReason::ChangedSinceScan)
        }
        Some(_) => None,
    }
}

/// True when Docker.raw is larger than the data it holds by more than the slack.
fn raw_bloated(allocated: u64, sizes_sum: u64) -> bool {
    allocated > sizes_sum.saturating_add(RAW_SLACK)
}

pub fn scan(rule: &Rule, ctx: &ScanCtx, out: &mut dyn FnMut(ScanEvent)) {
    let env = ctx.env;
    let notice = |out: &mut dyn FnMut(ScanEvent), message: Localized| {
        out(ScanEvent::Notice {
            rule_id: rule.id.clone(),
            category: rule.category,
            message,
        });
    };
    match endpoint(env) {
        Endpoint::Local => {}
        Endpoint::Remote(host) => {
            notice(out, remote_host_notice("Docker", &host));
            return;
        }
        Endpoint::Unknown => {
            notice(
                out,
                loc(
                    "Cannot tell which host Docker points at; Docker is skipped",
                    "Не удалось определить, на какой хост указывает Docker; Docker пропущен",
                    "Ei õnnestunud kindlaks teha, millisele masinale Docker osutab; Docker jäeti vahele",
                ),
            );
            return;
        }
    }
    if !env.run("docker", &["info"], None).is_ok_and(|o| o.success) {
        notice(
            out,
            loc(
                "Docker is not running",
                "Docker не запущен",
                "Docker ei tööta",
            ),
        );
        return;
    }
    let Some(df) = env
        .run("docker", &["system", "df", "--format", "{{json .}}"], None)
        .ok()
        .filter(|o| o.success)
    else {
        return;
    };
    let mut sizes_sum = 0u64;
    let mut reclaimable: Vec<(&'static Group, u64)> = Vec::new();
    for line in df.stdout.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let field = |k: &str| v.get(k).and_then(|x| x.as_str());
        let (Some(ty), Some(size), Some(rec)) =
            (field("Type"), field("Size"), field("Reclaimable"))
        else {
            continue;
        };
        let (Some(size), Some(rec)) = (
            parse_docker_size(size),
            parse_docker_size(rec.split(" (").next().unwrap_or(rec)),
        ) else {
            continue;
        };
        sizes_sum = sizes_sum.saturating_add(size);
        if let Some(g) = GROUPS.iter().find(|g| g.ty == ty)
            && rec > 0
        {
            reclaimable.push((g, rec));
        }
    }
    for (g, bytes) in reclaimable {
        let mut args: Vec<String> = g.args.iter().map(|s| s.to_string()).collect();
        let detail = match g.key {
            "volumes" => dangling_volumes(env)
                .unwrap_or_default()
                .into_iter()
                .map(Localized::plain)
                .collect(),
            "containers" => {
                // Removed by the ids shown here, never by a prune of whatever
                // is stopped at clean time.
                let Some(ids) = stopped_containers(env).filter(|ids| !ids.is_empty()) else {
                    continue;
                };
                let lines = container_lines(env, &ids);
                args.extend(ids);
                lines
            }
            _ => Vec::new(),
        };
        let (title, description, after_delete) = texts(g.key);
        out(ScanEvent::Finding(Finding {
            id: format!("{}:{}", rule.id, g.key),
            rule_id: rule.id.clone(),
            category: rule.category,
            risk: g.risk,
            title,
            description,
            after_delete,
            detail,
            bytes,
            size_partial: false,
            blocked: None,
            action: Action::Command {
                program: "docker".into(),
                args,
                env: Vec::new(),
            },
            last_modified: None,
        }));
    }
    let raw = env.home().join(RAW_REL);
    if raw.exists() && raw_bloated(allocated_size(&raw).bytes, sizes_sum) {
        notice(
            out,
            loc(
                "Docker.raw is much larger than the data inside. Restart Docker Desktop to return the space.",
                "Docker.raw намного больше данных внутри. Перезапустите Docker Desktop, чтобы вернуть место.",
                "Docker.raw on palju suurem kui selle sees olevad andmed. Taaskäivitage Docker Desktop, et ruum tagasi saada.",
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_bloat_threshold() {
        assert!(!raw_bloated(6_000_000_000, 1_000_000_000));
        assert!(raw_bloated(6_000_000_001, 1_000_000_000));
        assert!(!raw_bloated(0, 0));
    }
}
