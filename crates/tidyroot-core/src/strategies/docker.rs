//! Docker strategy: reclaimable space per `docker system df` group, cleaned by Docker's own prune commands.

use crate::finding::{Action, Finding, ScanCtx, ScanEvent};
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

struct Group {
    ty: &'static str,
    key: &'static str,
    risk: Risk,
    args: &'static [&'static str],
}

const GROUPS: [Group; 4] = [
    Group {
        ty: "Build Cache",
        key: "build-cache",
        risk: Risk::Green,
        args: &["builder", "prune", "-a", "-f"],
    },
    Group {
        ty: "Images",
        key: "images",
        risk: Risk::Yellow,
        args: &["image", "prune", "-a", "-f"],
    },
    Group {
        ty: "Containers",
        key: "containers",
        risk: Risk::Red,
        args: &["container", "prune", "-f"],
    },
    Group {
        ty: "Local Volumes",
        key: "volumes",
        risk: Risk::Red,
        args: &["volume", "prune", "-a", "-f"],
    },
];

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
                "Piltide ehitamisel vahemällu salvestatud kihid. Docker kustutab kogu vahemälu.",
            ),
            loc(
                "The next image build is slower because layers are rebuilt.",
                "Следующая сборка образов будет медленнее: слои пересоберутся.",
                "Järgmine pildi ehitus on aeglasem, sest kihid ehitatakse uuesti.",
            ),
        ),
        "images" => (
            loc(
                "Unused Docker images",
                "Неиспользуемые образы Docker",
                "Kasutamata Dockeri pildid",
            ),
            loc(
                "Images not used by any container. Docker prunes all of them, including tagged ones.",
                "Образы, которые не использует ни один контейнер. Docker удалит все, включая с тегами.",
                "Pildid, mida ükski konteiner ei kasuta. Docker kustutab kõik, ka sildistatud.",
            ),
            loc(
                "Images are downloaded or rebuilt again when needed.",
                "Образы скачаются или соберутся заново, когда понадобятся.",
                "Pildid laaditakse uuesti alla või ehitatakse uuesti, kui neid vaja on.",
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

/// True iff `program args` is one of the prune commands this strategy emits.
pub fn is_own_command(program: &str, args: &[String]) -> bool {
    program == "docker"
        && GROUPS
            .iter()
            .any(|g| g.args.iter().copied().eq(args.iter().map(String::as_str)))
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
        let detail = if g.key == "volumes" {
            env.run(
                "docker",
                &["volume", "ls", "-q", "-f", "dangling=true"],
                None,
            )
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
            .unwrap_or_default()
        } else {
            Vec::new()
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
                args: g.args.iter().map(|s| s.to_string()).collect(),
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
