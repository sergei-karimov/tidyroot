use std::fs;
use tidyroot_core::env::CmdOutput;
use tidyroot_core::i18n::Lang;
use tidyroot_core::rules::{Risk, Rule, parse_rules};
use tidyroot_core::strategies::docker::parse_docker_size;
use tidyroot_core::strategies::{brew, docker, ollama};
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{
    Action, BlockReason, Config, Finding, ScanCtx, ScanEvent, SkipReason, revalidate,
};

/// The detail lines of `f` in `lang`.
fn lines(f: &Finding, lang: Lang) -> Vec<String> {
    f.detail.iter().map(|d| d.get(lang).to_string()).collect()
}

fn rule(id: &str, kind: &str) -> Rule {
    let src = format!(
        r#"[[rule]]
id = "{id}"
category = "docker_vm"
risk = "yellow"
title = {{ en = "t" }}
description = {{ en = "d" }}
after_delete = {{ en = "a" }}
kind = {{ type = "{kind}" }}
"#
    );
    parse_rules(&src).unwrap().remove(0)
}

fn ok(s: &str) -> CmdOutput {
    CmdOutput {
        success: true,
        stdout: s.into(),
        stderr: String::new(),
    }
}

fn fail() -> CmdOutput {
    CmdOutput {
        success: false,
        stdout: String::new(),
        stderr: "boom".into(),
    }
}

fn run(
    scan: fn(&Rule, &ScanCtx, &mut dyn FnMut(ScanEvent)),
    r: &Rule,
    env: &FakeEnv,
) -> (Vec<Finding>, Vec<String>) {
    let config = Config::default_for(tidyroot_core::Env::home(env));
    let ctx = ScanCtx {
        env,
        config: &config,
    };
    let (mut f, mut n) = (Vec::new(), Vec::new());
    scan(r, &ctx, &mut |e| match e {
        ScanEvent::Finding(x) => f.push(x),
        ScanEvent::Notice { message, .. } => n.push(message.get(Lang::En).to_string()),
    });
    (f, n)
}

#[test]
fn parses_docker_sizes() {
    assert_eq!(parse_docker_size("1.098GB"), Some(1_098_000_000));
    assert_eq!(parse_docker_size("32.77kB"), Some(32_770));
    assert_eq!(parse_docker_size("0B"), Some(0));
    assert_eq!(parse_docker_size("5KB"), Some(5_000));
    assert_eq!(parse_docker_size("2MB"), Some(2_000_000));
    assert_eq!(parse_docker_size("1TB"), Some(1_000_000_000_000));
    assert_eq!(parse_docker_size("abc"), None);
    assert_eq!(parse_docker_size("12"), None);
    assert_eq!(parse_docker_size(""), None);
}

#[test]
fn docker_not_running_gives_notice() {
    let home = tempfile::tempdir().unwrap();
    let env = FakeEnv::new(home.path())
        .with_which("docker")
        .with_command(
            "docker",
            &["context", "inspect"],
            ok("unix:///var/run/docker.sock\n"),
        )
        .with_command("docker", &["info"], fail());
    let (f, n) = run(docker::scan, &rule("docker", "docker"), &env);
    assert!(f.is_empty());
    assert_eq!(n, vec!["Docker is not running".to_string()]);
}

const DF: &str = r#"{"Type":"Images","Size":"3GB","Reclaimable":"1GB (90%)"}
{"Type":"Containers","Size":"10MB","Reclaimable":"0B (0%)"}
{"Type":"Local Volumes","Size":"1GB","Reclaimable":"500MB (50%)"}
not json at all
{"Type":"Build Cache","Size":"2GB","Reclaimable":"2GB"}
"#;

const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// A local Docker (unix socket context) reporting `df`, with stopped containers
/// `ID_A` (named `web`) and `ID_B` (name unreadable).
fn docker_env(home: &std::path::Path, df: &str) -> FakeEnv {
    FakeEnv::new(home)
        .with_which("docker")
        .with_command(
            "docker",
            &["context", "inspect"],
            ok("unix:///var/run/docker.sock\n"),
        )
        .with_command("docker", &["info"], ok(""))
        .with_command(
            "docker",
            &["ps", "-a", "-q"],
            ok(&format!("{ID_A}\n{ID_B}\n")),
        )
        .with_command(
            "docker",
            &["ps", "-a", "--no-trunc"],
            ok(&format!("{ID_A} web\n")),
        )
        .with_command("docker", &["system", "df"], ok(df))
        .with_command("docker", &["volume", "ls"], ok("vol_a\nvol_b\n"))
}

#[test]
fn docker_groups_with_risks() {
    let home = tempfile::tempdir().unwrap();
    let env = docker_env(home.path(), DF);
    let (f, n) = run(docker::scan, &rule("docker", "docker"), &env);
    assert!(n.is_empty());
    let by = |id: &str| f.iter().find(|x| x.id == id).unwrap();
    assert_eq!(f.len(), 3);
    let img = by("docker:images");
    assert_eq!(img.title.get(Lang::Et), "Kasutamata Dockeri tõmmised");
    assert_eq!((img.risk, img.bytes), (Risk::Yellow, 1_000_000_000));
    assert_eq!(
        img.action,
        Action::Command {
            program: "docker".into(),
            args: ["image", "prune", "-a", "-f"].map(String::from).to_vec(),
            env: Vec::new(),
        }
    );
    let bc = by("docker:build-cache");
    assert_eq!((bc.risk, bc.bytes), (Risk::Green, 2_000_000_000));
    assert_eq!(
        bc.action,
        Action::Command {
            program: "docker".into(),
            args: ["builder", "prune", "-a", "-f"].map(String::from).to_vec(),
            env: Vec::new(),
        }
    );
    let vol = by("docker:volumes");
    assert_eq!((vol.risk, vol.bytes), (Risk::Red, 500_000_000));
    assert_eq!(lines(vol, Lang::Ru), ["vol_a", "vol_b"]);
    assert_eq!(
        vol.action,
        Action::Command {
            program: "docker".into(),
            args: ["volume", "prune", "-a", "-f"].map(String::from).to_vec(),
            env: Vec::new(),
        }
    );
    assert!(f.iter().all(|x| x.id != "docker:containers"));
    for x in &f {
        for l in [&x.title, &x.description, &x.after_delete] {
            let et = l.get(Lang::Et).to_lowercase();
            assert!(!et.contains("pilt") && !et.contains("pildi"), "{et}");
        }
        assert!(x.title.ru.is_some() && x.title.et.is_some());
        assert!(x.description.ru.is_some() && x.description.et.is_some());
        assert!(x.after_delete.ru.is_some() && x.after_delete.et.is_some());
    }
}

#[test]
fn docker_containers_are_red() {
    let home = tempfile::tempdir().unwrap();
    let df = r#"{"Type":"Containers","Size":"10MB","Reclaimable":"10MB (100%)"}"#;
    let env = docker_env(home.path(), df);
    let (f, _) = run(docker::scan, &rule("docker", "docker"), &env);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].risk, Risk::Red);
    assert_eq!(
        f[0].action,
        Action::Command {
            program: "docker".into(),
            args: ["container", "rm", ID_A, ID_B].map(String::from).to_vec(),
            env: Vec::new(),
        }
    );
    assert_eq!(
        lines(&f[0], Lang::En),
        [format!("{ID_A} (web)"), ID_B.to_string()]
    );
    let ps: Vec<_> = env
        .runs()
        .into_iter()
        .filter(|r| r.args.first().is_some_and(|a| a == "ps") && r.args.contains(&"-q".into()))
        .collect();
    assert_eq!(
        ps[0].args,
        [
            "ps",
            "-a",
            "-q",
            "--no-trunc",
            "-f",
            "status=exited",
            "-f",
            "status=created",
            "-f",
            "status=dead"
        ]
    );
}

#[test]
fn docker_unreadable_container_list_gives_no_container_finding() {
    let home = tempfile::tempdir().unwrap();
    let df = r#"{"Type":"Containers","Size":"10MB","Reclaimable":"10MB (100%)"}"#;
    let env = FakeEnv::new(home.path())
        .with_which("docker")
        .with_command("docker", &["ps", "-a", "-q"], fail())
        .with_command(
            "docker",
            &["context", "inspect"],
            ok("unix:///var/run/docker.sock\n"),
        )
        .with_command("docker", &["info"], ok(""))
        .with_command("docker", &["system", "df"], ok(df));
    let (f, _) = run(docker::scan, &rule("docker", "docker"), &env);
    assert!(f.is_empty(), "{f:?}");
}

/// Scans `r` locally, then re-checks every finding against `remote`.
fn revalidate_against(
    r: &Rule,
    local: &[Finding],
    remote: &FakeEnv,
) -> Vec<Result<(), SkipReason>> {
    let config = Config::default_for(tidyroot_core::Env::home(remote));
    let ctx = ScanCtx {
        env: remote,
        config: &config,
    };
    local.iter().map(|f| revalidate(f, r, &ctx)).collect()
}

fn no_access() -> Result<(), SkipReason> {
    Err(SkipReason::Blocked(BlockReason::NoAccess))
}

const ALL_GROUPS: &str = r#"{"Type":"Images","Size":"3GB","Reclaimable":"1GB (90%)"}
{"Type":"Containers","Size":"10MB","Reclaimable":"10MB (100%)"}
{"Type":"Local Volumes","Size":"1GB","Reclaimable":"500MB (50%)"}
{"Type":"Build Cache","Size":"2GB","Reclaimable":"2GB"}
"#;

#[test]
fn docker_host_tcp_is_skipped() {
    let home = tempfile::tempdir().unwrap();
    let r = rule("docker", "docker");
    let env = docker_env(home.path(), ALL_GROUPS).with_var("DOCKER_HOST", "tcp://10.0.0.5:2376");
    let (f, n) = run(docker::scan, &r, &env);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(
        n,
        ["Docker points at a remote host (tcp://10.0.0.5:2376); Tidyroot only cleans this Mac"]
    );
    assert!(env.runs().is_empty(), "{:?}", env.runs());
    let local = docker_env(home.path(), ALL_GROUPS);
    let (shown, _) = run(docker::scan, &r, &local);
    assert_eq!(shown.len(), 4);
    let remote = docker_env(home.path(), ALL_GROUPS).with_var("DOCKER_HOST", "tcp://10.0.0.5:2376");
    assert_eq!(
        revalidate_against(&r, &shown, &remote),
        vec![no_access(); 4]
    );
    assert!(remote.runs().is_empty(), "{:?}", remote.runs());
}

#[test]
fn docker_context_ssh_is_skipped() {
    let home = tempfile::tempdir().unwrap();
    let r = rule("docker", "docker");
    let ssh = |home: &std::path::Path| {
        FakeEnv::new(home)
            .with_which("docker")
            .with_command(
                "docker",
                &["context", "inspect"],
                ok("ssh://me@build-box\n"),
            )
            .with_command("docker", &[], ok(ALL_GROUPS))
    };
    let env = ssh(home.path());
    let (f, n) = run(docker::scan, &r, &env);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(
        n,
        ["Docker points at a remote host (ssh://me@build-box); Tidyroot only cleans this Mac"]
    );
    let other: Vec<_> = env
        .runs()
        .into_iter()
        .filter(|x| x.args.first().is_none_or(|a| a != "context"))
        .collect();
    assert!(other.is_empty(), "{other:?}");
    let (shown, _) = run(docker::scan, &r, &docker_env(home.path(), ALL_GROUPS));
    assert_eq!(shown.len(), 4);
    let remote = ssh(home.path());
    assert_eq!(
        revalidate_against(&r, &shown, &remote),
        vec![no_access(); 4]
    );
    assert!(
        remote
            .runs()
            .iter()
            .all(|x| x.args.first().is_some_and(|a| a == "context")),
        "{:?}",
        remote.runs()
    );
    // An endpoint that cannot be read is not assumed local.
    let unreadable = FakeEnv::new(home.path())
        .with_which("docker")
        .with_command("docker", &["context", "inspect"], fail())
        .with_command("docker", &[], ok(ALL_GROUPS));
    assert!(run(docker::scan, &r, &unreadable).0.is_empty());
    assert_eq!(
        revalidate_against(&r, &shown, &unreadable),
        vec![no_access(); 4]
    );
}

#[test]
fn docker_host_unix_is_scanned() {
    let home = tempfile::tempdir().unwrap();
    let env = docker_env(home.path(), ALL_GROUPS)
        .with_var("DOCKER_HOST", "unix:///Users/me/.docker/run/docker.sock");
    let (f, n) = run(docker::scan, &rule("docker", "docker"), &env);
    assert!(n.is_empty(), "{n:?}");
    assert_eq!(f.len(), 4);
}

#[test]
fn docker_missing_raw_no_notice() {
    let home = tempfile::tempdir().unwrap();
    let env = docker_env(home.path(), DF);
    let (_, n) = run(docker::scan, &rule("docker", "docker"), &env);
    assert!(n.is_empty());
}

#[test]
fn brew_cache_finding() {
    let home = tempfile::tempdir().unwrap();
    let cache = home.path().join("Library/Caches/Homebrew");
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("x"), vec![1u8; 1024 * 1024]).unwrap();
    let env = FakeEnv::new(home.path()).with_which("brew").with_command(
        "brew",
        &["--cache"],
        ok(&format!("{}\n", cache.display())),
    );
    let (f, _) = run(brew::scan, &rule("brew", "brew"), &env);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].id, "brew:cache");
    assert_eq!(f[0].risk, Risk::Green);
    assert!(f[0].bytes >= 1024 * 1024);
    assert_eq!(
        f[0].action,
        Action::Command {
            program: "brew".into(),
            args: ["cleanup", "--prune=all", "-s"].map(String::from).to_vec(),
            env: vec![("HOMEBREW_NO_AUTOREMOVE".into(), "1".into())],
        }
    );
}

#[test]
fn brew_failures_and_empty_give_nothing() {
    let home = tempfile::tempdir().unwrap();
    let r = rule("brew", "brew");
    let env = FakeEnv::new(home.path()).with_command("brew", &["--cache"], fail());
    assert!(run(brew::scan, &r, &env).0.is_empty());
    let missing = home.path().join("nope");
    let env = FakeEnv::new(home.path()).with_command(
        "brew",
        &["--cache"],
        ok(&format!("{}\n", missing.display())),
    );
    assert!(run(brew::scan, &r, &env).0.is_empty());
    let empty = home.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    let env = FakeEnv::new(home.path()).with_command(
        "brew",
        &["--cache"],
        ok(&format!("{}\n", empty.display())),
    );
    assert!(run(brew::scan, &r, &env).0.is_empty());
}

#[test]
fn brew_protected_cache_skipped() {
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    fs::write(ssh.join("k"), vec![1u8; 4096]).unwrap();
    let env = FakeEnv::new(home.path()).with_command(
        "brew",
        &["--cache"],
        ok(&format!("{}\n", ssh.display())),
    );
    assert!(run(brew::scan, &rule("brew", "brew"), &env).0.is_empty());
}

#[test]
fn ollama_models() {
    let home = tempfile::tempdir().unwrap();
    let out = "NAME ID SIZE MODIFIED\nqwen2.5-coder:7b abc 4.7 GB 2 months ago\nbroken row\nsmall:1b def 637 MB 3 days ago\n";
    let env =
        FakeEnv::new(home.path())
            .with_which("ollama")
            .with_command("ollama", &["list"], ok(out));
    let (f, _) = run(ollama::scan, &rule("ollama", "ollama"), &env);
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].id, "ollama:qwen2.5-coder:7b");
    assert_eq!(f[0].bytes, 4_700_000_000);
    assert_eq!(f[0].risk, Risk::Yellow);
    assert_eq!(
        f[0].action,
        Action::Command {
            program: "ollama".into(),
            args: vec!["rm".into(), "qwen2.5-coder:7b".into()],
            env: Vec::new(),
        }
    );
    assert_eq!(f[1].bytes, 637_000_000);
}

#[test]
fn ollama_not_running_notice() {
    let home = tempfile::tempdir().unwrap();
    let env =
        FakeEnv::new(home.path())
            .with_which("ollama")
            .with_command("ollama", &["list"], fail());
    let (f, n) = run(ollama::scan, &rule("ollama", "ollama"), &env);
    assert!(f.is_empty());
    assert_eq!(n.len(), 1);
    assert!(n[0].contains("Ollama is not running"));
}

fn ollama_env(home: &std::path::Path) -> FakeEnv {
    FakeEnv::new(home).with_which("ollama").with_command(
        "ollama",
        &["list"],
        ok("NAME ID SIZE MODIFIED\nllama3:8b abc 4.7 GB 2 months ago\n"),
    )
}

#[test]
fn ollama_remote_host_is_skipped() {
    let home = tempfile::tempdir().unwrap();
    let r = rule("ollama", "ollama");
    let (shown, _) = run(ollama::scan, &r, &ollama_env(home.path()));
    assert_eq!(shown.len(), 1);
    for host in ["http://gpu-box:11434", "gpu-box", "10.0.0.7:11434"] {
        let env = ollama_env(home.path()).with_var("OLLAMA_HOST", host);
        let (f, n) = run(ollama::scan, &r, &env);
        assert!(f.is_empty(), "{host}: {f:?}");
        assert_eq!(
            n,
            [format!(
                "Ollama points at a remote host ({host}); Tidyroot only cleans this Mac"
            )]
        );
        assert_eq!(revalidate_against(&r, &shown, &env), vec![no_access()]);
        assert!(env.runs().is_empty(), "{host}: {:?}", env.runs());
    }
}

#[test]
fn ollama_localhost_with_port_is_scanned() {
    let home = tempfile::tempdir().unwrap();
    let r = rule("ollama", "ollama");
    let (shown, _) = run(ollama::scan, &r, &ollama_env(home.path()));
    for host in [
        "localhost:11434",
        "http://localhost:11434",
        "127.0.0.1",
        "https://127.0.0.1:11434/",
        "::1",
        "[::1]:11434",
        "http://[::1]:11434",
        "LOCALHOST",
        // Bind-all addresses: the client still reaches this Mac.
        "0.0.0.0",
        "0.0.0.0:11434",
        "http://0.0.0.0:11434",
        "[::]",
        "[::]:11434",
        "http://[::]:11434",
    ] {
        let env = ollama_env(home.path()).with_var("OLLAMA_HOST", host);
        let (f, n) = run(ollama::scan, &r, &env);
        assert!(n.is_empty(), "{host}: {n:?}");
        assert_eq!(f.len(), 1, "{host}");
        assert_eq!(revalidate_against(&r, &shown, &env), vec![Ok(())], "{host}");
    }
}

#[test]
fn docker_host_empty_counts_as_unset() {
    let home = tempfile::tempdir().unwrap();
    let env = docker_env(home.path(), ALL_GROUPS).with_var("DOCKER_HOST", "");
    let (f, n) = run(docker::scan, &rule("docker", "docker"), &env);
    assert!(n.is_empty(), "{n:?}");
    assert_eq!(f.len(), 4);
}

#[test]
fn docker_unknown_endpoint_notice_in_all_languages() {
    let home = tempfile::tempdir().unwrap();
    let env = FakeEnv::new(home.path())
        .with_which("docker")
        .with_command("docker", &["context", "inspect"], fail())
        .with_command("docker", &[], ok(ALL_GROUPS));
    let config = Config::default_for(home.path());
    let ctx = ScanCtx {
        env: &env,
        config: &config,
    };
    let mut notices = Vec::new();
    let mut findings = 0;
    docker::scan(&rule("docker", "docker"), &ctx, &mut |e| match e {
        ScanEvent::Finding(_) => findings += 1,
        ScanEvent::Notice { message, .. } => notices.push(message),
    });
    assert_eq!(findings, 0);
    assert_eq!(notices.len(), 1);
    let m = &notices[0];
    assert_eq!(
        [m.get(Lang::En), m.get(Lang::Ru), m.get(Lang::Et)],
        [
            "Cannot tell which host Docker points at; Docker is skipped",
            "Не удалось определить, на какой хост указывает Docker; Docker пропущен",
            "Ei õnnestunud kindlaks teha, millisele masinale Docker osutab; Docker jäeti vahele",
        ]
    );
    assert!(m.ru.is_some() && m.et.is_some());
}

#[test]
fn remote_host_notice_names_product_in_all_languages() {
    let home = tempfile::tempdir().unwrap();
    let config = Config::default_for(home.path());
    let docker = docker_env(home.path(), ALL_GROUPS).with_var("DOCKER_HOST", "tcp://box:2376");
    let ollama = ollama_env(home.path()).with_var("OLLAMA_HOST", "box:11434");
    type Scan = fn(&Rule, &ScanCtx, &mut dyn FnMut(ScanEvent));
    let cases: [(&FakeEnv, Scan, &str, &str); 2] = [
        (&docker, docker::scan, "Docker", "tcp://box:2376"),
        (&ollama, ollama::scan, "Ollama", "box:11434"),
    ];
    for (env, scan, product, host) in cases {
        let ctx = ScanCtx {
            env,
            config: &config,
        };
        let mut notices = Vec::new();
        scan(&rule("x", "docker"), &ctx, &mut |e| {
            if let ScanEvent::Notice { message, .. } = e {
                notices.push(message);
            }
        });
        assert_eq!(notices.len(), 1, "{product}");
        let m = &notices[0];
        assert_eq!(
            [m.get(Lang::En), m.get(Lang::Ru), m.get(Lang::Et)].map(String::from),
            [
                format!(
                    "{product} points at a remote host ({host}); Tidyroot only cleans this Mac"
                ),
                format!(
                    "{product} указывает на удалённый хост ({host}); Tidyroot очищает только этот Mac"
                ),
                format!(
                    "{product} osutab kaugmasinale ({host}); Tidyroot puhastab ainult seda Maci"
                ),
            ]
        );
    }
}
