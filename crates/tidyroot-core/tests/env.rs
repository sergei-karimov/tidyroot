use std::path::Path;
use std::time::{Duration, SystemTime};
use tidyroot_core::testenv::FakeEnv;
use tidyroot_core::{CmdOutput, Env, ProcessInfo, SystemEnv, is_app_running};

fn p(s: &str) -> ProcessInfo {
    ProcessInfo {
        pid: 1,
        exe: s.into(),
    }
}

fn ok() -> CmdOutput {
    CmdOutput {
        success: true,
        stdout: "out".into(),
        stderr: String::new(),
    }
}

#[test]
fn running_app_matches_main_exe() {
    assert!(is_app_running(
        &[p(
            "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"
        )],
        "Visual Studio Code"
    ));
}

#[test]
fn running_app_matches_nested_helper() {
    assert!(is_app_running(
        &[p(
            "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"
        )],
        "Claude"
    ));
}

#[test]
fn running_app_ignores_bare_helpers() {
    assert!(!is_app_running(
        &[p(
            "/Applications/Claude.app/Contents/Helpers/chrome-native-host"
        )],
        "Claude"
    ));
}

#[test]
fn running_app_no_prefix_confusion() {
    assert!(!is_app_running(
        &[p("/Applications/Claude Beta.app/Contents/MacOS/x")],
        "Claude"
    ));
}

#[test]
fn fake_env_command_prefix() {
    let e = FakeEnv::new(Path::new("/h")).with_command("docker", &["info"], ok());
    assert!(
        e.run("docker", &["info", "--format", "x"], None)
            .unwrap()
            .success
    );
    let err = e.run("docker", &["ps"], None).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(
        e.run("nope", &[], None).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
fn fake_env_git_passes_through() {
    let e = FakeEnv::new(Path::new("/h"));
    assert!(e.run("git", &["--version"], None).unwrap().success);
    let e = e.with_command("git", &["--version"], ok());
    assert_eq!(e.run("git", &["--version"], None).unwrap().stdout, "out");
}

#[test]
fn fake_env_data() {
    let t = SystemTime::UNIX_EPOCH + Duration::from_secs(5);
    let e = FakeEnv::new(Path::new("/h"))
        .with_which("docker")
        .with_process("/Applications/A.app/Contents/MacOS/A")
        .with_last_used(Path::new("/Applications/A.app"), t)
        .with_now(t)
        .with_applications_dir("/Applications");
    assert_eq!(e.home(), Path::new("/h"));
    assert_eq!(
        e.which("docker"),
        Some(Path::new("/h/bin/docker").to_path_buf())
    );
    assert_eq!(e.which("zzz"), None);
    assert!(e.which("git").is_some());
    assert_eq!(e.processes().len(), 1);
    e.add_process("/x/y");
    assert_eq!(e.processes().len(), 2);
    assert_eq!(e.app_last_used(Path::new("/Applications/A.app")), Some(t));
    assert_eq!(e.app_last_used(Path::new("/Applications/B.app")), None);
    assert_eq!(e.now(), t);
    assert_eq!(
        e.applications_dirs(),
        vec![Path::new("/Applications").to_path_buf()]
    );
}

#[test]
fn fake_env_is_send_sync() {
    fn assert_ss<T: Send + Sync>() {}
    assert_ss::<FakeEnv>();
    assert_ss::<SystemEnv>();
}

#[test]
fn system_env_runs_echo() {
    let e = SystemEnv::new();
    assert_eq!(e.run("echo", &["hi"], None).unwrap().stdout.trim(), "hi");
}
