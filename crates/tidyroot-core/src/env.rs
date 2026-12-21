//! The only gateway to the OS: commands, processes, Spotlight, clock, home dir.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub exe: PathBuf,
}

pub trait Env: Send + Sync {
    fn home(&self) -> &Path;
    fn which(&self, cmd: &str) -> Option<PathBuf>;
    fn run(&self, program: &str, args: &[&str], cwd: Option<&Path>) -> io::Result<CmdOutput>;
    /// Like [`Env::run`], with `envs` set for the child process.
    fn run_env(
        &self,
        program: &str,
        args: &[&str],
        cwd: Option<&Path>,
        envs: &[(&str, &str)],
    ) -> io::Result<CmdOutput>;
    /// Errors when the process list cannot be enumerated; callers must fail closed.
    fn processes(&self) -> io::Result<Vec<ProcessInfo>>;
    fn app_last_used(&self, app: &Path) -> Option<SystemTime>;
    fn now(&self) -> SystemTime;
    fn applications_dirs(&self) -> Vec<PathBuf>;
}

/// True iff some process runs from `{app_name}.app` (main executable or a
/// nested helper app under `Contents/Frameworks`).
pub fn is_app_running(processes: &[ProcessInfo], app_name: &str) -> bool {
    let main = format!("/{app_name}.app/Contents/MacOS/");
    let nested = format!("/{app_name}.app/Contents/Frameworks/");
    processes.iter().any(|p| {
        let s = p.exe.to_string_lossy();
        s.contains(&main)
            || s.find(&nested).is_some_and(|i| {
                let rest = &s[i + nested.len()..];
                rest.contains(".app/Contents/MacOS/")
            })
    })
}

const EXTRA_PATH: [&str; 2] = ["/opt/homebrew/bin", "/usr/local/bin"];

pub struct SystemEnv {
    home: PathBuf,
}

impl SystemEnv {
    pub fn new() -> SystemEnv {
        SystemEnv {
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_default(),
        }
    }

    fn search_dirs() -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        for extra in EXTRA_PATH {
            let extra = PathBuf::from(extra);
            if !dirs.contains(&extra) {
                dirs.push(extra);
            }
        }
        dirs
    }
}

impl Default for SystemEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl Env for SystemEnv {
    fn home(&self) -> &Path {
        &self.home
    }

    fn which(&self, cmd: &str) -> Option<PathBuf> {
        use std::os::unix::fs::PermissionsExt;
        Self::search_dirs()
            .into_iter()
            .map(|d| d.join(cmd))
            .find(|c| {
                c.metadata()
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
    }

    fn run(&self, program: &str, args: &[&str], cwd: Option<&Path>) -> io::Result<CmdOutput> {
        self.run_env(program, args, cwd, &[])
    }

    fn run_env(
        &self,
        program: &str,
        args: &[&str],
        cwd: Option<&Path>,
        envs: &[(&str, &str)],
    ) -> io::Result<CmdOutput> {
        let path: OsString = std::env::join_paths(Self::search_dirs())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut cmd = Command::new(program);
        cmd.args(args).env("PATH", &path).envs(envs.iter().copied());
        if let Some(cwd) = cwd {
            cmd.current_dir(cwd);
        }
        run_command(cmd)
    }

    fn processes(&self) -> io::Result<Vec<ProcessInfo>> {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
        let mut sys = System::new().map_err(|e| io::Error::other(e.to_string()))?;
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::Always)
                .with_cmd(UpdateKind::Always),
        );
        let procs: Vec<ProcessInfo> = sys
            .processes()
            .iter()
            .filter_map(|(pid, p)| {
                let exe = match p.exe() {
                    Some(e) => e.to_path_buf(),
                    None => {
                        let first = Path::new(p.cmd().first()?);
                        if !first.is_absolute() {
                            return None;
                        }
                        first.to_path_buf()
                    }
                };
                Some(ProcessInfo {
                    pid: pid.as_u32(),
                    exe,
                })
            })
            .collect();
        if procs.is_empty() {
            return Err(io::Error::other("process list is empty"));
        }
        Ok(procs)
    }

    fn app_last_used(&self, app: &Path) -> Option<SystemTime> {
        let out = Command::new("mdls")
            .args(["-raw", "-name", "kMDItemLastUsedDate"])
            .arg(app)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_mdls_date(&String::from_utf8_lossy(&out.stdout))
    }

    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn applications_dirs(&self) -> Vec<PathBuf> {
        vec![
            PathBuf::from("/Applications"),
            self.home.join("Applications"),
        ]
    }
}

/// Runs a prepared command and captures its output.
pub(crate) fn run_command(mut cmd: Command) -> io::Result<CmdOutput> {
    let out = cmd.output()?;
    Ok(CmdOutput {
        success: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// Parses `YYYY-MM-DD HH:MM:SS +0000`; `(null)` and malformed input give `None`.
pub(crate) fn parse_mdls_date(s: &str) -> Option<SystemTime> {
    let s = s.trim();
    let (date, rest) = s.split_once(' ')?;
    let (time, offset) = rest.split_once(' ')?;
    let mut d = date.split('-');
    let (y, m, day): (i64, i64, i64) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let mut t = time.split(':');
    let (h, mi, sec): (i64, i64, i64) = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
    );
    if d.next().is_some() || t.next().is_some() {
        return None;
    }
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let sign = match offset.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    if offset.len() != 5 || !offset[1..].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let off =
        sign * (offset[1..3].parse::<i64>().ok()? * 3600 + offset[3..5].parse::<i64>().ok()? * 60);
    // days since 1970-01-01 (Howard Hinnant's algorithm)
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + h * 3600 + mi * 60 + sec - off;
    u64::try_from(secs)
        .ok()
        .map(|s| SystemTime::UNIX_EPOCH + Duration::from_secs(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(t: SystemTime) -> u64 {
        t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()
    }

    #[test]
    fn parses_mdls_date() {
        assert_eq!(
            secs(parse_mdls_date("2026-12-21 16:52:21 +0000").unwrap()),
            1_797_871_941
        );
        assert_eq!(
            secs(parse_mdls_date("1970-01-02 00:00:00 +0000\n").unwrap()),
            86400
        );
        assert_eq!(
            secs(parse_mdls_date("1970-01-01 02:00:00 +0200").unwrap()),
            0
        );
    }

    #[test]
    fn rejects_null_and_garbage() {
        assert!(parse_mdls_date("(null)").is_none());
        assert!(parse_mdls_date("").is_none());
        assert!(parse_mdls_date("2026-13-21 16:52:21 +0000").is_none());
        assert!(parse_mdls_date("2026-12-21 16:52:21").is_none());
    }
}
