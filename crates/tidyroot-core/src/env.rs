//! The only gateway to the OS: commands, processes, Spotlight, clock, home dir.

use std::collections::HashMap;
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

/// When an app was last used, as far as Spotlight can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastUsed {
    At(SystemTime),
    /// No use recorded. From [`Spotlight::last_used`] this means Spotlight has
    /// indexed the bundle and its volume; a raw [`Env::raw_app_last_used`]
    /// value says only that `mdls` returned `(null)`.
    Never,
    /// Spotlight could not answer: a failed call, unparsable output, or no indexing.
    Unknown,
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
    /// Like [`Env::run_env`], with the inherited variables `remove` unset first.
    fn run_clean_env(
        &self,
        program: &str,
        args: &[&str],
        cwd: Option<&Path>,
        envs: &[(&str, &str)],
        remove: &[&str],
    ) -> io::Result<CmdOutput>;
    /// Errors when the process list cannot be enumerated; callers must fail closed.
    fn processes(&self) -> io::Result<Vec<ProcessInfo>>;
    /// Raw `kMDItemLastUsedDate` of `app`: `Never` for `(null)`, even when the
    /// volume is not indexed. Never decide on this value: always go through
    /// [`Spotlight::last_used`], which turns an unindexed `Never` into `Unknown`.
    fn raw_app_last_used(&self, app: &Path) -> LastUsed;
    fn now(&self) -> SystemTime;
    fn applications_dirs(&self) -> Vec<PathBuf>;
    /// The value of environment variable `name`; `None` when unset or not Unicode.
    fn var(&self, name: &str) -> Option<String>;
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
        self.run_clean_env(program, args, cwd, envs, &[])
    }

    fn run_clean_env(
        &self,
        program: &str,
        args: &[&str],
        cwd: Option<&Path>,
        envs: &[(&str, &str)],
        remove: &[&str],
    ) -> io::Result<CmdOutput> {
        let path: OsString = std::env::join_paths(Self::search_dirs())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut cmd = Command::new(program);
        for name in remove {
            cmd.env_remove(name);
        }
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

    fn raw_app_last_used(&self, app: &Path) -> LastUsed {
        let mut cmd = Command::new(MDLS);
        cmd.args(["-raw", "-name", "kMDItemLastUsedDate"]).arg(app);
        match run_command(cmd) {
            Ok(out) if out.success => parse_mdls_last_used(&out.stdout),
            _ => LastUsed::Unknown,
        }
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

    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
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

/// Absolute, so a PATH without `/usr/bin` (GUI launches) cannot hide them.
const MDLS: &str = "/usr/bin/mdls";
const MDUTIL: &str = "/usr/bin/mdutil";
const MDFIND: &str = "/usr/bin/mdfind";

/// Last-use lookups for one scan (or one revalidation), each bundle read at
/// most once. Spotlight's indexing state is read with `mdutil -s <volume>`
/// through [`Env::run`], once per volume, the first time an app on that volume
/// reports `(null)`; then whether Spotlight has indexed the bundle itself, with
/// `mdfind`. The bundle's `kMDItemDateAdded` is read with `mdls`. All go
/// through [`Env::run`].
pub struct Spotlight<'a> {
    env: &'a dyn Env,
    /// An app added (installed) at most this long ago counts as recently used.
    recent: Duration,
    indexed: HashMap<PathBuf, bool>,
    seen: HashMap<PathBuf, LastUsed>,
}

impl<'a> Spotlight<'a> {
    pub fn new(env: &'a dyn Env, recent: Duration) -> Self {
        Spotlight {
            env,
            recent,
            indexed: HashMap::new(),
            seen: HashMap::new(),
        }
    }

    /// The last use of `app`, a symlink read at its resolved target:
    /// - `Unknown` if the target cannot be resolved or Spotlight cannot answer;
    /// - a `(null)` last use is `Never` only if Spotlight indexes the volume and
    ///   has indexed the bundle itself ([`Spotlight::bundle_indexed`]),
    ///   otherwise `Unknown`;
    /// - an app added within `recent` before now counts as used when it was
    ///   added (`At(date_added)`), unless its last use is later.
    pub fn last_used(&mut self, app: &Path) -> LastUsed {
        if let Some(l) = self.seen.get(app) {
            return *l;
        }
        let l = self.read(app);
        self.seen.insert(app.to_path_buf(), l);
        l
    }

    fn read(&mut self, app: &Path) -> LastUsed {
        let target = match std::fs::symlink_metadata(app) {
            Ok(m) if m.file_type().is_symlink() => match std::fs::canonicalize(app) {
                Ok(t) => t,
                Err(_) => return LastUsed::Unknown,
            },
            _ => app.to_path_buf(),
        };
        let last = match self.env.raw_app_last_used(&target) {
            LastUsed::Never
                if volume_of(&target).is_some_and(|v| self.indexed(v))
                    && self.bundle_indexed(&target) =>
            {
                LastUsed::Never
            }
            LastUsed::Never | LastUsed::Unknown => return LastUsed::Unknown,
            at @ LastUsed::At(_) => at,
        };
        let now = self.env.now();
        let recent = |t: SystemTime| now.duration_since(t).map_or(true, |age| age <= self.recent);
        match (last, self.date_added(&target)) {
            (LastUsed::At(t), Some(added)) if added > t && recent(added) => LastUsed::At(added),
            (LastUsed::Never, Some(added)) if recent(added) => LastUsed::At(added),
            (last, _) => last,
        }
    }

    /// True iff `mdfind -onlyin <parent> 'kMDItemFSName == "<name>"'` lists
    /// exactly `app`'s path: Spotlight has indexed the bundle itself (`mdls`
    /// alone cannot tell: it computes attributes of unindexed items from the
    /// file system). A name with `"` or `\` is never indexed.
    fn bundle_indexed(&self, app: &Path) -> bool {
        let (Some(dir), Some(name), Some(path)) = (
            app.parent().and_then(Path::to_str),
            app.file_name().and_then(|n| n.to_str()),
            app.to_str(),
        ) else {
            return false;
        };
        if name.contains(['"', '\\']) {
            return false;
        }
        let query = format!("kMDItemFSName == \"{name}\"");
        self.env
            .run(MDFIND, &["-onlyin", dir, &query], None)
            .is_ok_and(|o| o.success && o.stdout.lines().any(|l| l == path))
    }

    /// `kMDItemDateAdded` of `app`; `None` if `(null)` or it cannot be read.
    fn date_added(&self, app: &Path) -> Option<SystemTime> {
        let args = ["-raw", "-name", "kMDItemDateAdded", app.to_str()?];
        let out = self.env.run(MDLS, &args, None).ok()?;
        out.success.then(|| parse_mdls_date(&out.stdout)).flatten()
    }

    fn indexed(&mut self, volume: PathBuf) -> bool {
        let env = self.env;
        *self.indexed.entry(volume).or_insert_with_key(|vol| {
            vol.to_str().is_some_and(|v| {
                env.run(MDUTIL, &["-s", v], None)
                    .is_ok_and(|o| o.success && o.stdout.contains("Indexing enabled"))
            })
        })
    }
}

/// Mount point of the volume holding `path`.
fn volume_of(path: &Path) -> Option<PathBuf> {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statfs` is plain old data; all-zero is a valid value.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated and `st` is a valid out-pointer for the call.
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    // SAFETY: the kernel fills `f_mntonname` with a NUL-terminated string.
    let name = unsafe { CStr::from_ptr(st.f_mntonname.as_ptr()) };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(name.to_bytes())))
}

/// Maps `mdls -raw` output: `(null)` is `Never`, a date is `At`, anything else `Unknown`.
pub(crate) fn parse_mdls_last_used(s: &str) -> LastUsed {
    if s.trim() == "(null)" {
        return LastUsed::Never;
    }
    parse_mdls_date(s).map_or(LastUsed::Unknown, LastUsed::At)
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
    fn maps_mdls_output_to_last_used() {
        assert_eq!(parse_mdls_last_used("(null)\n"), LastUsed::Never);
        assert_eq!(
            parse_mdls_last_used("1970-01-02 00:00:00 +0000"),
            LastUsed::At(SystemTime::UNIX_EPOCH + Duration::from_secs(86400))
        );
        assert_eq!(parse_mdls_last_used(""), LastUsed::Unknown);
        assert_eq!(parse_mdls_last_used("garbage"), LastUsed::Unknown);
    }

    #[test]
    fn rejects_null_and_garbage() {
        assert!(parse_mdls_date("(null)").is_none());
        assert!(parse_mdls_date("").is_none());
        assert!(parse_mdls_date("2026-13-21 16:52:21 +0000").is_none());
        assert!(parse_mdls_date("2026-12-21 16:52:21").is_none());
    }
}
