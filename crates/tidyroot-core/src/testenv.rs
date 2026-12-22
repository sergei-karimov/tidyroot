//! In-memory `Env` for tests.

use crate::env::{CmdOutput, Env, LastUsed, ProcessInfo, run_command};
use crate::strategies::worktrees::format_date;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::SystemTime;

/// One `run`/`run_env`/`run_clean_env` call seen by a [`FakeEnv`], in call order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRun {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// Inherited variables the call unset.
    pub removed: Vec<String>,
}

pub struct FakeEnv {
    home: PathBuf,
    runs: Mutex<Vec<RecordedRun>>,
    commands: Vec<(String, Vec<String>, CmdOutput)>,
    whiches: Vec<String>,
    processes: Mutex<Vec<ProcessInfo>>,
    process_error: bool,
    last_used: Vec<(PathBuf, LastUsed)>,
    bundle_attrs: Vec<(PathBuf, BundleAttrs)>,
    now: Option<SystemTime>,
    applications_dirs: Vec<PathBuf>,
    vars: Vec<(String, String)>,
}

impl FakeEnv {
    pub fn new(home: &Path) -> FakeEnv {
        FakeEnv {
            home: home.to_path_buf(),
            runs: Mutex::new(Vec::new()),
            commands: Vec::new(),
            whiches: Vec::new(),
            processes: Mutex::new(Vec::new()),
            process_error: false,
            last_used: Vec::new(),
            bundle_attrs: Vec::new(),
            now: None,
            applications_dirs: Vec::new(),
            vars: Vec::new(),
        }
    }

    /// Registers a canned result for `program` whose args start with `args_prefix`.
    /// The first registered match wins.
    pub fn with_command(mut self, program: &str, args_prefix: &[&str], out: CmdOutput) -> Self {
        self.commands.push((
            program.to_string(),
            args_prefix.iter().map(|s| s.to_string()).collect(),
            out,
        ));
        self
    }

    pub fn with_which(mut self, cmd: &str) -> Self {
        self.whiches.push(cmd.to_string());
        self
    }

    pub fn with_process(self, exe: impl Into<PathBuf>) -> Self {
        self.add_process(exe);
        self
    }

    /// Makes `processes()` fail, to test fail-closed behavior.
    pub fn with_process_error(mut self) -> Self {
        self.process_error = true;
        self
    }

    pub fn with_last_used(self, app: &Path, t: SystemTime) -> Self {
        self.with_last_use(app, LastUsed::At(t))
    }

    /// Sets what `raw_app_last_used(app)` returns; unset apps give `Never` (`(null)`).
    /// The first registered value wins.
    pub fn with_last_use(mut self, app: &Path, last: LastUsed) -> Self {
        self.last_used.push((app.to_path_buf(), last));
        self
    }

    /// Makes `mdfind -onlyin <parent> 'kMDItemFSName == "<name>"'` not list
    /// `app`: Spotlight has not indexed the bundle itself. Unset bundles are listed.
    pub fn with_unindexed_bundle(mut self, app: &Path) -> Self {
        self.attrs_mut(app).indexed = false;
        self
    }

    /// Sets the `kMDItemDateAdded` `mdls` reports for `app`; unset bundles give `(null)`.
    pub fn with_date_added(mut self, app: &Path, t: SystemTime) -> Self {
        self.attrs_mut(app).added = Some(t);
        self
    }

    fn attrs_mut(&mut self, app: &Path) -> &mut BundleAttrs {
        let i = match self.bundle_attrs.iter().position(|(a, _)| a == app) {
            Some(i) => i,
            None => {
                self.bundle_attrs
                    .push((app.to_path_buf(), BundleAttrs::default()));
                self.bundle_attrs.len() - 1
            }
        };
        &mut self.bundle_attrs[i].1
    }

    pub fn with_now(mut self, t: SystemTime) -> Self {
        self.now = Some(t);
        self
    }

    pub fn with_applications_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.applications_dirs.push(dir.into());
        self
    }

    /// Sets environment variable `name` as `var` reports it; unset names give `None`.
    /// The first registered value wins: a later `with_var` for the same name is ignored.
    /// A passthrough git inherits it, unless the call removes it.
    pub fn with_var(mut self, name: &str, value: &str) -> Self {
        self.vars.push((name.to_string(), value.to_string()));
        self
    }

    /// Every command run so far, in call order.
    pub fn runs(&self) -> Vec<RecordedRun> {
        self.runs.lock().unwrap().clone()
    }

    /// Adds a running process after construction.
    pub fn add_process(&self, exe: impl Into<PathBuf>) {
        let mut procs = self.processes.lock().unwrap();
        let pid = procs.len() as u32 + 1;
        procs.push(ProcessInfo {
            pid,
            exe: exe.into(),
        });
    }
}

const MDLS: &str = "/usr/bin/mdls";
const MDFIND: &str = "/usr/bin/mdfind";

/// What a [`FakeEnv`] Spotlight (`mdls`, `mdfind`) says about one bundle.
#[derive(Clone, Copy)]
struct BundleAttrs {
    indexed: bool,
    added: Option<SystemTime>,
}

impl Default for BundleAttrs {
    fn default() -> Self {
        BundleAttrs {
            indexed: true,
            added: None,
        }
    }
}

impl FakeEnv {
    fn attrs(&self, app: &Path) -> BundleAttrs {
        self.bundle_attrs
            .iter()
            .find(|(a, _)| a == app)
            .map_or_else(BundleAttrs::default, |(_, b)| *b)
    }

    /// Answers `mdls -raw -name kMDItemDateAdded <app>`.
    fn mdls(&self, args: &[&str]) -> Option<CmdOutput> {
        let ["-raw", "-name", "kMDItemDateAdded", app] = args else {
            return None;
        };
        let added = self.attrs(Path::new(app)).added;
        Some(ok(added.map_or_else(|| "(null)".to_string(), mdls_date)))
    }

    /// Answers `mdfind -onlyin <dir> 'kMDItemFSName == "<name>"'`: lists
    /// `<dir>/<name>` unless it was registered with `with_unindexed_bundle`.
    fn mdfind(&self, args: &[&str]) -> Option<CmdOutput> {
        let ["-onlyin", dir, query] = args else {
            return None;
        };
        let name = query
            .strip_prefix("kMDItemFSName == \"")?
            .strip_suffix('"')?;
        let app = Path::new(dir).join(name);
        Some(ok(if self.attrs(&app).indexed {
            format!("{}\n", app.display())
        } else {
            String::new()
        }))
    }
}

fn ok(stdout: String) -> CmdOutput {
    CmdOutput {
        success: true,
        stdout,
        stderr: String::new(),
    }
}

/// `YYYY-MM-DD HH:MM:SS +0000`, as `mdls -raw` prints dates.
fn mdls_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (h, m, s) = (secs % 86400 / 3600, secs % 3600 / 60, secs % 60);
    format!("{} {h:02}:{m:02}:{s:02} +0000", format_date(t))
}

impl Env for FakeEnv {
    fn home(&self) -> &Path {
        &self.home
    }

    fn which(&self, cmd: &str) -> Option<PathBuf> {
        (cmd == "git" || self.whiches.iter().any(|c| c == cmd))
            .then(|| self.home.join("bin").join(cmd))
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

    /// Records `envs` and `remove`; canned results ignore them. A passthrough
    /// git inherits the `with_var` variables minus `remove`, then gets `envs` set.
    fn run_clean_env(
        &self,
        program: &str,
        args: &[&str],
        cwd: Option<&Path>,
        envs: &[(&str, &str)],
        remove: &[&str],
    ) -> io::Result<CmdOutput> {
        self.runs.lock().unwrap().push(RecordedRun {
            program: program.to_string(),
            args: args.iter().map(|a| a.to_string()).collect(),
            env: envs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            removed: remove.iter().map(|r| r.to_string()).collect(),
        });
        if let Some((_, _, out)) = self.commands.iter().find(|(p, prefix, _)| {
            p == program
                && args.len() >= prefix.len()
                && prefix.iter().zip(args).all(|(a, b)| a == b)
        }) {
            return Ok(out.clone());
        }
        let spotlight = match program {
            MDLS => self.mdls(args),
            MDFIND => self.mdfind(args),
            _ => None,
        };
        if let Some(out) = spotlight {
            return Ok(out);
        }
        if program == "git" {
            let mut cmd = Command::new("git");
            let inherited = self
                .vars
                .iter()
                .filter(|(k, _)| !remove.contains(&k.as_str()));
            cmd.args(args)
                .envs(inherited.map(|(k, v)| (k, v)))
                .env("GIT_CONFIG_GLOBAL", self.home.join(".gitconfig"))
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .envs(envs.iter().copied());
            if let Some(cwd) = cwd {
                cmd.current_dir(cwd);
            }
            return run_command(cmd);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("FakeEnv: unregistered command {program} {args:?}"),
        ))
    }

    fn processes(&self) -> io::Result<Vec<ProcessInfo>> {
        if self.process_error {
            return Err(io::Error::other("FakeEnv: process list unavailable"));
        }
        Ok(self.processes.lock().unwrap().clone())
    }

    fn raw_app_last_used(&self, app: &Path) -> LastUsed {
        self.last_used
            .iter()
            .find(|(a, _)| a == app)
            .map_or(LastUsed::Never, |(_, l)| *l)
    }

    fn now(&self) -> SystemTime {
        self.now.unwrap_or_else(SystemTime::now)
    }

    fn applications_dirs(&self) -> Vec<PathBuf> {
        self.applications_dirs.clone()
    }

    fn var(&self, name: &str) -> Option<String> {
        self.vars
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    }
}
