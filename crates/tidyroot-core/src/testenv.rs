//! In-memory `Env` for tests.

use crate::env::{CmdOutput, Env, LastUsed, ProcessInfo, run_command};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::SystemTime;

/// One `run`/`run_env` call seen by a [`FakeEnv`], in call order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRun {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

pub struct FakeEnv {
    home: PathBuf,
    runs: Mutex<Vec<RecordedRun>>,
    commands: Vec<(String, Vec<String>, CmdOutput)>,
    whiches: Vec<String>,
    processes: Mutex<Vec<ProcessInfo>>,
    process_error: bool,
    last_used: Vec<(PathBuf, LastUsed)>,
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

    /// Records `envs`; canned results ignore them, and a passthrough git gets them set.
    fn run_env(
        &self,
        program: &str,
        args: &[&str],
        cwd: Option<&Path>,
        envs: &[(&str, &str)],
    ) -> io::Result<CmdOutput> {
        self.runs.lock().unwrap().push(RecordedRun {
            program: program.to_string(),
            args: args.iter().map(|a| a.to_string()).collect(),
            env: envs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        });
        if let Some((_, _, out)) = self.commands.iter().find(|(p, prefix, _)| {
            p == program
                && args.len() >= prefix.len()
                && prefix.iter().zip(args).all(|(a, b)| a == b)
        }) {
            return Ok(out.clone());
        }
        if program == "git" {
            let mut cmd = Command::new("git");
            cmd.args(args)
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
