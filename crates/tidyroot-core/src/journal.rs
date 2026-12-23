use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::i18n::Localized;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashedItem {
    pub finding_id: String,
    pub original: PathBuf,
    pub in_trash: PathBuf,
    pub bytes: u64,
    /// Identity (`st_dev`, `st_ino`) of `in_trash` right after trashing; purge
    /// removes an item only if it still matches. `None` in older journals.
    #[serde(default)]
    pub dev: Option<u64>,
    #[serde(default)]
    pub ino: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum JournalEvent {
    Trashed(TrashedItem),
    Deleted {
        finding_id: String,
        path: PathBuf,
        bytes: u64,
    },
    CommandRun {
        finding_id: String,
        program: String,
        args: Vec<String>,
        /// Variables set for the command; absent in older journals.
        #[serde(default)]
        env: Vec<(String, String)>,
        success: bool,
        stderr: String,
    },
    Skipped {
        finding_id: String,
        reason: String,
    },
    Purged {
        path: PathBuf,
    },
    /// Something the user should know about an action that otherwise completed.
    Notice {
        finding_id: String,
        message: Localized,
    },
    /// An action was attempted (or could not be attempted) and did not complete.
    Failed {
        finding_id: String,
        error: String,
    },
}

#[derive(Serialize)]
struct Line<'a> {
    ts: String,
    #[serde(flatten)]
    event: &'a JournalEvent,
}

#[derive(Deserialize)]
struct StoredLine {
    #[serde(flatten)]
    event: JournalEvent,
}

pub struct Journal {
    path: PathBuf,
    file: File,
}

impl Journal {
    /// Creates `log_dir` (recursively) and a fresh `session-YYYYMMDD-HHMMSS.jsonl` in it.
    /// An existing file is never overwritten: `-2`, `-3`, ... is appended instead.
    pub fn create(log_dir: &Path) -> io::Result<Journal> {
        fs::create_dir_all(log_dir)?;
        let now = OffsetDateTime::now_utc();
        let stamp = now
            .format(format_description!(
                "[year][month][day]-[hour][minute][second]"
            ))
            .map_err(io::Error::other)?;
        let mut n = 1u32;
        loop {
            let name = if n == 1 {
                format!("session-{stamp}.jsonl")
            } else {
                format!("session-{stamp}-{n}.jsonl")
            };
            let path = log_dir.join(name);
            match OpenOptions::new().append(true).create_new(true).open(&path) {
                Ok(file) => return Ok(Journal { path, file }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
                Err(e) => return Err(e),
            }
        }
    }

    /// Appends one JSON line (with an RFC 3339 UTC timestamp) and flushes it to disk.
    pub fn record(&mut self, event: &JournalEvent) -> io::Result<()> {
        let ts = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(io::Error::other)?;
        let mut line = serde_json::to_string(&Line { ts, event }).map_err(io::Error::other)?;
        line.push('\n');
        self.file.write_all(line.as_bytes())?;
        self.file.flush()?;
        self.file.sync_data()
    }

    /// Test helper: a journal over an existing file opened read-only, so `record` fails.
    #[cfg(test)]
    pub(crate) fn unwritable(path: &Path) -> io::Result<Journal> {
        let file = OpenOptions::new().read(true).open(path)?;
        Ok(Journal {
            path: path.to_path_buf(),
            file,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Items Tidyroot moved to the Trash in a session. Lines that are not valid
/// journal JSON (or not valid UTF-8) are skipped; I/O errors are returned.
pub fn trashed_in_session(session_file: &Path) -> io::Result<Vec<TrashedItem>> {
    let reader = BufReader::new(File::open(session_file)?);
    let mut items = Vec::new();
    for line in reader.split(b'\n') {
        let line = line?;
        if let Ok(StoredLine {
            event: JournalEvent::Trashed(item),
        }) = serde_json::from_slice(&line)
        {
            items.push(item);
        }
    }
    Ok(items)
}

/// Sort key `(stamp, n)` of `session-YYYYMMDD-HHMMSS[-N].jsonl`; no suffix means 1.
fn session_key(name: &str) -> Option<(String, u32)> {
    let rest = name.strip_prefix("session-")?.strip_suffix(".jsonl")?;
    let (stamp, n) = match rest.get(15..) {
        None | Some("") => (rest, 1),
        Some(suffix) => (rest.get(..15)?, suffix.strip_prefix('-')?.parse().ok()?),
    };
    let (date, time) = stamp.split_once('-')?;
    let digits = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_digit());
    (digits(date, 8) && digits(time, 6)).then(|| (stamp.to_string(), n))
}

/// All `session-*.jsonl` in `log_dir`, newest first by `(timestamp, collision suffix)`.
fn sessions_newest_first(log_dir: &Path) -> Vec<PathBuf> {
    let Ok(dir) = fs::read_dir(log_dir) else {
        return Vec::new();
    };
    let mut sessions: Vec<_> = dir
        .filter_map(Result::ok)
        .filter_map(|e| {
            let key = session_key(e.file_name().to_str()?)?;
            Some((key, e.path()))
        })
        .collect();
    sessions.sort_by(|a, b| b.cmp(a));
    sessions.into_iter().map(|(_, p)| p).collect()
}

/// The newest `session-*.jsonl` in `log_dir`, ordered by `(timestamp, collision suffix)`.
pub fn latest_session(log_dir: &Path) -> Option<PathBuf> {
    sessions_newest_first(log_dir).into_iter().next()
}

/// The newest session that moved at least one item to the Trash (so a later
/// purge-only or empty session does not hide it); `None` if there is none.
pub fn latest_trash_session(log_dir: &Path) -> io::Result<Option<PathBuf>> {
    for session in sessions_newest_first(log_dir) {
        if !trashed_in_session(&session)?.is_empty() {
            return Ok(Some(session));
        }
    }
    Ok(None)
}
