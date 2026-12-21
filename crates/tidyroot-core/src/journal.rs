use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashedItem {
    pub finding_id: String,
    pub original: PathBuf,
    pub in_trash: PathBuf,
    pub bytes: u64,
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

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Items Tidyroot moved to the Trash in a session. Malformed lines are skipped.
pub fn trashed_in_session(session_file: &Path) -> io::Result<Vec<TrashedItem>> {
    let reader = BufReader::new(File::open(session_file)?);
    let mut items = Vec::new();
    for line in reader.lines() {
        let Ok(line) = line else { continue };
        if let Ok(StoredLine {
            event: JournalEvent::Trashed(item),
        }) = serde_json::from_str(&line)
        {
            items.push(item);
        }
    }
    Ok(items)
}

/// The newest `session-*.jsonl` in `log_dir` (names sort chronologically).
pub fn latest_session(log_dir: &Path) -> Option<PathBuf> {
    fs::read_dir(log_dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name();
            let n = n.to_string_lossy();
            n.starts_with("session-") && n.ends_with(".jsonl")
        })
        .map(|e| e.path())
        .max()
}
