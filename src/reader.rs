//! Incremental log reader: only newly appended bytes are parsed, with
//! rotation and truncation detected by device/inode and file size.

use std::fs::{File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    Waiting(String),
    Rotated,
    Truncated,
}

impl Notice {
    pub fn text(&self) -> String {
        match self {
            Notice::Waiting(path) => format!("waiting for {path}"),
            Notice::Rotated => "log rotated".to_string(),
            Notice::Truncated => "log truncated".to_string(),
        }
    }
}

pub struct Poll {
    pub lines: Vec<String>,
    pub notice: Option<Notice>,
}

#[derive(Debug, PartialEq, Eq)]
struct FileId(u64, u64); // device, inode

pub struct LogReader {
    path: PathBuf,
    offset: u64,
    /// Bytes of an unfinished last line, kept for the next poll.
    pending: Vec<u8>,
    id: Option<FileId>,
}

impl LogReader {
    pub fn new(path: impl Into<PathBuf>) -> LogReader {
        LogReader {
            path: path.into(),
            offset: 0,
            pending: Vec::new(),
            id: None,
        }
    }

    /// A reader for the `ssh.log` sibling of a log path, when the file
    /// exists in the same directory.
    pub fn sibling_ssh(ssl_log: &Path) -> Option<LogReader> {
        let ssh = ssl_log.with_file_name("ssh.log");
        ssh.is_file().then(|| LogReader::new(ssh))
    }

    pub fn poll(&mut self) -> io::Result<Poll> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(_) => {
                return Ok(Poll {
                    lines: Vec::new(),
                    notice: Some(Notice::Waiting(self.path.display().to_string())),
                });
            }
        };
        let meta = file.metadata()?;
        let id = file_id(&meta);

        let rotated = matches!((&self.id, &id), (Some(old), Some(new)) if old != new);
        let mut notice = None;
        if rotated {
            // The log was rotated: read the new file from its start.
            self.offset = 0;
            self.pending.clear();
            notice = Some(Notice::Rotated);
        } else if meta.len() < self.offset {
            // The log was truncated: read it again from its start.
            self.offset = 0;
            self.pending.clear();
            notice = Some(Notice::Truncated);
        }
        self.id = id.or(self.id.take());

        file.seek(SeekFrom::Start(self.offset))?;
        let mut fresh = Vec::new();
        file.read_to_end(&mut fresh)?;
        self.offset += fresh.len() as u64;

        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(&fresh);

        let mut lines = Vec::new();
        let pending_from = match data.iter().rposition(|&b| b == b'\n') {
            Some(last_newline) => {
                for chunk in data[..=last_newline].split(|&b| b == b'\n') {
                    if chunk.is_empty() {
                        continue;
                    }
                    let line = String::from_utf8_lossy(chunk);
                    lines.push(line.trim_end_matches('\r').to_string());
                }
                last_newline + 1
            }
            None => 0,
        };
        self.pending = data.split_off(pending_from);

        Ok(Poll { lines, notice })
    }
}

#[cfg(unix)]
fn file_id(meta: &Metadata) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    Some(FileId(meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_id(_meta: &Metadata) -> Option<FileId> {
    // Without device and inode only the size check applies.
    None
}
