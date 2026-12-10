//! Record of the update download in progress (`<data_dir>/update-download.json`), so that the
//! temporary file of a download stopped by a crash or a kill, in a folder the user chose, is
//! removed at the next start (ADR-047).
//!
//! The record holds the destination and the process id, which together give the only names the
//! download may have used (`<name>.<pid>-<n>.part`, `crate::outbound`). It is written before the
//! download starts and removed once the download has ended (its temporary file then removed by its
//! own guard). At startup, before any download can run, [`take`] reads and removes the record; then,
//! on a background thread, [`Orphans::remove`] removes the regular files of that folder with those
//! names, never a link, and never a file changed in the last [`MIN_AGE`] (another NetSift process
//! sharing the data folder may be writing it: the record is then written back for a later start,
//! unless a new download has recorded itself meanwhile).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::outbound::is_part_name;

/// Name of the record in the data directory.
pub(crate) const FILE_NAME: &str = "update-download.json";
/// The record is a few hundred bytes.
const MAX_BYTES: u64 = 16 * 1024;
/// A temporary file changed more recently may belong to a download still running.
pub(crate) const MIN_AGE: Duration = Duration::from_mins(5);

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    /// Destination of the download.
    dest: PathBuf,
    /// Process that downloaded it.
    pid: u32,
}

fn record_path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE_NAME)
}

/// Records a download to `dest` by this process (before its temporary file can exist).
pub(crate) async fn record(data_dir: &Path, dest: &Path) -> std::io::Result<()> {
    let record = Record {
        dest: dest.to_owned(),
        pid: std::process::id(),
    };
    let bytes = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
    tokio::fs::write(record_path(data_dir), bytes).await
}

/// Forgets the download once it has ended (its temporary file already removed or renamed).
pub(crate) async fn clear(data_dir: &Path) {
    match tokio::fs::remove_file(record_path(data_dir)).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!("cannot remove the record of the update download: {e}"),
    }
}

/// Temporary files of a download stopped by a crash, taken from the record by [`take`].
#[derive(Debug)]
pub(crate) struct Orphans {
    data_dir: PathBuf,
    record: Record,
}

/// Takes the record of a download stopped by a crash, and removes it (a malformed record too).
/// Reads one small file of the data folder; call it at startup, before any download can run, then
/// [`Orphans::remove`] off the startup path: listing the folder the user chose can be slow.
pub(crate) fn take(data_dir: &Path) -> Option<Orphans> {
    let path = record_path(data_dir);
    let record = read(&path);
    if record.is_some() || path.exists() {
        // Unreadable or malformed: useless.
        let _ = std::fs::remove_file(&path);
    }
    Some(Orphans {
        data_dir: data_dir.to_owned(),
        record: record?,
    })
}

impl Orphans {
    /// Removes the temporary files (see the module). If one was too recent, the record is written
    /// back for a later start, unless a new download has recorded itself meanwhile. Blocking;
    /// returns how many files were removed.
    pub(crate) fn remove(self, now: SystemTime) -> usize {
        let (removed, kept) = remove_parts(&self.record, now);
        if kept > 0 {
            restore(&self.data_dir, &self.record);
        }
        removed
    }
}

/// Writes a record back, never over the record of a download started since `take`.
fn restore(data_dir: &Path, record: &Record) {
    use std::io::Write as _;
    let Ok(bytes) = serde_json::to_vec(record) else {
        return;
    };
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(record_path(data_dir));
    if let Ok(mut file) = file {
        let _ = file.write_all(&bytes);
    }
}

/// [`take`] then [`Orphans::remove`]: the files removed.
#[cfg(test)]
pub(crate) fn remove_orphans(data_dir: &Path, now: SystemTime) -> usize {
    take(data_dir).map_or(0, |orphans| orphans.remove(now))
}

fn read(path: &Path) -> Option<Record> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut bytes).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Removes the regular files named like the record's temporary files and old enough; returns
/// how many were removed and how many were too recent.
fn remove_parts(record: &Record, now: SystemTime) -> (usize, usize) {
    let (Some(dir), Some(dest_name)) = (
        record.dest.parent(),
        record.dest.file_name().and_then(|n| n.to_str()),
    ) else {
        return (0, 0);
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let (mut removed, mut kept) = (0, 0);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !is_part_name(name, dest_name, record.pid) {
            continue;
        }
        // `DirEntry::metadata` does not follow links: a link is never removed nor followed.
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.file_type().is_file() {
            continue;
        }
        let recent = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_none_or(|age| age < MIN_AGE);
        if recent {
            kept += 1;
        } else if std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    (removed, kept)
}
