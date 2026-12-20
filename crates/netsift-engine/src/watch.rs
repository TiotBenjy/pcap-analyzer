//! Watching a folder of chunks while a capture tool writes it (P5.14, ADR-041).
//!
//! [`Watch::run`] polls a folder (dumpcap `-b`, tcpdump `-C` / `-G`) and appends its new *closed*
//! chunks to a session with [`crate::append_files`] (ADR-040):
//!
//! - **listing only**: each pass lists the folder (names, sizes, modification times, never the
//!   content), non-recursively, at most [`WatchSettings::max_files`] files; hidden files (name
//!   starting with `.`, temporary files of copy and sync tools) are ignored;
//! - **open files**: among the files named like captures, the newest by modification time and the
//!   last in natural name order (`cap.pcap10` after `cap.pcap9`) are the ones the capture tool may
//!   be writing (both: a clock step, a file dated in the future or a compression after rotation can
//!   make them differ). They are never opened, not even probed, until newer files take their
//!   place. Any other file is read only once its size and modification time are the same as at
//!   the previous listing, and, with [`WatchSettings::settle`], for that long (folders filled by a
//!   copy or sync tool);
//! - **reused names**: a ring (tcpdump `-C -W`, tcpdump `-G` with a name pattern that repeats)
//!   rewrites files already read. When the newest capture is such a file, it is the one being
//!   written and the last by name is closed; the rewritten files are new chunks once closed
//!   ([`crate::append`] tells new content from a modification by its first packet). Ties on the
//!   modification time (coarse timestamps) go to such a file;
//! - **smaller names**: the first lap of a tcpdump `-G` pattern can go back to a smaller name
//!   never read (`cap-59` then `cap-00`). Once the newest capture, of the same name pattern,
//!   appeared as the last by name stopped changing, or grew after it, the tool writes it and the
//!   last by name is closed. Until then, the closed files newer than the last by name wait for
//!   it (it would precede them), so that no chunk starts before the end of the session; they are
//!   read together, ordered by first packet. Captures dated like the newest (coarse timestamps)
//!   are open too, and so is always the newest uncompressed capture (a compressor may be writing
//!   the newest file and the last by name);
//! - **compression after the rotation**: a compressed file (`.gz`, `.zst`, `.lz4`) is never read
//!   while its uncompressed original is listed (the compressor may be writing it), nor when it is
//!   a copy of a chunk read (same name without the suffix, same modification time, as `gzip` and
//!   `zstd` keep it); otherwise the append compares its first packet with the chunks read;
//! - **grouping**: a pass appends every new closed file at once, and never less than
//!   [`WatchSettings::interval`] after the end of the previous append, because each append runs
//!   the end-of-import steps again over the whole session (ADR-040). Files that arrive during an
//!   append are thus read together by the next one;
//! - **finish** ([`Watch::finish`]): the files still new are appended once unchanged for
//!   [`WatchSettings::finish_settle`], the files the capture tool may be writing included, without
//!   waiting for the interval; files that keep changing for [`WatchSettings::finish_wait`] are
//!   left out. Then the watch ends;
//! - **errors**: a folder that cannot be listed, a refused chunk ([`AppendRefusal`]), a failed
//!   append (disk full...) end the watch with a [`WatchError`]; the session keeps what was
//!   appended (an append that fails leaves it `incomplete`, ADR-040).
//!
//! Wall-clock time ([`WatchClock`]) only schedules the passes; the analysis only knows packet
//! time. The clock is injected so that tests do not wait.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netsift_capture::chunkset::{self, DEFAULT_MAX_FILES};
use netsift_store::finalize::SESSION_FINALIZERS;
use netsift_store::query::chunks_page;
use netsift_store::{
    Catalog, ChunkStatus, PageRequest, Session, SessionId, SessionState, StoreError, Upgrade,
};

use crate::append::{AppendRefusal, AppendReport, append_files};
use crate::error::EngineError;
use crate::options::{CancelToken, IngestOptions, Progress};

/// Default minimal delay between the end of an append and the start of the next one.
pub const DEFAULT_INTERVAL: Duration = Duration::from_mins(1);
/// Bounds accepted by the API and the CLI for [`WatchSettings::interval`].
pub const MIN_INTERVAL: Duration = Duration::from_secs(5);
pub const MAX_INTERVAL: Duration = Duration::from_hours(24);
/// Default period of the folder listing.
pub const DEFAULT_POLL: Duration = Duration::from_secs(5);
/// Upper bound accepted by the API and the CLI for [`WatchSettings::settle`].
pub const MAX_SETTLE: Duration = Duration::from_hours(1);
/// Default of [`WatchSettings::finish_settle`].
pub const FINISH_SETTLE: Duration = Duration::from_secs(10);
/// Default of [`WatchSettings::finish_wait`].
pub const FINISH_WAIT: Duration = Duration::from_mins(1);

/// Longest wait of [`SystemClock::sleep`] between two checks of its wake condition.
const SLEEP_SLICE: Duration = Duration::from_millis(100);
/// Chunk rows read per query when loading the files of the session.
const CHUNK_PAGE: u32 = 1000;
/// Consecutive listings that may fail (network share briefly unreachable) before the watch ends
/// with [`WatchError::FolderUnavailable`].
pub const MAX_LISTING_FAILURES: u32 = 3;
/// Compression suffixes of a capture file name (`netsift_capture` naming).
const COMPRESSION_SUFFIXES: [&str; 3] = [".gz", ".zst", ".lz4"];
/// Extensions of capture files, also with a tcpdump `-C` number (`cap.pcap1`).
const CAPTURE_EXTENSIONS: [&str; 4] = ["pcap", "pcapng", "cap", "dmp"];

/// Settings of a watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchSettings {
    /// Minimal delay between the end of an append and the start of the next one.
    pub interval: Duration,
    /// Period of the folder listing.
    pub poll: Duration,
    /// Time a closed file must keep the same size and modification time before it is read
    /// (zero: read as soon as a newer file exists).
    pub settle: Duration,
    /// Files listed at most; past it the watch ends ([`WatchError::TooManyFiles`]).
    pub max_files: usize,
    /// When finishing: time a file, the one the capture tool wrote last included, must keep the
    /// same size and modification time before it is read (at least `settle`).
    pub finish_settle: Duration,
    /// When finishing: longest wait for the files that keep changing (a capture still running);
    /// past it they are left out.
    pub finish_wait: Duration,
}

impl Default for WatchSettings {
    fn default() -> Self {
        Self {
            interval: DEFAULT_INTERVAL,
            poll: DEFAULT_POLL,
            settle: Duration::ZERO,
            max_files: DEFAULT_MAX_FILES,
            finish_settle: FINISH_SETTLE,
            finish_wait: FINISH_WAIT,
        }
    }
}

/// Wall clock of a watch: schedules the passes, never used by the analysis.
pub trait WatchClock: Send + Sync {
    /// Monotonic time since an arbitrary origin.
    fn now(&self) -> Duration;
    /// Current UTC time in nanoseconds (status timestamps).
    fn utc_ns(&self) -> i64;
    /// Waits `duration`, or less once `wake` returns true.
    fn sleep(&self, duration: Duration, wake: &dyn Fn() -> bool);
}

/// The system clock.
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl WatchClock for SystemClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    fn utc_ns(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(0)
    }

    fn sleep(&self, duration: Duration, wake: &dyn Fn() -> bool) {
        let start = Instant::now();
        while !wake() {
            let left = duration.saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(SLEEP_SLICE));
        }
    }
}

/// Why a watch ended on its own.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WatchError {
    /// The folder is gone, unmounted, not a folder or cannot be listed.
    #[error("the folder cannot be listed: {reason}")]
    FolderUnavailable { reason: String },
    /// The folder holds more files than [`WatchSettings::max_files`].
    #[error("the folder holds more than {max} files")]
    TooManyFiles { max: usize },
    /// A new chunk was refused by the append (overlap, link types...).
    #[error("{0}")]
    Refused(AppendRefusal),
    /// The new chunks belong to several chunk sets (two capture tools write the folder).
    #[error("the new chunks belong to several chunk sets")]
    MultipleGroups,
    /// The append running was cancelled (the session keeps what it read, `incomplete`).
    #[error("the append was cancelled")]
    Cancelled,
    /// The append failed after it started (disk full, I/O or database error): the session is
    /// `incomplete` with what was written.
    #[error("the append failed: {reason}")]
    AppendFailed { reason: String },
    /// The session was deleted, or its files are missing.
    #[error("the session no longer exists")]
    SessionGone,
}

impl WatchError {
    /// Stable identifier (API problem types, UI messages): `folder-unavailable`,
    /// `too-many-files`, `append-<refusal code>`, `multiple-groups`, `cancelled`,
    /// `append-failed`, `session-gone`.
    pub fn code(&self) -> String {
        match self {
            Self::FolderUnavailable { .. } => "folder-unavailable".to_owned(),
            Self::TooManyFiles { .. } => "too-many-files".to_owned(),
            Self::Refused(r) => format!("append-{}", r.code()),
            Self::MultipleGroups => "multiple-groups".to_owned(),
            Self::Cancelled => "cancelled".to_owned(),
            Self::AppendFailed { .. } => "append-failed".to_owned(),
            Self::SessionGone => "session-gone".to_owned(),
        }
    }

    /// File name concerned, when one is (never a path).
    pub fn file(&self) -> Option<&str> {
        match self {
            Self::Refused(r) => r.chunk(),
            _ => None,
        }
    }
}

/// What a watch did so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchStatus {
    /// Passes done (folder listings).
    pub passes: u64,
    /// UTC time of the last pass, nanoseconds.
    pub last_pass_ns: Option<i64>,
    /// UTC time of the end of the last append, nanoseconds.
    pub last_append_ns: Option<i64>,
    /// Appends done (successful or cancelled).
    pub appends: u64,
    /// Chunk files read by these appends.
    pub chunks_added: u64,
    /// New files of the folder not appended yet (the open file excluded): closed files waiting
    /// for the next append, or files not settled yet.
    pub pending: usize,
    /// Name of the file the capture tool is writing, not read while it may be (when finishing,
    /// read once unchanged).
    pub open_file: Option<String>,
    /// An append is running.
    pub appending: bool,
    /// The watch was asked to finish ([`Watch::finish`]): it appends the last files, then ends.
    pub finishing: bool,
}

/// End of a watch: what it did, and the error that ended it (`None`: stopped by the caller).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchOutcome {
    pub status: WatchStatus,
    pub error: Option<WatchError>,
}

/// Callbacks of a watch, on the thread of [`Watch::run`].
pub trait WatchObserver {
    /// After each pass, and when an append starts.
    fn status(&mut self, _status: &WatchStatus) {}
    /// Before an append: false postpones it to the next pass (another import runs).
    fn may_append(&mut self) -> bool {
        true
    }
    /// Progress of the append running, as given by [`crate::append`].
    fn progress(&mut self, _progress: &Progress) {}
    /// End of an append (refusals included).
    fn appended(&mut self, _result: &Result<AppendReport, EngineError>) {}
}

/// Observer that ignores everything.
impl WatchObserver for () {}

/// One file of a folder listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedFile {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    /// Modification time, nanoseconds since the Unix epoch, when available.
    pub mtime_ns: Option<i64>,
}

impl ListedFile {
    fn key(&self) -> (PathBuf, u64, Option<i64>) {
        (self.path.clone(), self.size, self.mtime_ns)
    }
}

/// Files of a folder as the watch sees them: those the capture tool may be writing, and the
/// others (closed), in natural name order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderFiles {
    pub closed: Vec<ListedFile>,
    /// Newest capture by modification time and last capture by name (one file when they agree).
    pub open: Vec<ListedFile>,
}

impl FolderFiles {
    /// Paths of the closed files.
    pub fn closed_paths(&self) -> Vec<PathBuf> {
        self.closed.iter().map(|f| f.path.clone()).collect()
    }
}

/// Lists `folder` twice, `pause` apart, and splits its files into the open ones (see the
/// module) and the closed ones that did not change between the two listings, without those that
/// wait for a file held open for its name ([`OpenFiles::held`]). Only file metadata is read.
/// Used before an import that starts a watch.
pub fn folder_files(
    folder: &Path,
    max_files: usize,
    pause: Duration,
) -> Result<FolderFiles, WatchError> {
    let first = list_folder(folder, max_files)?;
    std::thread::sleep(pause);
    let mut files = list_folder(folder, max_files)?;
    let seen = |f: &ListedFile| {
        let before = first.iter().find(|p| p.path == f.path);
        Some(Seen {
            first: if before.is_some() { 1 } else { 2 },
            changed: if before == Some(f) { 1 } else { 2 },
        })
    };
    let open_at = open_files(&files, &|_| false, &seen);
    let mut open = Vec::new();
    let mut closed = Vec::new();
    let waits: Vec<bool> = files.iter().map(|f| open_at.waits(&files, f)).collect();
    for (i, f) in files.drain(..).enumerate() {
        if open_at.indices.contains(&i) {
            open.push(f);
        } else if first.contains(&f) && !waits.get(i).copied().unwrap_or(true) {
            closed.push(f);
        }
    }
    Ok(FolderFiles { closed, open })
}

/// Regular files of `folder` (symlinks to regular files inside the folder included, hidden files
/// excluded), in natural name order, without reading them. A link that leads out of the folder
/// is not listed, as in an inventory ([`chunkset::resolves_inside`]).
pub fn list_folder(folder: &Path, max_files: usize) -> Result<Vec<ListedFile>, WatchError> {
    let unavailable = |e: std::io::Error| WatchError::FolderUnavailable {
        reason: e.kind().to_string(),
    };
    if !fs::metadata(folder).map_err(unavailable)?.is_dir() {
        return Err(WatchError::FolderUnavailable {
            reason: "not a folder".to_owned(),
        });
    }
    let root = netsift_capture::path::canonicalize(folder).map_err(unavailable)?;
    let mut out = Vec::new();
    let mut walked = 0usize;
    for item in fs::read_dir(folder).map_err(unavailable)? {
        // Every entry counts (hidden files and folders too): the bound is on the listing work.
        walked += 1;
        if walked > max_files {
            return Err(WatchError::TooManyFiles { max: max_files });
        }
        // An error while reading the listing itself (folder unmounted meanwhile).
        let item = item.map_err(unavailable)?;
        let name = item.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        // Joined to the folder path, the name would open a device (Windows `COM1.pcap`).
        if netsift_capture::path::opens_as_device(&item.file_name()) {
            tracing::debug!("folder entry skipped: name reserved for a device");
            continue;
        }
        let path = item.path();
        // A file removed since the listing (ring buffer) is simply not listed.
        let (meta, link) = match item.file_type() {
            Ok(t) if t.is_symlink() => (fs::metadata(&path), true),
            Ok(_) => (item.metadata(), false),
            Err(e) => (Err(e), false),
        };
        let Ok(meta) = meta else { continue };
        if !meta.is_file() || (link && !chunkset::resolves_inside(&path, &root)) {
            continue;
        }
        out.push(ListedFile {
            path,
            name,
            size: meta.len(),
            mtime_ns: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_nanos()).ok()),
        });
    }
    out.sort_by(|a, b| natural_cmp(&a.name, &b.name).then_with(|| a.path.cmp(&b.path)));
    Ok(out)
}

/// Name without its compression suffix, when it has one.
pub(crate) fn strip_compression(name: &str) -> Option<&str> {
    COMPRESSION_SUFFIXES.iter().find_map(|suffix| {
        let cut = name.len().checked_sub(suffix.len())?;
        let (stem, tail) = (name.get(..cut)?, name.get(cut..)?);
        (cut > 0 && tail.eq_ignore_ascii_case(suffix)).then_some(stem)
    })
}

/// True for a name a capture tool writes: `.pcap`, `.pcapng`, `.cap`, `.dmp` (also numbered by
/// tcpdump `-C`: `cap.pcap1`), a number (`trace.1`), or no extension (tcpdump `-C` without one),
/// each possibly compressed (`.gz`, `.zst`, `.lz4`).
pub fn capture_name(name: &str) -> bool {
    let name = strip_compression(name).unwrap_or(name);
    let Some((_, ext)) = name.rsplit_once('.') else {
        return true;
    };
    let ext = ext.to_ascii_lowercase();
    let base = ext.trim_end_matches(|c: char| c.is_ascii_digit());
    base.is_empty() || CAPTURE_EXTENSIONS.contains(&base)
}

/// Files the capture tool may be writing, by index in a listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct OpenFiles {
    indices: Vec<usize>,
    /// The one it writes in the usual case.
    writing: Option<usize>,
    /// The last capture by name, held open for its name only (it is not the newest uncompressed
    /// capture): if it turns out closed, it precedes the files closed after it, which wait for it
    /// (a session never takes a chunk that starts before its end).
    held: Option<usize>,
}

impl OpenFiles {
    /// True when `f`, a closed file, must wait for the file held open for its name: it changed
    /// after it, so it may follow it in the capture.
    fn waits(&self, files: &[ListedFile], f: &ListedFile) -> bool {
        self.held
            .and_then(|i| files.get(i))
            .is_some_and(|held| f.mtime_ns > held.mtime_ns)
    }
}

/// Listings in which a file was first seen and last changed (see [`Memory::seen`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    first: u64,
    changed: u64,
}

/// The files the capture tool may be writing, among those named like captures: the newest by
/// modification time (all those dated like it: coarse timestamps), the newest uncompressed one
/// and the last in natural name order. Ties on the time go to a name `reused` by a ring, then to the last name.
///
/// - **ring**: when the newest uncompressed capture is a name `reused` by a ring (read before,
///   changed since), the tool went back to its first name: that file is the one it writes, and
///   the last by name is closed;
/// - **moved on** ([`moved_on`]): when the newest uncompressed capture follows the name pattern
///   of the last by name and appeared once it stopped changing, or was seen growing after its
///   last change, the tool writes it and the last by name is closed (first lap of a tcpdump `-G`
///   pattern that goes back to a smaller name, `cap-59` then `cap-00`);
/// - otherwise the last by name stays open, held for its name when it is not the newest
///   ([`OpenFiles::held`]).
fn open_files(
    files: &[ListedFile],
    reused: &dyn Fn(&ListedFile) -> bool,
    seen: &dyn Fn(&ListedFile) -> Option<Seen>,
) -> OpenFiles {
    let captures = || {
        files
            .iter()
            .enumerate()
            .filter(|(_, f)| capture_name(&f.name))
    };
    let by_name = |a: &ListedFile, b: &ListedFile| {
        natural_cmp(&a.name, &b.name).then_with(|| a.path.cmp(&b.path))
    };
    let by_time = |a: &ListedFile, b: &ListedFile| {
        a.mtime_ns
            .cmp(&b.mtime_ns)
            .then_with(|| reused(a).cmp(&reused(b)))
            .then_with(|| by_name(a, b))
    };
    let newest = captures()
        .max_by(|(_, a), (_, b)| by_time(a, b))
        .map(|(i, _)| i);
    let newest_plain = captures()
        .filter(|(_, f)| strip_compression(&f.name).is_none())
        .max_by(|(_, a), (_, b)| by_time(a, b));
    let last = captures().max_by(|(_, a), (_, b)| by_name(a, b));
    let ring = newest_plain.filter(|(_, f)| reused(f)).map(|(i, _)| i);
    let moved_on = match (newest_plain, last) {
        (Some((n, newest)), Some((l, last))) if n != l => moved_on(newest, last, seen),
        _ => false,
    };
    let (writing, held) = match (ring, newest_plain, last) {
        (Some(ring), _, _) => (Some(ring), None),
        (None, Some((n, _)), _) if moved_on => (Some(n), None),
        (None, newest_plain, Some((l, last))) => {
            let held = newest_plain.is_some_and(|(n, _)| n != l);
            // A compressor writes the last by name: the tool writes the newest uncompressed file.
            let writing = match newest_plain {
                Some((n, _)) if strip_compression(&last.name).is_some() => n,
                _ => l,
            };
            (Some(writing), held.then_some(l))
        }
        (None, _, None) => (None, None),
    };
    // Coarse timestamps: a capture dated like the newest may be the one written (`cap-59` closed
    // and `cap-00` created in the same second): the tied captures that appeared last are open
    // too, all of them when they appeared together.
    let newest_time = newest.and_then(|i| files.get(i)).and_then(|f| f.mtime_ns);
    let tied: Vec<(usize, Option<u64>)> = captures()
        .filter(|(_, f)| newest_time.is_some() && f.mtime_ns == newest_time)
        .map(|(i, f)| (i, seen(f).map(|s| s.first)))
        .collect();
    let latest = tied.iter().map(|(_, first)| *first).max().flatten();
    let tied = tied
        .into_iter()
        .filter(move |(_, first)| latest.is_none() || *first == latest)
        .map(|(i, _)| i);
    // The newest uncompressed capture is always open: a compressor never writes one, so it is
    // the tool's file whenever the newest or the last by name is a compressed file being written.
    let mut indices: Vec<usize> = newest
        .into_iter()
        .chain(newest_plain.map(|(i, _)| i))
        .chain(writing)
        .chain(held)
        .chain(tied)
        .collect();
    indices.sort_unstable();
    indices.dedup();
    OpenFiles {
        indices,
        writing,
        held,
    }
}

/// Name pattern of a capture: its name without compression suffix, each run of digits replaced by
/// `#`, a trailing number dropped (`cap-59.pcap` and `cap-00.pcap` -> `cap-#.pcap`; `ring.pcap`
/// and `ring.pcap2` -> `ring.pcap`).
fn name_pattern(name: &str) -> String {
    let name = strip_compression(name).unwrap_or(name);
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_digit() {
            if !out.ends_with('#') {
                out.push('#');
            }
        } else {
            out.push(c);
        }
    }
    if let Some(stripped) = out.strip_suffix('#') {
        stripped.to_owned()
    } else {
        out
    }
}

/// True when the capture tool moved on from `last` (the last capture by name, not the newest) to
/// `newest` (the newest uncompressed capture): both follow the same name pattern, `newest` changed
/// no earlier than `last` last did, and either it appeared after `last`, once `last` stopped
/// changing (the rotation of a tcpdump `-G` pattern that goes back to a smaller name), or it was
/// seen growing after the last change of `last`. Never for a file of another name (a copy in
/// progress, a file dated in the future), nor for the previous chunk after a clock step (it
/// appeared before the last by name and no longer changes).
fn moved_on(
    newest: &ListedFile,
    last: &ListedFile,
    seen: &dyn Fn(&ListedFile) -> Option<Seen>,
) -> bool {
    if name_pattern(&newest.name) != name_pattern(&last.name) {
        return false;
    }
    let (Some(n), Some(l)) = (seen(newest), seen(last)) else {
        return false;
    };
    let appeared_after = n.first > l.first && n.first >= l.changed;
    let grew_after = n.changed > n.first && n.changed > l.changed;
    n.changed >= l.changed && (appeared_after || grew_after)
}

/// Natural order of file names: digit runs compare as numbers (`cap.pcap9` < `cap.pcap10`), the
/// rest byte by byte.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        match (a.first(), b.first()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let (da, ra) = split_digits(a);
                let (db, rb) = split_digits(b);
                let (ta, tb) = (trim_zeros(da), trim_zeros(db));
                let order = ta
                    .len()
                    .cmp(&tb.len())
                    .then_with(|| ta.cmp(tb))
                    .then_with(|| da.len().cmp(&db.len()));
                if order != Ordering::Equal {
                    return order;
                }
                (a, b) = (ra, rb);
            }
            (Some(x), Some(y)) => {
                if x != y {
                    return x.cmp(y);
                }
                a = a.get(1..).unwrap_or_default();
                b = b.get(1..).unwrap_or_default();
            }
        }
    }
}

fn split_digits(s: &[u8]) -> (&[u8], &[u8]) {
    let n = s.iter().take_while(|c| c.is_ascii_digit()).count();
    s.split_at_checked(n).unwrap_or((s, &[]))
}

fn trim_zeros(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|c| **c == b'0').count();
    s.get(n..).unwrap_or_default()
}

/// Size and modification time of a file.
type FileKey = (u64, Option<i64>);

/// A file of the session: its latest chunk row (a name reused by a ring has several).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Known {
    size: u64,
    mtime_ns: Option<i64>,
    /// The chunk was read (not a duplicate nor unreadable).
    read: bool,
}

impl Known {
    /// True when `f` is the file as the session recorded it.
    fn matches(&self, f: &ListedFile) -> bool {
        self.size == f.size
            && (self.mtime_ns.is_none() || f.mtime_ns.is_none() || self.mtime_ns == f.mtime_ns)
    }
}

/// Files of the session (latest chunk row of each path) by path.
fn session_files(
    catalog: &Catalog,
    session: &SessionId,
) -> Result<HashMap<String, Known>, WatchError> {
    let gone = |e: StoreError| match e {
        StoreError::SessionNotFound(_) | StoreError::SessionFilesMissing { .. } => {
            WatchError::SessionGone
        }
        other => WatchError::AppendFailed {
            reason: other.to_string(),
        },
    };
    if catalog.get(session).map_err(gone)?.is_none() {
        return Err(WatchError::SessionGone);
    }
    let dir = catalog.session_dir(session);
    if !dir.join(netsift_store::session::SESSION_DB).is_file() {
        return Err(WatchError::SessionGone);
    }
    let opened = Session::open_finished(&dir, Upgrade::Apply, SESSION_FINALIZERS).map_err(gone)?;
    let mut out = HashMap::new();
    let mut cursor = None;
    loop {
        let page = chunks_page(
            opened.conn(),
            &PageRequest {
                limit: CHUNK_PAGE,
                cursor,
            },
        )
        .map_err(gone)?;
        // Pages follow the chunk ids: the latest row of a path wins.
        for row in page.items {
            let read = matches!(row.status, ChunkStatus::Ok | ChunkStatus::Truncated);
            out.insert(
                row.path,
                Known {
                    size: row.file_size,
                    mtime_ns: row.mtime_ns,
                    read,
                },
            );
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(out),
        }
    }
}

/// What a watch remembers between two passes.
#[derive(Default)]
struct Memory {
    /// Files of the session by path.
    known: HashMap<String, Known>,
    /// Files already given to an append that took nothing from them (copies of chunks of the
    /// session, files that are not captures), or read by an append.
    handled: HashSet<(PathBuf, u64, Option<i64>)>,
    /// Size and modification time of each listed file, since when (clock, pass) they are the
    /// same, and the pass that first listed it.
    seen: HashMap<PathBuf, (FileKey, Duration, u64, u64)>,
    /// End of the last append (clock of the watch).
    last_append_end: Option<Duration>,
    /// When the watch was asked to finish (clock of the watch).
    finishing_since: Option<Duration>,
}

impl Memory {
    fn known(&self, path: &Path) -> Option<&Known> {
        self.known.get(path.to_string_lossy().as_ref())
    }

    /// True when the session holds this file as it is now.
    fn in_session(&self, f: &ListedFile) -> bool {
        self.known(&f.path).is_some_and(|k| k.matches(f))
    }

    /// True when the session read a chunk under this name and the file changed since: a ring
    /// reuses its names (or the chunk was modified, which the append refuses).
    fn reused(&self, f: &ListedFile) -> bool {
        self.known(&f.path).is_some_and(|k| k.read && !k.matches(f))
    }

    /// True for a compressed copy of a chunk read (tcpdump `-z`, `gzip` after the rotation): same
    /// folder, same name without the compression suffix, same modification time (`gzip` and
    /// `zstd` keep that of the original). With another time, the append compares the content.
    fn compressed_copy(&self, f: &ListedFile) -> bool {
        strip_compression(&f.name).is_some_and(|stem| {
            self.known(&f.path.with_file_name(stem))
                .is_some_and(|k| k.read && k.mtime_ns.is_some() && k.mtime_ns == f.mtime_ns)
        })
    }

    fn is_new(&self, f: &ListedFile) -> bool {
        !self.in_session(f) && !self.handled.contains(&f.key()) && !self.compressed_copy(f)
    }

    /// The new files among `files` (part of the listing `all`), without the compressed files whose
    /// original is listed.
    fn candidates<'f>(&self, all: &[ListedFile], files: &[&'f ListedFile]) -> Vec<&'f ListedFile> {
        let listed: HashSet<&Path> = all.iter().map(|f| f.path.as_path()).collect();
        files
            .iter()
            .copied()
            .filter(|f| self.is_new(f) && !compressing(f, &listed))
            .collect()
    }

    /// Records the listing; forgets the files that disappeared.
    fn observe(&mut self, files: &[ListedFile], now: Duration, pass: u64) {
        let present: HashSet<&Path> = files.iter().map(|f| f.path.as_path()).collect();
        self.seen.retain(|p, _| present.contains(p.as_path()));
        self.handled
            .retain(|(p, _, _)| present.contains(p.as_path()));
        for f in files {
            let key = (f.size, f.mtime_ns);
            match self.seen.get_mut(&f.path) {
                Some((k, _, _, _)) if *k == key => {}
                Some((k, since, since_pass, _)) => (*k, *since, *since_pass) = (key, now, pass),
                None => {
                    self.seen.insert(f.path.clone(), (key, now, pass, pass));
                }
            }
        }
    }

    /// Listings in which `f` was first seen and last changed.
    fn seen(&self, f: &ListedFile) -> Option<Seen> {
        self.seen.get(&f.path).map(|(_, _, changed, first)| Seen {
            first: *first,
            changed: *changed,
        })
    }

    /// True when the file has the same size and modification time as at a previous listing
    /// (never one that changed since the last pass), for at least `settle`.
    fn settled(&self, f: &ListedFile, now: Duration, pass: u64, settle: Duration) -> bool {
        self.seen
            .get(&f.path)
            .is_some_and(|(_, since, since_pass, _)| {
                *since_pass < pass && now.saturating_sub(*since) >= settle
            })
    }
}

/// A compressed file whose uncompressed original is listed: the compressor may be writing it,
/// and the original is the cheaper copy to read.
fn compressing(f: &ListedFile, listed: &HashSet<&Path>) -> bool {
    strip_compression(&f.name)
        .is_some_and(|stem| listed.contains(f.path.with_file_name(stem).as_path()))
}

/// What a pass leaves to the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// Go on watching.
    Continue,
    /// The watch finished ([`Watch::finish`]): end it.
    Finished,
}

/// A watch of `folder` for `session`.
pub struct Watch<'a> {
    pub catalog: &'a Catalog,
    pub session: &'a SessionId,
    /// Folder watched (canonicalized by [`Watch::run`], as an import does).
    pub folder: &'a Path,
    /// Options of the appends.
    pub options: &'a IngestOptions,
    pub settings: WatchSettings,
    pub clock: &'a dyn WatchClock,
    /// Ends the watch after the current pass; an append that runs goes to its end.
    pub stop: &'a CancelToken,
    /// Cancels the append that runs (the session keeps what it read, `incomplete`) and ends the
    /// watch, with [`WatchError::Cancelled`] unless `stop` is set too.
    pub cancel: &'a CancelToken,
    /// Finishes the watch: the new files, the ones the capture tool may be writing included, are
    /// appended once unchanged for [`WatchSettings::finish_settle`] (files that keep changing for
    /// [`WatchSettings::finish_wait`] are left out), then the watch ends without error.
    pub finish: &'a CancelToken,
}

impl Watch<'_> {
    /// Watches until `stop`, `cancel` or the end of a `finish`, or until an error.
    pub fn run(&self, observer: &mut dyn WatchObserver) -> WatchOutcome {
        let mut status = WatchStatus::default();
        let error = self.watch(&mut status, observer).err();
        status.appending = false;
        WatchOutcome { status, error }
    }

    fn watch(
        &self,
        status: &mut WatchStatus,
        observer: &mut dyn WatchObserver,
    ) -> Result<(), WatchError> {
        let folder = netsift_capture::path::canonicalize(self.folder).map_err(|e| {
            WatchError::FolderUnavailable {
                reason: e.kind().to_string(),
            }
        })?;
        let mut memory = Memory {
            known: session_files(self.catalog, self.session)?,
            ..Memory::default()
        };
        let poll = self.settings.poll.max(Duration::from_millis(1));
        let mut failures = 0u32;
        let mut listing = 0u64;
        loop {
            if self.stop.is_cancelled() {
                return Ok(());
            }
            if self.cancel.is_cancelled() {
                return Err(WatchError::Cancelled);
            }
            if self.finish.is_cancelled() && memory.finishing_since.is_none() {
                memory.finishing_since = Some(self.clock.now());
                status.finishing = true;
            }
            listing = listing.saturating_add(1);
            match self.pass(&folder, listing, &mut memory, status, observer) {
                Ok(Pass::Continue) => failures = 0,
                Ok(Pass::Finished) => {
                    observer.status(status);
                    return Ok(());
                }
                // A network share briefly unreachable: tried again at the next pass.
                Err(WatchError::FolderUnavailable { reason })
                    if failures.saturating_add(1) < MAX_LISTING_FAILURES =>
                {
                    failures += 1;
                    tracing::debug!("folder listing failed ({failures}): {reason}");
                }
                Err(e) => return Err(e),
            }
            observer.status(status);
            let (stop, cancel, finish) = (self.stop, self.cancel, self.finish);
            // A finish asked meanwhile starts at once; once started, it follows the polls.
            let finishing = memory.finishing_since.is_some();
            self.clock.sleep(poll, &|| {
                stop.is_cancelled()
                    || cancel.is_cancelled()
                    || (!finishing && finish.is_cancelled())
            });
        }
    }

    fn pass(
        &self,
        folder: &Path,
        listing: u64,
        memory: &mut Memory,
        status: &mut WatchStatus,
        observer: &mut dyn WatchObserver,
    ) -> Result<Pass, WatchError> {
        let all = list_folder(folder, self.settings.max_files)?;
        let now = self.clock.now();
        memory.observe(&all, now, listing);
        let open = open_files(&all, &|f| memory.reused(f), &|f| memory.seen(f));
        status.open_file = open
            .writing
            .and_then(|i| all.get(i))
            .map(|f| f.name.clone());
        let finishing = memory.finishing_since;
        // When finishing, the files the capture tool may be writing are read too, once unchanged.
        let files: Vec<&ListedFile> = all
            .iter()
            .enumerate()
            .filter(|(i, _)| finishing.is_some() || !open.indices.contains(i))
            .map(|(_, f)| f)
            .collect();
        let candidates = memory.candidates(&all, &files);
        status.passes = status.passes.saturating_add(1);
        status.last_pass_ns = Some(self.clock.utc_ns());
        status.pending = candidates.len();
        let settle = match finishing {
            Some(_) => self.settings.settle.max(self.settings.finish_settle),
            None => self.settings.settle,
        };
        // Files closed after the one held open for its name wait for it, except when finishing
        // (read together, ordered by first packet).
        let new: Vec<&ListedFile> = candidates
            .iter()
            .copied()
            .filter(|f| memory.settled(f, now, listing, settle))
            .filter(|f| finishing.is_some() || !open.waits(&all, f))
            .collect();
        if let Some(since) = finishing {
            // Files still changing: waited for, up to `finish_wait`.
            let waited = now.saturating_sub(since) >= self.settings.finish_wait;
            if new.len() < candidates.len() && !waited {
                return Ok(Pass::Continue);
            }
            if new.is_empty() {
                return Ok(Pass::Finished);
            }
        } else {
            if new.is_empty() {
                return Ok(Pass::Continue);
            }
            let due = memory
                .last_append_end
                .is_none_or(|end| now.saturating_sub(end) >= self.settings.interval);
            if !due {
                return Ok(Pass::Continue);
            }
        }
        // Stopped meanwhile (a sleep woken by the stop, or a slow listing): no new append.
        if self.stop.is_cancelled() || self.cancel.is_cancelled() || !observer.may_append() {
            return Ok(Pass::Continue);
        }
        // The last chunk of the session still in the folder goes with the new ones (it is
        // skipped by the append): a tcpdump `-C` set needs two files to be recognized as such.
        let anchor = files
            .iter()
            .copied()
            .filter(|f| memory.in_session(f) && memory.settled(f, now, listing, settle))
            .max_by(|a, b| natural_cmp(&a.name, &b.name));
        let input: Vec<PathBuf> = new.iter().map(|f| f.path.clone()).collect();
        let handled: Vec<_> = new.iter().map(|f| f.key()).collect();

        status.appending = true;
        observer.status(status);
        let result = self.append(folder, input, anchor.map(|a| a.path.clone()), observer);
        status.appending = false;
        let previous_end = memory.last_append_end.replace(self.clock.now());
        observer.appended(&result);
        match self.settle_append(result, &candidates, handled, memory, status)? {
            Settled::Appended => {}
            // Nothing was read: the next append need not wait for the interval.
            Settled::NothingNew => memory.last_append_end = previous_end,
            Settled::Retry => return Ok(Pass::Continue),
        }
        if finishing.is_none() {
            return Ok(Pass::Continue);
        }
        // The last append: what is left counts the files that arrived meanwhile.
        if let Ok(all) = list_folder(folder, self.settings.max_files) {
            let files: Vec<&ListedFile> = all.iter().collect();
            status.pending = memory.candidates(&all, &files).len();
        }
        Ok(Pass::Finished)
    }

    /// Appends `input`, with the last chunk of the session still in the folder (`anchor`) when
    /// it is the same set.
    fn append(
        &self,
        folder: &Path,
        mut input: Vec<PathBuf>,
        anchor: Option<PathBuf>,
        observer: &mut dyn WatchObserver,
    ) -> Result<AppendReport, EngineError> {
        let mut append = |files: &[PathBuf]| {
            append_files(
                self.catalog,
                self.session,
                folder,
                files,
                self.options,
                self.cancel,
                &mut |p| observer.progress(p),
            )
        };
        let Some(anchor) = anchor else {
            return append(&input);
        };
        input.push(anchor);
        match append(&input) {
            // The new files are another set than the session's last chunk (a stray capture next
            // to the ring): judged on their own. Refused before any write.
            Err(EngineError::MultipleGroups { .. }) => {
                input.pop();
                append(&input)
            }
            other => other,
        }
    }

    /// What an append leaves to the next passes; the errors that end the watch.
    fn settle_append(
        &self,
        result: Result<AppendReport, EngineError>,
        files: &[&ListedFile],
        handled: Vec<(PathBuf, u64, Option<i64>)>,
        memory: &mut Memory,
        status: &mut WatchStatus,
    ) -> Result<Settled, WatchError> {
        match result {
            Ok(report) => {
                status.last_append_ns = Some(self.clock.utc_ns());
                status.appends = status.appends.saturating_add(1);
                status.chunks_added = status
                    .chunks_added
                    .saturating_add(u64::try_from(report.report.chunks_read).unwrap_or(u64::MAX));
                memory.handled.extend(handled);
                memory.known = session_files(self.catalog, self.session)?;
                status.pending = files.iter().filter(|f| memory.is_new(f)).count();
                Ok(Settled::Appended)
            }
            // Copies of chunks of the session, or files that are not captures: nothing to read.
            Err(
                EngineError::AppendRefused(AppendRefusal::NothingNew)
                | EngineError::NoCapture { .. },
            ) => {
                memory.handled.extend(handled);
                status.pending = files.iter().filter(|f| memory.is_new(f)).count();
                Ok(Settled::NothingNew)
            }
            // Another append (from the user or the CLI) runs: retried at the next pass.
            Err(EngineError::AppendRefused(AppendRefusal::NotAppendable {
                state: SessionState::Importing,
            })) => Ok(Settled::Retry),
            Err(EngineError::AppendRefused(r)) => Err(WatchError::Refused(r)),
            Err(EngineError::MultipleGroups { .. }) => Err(WatchError::MultipleGroups),
            Err(EngineError::Input { source, .. }) => Err(WatchError::FolderUnavailable {
                reason: source.to_string(),
            }),
            Err(EngineError::Store(
                StoreError::SessionNotFound(_) | StoreError::SessionFilesMissing { .. },
            )) => Err(WatchError::SessionGone),
            Err(other) => Err(WatchError::AppendFailed {
                reason: other.to_string(),
            }),
        }
    }
}

/// End of an append, as the watch sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settled {
    /// New chunks were read.
    Appended,
    /// The files held nothing new (copies, not captures): never proposed again.
    NothingNew,
    /// The session was busy: the files are proposed again at the next pass.
    Retry,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_order_compares_numbers() {
        let mut names = vec![
            "cap.pcap10",
            "cap.pcap",
            "cap.pcap9",
            "cap.pcap1",
            "run_00012_20261206101500.pcapng",
            "run_00002_20261206100000.pcapng",
            "run_100000_20261206120000.pcapng",
            "a007",
            "a7",
        ];
        names.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(
            names,
            [
                "a7",
                "a007",
                "cap.pcap",
                "cap.pcap1",
                "cap.pcap9",
                "cap.pcap10",
                "run_00002_20261206100000.pcapng",
                "run_00012_20261206101500.pcapng",
                "run_100000_20261206120000.pcapng",
            ]
        );
        assert_eq!(natural_cmp("x1y", "x1y"), Ordering::Equal);
        assert_eq!(natural_cmp("", "a"), Ordering::Less);
    }

    fn file(name: &str, mtime: Option<i64>) -> ListedFile {
        ListedFile {
            path: PathBuf::from(format!("/w/{name}")),
            name: name.to_owned(),
            size: 10,
            mtime_ns: mtime,
        }
    }

    fn open_indices(files: &[ListedFile]) -> Vec<usize> {
        open_files(files, &|_| false, &|_| None).indices
    }

    #[test]
    fn the_newest_and_the_last_captures_are_open() {
        let files = [
            file("cap.pcap", Some(5)),
            file("cap.pcap1", Some(9)),
            file("cap.pcap2", Some(7)),
        ];
        // A clock step: the last by name is older than the one before it.
        assert_eq!(open_indices(&files), [1, 2]);
        // Same second (coarse timestamps): both are open, unless one appeared after the other.
        let files = [
            file("cap.pcap9", Some(5)),
            file("cap.pcap10", Some(5)),
            file("cap.pcap8", Some(4)),
        ];
        assert_eq!(open_indices(&files), [0, 1]);
        let appeared = |f: &ListedFile| {
            let first = if f.name == "cap.pcap10" { 3 } else { 1 };
            Some(Seen { first, changed: 3 })
        };
        assert_eq!(open_files(&files, &|_| false, &appeared).indices, [1]);
        // A newer file that is not a capture is not the open one.
        let files = [
            file("run_00001_20261206100000.pcapng", Some(5)),
            file("run_00002_20261206100500.pcapng", Some(6)),
            file("Thumbs.db", Some(9)),
            file("capture.log", Some(9)),
        ];
        assert_eq!(open_indices(&files), [1]);
        // gzip after the rotation: the compressed copy is the newest.
        let files = [file("cap.pcap1.gz", Some(9)), file("cap.pcap2", Some(8))];
        assert_eq!(open_indices(&files), [0, 1]);
        assert_eq!(open_indices(&[]), Vec::<usize>::new());
    }

    #[test]
    fn a_ring_that_reuses_a_name_writes_the_newest_file() {
        // tcpdump -C -W 3: ring.pcap0 rewritten after ring.pcap2.
        let files = [
            file("ring.pcap0", Some(9)),
            file("ring.pcap1", Some(5)),
            file("ring.pcap2", Some(7)),
        ];
        let reused = |f: &ListedFile| f.name == "ring.pcap0";
        let open = open_files(&files, &reused, &|_| None);
        assert_eq!(open.indices, [0]);
        assert_eq!(open.writing, Some(0));
        // Without a name read before, the last by name stays open (clock step).
        let open = open_files(&files, &|_| false, &|_| None);
        assert_eq!(open.indices, [0, 2]);
        assert_eq!(open.writing, Some(2));
        // A compressed file being written is the newest: still open, and the ring is seen on
        // the newest uncompressed capture.
        let files = [
            file("ring.pcap0", Some(9)),
            file("ring.pcap1.gz", Some(10)),
            file("ring.pcap2", Some(7)),
        ];
        let open = open_files(&files, &reused, &|_| None);
        assert_eq!(open.indices, [0, 1]);
        assert_eq!(open.writing, Some(0));
    }

    #[test]
    fn a_reused_name_wins_a_tie_on_the_time() {
        // Coarse timestamps: ring.pcap0 rewritten in the second ring.pcap2 was last written.
        let files = [
            file("ring.pcap0", Some(7)),
            file("ring.pcap1", Some(5)),
            file("ring.pcap2", Some(7)),
        ];
        let reused = |f: &ListedFile| f.name == "ring.pcap0";
        let open = open_files(&files, &reused, &|_| None);
        assert_eq!(open.indices, [0, 2]);
        assert_eq!(open.writing, Some(0));
        // A name never read: the last name wins the tie (both stay open).
        let open = open_files(&files, &|_| false, &|_| None);
        assert_eq!(open.indices, [0, 2]);
        assert_eq!(open.writing, Some(2));
    }

    #[test]
    fn the_last_name_is_closed_once_the_tool_moved_on() {
        // tcpdump -G 60 -w cap-%M.pcap: cap-00 follows cap-59.
        let files = [
            file("cap-00.pcap", Some(9)),
            file("cap-58.pcap", Some(7)),
            file("cap-59.pcap", Some(8)),
        ];
        let seen = |first: u64, changed: u64| Some(Seen { first, changed });
        let by_name = |cap_00: Option<Seen>, cap_59: Option<Seen>| {
            move |f: &ListedFile| match f.name.as_str() {
                "cap-00.pcap" => cap_00,
                "cap-59.pcap" => cap_59,
                _ => seen(1, 1),
            }
        };
        // Both listed when the watch started: cap-59 is held for its name, the files closed
        // after it wait.
        let open = open_files(&files, &|_| false, &by_name(seen(1, 1), seen(1, 1)));
        assert_eq!(open.indices, [0, 2]);
        assert_eq!(open.writing, Some(2));
        assert_eq!(open.held, Some(2));
        assert!(open.waits(&files, &file("cap-01.pcap", Some(10))));
        assert!(!open.waits(&files, &file("cap-57.pcap", Some(6))));
        // cap-00 grew after cap-59 last changed: the tool writes it, cap-59 is closed.
        let open = open_files(&files, &|_| false, &by_name(seen(1, 2), seen(1, 1)));
        assert_eq!(open.indices, [0]);
        assert_eq!(open.writing, Some(0));
        assert_eq!(open.held, None);
        assert!(!open.waits(&files, &file("cap-01.pcap", Some(10))));
        // cap-00 appeared once cap-59 stopped changing (the rotation): closed at once.
        let open = open_files(&files, &|_| false, &by_name(seen(4, 4), seen(2, 4)));
        assert_eq!(open.writing, Some(0));
        // A clock step: the previous chunk (newest by date) appeared before the last one and
        // does not change after it.
        let open = open_files(&files, &|_| false, &by_name(seen(1, 3), seen(3, 3)));
        assert_eq!(open.writing, Some(2));
        // The newest is the last name: nothing held.
        let open = open_files(&files[1..], &|_| false, &|_| None);
        assert_eq!(open.held, None);
    }

    #[test]
    fn a_file_of_another_name_never_closes_the_last_name() {
        // A copy in progress (or dated in the future): newest, grows, appeared after.
        let files = [
            file("a-copy.pcapng", Some(9)),
            file("run_00001_20261206100000.pcapng", Some(5)),
            file("run_00002_20261206100500.pcapng", Some(6)),
        ];
        let seen = |f: &ListedFile| {
            Some(if f.name == "a-copy.pcapng" {
                Seen {
                    first: 3,
                    changed: 4,
                }
            } else {
                Seen {
                    first: 1,
                    changed: 1,
                }
            })
        };
        let open = open_files(&files, &|_| false, &seen);
        assert_eq!(open.writing, Some(2));
        assert_eq!(open.indices, [0, 2]);
    }

    #[test]
    fn name_patterns_replace_numbers() {
        assert_eq!(name_pattern("cap-59.pcap"), name_pattern("cap-00.pcap"));
        assert_eq!(
            name_pattern("ring.pcapng2.gz"),
            name_pattern("ring.pcapng0")
        );
        assert_eq!(name_pattern("ring.pcapng"), name_pattern("ring.pcapng1"));
        assert_eq!(
            name_pattern("run_00001_20261206100000.pcapng"),
            "run_#_#.pcapng"
        );
        assert_ne!(name_pattern("a-copy.pcapng"), name_pattern("cap-00.pcapng"));
    }

    #[test]
    fn compressed_files_wait_for_their_original_to_go() {
        let files = [file("cap.pcap1", Some(1)), file("cap.pcap1.gz", Some(2))];
        let listed: HashSet<&Path> = files.iter().map(|f| f.path.as_path()).collect();
        assert!(!compressing(&files[0], &listed));
        assert!(compressing(&files[1], &listed));
        let alone: HashSet<&Path> = [files[1].path.as_path()].into_iter().collect();
        assert!(!compressing(&files[1], &alone));
    }

    #[test]
    fn known_files_tell_rewritten_names_and_compressed_copies() {
        let mut memory = Memory::default();
        memory.known.insert(
            "/w/cap.pcap1".to_owned(),
            Known {
                size: 10,
                mtime_ns: Some(5),
                read: true,
            },
        );
        memory.known.insert(
            "/w/cap.pcap2".to_owned(),
            Known {
                size: 10,
                mtime_ns: Some(6),
                read: false,
            },
        );
        assert!(memory.in_session(&file("cap.pcap1", Some(5))));
        assert!(!memory.reused(&file("cap.pcap1", Some(5))));
        assert!(memory.reused(&file("cap.pcap1", Some(8))));
        // Never read: not a ring.
        assert!(!memory.reused(&file("cap.pcap2", Some(8))));
        // gzip keeps the date of the original: a copy, never opened.
        assert!(memory.compressed_copy(&file("cap.pcap1.gz", Some(5))));
        assert!(!memory.is_new(&file("cap.pcap1.gz", Some(5))));
        // Another date: the append compares the content; a chunk never read: new.
        assert!(memory.is_new(&file("cap.pcap1.gz", Some(9))));
        assert!(memory.is_new(&file("cap.pcap2.gz", Some(6))));
    }

    #[test]
    fn capture_names() {
        for name in [
            "cap.pcap",
            "cap.pcap12",
            "x_00001_20261206100000.pcapng",
            "a.cap",
            "b.dmp",
            "trace",
            "trace.1",
            "cap.pcap.gz",
            "cap.pcap3.ZST",
            "c.PCAPNG.lz4",
        ] {
            assert!(capture_name(name), "{name}");
        }
        for name in ["Thumbs.db", "desktop.ini", "capture.log", "notes.txt"] {
            assert!(!capture_name(name), "{name}");
        }
        assert_eq!(strip_compression("a.pcap.GZ"), Some("a.pcap"));
        assert_eq!(strip_compression(".gz"), None);
    }

    #[test]
    fn listing_skips_hidden_files_and_folders() {
        let tmp = tempfile::TempDir::new().unwrap();
        fs::write(tmp.path().join("b10.pcap"), b"x").unwrap();
        fs::write(tmp.path().join("b9.pcap"), b"xy").unwrap();
        fs::write(tmp.path().join(".b11.pcap.tmp"), b"x").unwrap();
        fs::create_dir(tmp.path().join("sub")).unwrap();
        let files = list_folder(tmp.path(), 10).unwrap();
        let names: Vec<_> = files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["b9.pcap", "b10.pcap"]);
        assert_eq!(files[0].size, 2);
        // Every entry counts toward the bound, hidden files and folders included.
        assert_eq!(
            list_folder(tmp.path(), 3),
            Err(WatchError::TooManyFiles { max: 3 })
        );
        let missing = list_folder(&tmp.path().join("gone"), 10).unwrap_err();
        assert_eq!(missing.code(), "folder-unavailable");
        let not_dir = list_folder(&tmp.path().join("b9.pcap"), 10).unwrap_err();
        assert_eq!(not_dir.code(), "folder-unavailable");
    }

    /// A file whose name Windows reserves for a device is never listed there (it would open the
    /// device), and is an ordinary name elsewhere.
    #[test]
    fn listing_skips_device_names_on_windows_only() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = netsift_capture::path::canonicalize(tmp.path()).unwrap();
        fs::write(dir.join("b1.pcap"), b"x").unwrap();
        let device = if cfg!(windows) {
            std::path::PathBuf::from(format!(r"\\?\{}\nul.pcap", dir.display()))
        } else {
            dir.join("nul.pcap")
        };
        fs::write(device, b"x").unwrap();
        let files = list_folder(&dir, 10).unwrap();
        let names: Vec<_> = files.iter().map(|f| f.name.as_str()).collect();
        if cfg!(windows) {
            assert_eq!(names, ["b1.pcap"]);
        } else {
            assert_eq!(names, ["b1.pcap", "nul.pcap"]);
        }
    }

    /// A link to a file of the folder is listed, a link that leads out of it is not (P7.3).
    #[cfg(unix)]
    #[test]
    fn listing_skips_links_out_of_the_folder() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::TempDir::new().unwrap();
        let folder = tmp.path().join("caps");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("a1.pcap"), b"x").unwrap();
        fs::write(tmp.path().join("secret.pcap"), b"outside").unwrap();
        symlink(folder.join("a1.pcap"), folder.join("a2.pcap")).unwrap();
        symlink("a1.pcap", folder.join("a3.pcap")).unwrap();
        symlink(tmp.path().join("secret.pcap"), folder.join("a4.pcap")).unwrap();
        symlink("../secret.pcap", folder.join("a5.pcap")).unwrap();
        symlink(folder.join("gone.pcap"), folder.join("a6.pcap")).unwrap();
        let names = |dir: &Path| -> Vec<String> {
            list_folder(dir, 10)
                .unwrap()
                .into_iter()
                .map(|f| f.name)
                .collect()
        };
        assert_eq!(names(&folder), ["a1.pcap", "a2.pcap", "a3.pcap"]);
        // The folder itself reached through a link: same result.
        symlink(&folder, tmp.path().join("via")).unwrap();
        assert_eq!(
            names(&tmp.path().join("via")),
            ["a1.pcap", "a2.pcap", "a3.pcap"]
        );
    }

    #[test]
    fn error_codes() {
        assert_eq!(
            WatchError::Refused(AppendRefusal::Overlap {
                name: "c.pcap".to_owned()
            })
            .code(),
            "append-overlap"
        );
        assert_eq!(
            WatchError::Refused(AppendRefusal::Overlap {
                name: "c.pcap".to_owned()
            })
            .file(),
            Some("c.pcap")
        );
        assert_eq!(WatchError::Cancelled.file(), None);
        assert_eq!(WatchError::SessionGone.code(), "session-gone");
    }

    #[test]
    fn system_clock_sleep_wakes_early() {
        let clock = SystemClock::default();
        let start = Instant::now();
        clock.sleep(Duration::from_secs(30), &|| true);
        assert!(start.elapsed() < Duration::from_secs(1));
        clock.sleep(Duration::from_millis(20), &|| false);
        assert!(start.elapsed() >= Duration::from_millis(20));
        assert!(clock.utc_ns() > 0);
    }
}
