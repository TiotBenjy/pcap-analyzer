//! Watching a folder of chunks while a capture tool writes it (P5.14, ADR-041).
//!
//! [`Watch::run`] polls a folder (dumpcap `-b`, tcpdump `-C` / `-G`) and appends its new *closed*
//! chunks to a session with [`crate::append_files`] (ADR-040):
//!
//! - **listing only**: each pass lists the folder (names, sizes, modification times, never the
//!   content), non-recursively, at most [`WatchSettings::max_files`] files; hidden files (name
//!   starting with `.`, temporary files of copy and sync tools) are ignored;
//! - **open file**: the newest file of the folder (modification time, then natural name order:
//!   `cap.pcap10` after `cap.pcap9`) is the one the capture tool may be writing. It is never opened,
//!   not even probed, until a newer file appears. With [`WatchSettings::settle`], the other files
//!   must also keep the same size and modification time for that long (folders filled by a copy
//!   or sync tool);
//! - **grouping**: a pass appends every new closed file at once, and never less than
//!   [`WatchSettings::interval`] after the end of the previous append, because each append runs
//!   the end-of-import steps again over the whole session (ADR-040). Files that arrive during an
//!   append are thus read together by the next one;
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

use netsift_capture::chunkset::DEFAULT_MAX_FILES;
use netsift_store::finalize::SESSION_FINALIZERS;
use netsift_store::query::chunks_page;
use netsift_store::{Catalog, PageRequest, Session, SessionId, SessionState, StoreError, Upgrade};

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

/// Longest wait of [`SystemClock::sleep`] between two checks of its wake condition.
const SLEEP_SLICE: Duration = Duration::from_millis(100);
/// Chunk rows read per query when loading the files of the session.
const CHUNK_PAGE: u32 = 1000;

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
}

impl Default for WatchSettings {
    fn default() -> Self {
        Self {
            interval: DEFAULT_INTERVAL,
            poll: DEFAULT_POLL,
            settle: Duration::ZERO,
            max_files: DEFAULT_MAX_FILES,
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
    /// Name of the newest file, not read while the capture tool may be writing it.
    pub open_file: Option<String>,
    /// An append is running.
    pub appending: bool,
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

/// Files of a folder as the watch sees them: the newest one, which the capture tool may be
/// writing, and the others (closed), in natural name order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderFiles {
    pub closed: Vec<ListedFile>,
    pub open: Option<ListedFile>,
}

impl FolderFiles {
    /// Paths of the closed files.
    pub fn closed_paths(&self) -> Vec<PathBuf> {
        self.closed.iter().map(|f| f.path.clone()).collect()
    }
}

/// Lists `folder` and splits its files into closed ones and the open one (see the module).
/// Only file metadata is read.
pub fn folder_files(folder: &Path, max_files: usize) -> Result<FolderFiles, WatchError> {
    let mut closed = list_folder(folder, max_files)?;
    let open = open_index(&closed).map(|i| closed.remove(i));
    Ok(FolderFiles { closed, open })
}

/// Regular files of `folder` (symlinks to regular files included, hidden files excluded), in
/// natural name order, without reading them.
pub fn list_folder(folder: &Path, max_files: usize) -> Result<Vec<ListedFile>, WatchError> {
    let unavailable = |e: std::io::Error| WatchError::FolderUnavailable {
        reason: e.kind().to_string(),
    };
    if !fs::metadata(folder).map_err(unavailable)?.is_dir() {
        return Err(WatchError::FolderUnavailable {
            reason: "not a folder".to_owned(),
        });
    }
    let mut out = Vec::new();
    for item in fs::read_dir(folder).map_err(unavailable)? {
        // An error while reading the listing itself (folder unmounted meanwhile).
        let item = item.map_err(unavailable)?;
        let name = item.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = item.path();
        // A file removed since the listing (ring buffer) is simply not listed.
        let meta = match item.file_type() {
            Ok(t) if t.is_symlink() => fs::metadata(&path),
            Ok(_) => item.metadata(),
            Err(e) => Err(e),
        };
        let Ok(meta) = meta else { continue };
        if !meta.is_file() {
            continue;
        }
        if out.len() >= max_files {
            return Err(WatchError::TooManyFiles { max: max_files });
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

/// Index of the file the capture tool may be writing: the newest by modification time, ties
/// (coarse timestamps) broken by natural name order.
fn open_index(files: &[ListedFile]) -> Option<usize> {
    files
        .iter()
        .enumerate()
        .max_by(|(_, a), (_, b)| {
            a.mtime_ns
                .cmp(&b.mtime_ns)
                .then_with(|| natural_cmp(&a.name, &b.name))
                .then_with(|| a.path.cmp(&b.path))
        })
        .map(|(i, _)| i)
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

/// Size and modification time of a file recorded by the session.
type FileKey = (u64, Option<i64>);

/// Files of the session (chunk rows) by path.
fn session_files(
    catalog: &Catalog,
    session: &SessionId,
) -> Result<HashMap<String, FileKey>, WatchError> {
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
        for row in page.items {
            out.insert(row.path, (row.file_size, row.mtime_ns));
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
    known: HashMap<String, FileKey>,
    /// Files already given to an append that took nothing from them (copies of chunks of the
    /// session, files that are not captures), or read by an append.
    handled: HashSet<(PathBuf, u64, Option<i64>)>,
    /// Size and modification time of each listed file, and since when they are the same.
    seen: HashMap<PathBuf, (FileKey, Duration)>,
    /// End of the last append (clock of the watch).
    last_append_end: Option<Duration>,
}

impl Memory {
    /// True when the session holds this file as it is now.
    fn in_session(&self, f: &ListedFile) -> bool {
        self.known
            .get(f.path.to_string_lossy().as_ref())
            .is_some_and(|&(size, mtime)| {
                size == f.size && (mtime.is_none() || f.mtime_ns.is_none() || mtime == f.mtime_ns)
            })
    }

    fn is_new(&self, f: &ListedFile) -> bool {
        !self.in_session(f) && !self.handled.contains(&f.key())
    }

    /// Records the listing; forgets the files that disappeared.
    fn observe(&mut self, files: &[ListedFile], now: Duration) {
        let present: HashSet<&Path> = files.iter().map(|f| f.path.as_path()).collect();
        self.seen.retain(|p, _| present.contains(p.as_path()));
        self.handled
            .retain(|(p, _, _)| present.contains(p.as_path()));
        for f in files {
            let key = (f.size, f.mtime_ns);
            match self.seen.get_mut(&f.path) {
                Some((k, _)) if *k == key => {}
                Some(entry) => *entry = (key, now),
                None => {
                    self.seen.insert(f.path.clone(), (key, now));
                }
            }
        }
    }

    fn settled(&self, f: &ListedFile, now: Duration, settle: Duration) -> bool {
        settle.is_zero()
            || self
                .seen
                .get(&f.path)
                .is_some_and(|(_, since)| now.saturating_sub(*since) >= settle)
    }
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
}

impl Watch<'_> {
    /// Watches until `stop` or `cancel`, or until an error.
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
        let folder = fs::canonicalize(self.folder).map_err(|e| WatchError::FolderUnavailable {
            reason: e.kind().to_string(),
        })?;
        let mut memory = Memory {
            known: session_files(self.catalog, self.session)?,
            ..Memory::default()
        };
        let poll = self.settings.poll.max(Duration::from_millis(1));
        loop {
            if self.stop.is_cancelled() {
                return Ok(());
            }
            if self.cancel.is_cancelled() {
                return Err(WatchError::Cancelled);
            }
            self.pass(&folder, &mut memory, status, observer)?;
            observer.status(status);
            let (stop, cancel) = (self.stop, self.cancel);
            self.clock
                .sleep(poll, &|| stop.is_cancelled() || cancel.is_cancelled());
        }
    }

    fn pass(
        &self,
        folder: &Path,
        memory: &mut Memory,
        status: &mut WatchStatus,
        observer: &mut dyn WatchObserver,
    ) -> Result<(), WatchError> {
        let mut files = list_folder(folder, self.settings.max_files)?;
        let now = self.clock.now();
        memory.observe(&files, now);
        let open = open_index(&files).map(|i| files.remove(i));
        status.passes = status.passes.saturating_add(1);
        status.last_pass_ns = Some(self.clock.utc_ns());
        status.open_file = open.map(|f| f.name);
        status.pending = files.iter().filter(|f| memory.is_new(f)).count();
        let settle = self.settings.settle;
        let new: Vec<&ListedFile> = files
            .iter()
            .filter(|f| memory.is_new(f) && memory.settled(f, now, settle))
            .collect();
        if new.is_empty() {
            return Ok(());
        }
        let due = memory
            .last_append_end
            .is_none_or(|end| now.saturating_sub(end) >= self.settings.interval);
        if !due || !observer.may_append() {
            return Ok(());
        }
        // The last chunk of the session still in the folder goes with the new ones (it is
        // skipped by the append): a tcpdump `-C` set needs two files to be recognized as such.
        let anchor = files
            .iter()
            .filter(|f| memory.in_session(f) && memory.settled(f, now, settle))
            .max_by(|a, b| natural_cmp(&a.name, &b.name));
        let mut input: Vec<PathBuf> = new.iter().map(|f| f.path.clone()).collect();
        let handled: Vec<_> = new.iter().map(|f| f.key()).collect();

        status.appending = true;
        observer.status(status);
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
        let result = match anchor {
            Some(anchor) => {
                input.push(anchor.path.clone());
                match append(&input) {
                    // The new files are another set than the session's last chunk (a stray
                    // capture next to the ring): judged on their own. Refused before any write.
                    Err(EngineError::MultipleGroups { .. }) => {
                        input.pop();
                        append(&input)
                    }
                    other => other,
                }
            }
            None => append(&input),
        };
        status.appending = false;
        memory.last_append_end = Some(self.clock.now());
        observer.appended(&result);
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
                Ok(())
            }
            // Copies of chunks of the session, or files that are not captures: nothing to read.
            Err(
                EngineError::AppendRefused(AppendRefusal::NothingNew)
                | EngineError::NoCapture { .. },
            ) => {
                memory.handled.extend(handled);
                status.pending = files.iter().filter(|f| memory.is_new(f)).count();
                Ok(())
            }
            // Another append (from the user or the CLI) runs: retried at the next pass.
            Err(EngineError::AppendRefused(AppendRefusal::NotAppendable {
                state: SessionState::Importing,
            })) => Ok(()),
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

    #[test]
    fn the_newest_file_is_open_ties_broken_by_name() {
        let files = [
            file("cap.pcap", Some(5)),
            file("cap.pcap1", Some(9)),
            file("cap.pcap2", Some(7)),
        ];
        assert_eq!(open_index(&files), Some(1));
        // Same second (coarse timestamps): the next number is the open one.
        let files = [
            file("cap.pcap9", Some(5)),
            file("cap.pcap10", Some(5)),
            file("cap.pcap8", Some(4)),
        ];
        assert_eq!(open_index(&files), Some(1));
        assert_eq!(open_index(&[]), None);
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
        assert_eq!(
            list_folder(tmp.path(), 1),
            Err(WatchError::TooManyFiles { max: 1 })
        );
        let missing = list_folder(&tmp.path().join("gone"), 10).unwrap_err();
        assert_eq!(missing.code(), "folder-unavailable");
        let not_dir = list_folder(&tmp.path().join("b9.pcap"), 10).unwrap_err();
        assert_eq!(not_dir.code(), "folder-unavailable");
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
