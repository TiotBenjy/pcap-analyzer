//! Time ranges materialized for the aggregated views (P5.2b, ADR-030, `docs/specs/time-filter.md`,
//! « Agrégats précalculés »): the cache of range databases. What a range database holds and how it
//! is built belong to the views that read it, in `netsift_store_traffic::ranges`, which gives its
//! [`RangeBuilder`] to [`RangeCache::new`] (ADR-036).
//!
//! Connections, Open Ports, Servers and Network read tables derived from the whole session:
//! conversations and traffic per host (written by the `connections` analyzer), open ports per host,
//! server roles and ranks, graph tables (end-of-import steps, ADR-014). Under a time range they are
//! derived again from the records of the range, by the code of those steps, into a **range
//! database**: a SQLite file that holds only these tables, under the same names and with the same
//! schema (copied from the session), plus a copy of `meta`. A view opens it as `main` with the
//! session attached as [`ATTACHED`]: an unqualified name finds the range table first and any other
//! table in the session, so the read queries of the views are unchanged.
//!
//! [`RangeCache`] builds the range database at the first request of a range (the request waits for
//! it, ADR-030), keeps the [`KEEP`] most recently used of a session and, over every session, at most
//! [`RangeCache::max_total_bytes`] of them on disk (least recently used and unused first), lets
//! concurrent requests for a range wait for one build, and interrupts a build when every request
//! waiting for it is gone, or when the server stops ([`RangeCache::shutdown`]).
//! The file name carries a fingerprint of the session (schema, end-of-import steps, statistics,
//! version of the build): a migrated session gets new files, the old ones age out of the cache.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use rusqlite::Connection;

use crate::error::{Result, StoreError};
use crate::query::get_meta;
use crate::range::TimeRange;
use crate::session::{Session, open_read_only};

/// Range databases kept per session (least recently used evicted).
pub const KEEP: usize = 4;
/// Default of [`RangeCache::max_total_bytes`]: 2 GiB over every session (a range of 6 days of the
/// 5 GB benchmark takes 122 MB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Schema name of the session in the connection of a range database.
pub const ATTACHED: &str = "session";
/// Builds running at once over all sessions (each holds a page cache and sort files).
pub const MAX_BUILDS: usize = 2;
/// Extension of range databases.
const EXTENSION: &str = "db";
/// Suffix of a range database being built.
const PARTIAL: &str = "partial";
/// Age past which a partial file is left by a stopped process (a build writes continuously).
const STALE_PARTIAL: Duration = Duration::from_secs(3600);
/// How often a build checks whether its requests are gone.
pub const POLL: Duration = Duration::from_millis(50);
/// Attempts of [`RangeCache::open`] when the file it found disappears (evicted meanwhile) or a
/// build it waited for was interrupted.
const MAX_ATTEMPTS: usize = 4;

/// Build of a range database: `build(session_db, file, range, abandoned)` writes the database of
/// `range` over the session in `file` (a new file, the session attached read-only as
/// [`ATTACHED`]), and stops with [`StoreError::Cancelled`] once `abandoned()` is true.
#[derive(Debug, Clone, Copy)]
pub struct RangeBuilder {
    /// Bumped when the build changes what it writes: older range databases are no longer used.
    pub version: u32,
    pub build: fn(&Path, &Path, TimeRange, &(dyn Fn() -> bool + Sync)) -> Result<()>,
}

/// Cancellation flag of one request: set when its client is gone.
#[derive(Debug, Clone, Default)]
pub struct CancelFlag(Arc<AtomicBool>);

impl CancelFlag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// An opened range database: `main` holds the tables of the range, the session is attached.
#[derive(Debug)]
pub struct RangeView {
    conn: Connection,
    range: TimeRange,
    /// Marks the file as in use while the view lives: never evicted meanwhile.
    _reader: InUse,
}

impl RangeView {
    /// Connection to read the views from (read-only).
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// The range of the tables, bounded to the captured period of the session.
    pub fn range(&self) -> TimeRange {
        self.range
    }

    fn open(file: &Path, session_db: &Path, range: TimeRange, reader: InUse) -> Result<Self> {
        let conn = open_read_only(file)?;
        attach(&conn, session_db)?;
        Ok(Self {
            conn,
            range,
            _reader: reader,
        })
    }
}

/// Range databases read now, with their number of readers.
type UseCounts = Arc<Mutex<HashMap<PathBuf, usize>>>;

/// One reader of a range database ([`RangeView`]), counted until dropped.
#[derive(Debug)]
struct InUse {
    counts: UseCounts,
    file: PathBuf,
}

impl InUse {
    fn new(counts: &UseCounts, file: &Path) -> Self {
        *lock(counts).entry(file.to_path_buf()).or_default() += 1;
        Self {
            counts: Arc::clone(counts),
            file: file.to_path_buf(),
        }
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        let mut counts = lock(&self.counts);
        if let Some(n) = counts.get_mut(&self.file) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&self.file);
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// True when `conn` reads a range database (its `main` is one).
pub fn is_range_db(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = 'range_meta')",
        [],
        |r| r.get(0),
    )?)
}

/// Attaches the session read-only under [`ATTACHED`] (URI with `mode=ro`: the build connection
/// is writable, the session must never be).
pub fn attach(conn: &Connection, session_db: &Path) -> Result<()> {
    conn.execute(
        &format!("ATTACH DATABASE ?1 AS {ATTACHED}"),
        [sqlite_uri(session_db)],
    )?;
    Ok(())
}

/// `file:` URI of `path`, read-only: reserved characters percent-encoded, Windows separators and
/// drive letters turned into a URI path.
fn sqlite_uri(path: &Path) -> String {
    // A URI path is absolute: a relative data directory (dev, benchmark) is resolved first.
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let text = path.to_string_lossy().replace('\\', "/");
    let mut uri = String::from("file:");
    if !text.starts_with('/') {
        uri.push('/');
    }
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b':') {
            uri.push(char::from(b));
        } else {
            let _ = write!(uri, "%{b:02X}");
        }
    }
    uri.push_str("?mode=ro");
    uri
}

/// What a finished build left for the requests waiting for it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Ready,
    /// Every request was gone: interrupted, nothing written.
    Cancelled,
    Failed(String),
}

#[derive(Debug, Default)]
struct FlightState {
    waiters: Vec<CancelFlag>,
    outcome: Option<Outcome>,
}

/// One build and the requests waiting for it.
#[derive(Debug, Default)]
struct Flight {
    state: Mutex<FlightState>,
    done: Condvar,
}

impl Flight {
    fn lock(&self) -> MutexGuard<'_, FlightState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True when every request waiting for the build is gone.
    fn abandoned(&self) -> bool {
        self.lock().waiters.iter().all(CancelFlag::is_cancelled)
    }

    fn finish(&self, outcome: Outcome) {
        self.lock().outcome = Some(outcome);
        self.done.notify_all();
    }

    /// Waits for the outcome; `None` when `cancel` is set first.
    fn wait(&self, cancel: &CancelFlag) -> Option<Outcome> {
        let mut state = self.lock();
        loop {
            if let Some(outcome) = &state.outcome {
                return Some(outcome.clone());
            }
            if cancel.is_cancelled() {
                return None;
            }
            state = self
                .done
                .wait_timeout(state, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// Counting semaphore of the builds ([`MAX_BUILDS`]).
#[derive(Debug, Default)]
struct Gate {
    running: Mutex<usize>,
    freed: Condvar,
}

struct Slot<'a>(&'a Gate);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut running = self
            .0
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *running = running.saturating_sub(1);
        self.0.freed.notify_one();
    }
}

impl Gate {
    fn enter(&self, abandoned: &dyn Fn() -> bool) -> Result<Slot<'_>> {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        while *running >= MAX_BUILDS {
            if abandoned() {
                return Err(StoreError::Cancelled);
            }
            running = self
                .freed
                .wait_timeout(running, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        *running += 1;
        Ok(Slot(self))
    }
}

/// Where the range databases of every session are: `<root>/<session>/<sub>` (`sub` empty: the
/// session directory itself), listed by the eviction so that the total size covers the databases
/// of earlier runs too.
#[derive(Debug, Clone)]
struct Root {
    root: PathBuf,
    sub: &'static str,
}

/// Range databases of the sessions of a process (see the module documentation).
#[derive(Debug)]
pub struct RangeCache {
    builder: RangeBuilder,
    flights: Mutex<HashMap<PathBuf, Arc<Flight>>>,
    gate: Gate,
    builds: AtomicU64,
    max_total_bytes: AtomicU64,
    /// Directories of range databases used by this process.
    dirs: Mutex<BTreeSet<PathBuf>>,
    root: Mutex<Option<Root>>,
    in_use: UseCounts,
    /// One eviction at a time (each lists every directory).
    evicting: Mutex<()>,
    /// Set by [`Self::shutdown`]: builds stop, none starts.
    stopping: AtomicBool,
    /// Builds running or waiting for their turn, with the condition of their end.
    active: Mutex<usize>,
    idle: Condvar,
}

impl RangeCache {
    /// An empty cache whose databases are built by `builder`.
    pub fn new(builder: RangeBuilder) -> Self {
        Self {
            builder,
            flights: Mutex::default(),
            gate: Gate::default(),
            builds: AtomicU64::default(),
            max_total_bytes: AtomicU64::new(DEFAULT_MAX_TOTAL_BYTES),
            dirs: Mutex::default(),
            root: Mutex::default(),
            in_use: UseCounts::default(),
            evicting: Mutex::default(),
            stopping: AtomicBool::new(false),
            active: Mutex::new(0),
            idle: Condvar::new(),
        }
    }

    /// Builds started since the creation of the cache (tests, diagnostics).
    pub fn builds(&self) -> u64 {
        self.builds.load(Ordering::Relaxed)
    }

    /// Most bytes of range databases kept on disk, every session together, besides [`KEEP`] per
    /// session ([`DEFAULT_MAX_TOTAL_BYTES`]). Past it, after a build, the least recently used
    /// databases that no request reads are removed; the database just built is always kept, even
    /// alone above the bound (its request reads it; it goes at the next eviction once unused).
    pub fn max_total_bytes(&self) -> u64 {
        self.max_total_bytes.load(Ordering::Relaxed)
    }

    pub fn set_max_total_bytes(&self, bytes: u64) {
        self.max_total_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Range databases of earlier runs count in [`Self::max_total_bytes`]: they are in
    /// `<root>/<session>/<sub>` (`sub` empty: the session directory itself).
    pub fn set_root(&self, root: PathBuf, sub: &'static str) {
        *lock(&self.root) = Some(Root { root, sub });
    }

    /// Stops the cache (server shutdown): builds running or waiting for their turn stop as if
    /// every request had left, and no new one starts ([`StoreError::Cancelled`]). Then wait for
    /// them with [`Self::wait_idle`] before removing their directory.
    pub fn shutdown(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// Builds running or waiting for their turn.
    pub fn active_builds(&self) -> usize {
        *lock(&self.active)
    }

    /// Waits at most `limit` for every build to end; true when none runs any more.
    pub fn wait_idle(&self, limit: Duration) -> bool {
        let deadline = std::time::Instant::now() + limit;
        let mut active = lock(&self.active);
        while *active > 0 {
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            active = self
                .idle
                .wait_timeout(active, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    /// The range database of `range` over `session`, from `dir` (one directory per session),
    /// built first when missing: the call then lasts as long as the build. Concurrent calls for
    /// the same range share one build. [`StoreError::Cancelled`] when `cancel` is set before the
    /// database is ready; the build stops when every caller waiting for it is cancelled.
    pub fn open(
        &self,
        session: &Session,
        dir: &Path,
        range: TimeRange,
        cancel: &CancelFlag,
    ) -> Result<RangeView> {
        let conn = session.conn();
        let range = bounded(conn, range)?;
        let file = dir.join(file_name(range, fingerprint(conn, self.builder.version)?));
        let session_db = session.db_path();
        lock(&self.dirs).insert(dir.to_path_buf());
        for _ in 0..MAX_ATTEMPTS {
            if cancel.is_cancelled() || self.is_stopping() {
                return Err(StoreError::Cancelled);
            }
            if file.is_file() {
                // Counted before the opening: an eviction meanwhile leaves it.
                let reader = InUse::new(&self.in_use, &file);
                match RangeView::open(&file, &session_db, range, reader) {
                    Ok(view) => {
                        touch(&file);
                        return Ok(view);
                    }
                    // Evicted between the check and the opening: build it again.
                    Err(_) if !file.is_file() => continue,
                    Err(e) => return Err(e),
                }
            }
            let Some((flight, builder)) = self.join(&file, cancel) else {
                // Published between the check above and the lock: open it.
                continue;
            };
            if builder {
                // Even if the build panics, the waiters are released and the flight removed.
                let mut guard = BuildGuard {
                    cache: self,
                    file: &file,
                    flight: &flight,
                    outcome: None,
                };
                let result = self.build(&session_db, dir, &file, range, &flight);
                guard.outcome = Some(match &result {
                    Ok(_) => Outcome::Ready,
                    Err(StoreError::Cancelled) => Outcome::Cancelled,
                    Err(e) => Outcome::Failed(e.to_string()),
                });
                drop(guard);
                // Counted as read since before it was published: the eviction of a concurrent build
                // under a tight bound never takes it from its builder.
                let reader = result?;
                match RangeView::open(&file, &session_db, range, reader) {
                    Ok(view) => return Ok(view),
                    Err(e) if file.is_file() => return Err(e),
                    // Removed meanwhile (another process on the same data folder): again.
                    Err(_) => {}
                }
            } else {
                match flight.wait(cancel) {
                    // Ready: open it; cancelled while this caller still waits: build it again.
                    Some(Outcome::Ready | Outcome::Cancelled) => {}
                    Some(Outcome::Failed(reason)) => return Err(StoreError::RangeBuild(reason)),
                    None => return Err(StoreError::Cancelled),
                }
            }
        }
        Err(StoreError::RangeBuild(
            "the range database kept disappearing".to_owned(),
        ))
    }

    fn lock_flights(&self) -> MutexGuard<'_, HashMap<PathBuf, Arc<Flight>>> {
        self.flights.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers `cancel` as waiting for the build of `file`: `true` when the caller must build it;
    /// `None` when the file is there (a build published it after the caller looked: the rename
    /// happens before its flight is removed, both seen under the lock).
    fn join(&self, file: &Path, cancel: &CancelFlag) -> Option<(Arc<Flight>, bool)> {
        let mut flights = self.lock_flights();
        if let Some(flight) = flights.get(file) {
            flight.lock().waiters.push(cancel.clone());
            return Some((Arc::clone(flight), false));
        }
        if file.is_file() {
            return None;
        }
        let flight = Arc::new(Flight::default());
        flight.lock().waiters.push(cancel.clone());
        flights.insert(file.to_path_buf(), Arc::clone(&flight));
        Some((flight, true))
    }

    fn build(
        &self,
        session_db: &Path,
        dir: &Path,
        file: &Path,
        range: TimeRange,
        flight: &Flight,
    ) -> Result<InUse> {
        let _active = Active::new(self);
        let abandoned = || self.is_stopping() || flight.abandoned();
        let _slot = self.gate.enter(&abandoned)?;
        // Abandoned while it waited for its turn (a slot freed by a shutdown, for example).
        if abandoned() {
            return Err(StoreError::Cancelled);
        }
        self.builds.fetch_add(1, Ordering::Relaxed);
        // Never `create_dir_all`: a session deleted meanwhile must not get its directory back.
        match std::fs::create_dir(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(StoreError::io(dir, e));
            }
            _ => {}
        }
        // A name of this build only: another process on the same data directory may build the
        // same range (its partial file is never touched here, except once stale).
        let partial = partial_path(file);
        let started = std::time::Instant::now();
        match (self.builder.build)(session_db, &partial, range, &abandoned) {
            Ok(()) => {
                // In use before it is visible: no eviction can remove it before its builder reads it.
                let reader = InUse::new(&self.in_use, file);
                std::fs::rename(&partial, file).map_err(|e| StoreError::io(file, e))?;
                tracing::debug!(
                    file = %file.display(),
                    elapsed_ms = started.elapsed().as_millis(),
                    "range database built"
                );
                self.evict(dir, file);
                Ok(reader)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&partial);
                Err(e)
            }
        }
    }

    /// Keeps the [`KEEP`] most recently used range databases of `dir`, then at most
    /// [`Self::max_total_bytes`] over every directory known (least recently used first, never a
    /// database read now nor `kept`, the one just built); removes partial files of builds that
    /// are not running (an interrupted process). Best effort: a file still open elsewhere
    /// (Windows) stays until the next eviction.
    fn evict(&self, dir: &Path, kept: &Path) {
        let _one = lock(&self.evicting);
        let mut ready = Self::evict_dir(dir);
        let mut dirs: BTreeSet<PathBuf> = lock(&self.dirs).clone();
        if let Some(Root { root, sub }) = lock(&self.root).clone()
            && let Ok(entries) = std::fs::read_dir(&root)
        {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    dirs.insert(entry.path().join(sub));
                }
            }
        }
        dirs.remove(dir);
        for other in &dirs {
            ready.extend(list_ready(other));
        }
        let mut total: u64 = ready.iter().map(|r| r.size).sum();
        let max = self.max_total_bytes();
        if total <= max {
            return;
        }
        // Least recently used first.
        ready.sort_by(|a, b| a.used.cmp(&b.used).then_with(|| a.path.cmp(&b.path)));
        let in_use = lock(&self.in_use).clone();
        for r in ready {
            if total <= max {
                break;
            }
            if r.path == kept || in_use.contains_key(&r.path) {
                continue;
            }
            if std::fs::remove_file(&r.path).is_ok() {
                total = total.saturating_sub(r.size);
            }
        }
        if total > max {
            tracing::info!(
                total_bytes = total,
                max_bytes = max,
                "range databases above their bound: the others are in use"
            );
        }
    }

    /// [`KEEP`] per session and stale partial files in `dir`; returns the databases left.
    fn evict_dir(dir: &Path) -> Vec<Ready> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut ready: Vec<Ready> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            match path.extension().and_then(|e| e.to_str()) {
                Some(EXTENSION) => {
                    if let Some(r) = Ready::of(&entry) {
                        ready.push(r);
                    }
                }
                // Left by a process stopped during a build: only once stale, since a partial file
                // of a running build (this process or another) is written continuously.
                Some(PARTIAL)
                    if entry
                        .metadata()
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|m| m.elapsed().ok())
                        .is_some_and(|age| age >= STALE_PARTIAL) =>
                {
                    let _ = std::fs::remove_file(&path);
                }
                _ => {}
            }
        }
        ready.sort_by_key(|r| std::cmp::Reverse(r.used));
        let mut kept = Vec::new();
        for (i, r) in ready.into_iter().enumerate() {
            if i < KEEP {
                kept.push(r);
            } else {
                let _ = std::fs::remove_file(&r.path);
            }
        }
        kept
    }
}

/// A published range database found by an eviction.
#[derive(Debug)]
struct Ready {
    used: SystemTime,
    size: u64,
    path: PathBuf,
}

impl Ready {
    fn of(entry: &std::fs::DirEntry) -> Option<Self> {
        let meta = entry.metadata().ok()?;
        meta.is_file().then(|| Self {
            used: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            size: meta.len(),
            path: entry.path(),
        })
    }
}

/// The range databases of `dir` (none when it cannot be listed).
fn list_ready(dir: &Path) -> Vec<Ready> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some(EXTENSION))
        .filter_map(|e| Ready::of(&e))
        .collect()
}

/// One build counted in [`RangeCache::active_builds`] until dropped.
struct Active<'a>(&'a RangeCache);

impl<'a> Active<'a> {
    fn new(cache: &'a RangeCache) -> Self {
        *lock(&cache.active) += 1;
        Self(cache)
    }
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        let mut active = lock(&self.0.active);
        *active = active.saturating_sub(1);
        self.0.idle.notify_all();
    }
}

/// Releases the waiters of a build and removes its flight when the build ends, panic included
/// ([`Outcome::Failed`] when no outcome was set).
struct BuildGuard<'a> {
    cache: &'a RangeCache,
    file: &'a Path,
    flight: &'a Flight,
    outcome: Option<Outcome>,
}

impl Drop for BuildGuard<'_> {
    fn drop(&mut self) {
        self.cache.lock_flights().remove(self.file);
        let outcome = self
            .outcome
            .take()
            .unwrap_or_else(|| Outcome::Failed("the build stopped".to_owned()));
        self.flight.finish(outcome);
    }
}

/// `<range>.<pid>-<random>.db.partial`: unique per build, never confused with another process's.
fn partial_path(file: &Path) -> PathBuf {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    file.with_extension(format!(
        "{}-{:08x}.{EXTENSION}.{PARTIAL}",
        std::process::id(),
        h.finish() & 0xffff_ffff
    ))
}

/// Marks a range database as just used (its modification time orders the eviction).
fn touch(file: &Path) {
    if let Ok(f) = std::fs::File::options().write(true).open(file) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// `range` bounded to the captured period of the session (`stats.first_ts` / `stats.last_ts`):
/// every timestamp of the session lies inside, so the answers are the same, and ranges that only
/// differ outside the session share one database. A range outside the session becomes the empty
/// range just after it. Unchanged without statistics.
fn bounded(conn: &Connection, range: TimeRange) -> Result<TimeRange> {
    let bound = |key: &str| -> Result<Option<i64>> {
        Ok(get_meta(conn, key)?.and_then(|v| v.parse::<i64>().ok()))
    };
    let (Some(first), Some(last)) = (bound("stats.first_ts")?, bound("stats.last_ts")?) else {
        return Ok(range);
    };
    let end = last.saturating_add(1);
    let from = range.from_ns().max(first);
    let to = range.to_ns().min(end);
    Ok(TimeRange::new(from, to)
        .filter(|r| r.from_ns() < r.to_ns())
        .or_else(|| TimeRange::new(end, end))
        .unwrap_or(range))
}

/// Hash of what the content of a range database depends on, besides its range.
fn fingerprint(conn: &Connection, build_version: u32) -> Result<u64> {
    let schema: String = conn.query_row(
        "SELECT count(*) || ':' || coalesce(max(version), 0) FROM schema_migrations",
        [],
        |r| r.get(0),
    )?;
    let steps = crate::finalize::finalizers_done(conn)?.join(",");
    let mut text = format!("{build_version}|{schema}|{steps}");
    for key in [
        "stats.first_ts",
        "stats.last_ts",
        "stats.packets",
        "stats.flows",
        // Different for every import and re-analysis (ADR-069): a database replaced under the
        // same name with the same figures never reads the range databases of the previous one.
        crate::reanalysis::RUN_ID_KEY,
    ] {
        text.push('|');
        text.push_str(&get_meta(conn, key)?.unwrap_or_default());
    }
    Ok(fnv1a(text.as_bytes()))
}

/// 64-bit FNV-1a: stable across builds and platforms (a cache key, not a security measure).
pub fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn file_name(range: TimeRange, fingerprint: u64) -> String {
    format!(
        "{}_{}_{fingerprint:016x}.{EXTENSION}",
        range.from_ns(),
        range.to_ns()
    )
}

#[cfg(test)]
mod tests;
