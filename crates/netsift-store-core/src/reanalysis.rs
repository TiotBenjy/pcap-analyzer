//! Sessions analyzed by an older version, and their re-analysis (P7.13, ADR-069).
//!
//! - [`status`]: what a session lacks compared with an import by this build: tables added after
//!   its import (modules never analyzed, ADR-013), migrations applied after its import that leave
//!   the rows already imported incomplete (marked `-- reanalyze: <code>` in their SQL), and an
//!   older [`ANALYSIS_GENERATION`];
//! - the temporary database a re-analysis writes in the session folder ([`temp_db_name`]), and
//!   [`replace_database`], which substitutes it for `session.db` once complete.
//!
//! An import records what it ran with ([`record_import`], called by [`crate::Session::open`] in
//! [`crate::OpenMode::Import`]): the time its migrations were applied, the latest migration, the
//! generation of the analyzers and an identifier of the run.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, params};

use crate::error::{Result, StoreError};
use crate::id::SessionId;
use crate::migrate::Migration;
use crate::query::get_meta;
use crate::schema::SESSION_SCHEMA;
use crate::session::{SESSION_DB, tables_added_after_import};

/// Generation of the analyzers' output. Bump it when an analyzer changes what it writes for the
/// same packets **without** a migration (a migration marked `-- reanalyze:` already tells): every
/// session imported with a lower generation is then offered a re-analysis.
pub const ANALYSIS_GENERATION: u32 = 1;

/// `meta`: version of NetSift that analyzed the session (written at the end of every import).
pub const APP_VERSION_KEY: &str = "engine.version";
/// `meta`: latest `applied_ns` of the migrations when the import opened the session: the
/// migrations applied later were applied after its import.
pub const SCHEMA_NS_KEY: &str = "import.schema_ns";
/// `meta`: latest migration of the schema the session was imported with.
pub const SCHEMA_VERSION_KEY: &str = "import.schema_version";
/// `meta`: [`ANALYSIS_GENERATION`] of the import (absent: generation 1).
pub const GENERATION_KEY: &str = "import.analysis_generation";
/// `meta`: identifier of the import (a ULID), different for every import and re-analysis: the
/// range databases built from one database are never read for another (ADR-030).
pub const RUN_ID_KEY: &str = "import.run_id";

/// Without [`SCHEMA_NS_KEY`] (sessions imported before P7.13), a migration applied more than this
/// after the first one was applied after the import: an import applies them all at once, an
/// upgrade happens at an opening by a later version.
pub const INFERRED_IMPORT_WINDOW: Duration = Duration::from_mins(1);

/// Marker of a migration whose effect needs a re-analysis: a line `-- reanalyze: <code>` in its
/// SQL, `<code>` naming what the rows imported before it lack (translated by the UI).
const NOTE_PREFIX: &str = "-- reanalyze:";

/// Feature code of an older [`ANALYSIS_GENERATION`].
pub const GENERATION_FEATURE: &str = "analyzers";

/// Code of a migration that leaves the rows imported before it incomplete, read from its SQL
/// (`-- reanalyze: <code>`; letters, digits and `_` only).
pub fn note(migration: &Migration) -> Option<&'static str> {
    migration.sql.lines().find_map(|line| {
        let code = line.trim().strip_prefix(NOTE_PREFIX)?.trim();
        let valid = !code.is_empty()
            && code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        valid.then_some(code)
    })
}

/// Records, in a session just created for an import, what it is imported with (see the module).
pub(crate) fn record_import(conn: &Connection) -> Result<()> {
    let (schema_ns, schema_version): (Option<i64>, Option<i64>) = conn.query_row(
        "SELECT max(applied_ns), max(version) FROM schema_migrations",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let text = |v: Option<i64>| v.map_or_else(String::new, |v| v.to_string());
    for (key, value) in [
        (SCHEMA_NS_KEY, text(schema_ns)),
        (SCHEMA_VERSION_KEY, text(schema_version)),
        (GENERATION_KEY, ANALYSIS_GENERATION.to_string()),
        (RUN_ID_KEY, SessionId::generate().to_string()),
    ] {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
    }
    Ok(())
}

/// What a session lacks compared with an import by this build ([`status`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalysisStatus {
    /// Version of NetSift that analyzed it ([`APP_VERSION_KEY`]), when recorded.
    pub version: Option<String>,
    /// Tables created after its import: their analyzer never ran on it (ADR-013).
    pub not_run: BTreeSet<String>,
    /// Codes of the migrations applied after its import that leave its rows incomplete, in
    /// migration order, then [`GENERATION_FEATURE`] when its analyzers are of an older generation.
    pub features: Vec<&'static str>,
}

impl AnalysisStatus {
    /// True when a re-analysis would fill something.
    pub fn is_outdated(&self) -> bool {
        !self.not_run.is_empty() || !self.features.is_empty()
    }
}

/// What the session of `conn` lacks (see [`AnalysisStatus`]). Reads `meta` and
/// `schema_migrations` only.
pub fn status(conn: &Connection) -> Result<AnalysisStatus> {
    let version = get_meta(conn, APP_VERSION_KEY)?.filter(|v| !v.is_empty());
    let not_run = tables_added_after_import(conn)?;
    let applied: Vec<(u32, i64)> = {
        let mut stmt = conn.prepare("SELECT version, applied_ns FROM schema_migrations")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let recorded = get_meta(conn, SCHEMA_NS_KEY)?.and_then(|v| v.parse::<i64>().ok());
    let window = i64::try_from(INFERRED_IMPORT_WINDOW.as_nanos()).unwrap_or(i64::MAX);
    let cutoff = recorded.or_else(|| {
        applied
            .iter()
            .map(|(_, ns)| *ns)
            .min()
            .map(|first| first.saturating_add(window))
    });
    let after: HashSet<u32> = applied
        .iter()
        .filter(|(_, ns)| cutoff.is_some_and(|c| *ns > c))
        .map(|(v, _)| *v)
        .collect();
    let mut features: Vec<&'static str> = Vec::new();
    for m in SESSION_SCHEMA.migrations {
        if let Some(code) = note(m).filter(|_| after.contains(&m.version))
            && !features.contains(&code)
        {
            features.push(code);
        }
    }
    let generation = get_meta(conn, GENERATION_KEY)?
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(1);
    if generation < ANALYSIS_GENERATION {
        features.push(GENERATION_FEATURE);
    }
    Ok(AnalysisStatus {
        version,
        not_run,
        features,
    })
}

// ---------------------------------------------------------------------------------------------
// Temporary database

const TEMP_PREFIX: &str = "reanalyze-";
const TEMP_SUFFIX: &str = ".db";
/// Files SQLite may write next to a database.
const COMPANIONS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Name of the temporary database of a re-analysis run by the process `pid`, in the session
/// folder: `reanalyze-<pid>.db`.
pub fn temp_db_name(pid: u32) -> String {
    format!("{TEMP_PREFIX}{pid}{TEMP_SUFFIX}")
}

/// Process id in the name of a file of a temporary database ([`temp_db_name`], or the same name
/// followed by `-wal`, `-shm` or `-journal`); `None` for any other name.
pub fn temp_file_pid(name: &str) -> Option<u32> {
    let base = COMPANIONS
        .iter()
        .find_map(|c| name.strip_suffix(c))
        .unwrap_or(name);
    let digits = base.strip_prefix(TEMP_PREFIX)?.strip_suffix(TEMP_SUFFIX)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Paths of the temporary database `name` of `dir` and of its companion files.
pub fn temp_files(dir: &Path, name: &str) -> Vec<PathBuf> {
    let mut files = vec![dir.join(name)];
    files.extend(COMPANIONS.iter().map(|c| dir.join(format!("{name}{c}"))));
    files
}

/// Removes the temporary database `name` of `dir` and its companions (regular files only, never
/// through a link). True when none is left.
pub fn remove_temp(dir: &Path, name: &str) -> bool {
    let mut clean = true;
    for path in temp_files(dir, name) {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("cannot remove a temporary database file: {e}");
            clean = false;
        }
    }
    clean
}

// ---------------------------------------------------------------------------------------------
// Swap

/// How long an opening of a session waits for the swap of its database to end before giving up
/// with [`StoreError::SessionBusy`].
pub const SWAP_WAIT: Duration = Duration::from_secs(30);

/// Swaps and openings of session databases in this process.
#[derive(Default)]
struct Swaps {
    /// Databases being replaced: their openings wait ([`wait_swap`]).
    swapping: HashSet<PathBuf>,
    /// Openings in progress, by database: a swap does not start during one ([`Opening`]).
    openings: HashMap<PathBuf, usize>,
}

static SWAPS: LazyLock<(Mutex<Swaps>, Condvar)> =
    LazyLock::new(|| (Mutex::new(Swaps::default()), Condvar::new()));

fn swaps() -> std::sync::MutexGuard<'static, Swaps> {
    SWAPS.0.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An opening of a database in progress: until it drops (the opening holds its connection, whose
/// SQLite locks then keep a swap out), no swap of the database starts.
#[must_use]
pub(crate) struct Opening(PathBuf);

impl Drop for Opening {
    fn drop(&mut self) {
        let mut swaps = swaps();
        if let Some(n) = swaps.openings.get_mut(&self.0) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                swaps.openings.remove(&self.0);
            }
        }
        drop(swaps);
        SWAPS.1.notify_all();
    }
}

/// Waits, at most [`SWAP_WAIT`], while the database `db` is being replaced in this process, then
/// counts an opening of it until the returned guard drops.
pub(crate) fn wait_swap(db: &Path) -> Result<Opening> {
    let deadline = Instant::now() + SWAP_WAIT;
    let mut swaps = swaps();
    while swaps.swapping.contains(db) {
        let now = Instant::now();
        if now >= deadline {
            return Err(StoreError::SessionBusy);
        }
        swaps = SWAPS
            .1
            .wait_timeout(swaps, deadline - now)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
    *swaps.openings.entry(db.to_path_buf()).or_default() += 1;
    Ok(Opening(db.to_path_buf()))
}

/// True while the database `db` is being replaced in this process (an opening would wait).
pub fn is_swapping(db: &Path) -> bool {
    swaps().swapping.contains(db)
}

/// Openings of `db` wait while it lives.
struct SwapGate(PathBuf);

impl SwapGate {
    /// `None` while another swap of `db` or an opening of it is in progress.
    fn try_new(db: &Path) -> Option<Self> {
        let mut swaps = swaps();
        if swaps.openings.get(db).is_some_and(|n| *n > 0) {
            return None;
        }
        swaps
            .swapping
            .insert(db.to_path_buf())
            .then(|| Self(db.to_path_buf()))
    }
}

impl Drop for SwapGate {
    fn drop(&mut self) {
        swaps().swapping.remove(&self.0);
        SWAPS.1.notify_all();
    }
}

/// Pause between two attempts to obtain the database alone.
const SWAP_RETRY: Duration = Duration::from_millis(100);

fn open_rw(path: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(SWAP_RETRY)?;
    Ok(conn)
}

/// Writes back, in the temporary database `temp_name` of `dir`, what the appends of the session
/// left that an import of all its chunks does not: the sequence numbers of chunks (`(chunk id,
/// number)`) that the re-analysis left out of its comparisons (chunks appended from another set,
/// whose rows keep the number of their file), and the count of appends (`import.appends`).
pub fn restore_appended(
    dir: &Path,
    temp_name: &str,
    numbers: &[(u32, i64)],
    appends: u64,
) -> Result<()> {
    if numbers.is_empty() && appends == 0 {
        return Ok(());
    }
    let mut conn = open_rw(&dir.join(temp_name))?;
    let tx = conn.transaction()?;
    {
        let mut update = tx.prepare("UPDATE chunks SET seq = ?2 WHERE id = ?1")?;
        for (chunk, seq) in numbers {
            update.execute(params![chunk, seq])?;
        }
    }
    if appends > 0 {
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![crate::append::APPENDS_KEY, appends.to_string()],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Leaves WAL mode on the database `path` (its log folded into it and removed): true once done,
/// false while another connection has it open (SQLite then keeps WAL mode).
fn leave_wal(path: &Path) -> Result<bool> {
    let conn = open_rw(path)?;
    let mode: rusqlite::Result<String> =
        conn.pragma_update_and_check(None, "journal_mode", "DELETE", |r| r.get(0));
    match mode {
        Ok(mode) => Ok(mode.eq_ignore_ascii_case("delete")),
        Err(e)
            if matches!(
                e.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

/// Switches the database `path` back to WAL mode, the mode of every session.
fn enter_wal(path: &Path) -> Result<()> {
    let conn = open_rw(path)?;
    let _: String = conn.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
    Ok(())
}

/// Puts `session.db` back in WAL mode when the swap stops after it left it (the session as it
/// was), unless disarmed.
struct BackToWal<'a> {
    db: &'a Path,
    armed: bool,
}

impl Drop for BackToWal<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Err(e) = enter_wal(self.db)
        {
            tracing::warn!("cannot switch a session back to WAL mode: {e}");
        }
    }
}

fn sync_file(path: &Path) {
    if let Ok(f) = std::fs::File::open(path) {
        let _ = f.sync_all();
    }
}

/// How [`replace_database`] runs.
pub struct Swap<'a, E, G = ()> {
    /// How long it tries to obtain `session.db` alone.
    pub limit: Duration,
    /// Asked between two attempts: true stops the swap with [`StoreError::Cancelled`].
    pub cancelled: &'a dyn Fn() -> bool,
    /// Called at each cycle once no connection has `session.db` open and none can open it, just
    /// before the rename: an error stops the swap ([`SwapError::Refused`]), the session unchanged.
    /// Checks what another process may have changed meanwhile, and may return a guard (the write
    /// lock of the catalog) held for this cycle only: dropped when the rename is refused or the
    /// swap stops, given to [`Swap::swapped`] after a rename.
    pub verify: &'a mut dyn FnMut() -> std::result::Result<G, E>,
    /// Called right after the rename with the guard of its cycle, openings still waiting: records
    /// the new state, releases the guard, removes what was derived from the previous database
    /// (its range databases).
    pub swapped: &'a mut dyn FnMut(G),
}

/// Why [`replace_database`] stopped, `session.db` unchanged.
#[derive(Debug)]
pub enum SwapError<E> {
    Store(StoreError),
    /// [`Swap::verify`] refused.
    Refused(E),
}

impl<E> From<StoreError> for SwapError<E> {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl<E: std::fmt::Display> std::fmt::Display for SwapError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => e.fmt(f),
            Self::Refused(e) => e.fmt(f),
        }
    }
}

/// Replaces `session.db` of `dir` by the complete database `temp_name` of the same folder (a
/// re-analysis, ADR-069), under the same name: the session keeps its identifier and catalog entry.
///
/// 1. The temporary database leaves WAL mode (its log folded into it): it is one file.
/// 2. Then cycles, in short attempts until [`Swap::limit`] (or [`Swap::cancelled`]):
///    - the openings of the session in this process wait (none may be in progress), and
///      `session.db` leaves WAL mode too, which SQLite only does once no other connection has it
///      open; otherwise the openings go on until the next attempt. A connection that stays open
///      (a long range build) makes the swap fail with [`StoreError::SessionBusy`]. Out of WAL
///      mode, `session.db` has no log a new database could inherit;
///    - [`Swap::verify`] (which may take the write lock of the catalog, so that another process
///      cannot start an append until the end), then the files SQLite may have left next to
///      `session.db` (`-wal`, `-shm`, `-journal`) are removed;
///    - `temp_name` is renamed over `session.db` (atomic). A rename refused (a reader of another
///      process holding the old file under Windows) releases the guard of the cycle, puts
///      `session.db` back in WAL mode and starts the whole cycle again: another process may have
///      written it meanwhile, which only a new verification sees.
/// 3. [`Swap::swapped`] runs with the guard of the cycle, then the new `session.db` is switched
///    back to WAL mode; the openings resume.
///
/// Until the rename, `session.db` is intact: a failure after it left WAL mode switches it back
/// (best effort; leaving WAL mode changes nothing to its data). A crash leaves at worst the
/// temporary database, removed at the next start. On an error the caller removes it
/// ([`remove_temp`]).
pub fn replace_database<E, G>(
    dir: &Path,
    temp_name: &str,
    swap: Swap<'_, E, G>,
) -> std::result::Result<(), SwapError<E>> {
    let Swap {
        limit,
        cancelled,
        verify,
        swapped,
    } = swap;
    let temp = dir.join(temp_name);
    let db = dir.join(SESSION_DB);
    if !temp.is_file() {
        return Err(
            StoreError::io(&temp, std::io::Error::from(std::io::ErrorKind::NotFound)).into(),
        );
    }
    if !leave_wal(&temp)? {
        return Err(StoreError::SessionBusy.into());
    }
    sync_file(&temp);
    let deadline = Instant::now() + limit;
    loop {
        if cancelled() {
            return Err(StoreError::Cancelled.into());
        }
        if let Some(gate) = SwapGate::try_new(&db) {
            if leave_wal(&db)? {
                // Declared after the gate: dropped before it, openings still waiting.
                let mut back = BackToWal {
                    db: &db,
                    armed: true,
                };
                // Held for this cycle only (a refused rename releases it before the next attempt).
                let guard = verify().map_err(SwapError::Refused)?;
                // Out of WAL mode, `session.db` needs neither its log nor its shared memory, and
                // a journal left by an interrupted transaction belongs to it: none must be read
                // with the new database.
                for companion in COMPANIONS {
                    let path = dir.join(format!("{SESSION_DB}{companion}"));
                    if let Err(e) = std::fs::remove_file(&path)
                        && e.kind() != std::io::ErrorKind::NotFound
                    {
                        return Err(StoreError::io(path, e).into());
                    }
                }
                match std::fs::rename(&temp, &db) {
                    Ok(()) => {
                        back.armed = false;
                        sync_file(dir);
                        swapped(guard);
                        // Back to the mode of every session (best effort: a read-only connection
                        // reads either).
                        let wal = open_rw(&db).and_then(|conn| {
                            crate::session::configure_writable(&conn, crate::session::PAGE_SIZE)?;
                            Ok(())
                        });
                        if let Err(e) = wal {
                            tracing::warn!(
                                "cannot switch a re-analyzed session back to WAL mode: {e}"
                            );
                        }
                        crate::session::forget_failed_steps(&db);
                        drop(gate);
                        return Ok(());
                    }
                    Err(e) if Instant::now() >= deadline || cancelled() => {
                        return Err(StoreError::io(&db, e).into());
                    }
                    Err(e) => {
                        tracing::debug!("cannot rename a re-analyzed database yet: {e}");
                        drop(guard);
                    }
                }
            }
            drop(gate);
        }
        if Instant::now() >= deadline {
            return Err(StoreError::SessionBusy.into());
        }
        std::thread::sleep(SWAP_RETRY);
    }
}

/// What the end of a session database says (ADR-069): the plan of a re-analysis reads it, and the
/// swap reads it again from the old database just before the rename. An append (of any process)
/// changes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEnd {
    /// Chunk rows.
    pub chunks: i64,
    /// Greatest chunk id.
    pub last_chunk: Option<i64>,
    /// `import.appends`.
    pub appends: Option<String>,
    /// `import.next_frame` (absent while an append runs).
    pub next_frame: Option<String>,
    /// An append marked as running.
    pub append_running: bool,
}

/// [`SessionEnd`] of the session open on `conn`.
pub fn session_end(conn: &Connection) -> Result<SessionEnd> {
    let (chunks, last_chunk) = conn.query_row("SELECT count(*), max(id) FROM chunks", [], |r| {
        Ok((r.get(0)?, r.get(1)?))
    })?;
    Ok(SessionEnd {
        chunks,
        last_chunk,
        appends: get_meta(conn, crate::append::APPENDS_KEY)?,
        next_frame: get_meta(conn, crate::append::NEXT_FRAME_KEY)?,
        append_running: crate::append::is_running(conn)?,
    })
}

/// [`session_end`] of `session.db` of `dir`, read by a connection of its own that never waits for
/// a swap (it is called during one, from [`Swap::verify`]) and is closed before returning.
pub fn session_end_of(dir: &Path) -> Result<SessionEnd> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let conn = Connection::open_with_flags(dir.join(SESSION_DB), flags)?;
    conn.busy_timeout(SWAP_RETRY)?;
    let end = session_end(&conn)?;
    drop(conn);
    Ok(end)
}

#[cfg(test)]
mod tests;
