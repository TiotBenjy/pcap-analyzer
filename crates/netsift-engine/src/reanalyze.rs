//! Re-analysis of a finished session by this build (P7.13, ADR-069).
//!
//! [`reanalyze`] reads again every chunk the session records (those of its import and of its
//! appends, in the order of their ids) into a new database of the session folder
//! ([`netsift_store::reanalysis::temp_db_name`]), end-of-import steps included, then substitutes
//! it for `session.db` under the same identifier and name
//! ([`netsift_store::reanalysis::replace_database`]). The old database stays intact until then:
//! a refusal, a failure or a cancellation leaves the session as it was and removes the temporary
//! database.
//!
//! 1. [`plan_reanalysis`]: the session is `ready` or `incomplete`, no append runs on it, and every
//!    chunk it read is there and unchanged (size, modification time, first 64 KiB), or the refusal
//!    lists those missing or modified ([`ReanalyzeRefusal::Sources`]);
//! 2. the import pipeline ([`crate::ingest`]) over those chunks, with the options of the caller
//!    (this build's analyzers), writing the temporary database;
//! 3. the chunks checked again (one could have changed while it was read);
//! 4. the swap, during which, once nothing else has the session open, the catalog entry is
//!    compared with the one read first (an append) and the range databases of the session are
//!    removed; then its state and sizes updated, its thumbnails made.
//!
//! The objects already extracted (`blobs/`, `thumbs/`, addressed by their SHA-256) are reused by
//! the new database and never removed: an object only the old database referenced stays on disk.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use netsift_capture::chunkset::{
    ChunkGroup, ChunkMember, EntryKind, GroupKind, InventoryEntry, MemberStatus, group_entries,
    probe_file,
};
use netsift_store::append::{Tail, read_tail};
use netsift_store::finalize::SESSION_FINALIZERS;
use netsift_store::query::get_meta;
use netsift_store::reanalysis::{
    SessionEnd, Swap, remove_temp, replace_database, restore_appended, session_end, session_end_of,
    temp_db_name,
};
use netsift_store::{
    Catalog, CatalogLock, ChunkRow, ChunkStatus, Session, SessionId, SessionInfo, SessionState,
    Upgrade,
};

use crate::error::EngineError;
use crate::ingest::{Base, IngestReport, RunCtx, dir_size, set_final_state};
use crate::options::{CancelToken, IngestOptions, Progress};
use crate::plan::{GroupSelection, kind_name};

/// Source issues listed at most by a refusal (the total is counted).
pub const MAX_LISTED_ISSUES: usize = 100;

/// How long the swap waits for the other connections to the session to close.
pub const SWAP_LIMIT: Duration = Duration::from_secs(30);

/// What is wrong with a chunk the session read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceProblem {
    /// Missing or unreadable.
    Missing,
    /// Changed since it was read (size, modification time or first 64 KiB).
    Modified,
}

impl SourceProblem {
    pub fn code(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Modified => "modified",
        }
    }
}

/// A chunk of the session that cannot be read again as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceIssue {
    /// Chunk id in the session.
    pub chunk: u32,
    /// File name (never the path).
    pub name: String,
    pub problem: SourceProblem,
}

/// Why a re-analysis is refused before anything is written.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReanalyzeRefusal {
    /// The session is being imported or failed (only `ready` and `incomplete` are re-analyzed).
    NotFinished { state: SessionState },
    /// An append is writing the session.
    Appending,
    /// The session read no chunk (nothing to read again).
    NoChunk,
    /// The chunk ids of the session do not follow each other from 0 (its rows were altered): the
    /// chunks would not get their ids back.
    ChunkIds,
    /// Chunks missing or modified: the first [`MAX_LISTED_ISSUES`], and their total.
    Sources {
        issues: Vec<SourceIssue>,
        total: usize,
    },
}

impl ReanalyzeRefusal {
    /// Stable identifier (API problem types, UI messages).
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFinished { .. } => "not-finished",
            Self::Appending => "busy",
            Self::NoChunk => "no-chunk",
            Self::ChunkIds => "chunk-ids",
            Self::Sources { .. } => "sources",
        }
    }
}

impl fmt::Display for ReanalyzeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFinished { state } => write!(
                f,
                "the session is {state}: only a ready or incomplete session is re-analyzed"
            ),
            Self::Appending => f.write_str("chunks are being appended to the session"),
            Self::NoChunk => f.write_str("the session read no chunk"),
            Self::ChunkIds => f.write_str("the chunk ids of the session do not follow each other"),
            Self::Sources { issues, total } => {
                write!(f, "{total} chunk(s) missing or modified")?;
                if let Some(first) = issues.first() {
                    write!(f, ", first: {} ({})", first.name, first.problem.code())?;
                }
                Ok(())
            }
        }
    }
}

/// A checked re-analysis, ready to run ([`plan_reanalysis`]).
#[derive(Debug)]
pub struct ReanalysisPlan {
    info: SessionInfo,
    group: ChunkGroup,
    root: PathBuf,
    selection: GroupSelection,
    recursive: bool,
    /// Chunk rows read by the session, checked again after the run.
    read: Vec<ChunkRow>,
    /// Sequence numbers left out of the comparisons (`keep_comparable_numbers`), written back to
    /// the rows of the new database.
    numbers: Vec<(u32, i64)>,
    /// Appends counted by the session (`import.appends`), written back to the new database.
    appends: u64,
    /// End of the database read by the plan, compared again under the swap.
    end: SessionEnd,
}

impl ReanalysisPlan {
    /// Chunk files that will be read.
    pub fn chunks(&self) -> usize {
        self.group.active().count()
    }

    /// Their total size in bytes.
    pub fn bytes(&self) -> u64 {
        self.group.total_bytes()
    }
}

/// Summary of a re-analysis: the run over every chunk (`state` is the new state of the session).
#[derive(Debug, Clone, PartialEq)]
pub struct ReanalyzeReport {
    pub report: IngestReport,
}

fn is_read(row: &ChunkRow) -> bool {
    matches!(row.status, ChunkStatus::Ok | ChunkStatus::Truncated) && row.format.is_some()
}

fn file_name(row: &ChunkRow) -> String {
    Path::new(&row.path)
        .file_name()
        .map_or_else(|| row.path.clone(), |n| n.to_string_lossy().into_owned())
}

/// What is wrong with the file of `row` now, `None` when it is as the session read it.
fn problem(row: &ChunkRow, entry: &InventoryEntry) -> Option<SourceProblem> {
    if matches!(entry.kind, EntryKind::Unreadable { .. }) {
        return Some(SourceProblem::Missing);
    }
    let same = entry.size == row.file_size
        && (row.mtime_ns.is_none() || entry.mtime_ns == row.mtime_ns)
        && (row.head_hash.is_none() || entry.fingerprint.map(|f| f.to_hex()) == row.head_hash)
        && entry.capture().is_some();
    (!same).then_some(SourceProblem::Modified)
}

/// A member never opened (duplicate or ignored file), from its row when its file changed.
fn placeholder(row: &ChunkRow) -> InventoryEntry {
    InventoryEntry {
        path: PathBuf::from(&row.path),
        name: file_name(row),
        size: row.file_size,
        mtime_ns: row.mtime_ns,
        fingerprint: None,
        kind: EntryKind::Unrecognized,
    }
}

fn group_kind(name: Option<&str>) -> GroupKind {
    [
        GroupKind::Dumpcap,
        GroupKind::DumpcapNameTimeNum,
        GroupKind::TcpdumpRotation,
        GroupKind::CommonPrefix,
        GroupKind::Folder,
    ]
    .into_iter()
    .find(|k| Some(kind_name(*k)) == name)
    .unwrap_or(GroupKind::Merged)
}

fn parse_selection(text: Option<&str>) -> GroupSelection {
    match text {
        Some("merge_all") => GroupSelection::MergeAll,
        Some(t) => t
            .strip_prefix("index:")
            .and_then(|i| i.parse().ok())
            .map_or(GroupSelection::Single, GroupSelection::Index),
        None => GroupSelection::Single,
    }
}

/// Drops the sequence numbers of the members outside the named set of the first chunk: chunks
/// appended from another set (another folder or naming) carry numbers that do not follow those
/// of the import, and an import of every chunk compares them (holes, reuses) only within a set,
/// as the append did (ADR-040). Chunks appended from the same set (a watched folder) keep theirs.
/// Returns the numbers dropped, by chunk id.
fn keep_comparable_numbers(members: &mut [ChunkMember]) -> Vec<(u32, i64)> {
    let mut dropped = Vec::new();
    let Some(first) = members.first().map(|m| m.entry.path.clone()) else {
        return dropped;
    };
    let entries = members.iter().map(|m| m.entry.clone()).collect();
    let set: std::collections::HashSet<PathBuf> = group_entries(entries)
        .groups
        .into_iter()
        .find(|g| g.members.iter().any(|m| m.entry.path == first))
        .map(|g| g.members.into_iter().map(|m| m.entry.path).collect())
        .unwrap_or_default();
    for (index, member) in members.iter_mut().enumerate() {
        if !set.contains(&member.entry.path)
            && let Some(seq) = member.seq.take()
            && let (Ok(chunk), Ok(seq)) = (u32::try_from(index), i64::try_from(seq))
        {
            dropped.push((chunk, seq));
        }
    }
    dropped
}

/// The chunk set of the session, members in the order of their ids, each read chunk probed and
/// compared with its row.
fn chunk_group(tail: &Tail) -> Result<(ChunkGroup, Vec<(u32, i64)>), ReanalyzeRefusal> {
    let mut members = Vec::with_capacity(tail.chunks.len());
    let mut issues = Vec::new();
    let mut total = 0usize;
    for (index, row) in tail.chunks.iter().enumerate() {
        // Ids follow each other from 0 (an import, then appends): a hole would shift them.
        if usize::try_from(row.id).ok() != Some(index) {
            return Err(ReanalyzeRefusal::ChunkIds);
        }
        let seq = row.seq.and_then(|s| u64::try_from(s).ok());
        let entry = probe_file(Path::new(&row.path));
        let found = problem(row, &entry);
        let member = if is_read(row) {
            if let Some(problem) = found {
                total += 1;
                if issues.len() < MAX_LISTED_ISSUES {
                    issues.push(SourceIssue {
                        chunk: row.id,
                        name: file_name(row),
                        problem,
                    });
                }
            }
            ChunkMember {
                entry,
                seq,
                status: MemberStatus::Active,
            }
        } else {
            let entry = if found.is_none() {
                entry
            } else {
                placeholder(row)
            };
            let status = match row.status {
                ChunkStatus::Duplicate => tail
                    .chunks
                    .iter()
                    .take(index)
                    .find(|c| {
                        is_read(c)
                            && c.file_size == row.file_size
                            && c.head_hash.is_some()
                            && c.head_hash == row.head_hash
                    })
                    .map_or(MemberStatus::Skipped, |c| MemberStatus::Duplicate {
                        of: c.id,
                    }),
                _ => MemberStatus::Skipped,
            };
            ChunkMember { entry, seq, status }
        };
        members.push(member);
    }
    if total > 0 {
        return Err(ReanalyzeRefusal::Sources { issues, total });
    }
    let numbers = keep_comparable_numbers(&mut members);
    let group = ChunkGroup {
        kind: group_kind(tail.group_kind.as_deref()),
        label: tail.group.clone().unwrap_or_default(),
        members,
    };
    if group.active().next().is_none() {
        return Err(ReanalyzeRefusal::NoChunk);
    }
    Ok((group, numbers))
}

/// Checks that `session` can be re-analyzed now (see the module) and returns what to read.
/// Opening the session first applies its pending migrations and steps, as every opening by the
/// API does (ADR-013); nothing else is written.
pub fn plan_reanalysis(
    catalog: &Catalog,
    session: &SessionId,
) -> Result<ReanalysisPlan, EngineError> {
    let refused = |r| Err(EngineError::ReanalyzeRefused(r));
    let Some(info) = catalog.get(session)? else {
        return Err(EngineError::Store(
            netsift_store::StoreError::SessionNotFound(session.to_string()),
        ));
    };
    if !matches!(info.state, SessionState::Ready | SessionState::Incomplete) {
        return refused(ReanalyzeRefusal::NotFinished { state: info.state });
    }
    let dir = catalog.session_dir(session);
    let db = dir.join(netsift_store::session::SESSION_DB);
    if !db.is_file() {
        return Err(EngineError::Store(
            netsift_store::StoreError::SessionFilesMissing { path: db },
        ));
    }
    let opened = Session::open_finished(&dir, Upgrade::Apply, SESSION_FINALIZERS)?;
    let conn = opened.conn();
    if netsift_store::append::is_running(conn)? {
        return refused(ReanalyzeRefusal::Appending);
    }
    let tail = read_tail(conn)?;
    let end = session_end(conn)?;
    let root = get_meta(conn, "import.source")?
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| info.sources.first().cloned())
        .unwrap_or_default();
    let selection = parse_selection(get_meta(conn, "import.selection")?.as_deref());
    let recursive = get_meta(conn, "import.recursive")?.as_deref() == Some("true");
    drop(opened);
    let (group, numbers) = match chunk_group(&tail) {
        Ok(g) => g,
        Err(r) => return refused(r),
    };
    let appends = tail.appends;
    let read = tail.chunks.into_iter().filter(is_read).collect();
    Ok(ReanalysisPlan {
        info,
        group,
        root,
        selection,
        recursive,
        read,
        numbers,
        appends,
        end,
    })
}

/// Re-analyzes `session` with `options` (see the module). `progress` is called as by
/// [`crate::ingest`], over every chunk of the session.
///
/// Refusals ([`EngineError::ReanalyzeRefused`]) come before anything is written. A cancellation
/// ([`EngineError::ReanalyzeCancelled`]) or a failure ([`EngineError::ReanalyzeFailed`]) leaves the
/// session as it was, its temporary database removed.
pub fn reanalyze(
    catalog: &Catalog,
    session: &SessionId,
    options: &IngestOptions,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(&Progress),
) -> Result<ReanalyzeReport, EngineError> {
    let plan = plan_reanalysis(catalog, session)?;
    run_plan(catalog, &plan, options, cancel, progress, SWAP_LIMIT)
}

pub(crate) fn run_plan(
    catalog: &Catalog,
    plan: &ReanalysisPlan,
    options: &IngestOptions,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(&Progress),
    swap_limit: Duration,
) -> Result<ReanalyzeReport, EngineError> {
    let started = Instant::now();
    let session = &plan.info.id;
    let dir = catalog.session_dir(session);
    let temp = temp_db_name(std::process::id());
    // Left by an earlier run of this process (its files carry the process id).
    remove_temp(&dir, &temp);
    let mut options = options.clone();
    options.selection = plan.selection;
    options.recursive = plan.recursive;
    options.name = None;
    let ctx = RunCtx {
        catalog,
        session,
        root: &plan.root,
        group: &plan.group,
        options: &options,
        cancel,
        started,
        base: Base::default(),
        append: None,
        begun: std::cell::Cell::new(false),
        target: Some(&temp),
    };
    let fail = |reason: String| {
        remove_temp(&dir, &temp);
        if cancel.is_cancelled() {
            EngineError::ReanalyzeCancelled {
                session: session.clone(),
            }
        } else {
            EngineError::ReanalyzeFailed {
                session: session.clone(),
                reason,
            }
        }
    };
    let mut report = ctx.run(progress).map_err(fail)?;
    if cancel.is_cancelled() {
        return Err(fail("cancelled".to_owned()));
    }
    // A chunk changed while it was read: the new database may hold part of the new content.
    if let Some(row) = plan
        .read
        .iter()
        .find(|row| problem(row, &probe_file(Path::new(&row.path))).is_some())
    {
        return Err(fail(format!(
            "{} changed while it was read",
            file_name(row)
        )));
    }
    restore_appended(&dir, &temp, &plan.numbers, plan.appends)
        .map_err(|e| fail(format!("cannot write what the appends left: {e}")))?;
    substitute(catalog, plan, &dir, &temp, report.state, cancel, swap_limit).map_err(fail)?;
    if let Err(e) = catalog.set_sizes(session, plan.group.total_bytes(), dir_size(&dir)) {
        tracing::warn!(session = %session, "cannot record session sizes: {e}");
    }
    if !cancel.is_cancelled() {
        match crate::thumbs::generate_pending(&dir, cancel, crate::thumbs::PASS_TIME_LIMIT) {
            Ok(r) if r.left > 0 => {
                tracing::info!(left = r.left, "thumbnails left for on-demand rendering");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("cannot generate thumbnails: {e}"),
        }
    }
    report.name.clone_from(&plan.info.name);
    report.duration = started.elapsed();
    Ok(ReanalyzeReport { report })
}

/// Substitutes the re-analyzed database `temp` for `session.db` of `dir` (see the module, step 4),
/// recording the new `state`; the reason of a failure, the session unchanged.
fn substitute(
    catalog: &Catalog,
    plan: &ReanalysisPlan,
    dir: &Path,
    temp: &str,
    state: SessionState,
    cancel: &CancelToken,
    swap_limit: Duration,
) -> Result<(), String> {
    let session = &plan.info.id;
    // The catalog entry as the plan read it: compared first (no wait for the swap when an append
    // already started), then again under the swap.
    let entry_unchanged = || -> Result<(), String> {
        let current = catalog
            .get(session)
            .map_err(|e| format!("cannot read the catalog: {e}"))?;
        let unchanged = current.as_ref().is_some_and(|c| {
            c.state == plan.info.state
                && c.sources == plan.info.sources
                && c.source_bytes == plan.info.source_bytes
        });
        if unchanged {
            Ok(())
        } else {
            Err("the session changed during the re-analysis".to_owned())
        }
    };
    entry_unchanged()?;
    // Under the swap, once nothing of this process can open the session and no other connection
    // has it open: the write lock of the catalog is taken (another process starting an append
    // waits, then sees the new entry and stops, `Catalog::begin_append`) for this cycle only;
    // the catalog entry and the end of the old database are compared with those the plan read.
    // The database is what counts: an append of another process may have ended without its sizes
    // recorded yet. A refused rename releases the lock until the next cycle (other sessions write
    // the catalog meanwhile).
    let mut verify = || -> Result<CatalogLock<'_>, String> {
        let held = catalog
            .write_lock()
            .map_err(|e| format!("cannot lock the catalog: {e}"))?;
        entry_unchanged()?;
        let end = session_end_of(dir).map_err(|e| format!("cannot read the session: {e}"))?;
        if end != plan.end {
            return Err("the session database changed during the re-analysis".to_owned());
        }
        Ok(held)
    };
    // Right after the rename, openings still waiting: the new state is recorded and the catalog
    // released at once, then the range databases of the previous database (ADR-030, never read
    // again: their fingerprint carries the run id) are removed. A failure to record the state (the
    // catalog keeps the previous one, `ready` or `incomplete`, with a new `updated_ns` if it can)
    // is not a failure of the re-analysis: the database is replaced.
    let ranges = dir.join(crate::append::RANGES_DIR);
    let mut swapped = |held: CatalogLock<'_>| {
        if let Err(e) = set_final_state(catalog, session, state, None) {
            tracing::warn!(session = %session, "cannot record the state of a re-analyzed session: {e}");
            // The entry read by an append of another process must still look outdated.
            if let Err(e) = catalog.touch(session) {
                tracing::warn!(session = %session, "cannot mark the catalog entry: {e}");
            }
        }
        if let Err(e) = held.commit() {
            tracing::warn!(session = %session, "cannot commit the catalog: {e}");
        }
        let _ = std::fs::remove_dir_all(&ranges);
    };
    let swap = replace_database(
        dir,
        temp,
        Swap {
            limit: swap_limit,
            cancelled: &|| cancel.is_cancelled(),
            verify: &mut verify,
            swapped: &mut swapped,
        },
    );
    swap.map_err(|e| format!("cannot replace the session database: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_options_are_read_back() {
        assert_eq!(parse_selection(Some("single")), GroupSelection::Single);
        assert_eq!(parse_selection(Some("index:2")), GroupSelection::Index(2));
        assert_eq!(parse_selection(Some("merge_all")), GroupSelection::MergeAll);
        assert_eq!(parse_selection(Some("index:x")), GroupSelection::Single);
        assert_eq!(parse_selection(None), GroupSelection::Single);
        for kind in [
            GroupKind::Dumpcap,
            GroupKind::DumpcapNameTimeNum,
            GroupKind::TcpdumpRotation,
            GroupKind::CommonPrefix,
            GroupKind::Folder,
            GroupKind::Merged,
        ] {
            assert_eq!(group_kind(Some(kind_name(kind))), kind);
        }
        assert_eq!(group_kind(None), GroupKind::Merged);
    }
}
