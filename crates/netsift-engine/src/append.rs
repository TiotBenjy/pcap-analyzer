//! Appending chunks to an existing session (P5.13, ADR-040).
//!
//! [`append`] reads a new capture file or folder into a session that is `ready` or `incomplete`:
//!
//! 1. what the session holds ([`netsift_store::append::read_tail`]): chunk rows, statistics, next
//!    frame index;
//! 2. the new chunk set: the members already in the session (same path and unchanged, or same size
//!    and first 64 KiB) are skipped, so a folder that grew can be given again; the rest is checked
//!    ([`AppendRefusal`]): nothing new, a chunk read before that changed since, a chunk that starts
//!    before the end of the session (earlier, or overlapping: chunks already analyzed cannot be
//!    merged by timestamp with new ones), link types that share nothing with the session;
//! 3. the import pipeline of [`crate::ingest`], with the chunk ids and frame indexes that follow
//!    those of the session (flow ids never collide, ADR-022), the continuity findings between the
//!    last chunk of the session and the new ones, cumulated statistics, and the end-of-import steps
//!    run again over the whole session.
//!
//! The flow table is not kept between two runs: a flow active at the end of the session ended
//! there (`EndOfCapture` or `Timeout`, as at the end of any import) and its packets in the new
//! chunks open a new flow (ADR-040).

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use netsift_capture::PacketSource;
use netsift_capture::chunkset::{
    Anomaly, AnomalyKind, ChunkGroup, ChunkSpan, ChunkStats, ContinuityConfig, GroupKind,
    InventoryEntry, MemberStatus, timing_checks,
};
use netsift_store::append::{Tail, read_tail};
use netsift_store::finalize::SESSION_FINALIZERS;
use netsift_store::{
    Catalog, ChunkRow, ChunkStatus, MetaRow, OpenMode, Session, SessionId, SessionInfo,
    SessionState, Upgrade,
};

use crate::error::EngineError;
use crate::ingest::{Base, IngestReport, RunCtx, dir_size, meta_rows, set_final_state};
use crate::options::{CancelToken, IngestOptions, Progress};
use crate::pipeline::ReaderOutcome;
use crate::plan::{InputPlan, kind_name, plan_files, plan_input};

/// State detail of a session whose append failed: it stays browsable (`incomplete`) with what was
/// written, since the rows it held before are intact.
pub const APPEND_FAILED_DETAIL: &str = "append interrupted by an error";

/// Why an append is refused before the session is touched.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppendRefusal {
    /// The session is being imported or failed (only `ready` and `incomplete` take chunks).
    NotAppendable { state: SessionState },
    /// Every chunk of the input is already in the session.
    NothingNew,
    /// A chunk already read into the session changed since (size, modification time or first
    /// 64 KiB): it cannot be read again without counting its packets twice.
    Modified { name: String },
    /// A chunk starts before the first packet of the session.
    Earlier { name: String },
    /// A chunk starts before the last packet of the session: the chunks already analyzed cannot
    /// be merged by timestamp with it.
    Overlap { name: String },
    /// The link types of the new chunks share nothing with those of the session (another
    /// capture: import it as a session of its own).
    Linktype { session: Vec<u32>, chunks: Vec<u32> },
}

impl AppendRefusal {
    /// Stable identifier (API problem types, UI messages).
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAppendable { .. } => "not-appendable",
            Self::NothingNew => "nothing-new",
            Self::Modified { .. } => "modified",
            Self::Earlier { .. } => "earlier",
            Self::Overlap { .. } => "overlap",
            Self::Linktype { .. } => "linktype",
        }
    }

    /// File name concerned, when one is.
    pub fn chunk(&self) -> Option<&str> {
        match self {
            Self::Modified { name } | Self::Earlier { name } | Self::Overlap { name } => Some(name),
            _ => None,
        }
    }
}

impl fmt::Display for AppendRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAppendable { state } => {
                write!(
                    f,
                    "the session is {state}: only a ready or incomplete session takes new chunks"
                )
            }
            Self::NothingNew => f.write_str("every chunk of the input is already in the session"),
            Self::Modified { name } => {
                write!(
                    f,
                    "{name} was already read into the session and changed since"
                )
            }
            Self::Earlier { name } => write!(f, "{name} starts before the session"),
            Self::Overlap { name } => write!(
                f,
                "{name} starts before the end of the session: chunks already analyzed cannot be merged with it"
            ),
            Self::Linktype { session, chunks } => write!(
                f,
                "the link types of the new chunks ({chunks:?}) share nothing with those of the session ({session:?})"
            ),
        }
    }
}

/// Summary of an append.
#[derive(Debug, Clone, PartialEq)]
pub struct AppendReport {
    /// The run: `chunks`, `packets`, `bytes_read` and `anomalies` count the new chunks only;
    /// `flows` and `hosts` the whole session; `state` is the state of the session.
    pub report: IngestReport,
    /// Members of the input skipped because the session already holds them.
    pub chunks_skipped: usize,
    /// Session id of the first new chunk.
    pub first_chunk: u32,
    /// Global index of the first new frame (flow ids of the new flows start there).
    pub first_frame: u64,
    /// True when the next frame index was rebuilt from the rows (interrupted earlier run).
    pub recovered: bool,
    /// True when the writer dropped the secondary indexes for the run and created them again at
    /// the end (a large append, [`defers_indexes`]); false when it maintained them.
    pub indexes_deferred: bool,
}

/// What an append knows of the session it extends, and the continuity findings it computes at the
/// junction.
#[derive(Debug)]
pub(crate) struct Extension {
    tail: Tail,
    previous: SessionState,
    /// Session id of the first new chunk.
    base: u32,
    /// Findings known before reading (session ids): link type and snaplen change, sequence hole
    /// or reuse between the last chunk of the session and the first new one.
    static_findings: Vec<Anomaly>,
    /// The writer drops the secondary indexes for the run ([`defers_indexes`]).
    pub(crate) defer_indexes: bool,
    /// Bytes of objects the session already charged to its budget.
    blob_bytes: u64,
}

/// An append defers the secondary indexes of the session (drops them, then creates each one with
/// one sort over the whole table at the end, ADR-023) only when its chunks weigh at least
/// 1 / `DEFER_INDEXES_RATIO` of those already read; a smaller one keeps them and maintains them
/// row by row, which costs in proportion to the new rows only (P6.7). On the bench session
/// (5.3 GB), appending 530 MB took 57 s keeping them (about 33 s of index upkeep while writing and
/// at the last checkpoint) and 100 s deferring them (57 s of rebuild, slower steps after it): the
/// two ways meet around a quarter of the session.
const DEFER_INDEXES_RATIO: u64 = 4;

/// True when an append of `new_bytes` (file sizes) to a session read from `session_bytes` defers
/// its secondary indexes ([`DEFER_INDEXES_RATIO`]).
pub(crate) fn defers_indexes(session_bytes: u64, new_bytes: u64) -> bool {
    new_bytes.saturating_mul(DEFER_INDEXES_RATIO) >= session_bytes
}

impl Extension {
    /// Bytes of objects the session already charged to its budget (`IngestOptions::max_blob_bytes`,
    /// one budget per session, P6.7).
    pub(crate) fn blob_bytes(&self) -> u64 {
        self.blob_bytes
    }

    pub(crate) fn was_incomplete(&self) -> bool {
        self.previous == SessionState::Incomplete
    }

    /// Start of a chunk by session id: the new ones from `stats` (ids of the run), the others
    /// from their row.
    pub(crate) fn chunk_start(&self, chunk: u32, stats: &[ChunkStats]) -> Option<i64> {
        match chunk.checked_sub(self.base) {
            Some(local) => stats.get(usize::try_from(local).ok()?)?.min_ts,
            None => self
                .tail
                .chunks
                .iter()
                .find(|c| c.id == chunk)
                .and_then(|c| c.first_ts),
        }
    }

    /// Continuity findings between the chunks of the session and the new ones, in session ids:
    /// the static ones, then the time gaps found by the same check as an import over every chunk
    /// span, kept when a new chunk follows a chunk of the session.
    pub(crate) fn junction(&self, stats: &[ChunkStats], config: &ContinuityConfig) -> Vec<Anomaly> {
        let mut spans: Vec<ChunkSpan> = self
            .tail
            .chunks
            .iter()
            .filter_map(|c| {
                Some(ChunkSpan {
                    chunk: c.id,
                    start_ns: c.first_ts?,
                    end_ns: c.last_ts?,
                })
            })
            .collect();
        spans.extend(
            stats
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.span(self.base.saturating_add(u32::try_from(i).ok()?))),
        );
        let mut out = self.static_findings.clone();
        out.extend(timing_checks(&spans, config).into_iter().filter(|a| {
            let new = a.chunk.is_some_and(|c| c >= self.base);
            let previous = match a.kind {
                AnomalyKind::TimeGap { previous, .. } | AnomalyKind::Overlap { previous, .. } => {
                    Some(previous)
                }
                _ => None,
            };
            new && previous.is_some_and(|p| p < self.base)
        }));
        out
    }
}

fn read_status(status: ChunkStatus) -> bool {
    matches!(status, ChunkStatus::Ok | ChunkStatus::Truncated)
}

fn hex(entry: &InventoryEntry) -> Option<String> {
    entry.fingerprint.map(|f| f.to_hex())
}

/// True when `row` describes the file of `entry` as it is now.
fn unchanged(row: &ChunkRow, entry: &InventoryEntry) -> bool {
    row.file_size == entry.size
        && (row.mtime_ns.is_none() || entry.mtime_ns.is_none() || row.mtime_ns == entry.mtime_ns)
        && (row.head_hash.is_none() || row.head_hash == hex(entry))
}

/// True when the file of `entry`, at the path of the chunk `row` already read, holds new content
/// under a reused name (tcpdump `-C -W` ring, tcpdump `-G` with a name pattern that repeats): its
/// first packet comes after the last packet of `row`, or, without packets, it is smaller (a new
/// file holding a header only). A chunk that grew or was edited keeps its first packet, so it
/// stays a modification ([`AppendRefusal::Modified`]).
fn rewritten(row: &ChunkRow, entry: &InventoryEntry) -> bool {
    match entry.first_ts() {
        Some(first) => row.last_ts.is_none_or(|last| first > last),
        None => entry.size < row.file_size,
    }
}

/// True when `entry` is a compressed copy of a chunk already read from the same folder (`gzip`
/// or `zstd` after the rotation, tcpdump `-z`): its name is that of the chunk with a compression
/// suffix and it starts with the same packet time. A compressed file that starts later holds new
/// content (the name was reused, then compressed before the chunk was read).
fn compressed_copy(tail: &Tail, entry: &InventoryEntry) -> bool {
    let compressed = entry.capture().is_some_and(|m| m.info.compressed());
    let Some(stem) = crate::watch::strip_compression(&entry.name).filter(|_| compressed) else {
        return false;
    };
    let original = entry.path.with_file_name(stem);
    let original = original.to_string_lossy();
    tail.chunks.iter().any(|c| {
        read_status(c.status)
            && !c.compressed
            && c.path == original
            && c.first_ts.is_some()
            && c.first_ts == entry.first_ts()
    })
}

/// True when `entry` holds a chunk already read: same size and first 64 KiB (a copy under another
/// name or folder), or its compressed copy.
fn copy_of_read(tail: &Tail, entry: &InventoryEntry) -> bool {
    compressed_copy(tail, entry)
        || tail.chunks.iter().any(|c| {
            read_status(c.status)
                && c.file_size == entry.size
                && c.head_hash.is_some()
                && c.head_hash == hex(entry)
        })
}

/// The new chunks of `group` (members already in the session removed) and the number skipped.
///
/// A path read before is compared with its latest row: a name reused by a ring holds several
/// chunks over time.
fn new_members(tail: &Tail, group: &ChunkGroup) -> Result<(ChunkGroup, usize), AppendRefusal> {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    for member in &group.members {
        let entry = &member.entry;
        let path = entry.path.to_string_lossy();
        let present = match tail.chunks.iter().rfind(|c| c.path == path) {
            Some(row) if unchanged(row, entry) => true,
            // Read before and changed since, without new content: reading it again would count
            // its packets twice.
            Some(row) if read_status(row.status) && !rewritten(row, entry) => {
                return Err(AppendRefusal::Modified {
                    name: entry.name.clone(),
                });
            }
            // A name reused for new content, a file listed but never read (duplicate, ignored)
            // that changed since, or a new name: new unless it holds a chunk already read.
            _ => copy_of_read(tail, entry),
        };
        if present {
            skipped += 1;
        } else {
            entries.push((entry.clone(), member.seq));
        }
    }
    if entries.is_empty() {
        return Err(AppendRefusal::NothingNew);
    }
    if names_restarted(tail, group, &entries) {
        // A ring that went back to its first name: the numbers no longer follow the capture,
        // the first packets do (as the reader does). Without them, no sequence check either.
        for (_, seq) in &mut entries {
            *seq = None;
        }
    }
    Ok((
        ChunkGroup::new(group.kind, group.label.clone(), entries),
        skipped,
    ))
}

/// Sequence number of the latest chunk of the session (not a duplicate), if it has one: the
/// largest except in a ring that reuses its names (tcpdump `-C -W`).
fn latest_seq(tail: &Tail) -> Option<u64> {
    tail.chunks
        .iter()
        .rfind(|c| c.status != ChunkStatus::Duplicate)
        .and_then(|c| u64::try_from(c.seq?).ok())
}

fn same_set(tail: &Tail, group: &ChunkGroup) -> bool {
    tail.group.as_deref() == Some(group.label.as_str())
        && tail.group_kind.as_deref() == Some(kind_name(group.kind))
}

/// True when the latest chunk of the session is a file of the tcpdump `-C` set `group`: same
/// folder, same base name followed by a number (or none). [`same_set`] compares the set of the
/// first import, which is a common prefix when it took a single file of the ring.
fn same_rotation(tail: &Tail, group: &ChunkGroup) -> bool {
    if group.kind != GroupKind::TcpdumpRotation {
        return false;
    }
    let Some(latest) = tail
        .chunks
        .iter()
        .rfind(|c| c.status != ChunkStatus::Duplicate)
    else {
        return false;
    };
    let latest = Path::new(&latest.path);
    let Some(name) = latest.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    let name = crate::watch::strip_compression(&name).unwrap_or(&name);
    let same_dir = group
        .members
        .first()
        .is_some_and(|m| Some(m.entry.dir()) == latest.parent());
    same_dir
        && name
            .strip_prefix(group.label.as_str())
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
}

/// True when the numbers of the new chunks went back (tcpdump `-C -W` ring that wrapped around):
/// a number not above that of the latest chunk of the same set (`-W 1` rewrites the same name),
/// or numbers whose order is not that of the first packets.
fn names_restarted(
    tail: &Tail,
    group: &ChunkGroup,
    entries: &[(InventoryEntry, Option<u64>)],
) -> bool {
    let mut numbered: Vec<(u64, i64)> = entries
        .iter()
        .filter_map(|(e, seq)| Some(((*seq)?, e.first_ts()?)))
        .collect();
    if numbered.is_empty() {
        return false;
    }
    // The chunks in the session are skipped: a new chunk numbered like the latest one holds new
    // content under its name.
    let behind = latest_seq(tail)
        .filter(|_| same_set(tail, group) || same_rotation(tail, group))
        .is_some_and(|last| numbered.iter().any(|(seq, _)| *seq <= last));
    numbered.sort_unstable();
    behind
        || numbered
            .windows(2)
            .any(|w| matches!(w, [(_, a), (_, b)] if b < a))
}

/// Refusals that need the new chunks: start before the session, foreign link types.
fn check_order(tail: &Tail, group: &ChunkGroup) -> Result<(), AppendRefusal> {
    for (_, member) in group.active() {
        let Some(first) = member.entry.first_ts() else {
            continue;
        };
        let name = || member.entry.name.clone();
        if tail.first_ts.is_some_and(|f| first < f) {
            return Err(AppendRefusal::Earlier { name: name() });
        }
        if tail.last_ts.is_some_and(|l| first < l) {
            return Err(AppendRefusal::Overlap { name: name() });
        }
    }
    let mut session: Vec<u32> = tail
        .chunks
        .iter()
        .filter(|c| read_status(c.status))
        .flat_map(|c| c.linktypes.iter().copied())
        .collect();
    session.sort_unstable();
    session.dedup();
    let mut chunks: Vec<u32> = group
        .active()
        .filter_map(|(_, m)| m.entry.capture())
        .flat_map(|m| m.info.linktypes.iter().copied())
        .collect();
    chunks.sort_unstable();
    chunks.dedup();
    if !session.is_empty() && !chunks.is_empty() && !chunks.iter().any(|l| session.contains(l)) {
        return Err(AppendRefusal::Linktype { session, chunks });
    }
    Ok(())
}

/// Findings known before reading between the last chunk of the session and the first new one,
/// as an import of every chunk would report them (`static_checks` of `netsift-capture`): link
/// type and snaplen change between consecutive read chunks, sequence hole or reuse when the new
/// chunks continue the same named set.
fn static_findings(tail: &Tail, group: &ChunkGroup, base: u32) -> Vec<Anomaly> {
    let mut out = Vec::new();
    let previous = tail.chunks.iter().rev().find(|c| read_status(c.status));
    let first = group.active().next();
    if let (Some(prev), Some((local, member))) = (previous, first)
        && let Some(meta) = member.entry.capture()
    {
        let chunk = Some(base.saturating_add(local));
        if prev.linktypes != meta.info.linktypes {
            out.push(Anomaly {
                chunk,
                kind: AnomalyKind::LinktypeChange {
                    previous: prev.linktypes.clone(),
                    current: meta.info.linktypes.clone(),
                },
            });
        }
        if prev.snaplen != meta.info.snaplen {
            out.push(Anomaly {
                chunk,
                kind: AnomalyKind::SnaplenChange {
                    previous: prev.snaplen,
                    current: meta.info.snaplen,
                },
            });
        }
    }
    // The number of the latest chunk, which is the largest except in a ring that reuses its
    // names (tcpdump `-C -W`): `0` after `9` is the next lap, not a hole.
    let old_max = latest_seq(tail);
    let new_min = group
        .members
        .iter()
        .enumerate()
        .filter(|(_, m)| !matches!(m.status, MemberStatus::Duplicate { .. }))
        .filter_map(|(i, m)| Some((m.seq?, u32::try_from(i).ok()?)))
        .min();
    if same_set(tail, group)
        && let (Some(old), Some((new, local))) = (old_max, new_min)
    {
        let chunk = Some(base.saturating_add(local));
        if new == old {
            out.push(Anomaly {
                chunk,
                kind: AnomalyKind::SequenceReused { seq: new },
            });
        } else if new > old.saturating_add(1) {
            out.push(Anomaly {
                chunk,
                kind: AnomalyKind::MissingSequence {
                    first: old + 1,
                    last: new - 1,
                },
            });
        }
    }
    out
}

/// Appends the chunks of `input` (a capture file or a folder) to `session`, which must be `ready`
/// or `incomplete`.
///
/// Refusals ([`EngineError::AppendRefused`]) and input errors are returned before the session is
/// touched. Then the session is `importing` until the end of the run, which leaves it `ready`
/// (`incomplete` if it was, or if the run is cancelled through `cancel`). A run that fails before
/// its first write gives the catalog entry back as it was; one that fails later leaves the session
/// `incomplete` with [`APPEND_FAILED_DETAIL`] (its earlier rows are intact). Both return
/// [`EngineError::ImportFailed`]. Refusals and input errors leave the data untouched, but the
/// opening that reads the session first applies its pending migrations and steps (ADR-013). `progress` is called as by [`crate::ingest`];
/// chunk numbers and counts are those of the new chunks.
pub fn append(
    catalog: &Catalog,
    session: &SessionId,
    input: &Path,
    options: &IngestOptions,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(&Progress),
) -> Result<AppendReport, EngineError> {
    append_with(
        catalog,
        session,
        &|| plan_input(input, options.recursive),
        options,
        cancel,
        progress,
    )
}

/// Same as [`append`], reading only `files` of the folder `root` (the other files are never
/// opened, see [`crate::plan_files`]): the folder watch appends the closed chunks of a folder
/// this way (ADR-041). The source added to the session is `root`.
pub fn append_files(
    catalog: &Catalog,
    session: &SessionId,
    root: &Path,
    files: &[PathBuf],
    options: &IngestOptions,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(&Progress),
) -> Result<AppendReport, EngineError> {
    append_with(
        catalog,
        session,
        &|| plan_files(root, files),
        options,
        cancel,
        progress,
    )
}

fn append_with(
    catalog: &Catalog,
    session: &SessionId,
    plan: &dyn Fn() -> Result<InputPlan, EngineError>,
    options: &IngestOptions,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(&Progress),
) -> Result<AppendReport, EngineError> {
    let started = Instant::now();
    let refused = |r| Err(EngineError::AppendRefused(r));
    let Some(info) = catalog.get(session)? else {
        return Err(EngineError::Store(
            netsift_store::StoreError::SessionNotFound(session.to_string()),
        ));
    };
    if !matches!(info.state, SessionState::Ready | SessionState::Incomplete) {
        return refused(AppendRefusal::NotAppendable { state: info.state });
    }
    let plan = plan()?;
    let selected = plan.select(options.selection)?;
    // Migrations and pending steps first, so the rows read are those of this build.
    let dir = catalog.session_dir(session);
    let db = dir.join(netsift_store::session::SESSION_DB);
    if !db.is_file() {
        return Err(EngineError::Store(
            netsift_store::StoreError::SessionFilesMissing { path: db },
        ));
    }
    let tail = {
        let opened = Session::open_finished(&dir, Upgrade::Apply, SESSION_FINALIZERS)?;
        read_tail(opened.conn())?
    };
    let (group, skipped) = match new_members(&tail, &selected) {
        Ok(found) => found,
        Err(r) => return refused(r),
    };
    if let Err(r) = check_order(&tail, &group) {
        return refused(r);
    }
    let base = Base {
        chunk: tail.next_chunk,
        frame: tail.next_frame,
    };
    // Only if the entry is still the one read before `read_tail`: another append that started or
    // ended meanwhile changed what the session holds.
    if !catalog.begin_append(&info, &plan.root)? {
        let state = catalog.get(session)?.map_or(info.state, |i| i.state);
        return refused(AppendRefusal::NotAppendable { state });
    }
    let before = info;
    let recovered = tail.recovered;
    let indexes_deferred = defers_indexes(before.source_bytes, group.total_bytes());
    let extension = Extension {
        defer_indexes: indexes_deferred,
        // Recorded since P6.7; before, or when an interrupted run stored objects it did not
        // count, the stored objects (TLS certificates too: a few kilobytes each, never charged)
        // bound what was charged.
        blob_bytes: match tail.blob_bytes {
            Some(n) if !recovered => n,
            _ => crate::ingest::dir_size(&dir.join(netsift_store::session::BLOBS_DIR)),
        },
        static_findings: static_findings(&tail, &group, base.chunk),
        tail,
        previous: before.state,
        base: base.chunk,
    };
    // Range databases of the previous content (ADR-030): never valid again (their fingerprint
    // changes too); removed to free the space.
    let _ = std::fs::remove_dir_all(dir.join(RANGES_DIR));

    let ctx = RunCtx {
        catalog,
        session,
        root: &plan.root,
        group: &group,
        options,
        cancel,
        started,
        base,
        append: Some(&extension),
        begun: std::cell::Cell::new(false),
        target: None,
    };
    let result = ctx.run(progress);
    finish(catalog, &before, &group, result, ctx.begun.get()).map(|mut report| {
        report.name.clone_from(&before.name);
        AppendReport {
            report,
            chunks_skipped: skipped,
            first_chunk: base.chunk,
            first_frame: base.frame,
            recovered,
            indexes_deferred,
        }
    })
}

/// Directory of the range databases of a session (`netsift_api_core::range::RANGES_DIR`).
pub(crate) const RANGES_DIR: &str = "ranges";

fn finish(
    catalog: &Catalog,
    before: &SessionInfo,
    group: &ChunkGroup,
    result: Result<IngestReport, String>,
    begun: bool,
) -> Result<IngestReport, EngineError> {
    let session = &before.id;
    // The writer is done (steps run): openings may run pending steps again (ADR-040).
    if begun
        && let Err(e) = catalog
            .open_session(session, OpenMode::ReadWrite)
            .and_then(|s| netsift_store::append::end(s.conn()))
    {
        tracing::warn!(session = %session, "cannot mark the append as ended: {e}");
    }
    let source_bytes = before.source_bytes.saturating_add(group.total_bytes());
    let record_sizes = || {
        let size = dir_size(&catalog.session_dir(session));
        if let Err(e) = catalog.set_sizes(session, source_bytes, size) {
            tracing::warn!(session = %session, "cannot record session sizes: {e}");
        }
    };
    match result {
        Ok(report) => {
            set_final_state(catalog, session, report.state, None)?;
            record_sizes();
            Ok(report)
        }
        Err(reason) if !begun => {
            // Nothing was written: the session is as it was.
            if let Err(e) = catalog.restore(before) {
                tracing::error!(session = %session, "cannot restore the session entry: {e}");
            }
            Err(EngineError::ImportFailed {
                session: session.clone(),
                reason,
            })
        }
        Err(reason) => {
            // The rows of the session before the append are intact: it stays browsable.
            let _ = set_final_state(
                catalog,
                session,
                SessionState::Incomplete,
                Some(APPEND_FAILED_DETAIL),
            );
            record_sizes();
            Err(EngineError::ImportFailed {
                session: session.clone(),
                reason,
            })
        }
    }
}

impl RunCtx<'_> {
    /// `meta` rows of an append: the statistics of the session plus those of the run, the next
    /// frame index and the state. The import options (`import.source`, `import.group`...) stay
    /// those of the first import.
    pub(crate) fn append_meta(
        &self,
        ext: &Extension,
        reader: &ReaderOutcome,
        stats: &[ChunkStats],
        state: SessionState,
        junction: usize,
        blob_bytes: u64,
    ) -> Vec<MetaRow> {
        let t = &ext.tail.totals;
        let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let first_ts = stats
            .iter()
            .filter_map(|s| s.min_ts)
            .chain(t.first_ts)
            .min();
        let last_ts = stats.iter().filter_map(|s| s.max_ts).chain(t.last_ts).max();
        let captured: u64 = stats.iter().map(|s| s.captured_bytes).sum();
        let anomalies = count(reader.source.anomalies().len()).saturating_add(count(junction));
        let opt = |v: Option<i64>| v.map_or_else(String::new, |v| v.to_string());
        let elapsed = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        meta_rows(vec![
            ("engine.version", env!("CARGO_PKG_VERSION").to_owned()),
            ("import.state", state.as_str().to_owned()),
            (
                "stats.packets",
                t.packets.saturating_add(reader.packets).to_string(),
            ),
            (
                "stats.bytes_read",
                t.bytes_read
                    .saturating_add(reader.source.bytes_read())
                    .to_string(),
            ),
            (
                "stats.captured_bytes",
                t.captured_bytes.saturating_add(captured).to_string(),
            ),
            (
                "stats.chunks",
                t.chunks
                    .saturating_add(count(self.group.members.len()))
                    .to_string(),
            ),
            (
                "stats.chunks_read",
                t.chunks_read
                    .saturating_add(count(self.group.active().count()))
                    .to_string(),
            ),
            (
                "stats.anomalies",
                t.anomalies.saturating_add(anomalies).to_string(),
            ),
            ("stats.first_ts", opt(first_ts)),
            ("stats.last_ts", opt(last_ts)),
            (
                "stats.duration_ms",
                t.duration_ms.saturating_add(elapsed).to_string(),
            ),
            (
                netsift_store::append::NEXT_FRAME_KEY,
                self.base.frame.saturating_add(reader.packets).to_string(),
            ),
            (
                netsift_store::append::BLOB_BYTES_KEY,
                ext.blob_bytes.saturating_add(blob_bytes).to_string(),
            ),
        ])
    }
}

#[cfg(test)]
mod tests {
    use netsift_capture::chunkset::{CaptureMeta, EntryKind, Fingerprint};
    use netsift_capture::{CaptureFormat, CaptureInfo, Compression};
    use netsift_store::append::Totals;

    use super::*;

    fn row(path: &str, seq: Option<i64>, first_ts: i64) -> ChunkRow {
        ChunkRow {
            id: 0,
            seq,
            path: path.to_owned(),
            format: None,
            compressed: false,
            codec: None,
            linktypes: vec![1],
            snaplen: None,
            first_ts: Some(first_ts),
            last_ts: Some(first_ts + 10),
            packets: 1,
            bytes: 1,
            file_size: 100,
            mtime_ns: None,
            head_hash: None,
            status: ChunkStatus::Ok,
        }
    }

    fn tail(chunks: Vec<ChunkRow>, group: &str, kind: GroupKind) -> Tail {
        Tail {
            chunks,
            next_chunk: 1,
            next_frame: 1,
            recovered: false,
            last_ts: None,
            first_ts: None,
            group: Some(group.to_owned()),
            group_kind: Some(kind_name(kind).to_owned()),
            totals: Totals::default(),
            appends: 0,
            blob_bytes: None,
        }
    }

    fn entry(path: &str, first_ts: i64) -> InventoryEntry {
        let path = PathBuf::from(path);
        InventoryEntry {
            name: path.file_name().unwrap().to_string_lossy().into_owned(),
            size: 100,
            mtime_ns: None,
            fingerprint: Some(Fingerprint::of_bytes(path.to_string_lossy().as_bytes())),
            kind: EntryKind::Capture(Box::new(CaptureMeta {
                info: CaptureInfo {
                    format: CaptureFormat::Pcap,
                    compression: Compression::None,
                    linktypes: vec![1],
                    snaplen: None,
                },
                first_ts: Some(first_ts),
                read_error: None,
                warnings: Vec::new(),
                first_packet: None,
                scan: None,
            })),
            path,
        }
    }

    fn restarted(tail: &Tail, entries: &[(&str, u64, i64)]) -> bool {
        let entries: Vec<_> = entries
            .iter()
            .map(|(path, seq, ts)| (entry(path, *ts), Some(*seq)))
            .collect();
        let group = ChunkGroup::new(
            GroupKind::TcpdumpRotation,
            "ring.pcap".to_owned(),
            entries.clone(),
        );
        names_restarted(tail, &group, &entries)
    }

    #[test]
    fn a_ring_restart_is_seen_on_the_numbers_of_the_same_set() {
        // First import: one file of the ring, a common prefix.
        let one = tail(
            vec![row("/w/ring.pcap2", Some(2), 100)],
            "ring",
            GroupKind::CommonPrefix,
        );
        assert!(restarted(&one, &[("/w/ring.pcap0", 0, 200)]));
        // The same number (`-W 1`, or a name rewritten twice in a row): new content too.
        assert!(restarted(&one, &[("/w/ring.pcap2", 2, 200)]));
        assert!(!restarted(&one, &[("/w/ring.pcap3", 3, 200)]));
        // Numbers in another order than the first packets.
        assert!(restarted(
            &one,
            &[("/w/ring.pcap3", 3, 300), ("/w/ring.pcap4", 4, 200)]
        ));
        // The latest chunk is another set (another folder, another base name): numbers not
        // compared.
        let other_dir = tail(
            vec![row("/x/ring.pcap2", Some(2), 100)],
            "ring",
            GroupKind::CommonPrefix,
        );
        assert!(!restarted(&other_dir, &[("/w/ring.pcap0", 0, 200)]));
        let other_name = tail(
            vec![row("/w/trace.pcap7", Some(7), 100)],
            "trace.pcap",
            GroupKind::TcpdumpRotation,
        );
        assert!(!restarted(&other_name, &[("/w/ring.pcap0", 0, 200)]));
        // A compressed copy of the latest chunk keeps its number.
        let gz = tail(
            vec![row("/w/ring.pcap2.gz", Some(2), 100)],
            "ring",
            GroupKind::CommonPrefix,
        );
        assert!(restarted(&gz, &[("/w/ring.pcap1", 1, 200)]));
    }
}
