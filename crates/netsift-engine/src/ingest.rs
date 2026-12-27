//! Import of a capture file or folder into a new session of a catalog.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use netsift_analyze::flow::FlowTable;
use netsift_analyze::geo;
use netsift_capture::PacketSource;
use netsift_capture::chunkset::{Anomaly, ChunkGroup, ChunkSetSource, ChunkStats};
use netsift_store::session::BLOBS_DIR;
use netsift_store::{
    AnomalyRow, Catalog, MetaRow, OpenMode, SessionId, SessionState, StepProgress, StoreError,
    StoreRecord, StoreSender, StoreWriter, WriterStats,
};

use crate::append::Extension;
use crate::blobs::BlobBudget;
use crate::error::EngineError;
use crate::options::{CancelToken, IngestOptions, Phase, Progress};
use crate::pipeline::{
    ANALYZER_PANICKED, Batch, BatchLimits, Budget, ReaderOutcome, ReaderSetup, ShardOutcome,
    ShardSetup, Shared, WriterFault, run_decoder, run_reader, run_shard,
};
use crate::plan::{GroupSelection, InputPlan, kind_name, plan_files, plan_input};
use crate::thumbs::THUMBNAILS_STEP;
use crate::translate::{anomaly_row_with, chunk_rows_at, shift_anomaly_row};

/// Summary of a finished import (state `ready` or `incomplete`).
#[derive(Debug, Clone, PartialEq)]
pub struct IngestReport {
    pub session: SessionId,
    pub name: String,
    pub state: SessionState,
    /// Label of the chunk set imported.
    pub group: String,
    /// Members of the chunk set (read, duplicates and ignored files).
    pub chunks: usize,
    /// Chunk files read.
    pub chunks_read: usize,
    pub anomalies: usize,
    /// Anomaly count per kind (`time_gap`, `missing_sequence`...).
    pub anomaly_kinds: BTreeMap<&'static str, usize>,
    /// Raw frames read (before IP defragmentation; `timeseries` counts reassembled datagrams).
    pub packets: u64,
    /// Bytes read from the chunk files.
    pub bytes_read: u64,
    pub flows: u64,
    pub hosts: u64,
    pub shards: usize,
    pub duration: Duration,
    pub writer: WriterStats,
}

impl IngestReport {
    /// Average read throughput in bytes per second.
    #[allow(clippy::cast_precision_loss)]
    pub fn bytes_per_sec(&self) -> f64 {
        let secs = self.duration.as_secs_f64();
        if secs > 0.0 {
            self.bytes_read as f64 / secs
        } else {
            0.0
        }
    }
}

/// Imports `input` (a capture file or a folder of chunks) into a new session of `catalog`.
///
/// Lifecycle in the catalog: the session is created `importing`, then becomes `ready`,
/// `incomplete` (cancelled through `cancel`: what was read is analyzed and stays browsable) or
/// `failed` (then [`EngineError::ImportFailed`] is returned). Input errors (unreadable path, no
/// capture, several chunk sets without a selection) are returned before any session exists.
///
/// `progress` is called on the calling thread every [`IngestOptions::progress_interval`], then
/// once in [`Phase::Finishing`], every interval in [`Phase::Finalizing`] while the end-of-import
/// steps run, and once in [`Phase::Done`].
pub fn ingest(
    catalog: &Catalog,
    input: &Path,
    options: &IngestOptions,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(&Progress),
) -> Result<IngestReport, EngineError> {
    let started = Instant::now();
    ingest_plan(
        catalog,
        &plan_input(input, options.recursive)?,
        options,
        started,
        cancel,
        progress,
    )
}

/// Same as [`ingest`], reading only `files` of the folder `root` (the other files are never
/// opened, see [`crate::plan_files`]). The folder watch imports the closed chunks of a folder this
/// way, without the one the capture tool is writing (ADR-041). The session source is `root`.
pub fn ingest_files(
    catalog: &Catalog,
    root: &Path,
    files: &[std::path::PathBuf],
    options: &IngestOptions,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(&Progress),
) -> Result<IngestReport, EngineError> {
    let started = Instant::now();
    ingest_plan(
        catalog,
        &plan_files(root, files)?,
        options,
        started,
        cancel,
        progress,
    )
}

fn ingest_plan(
    catalog: &Catalog,
    plan: &InputPlan,
    options: &IngestOptions,
    started: Instant,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(&Progress),
) -> Result<IngestReport, EngineError> {
    let group = plan.select(options.selection)?;
    let name = options
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| default_name(&plan.root, &group));
    let info = catalog.create(&name, std::slice::from_ref(&plan.root), group.total_bytes())?;
    let session = info.id.clone();

    let ctx = RunCtx {
        catalog,
        session: &session,
        root: &plan.root,
        group: &group,
        options,
        cancel,
        started,
        base: Base::default(),
        append: None,
        begun: std::cell::Cell::new(false),
        target: None,
    };
    match ctx.run(progress) {
        Ok(mut report) => {
            report.name = info.name;
            set_final_state(catalog, &session, report.state, None)?;
            let size = dir_size(&catalog.session_dir(&session));
            if let Err(e) = catalog.set_sizes(&session, group.total_bytes(), size) {
                tracing::warn!(session = %session, "cannot record session sizes: {e}");
            }
            Ok(report)
        }
        Err(reason) => {
            // The import error is what the caller needs; a catalog error is only logged.
            let _ = set_final_state(catalog, &session, SessionState::Failed, Some(&reason));
            let _ = catalog.set_sizes(
                &session,
                group.total_bytes(),
                dir_size(&catalog.session_dir(&session)),
            );
            Err(EngineError::ImportFailed { session, reason })
        }
    }
}

/// Leaves `importing` for good: one retry (e.g. the catalog was briefly locked), then the
/// error is logged and returned. A session still `importing` after that is recovered as
/// `incomplete` by [`recover_interrupted`] at the next start.
pub(crate) fn set_final_state(
    catalog: &Catalog,
    session: &SessionId,
    state: SessionState,
    detail: Option<&str>,
) -> Result<(), EngineError> {
    match catalog.set_state(session, state, detail) {
        Ok(()) => Ok(()),
        Err(first) => {
            tracing::warn!(session = %session, "cannot set session state, retrying: {first}");
            std::thread::sleep(Duration::from_millis(200));
            catalog.set_state(session, state, detail).map_err(|e| {
                tracing::error!(session = %session, %state, "cannot set session state: {e}");
                EngineError::Store(e)
            })
        }
    }
}

/// Detail of the sessions recovered by [`recover_interrupted`].
pub const INTERRUPTED_DETAIL: &str = "import interrupted (application stopped)";

/// Marks every session still `importing` as `incomplete` (its data stays browsable) and
/// returns their ids. Call it once when the application starts, **before** starting any
/// import on this data directory: an import running in another process would be marked too.
pub fn recover_interrupted(catalog: &Catalog) -> Result<Vec<SessionId>, EngineError> {
    let mut recovered = Vec::new();
    for info in catalog.list()? {
        if info.state == SessionState::Importing {
            catalog.set_state(&info.id, SessionState::Incomplete, Some(INTERRUPTED_DETAIL))?;
            // An append stopped by the crash: its steps run again at the next opening (ADR-040).
            // Its session has the current schema (the append migrated it).
            let appending = catalog
                .open_session(&info.id, OpenMode::ReadOnly)
                .and_then(|s| netsift_store::append::is_running(s.conn()))
                .unwrap_or(false);
            if appending
                && let Err(e) = catalog
                    .open_session(&info.id, OpenMode::ReadWrite)
                    .and_then(|s| netsift_store::append::end(s.conn()))
            {
                tracing::warn!(session = %info.id, "cannot clear an interrupted append: {e}");
            }
            recovered.push(info.id);
        }
    }
    Ok(recovered)
}

fn default_name(root: &Path, group: &ChunkGroup) -> String {
    let label = group.label.trim();
    if !label.is_empty() {
        return label.to_owned();
    }
    root.file_name().map_or_else(
        || root.to_string_lossy().into_owned(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Disk usage of a directory tree (best effort).
pub(crate) fn dir_size(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(entry.path()),
                Ok(t) if t.is_file() => {
                    total = total.saturating_add(entry.metadata().map_or(0, |m| m.len()));
                }
                _ => {}
            }
        }
    }
    total
}

/// Joins the decoder and every shard (the reader is already joined), then checks the counts.
fn join_rest(
    reader: Option<ReaderOutcome>,
    decoder: Option<thread::ScopedJoinHandle<'_, bool>>,
    shard_handles: Vec<thread::ScopedJoinHandle<'_, Result<ShardOutcome, StoreError>>>,
    mut failure: Option<String>,
    parts: &Parts,
) -> Result<Threads, String> {
    // Shards first: their errors are more precise than the decoder's.
    let mut routed = 0u64;
    let mut panicked = 0u64;
    for (index, handle) in shard_handles.into_iter().enumerate() {
        match handle.join() {
            Ok(Ok(outcome)) => {
                routed += outcome.packets;
                panicked += outcome.panicked;
            }
            // Writer errors: the cause is reported by `StoreWriter::finish`.
            Ok(Err(e)) => note(&mut failure, format!("shard {index}: {e}")),
            Err(_) => note(&mut failure, format!("shard {index} panicked")),
        }
    }
    match decoder.map(thread::ScopedJoinHandle::join) {
        Some(Ok(true)) | None => {}
        Some(Ok(false)) => note(&mut failure, "a flow shard stopped early".to_owned()),
        Some(Err(_)) => note(&mut failure, "the decoder thread panicked".to_owned()),
    }
    let Some(reader) = reader else {
        return Err(failure.unwrap_or_else(|| "the reader did not run".to_owned()));
    };
    if let Some(e) = &reader.error {
        note(&mut failure, format!("read error: {e}"));
    }
    if reader.downstream_closed {
        note(&mut failure, "the pipeline stopped early".to_owned());
    }
    if routed != reader.packets {
        note(
            &mut failure,
            format!("{} packets read but {routed} analyzed", reader.packets),
        );
    }
    Ok(Threads {
        reader,
        failure,
        panicked,
        blob_bytes: parts
            .blob_allowance
            .saturating_sub(parts.blob_budget.remaining()),
    })
}

/// Smallest per-shard defragmentation buffer (one maximal IP datagram).
const MIN_DEFRAG_BYTES: usize = 64 * 1024;

/// See [`RunCtx::parts`].
struct Parts {
    capacity: usize,
    limits: BatchLimits,
    budget: Arc<Budget>,
    /// Bytes of extracted objects the import may still write (all shards).
    blob_budget: Arc<BlobBudget>,
    /// Bytes `blob_budget` started with.
    blob_allowance: u64,
    fault: Option<Arc<WriterFault>>,
    registry: netsift_analyze::Registry,
    flow: netsift_analyze::flow::FlowConfig,
}

/// Keeps the first failure reason.
fn note(failure: &mut Option<String>, reason: String) {
    failure.get_or_insert(reason);
}

/// Where a run starts in its session: session ids of its first chunk and of its first frame
/// (0 for an import; after what the session holds for an append, ADR-022, ADR-040).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Base {
    pub chunk: u32,
    pub frame: u64,
}

pub(crate) struct RunCtx<'a> {
    pub catalog: &'a Catalog,
    pub session: &'a SessionId,
    pub root: &'a Path,
    /// The chunks read by this run (for an append: the new ones only).
    pub group: &'a ChunkGroup,
    pub options: &'a IngestOptions,
    pub cancel: &'a CancelToken,
    pub started: Instant,
    pub base: Base,
    /// Set for an append: what the session already holds.
    pub append: Option<&'a Extension>,
    /// Set once the session was first written (for an append: `append::begin` committed).
    pub begun: std::cell::Cell<bool>,
    /// Set for a re-analysis (ADR-069): the run writes the temporary database of this name in
    /// the session folder, skips the thumbnails (made after the swap) and, once cancelled, stops
    /// its writer (the database is discarded).
    pub target: Option<&'a str>,
}

/// What the threads produced.
struct Threads {
    reader: ReaderOutcome,
    failure: Option<String>,
    /// Analyzer instances disabled after a panic (one anomaly row each).
    panicked: u64,
    /// Bytes of the objects stored by the run, charged to the budget of the session.
    blob_bytes: u64,
}

impl RunCtx<'_> {
    /// Runs the pipeline; any error becomes the `failed` detail of the session.
    pub(crate) fn run(&self, progress: &mut dyn FnMut(&Progress)) -> Result<IngestReport, String> {
        let writer = self.open_writer().map_err(|e| e.to_string())?;
        let sender = writer.sender();
        // Chunk rows first, so that a running import already lists its files.
        let initial: Vec<StoreRecord> = chunk_rows_at(self.group, &[], &[], self.base.chunk)
            .into_iter()
            .map(StoreRecord::Chunk)
            .collect();
        let sent = sender.send_batch(initial);

        let shards = self.options.shard_count();
        let threads = if sent.is_ok() {
            self.run_threads(&sender, shards, progress)
        } else {
            Err("the store writer stopped".to_owned())
        };
        let threads = match threads {
            Ok(t) => t,
            Err(reason) => {
                drop(sender);
                let detail = writer.finish().err().map(|e| e.to_string());
                return Err(detail.unwrap_or(reason));
            }
        };

        let Threads {
            reader,
            failure,
            panicked,
            blob_bytes,
        } = threads;
        let stats: Vec<ChunkStats> = reader.source.chunk_stats().cloned().collect();
        let anomalies = reader.source.anomalies();
        let mut tail: Vec<StoreRecord> =
            chunk_rows_at(self.group, &stats, anomalies, self.base.chunk)
                .into_iter()
                .map(StoreRecord::Chunk)
                .collect();
        let junction = self.junction(&stats);
        tail.extend(
            self.anomaly_rows(anomalies, &junction, &stats)
                .into_iter()
                .map(StoreRecord::Anomaly),
        );
        let cancelled = reader.cancelled;
        // An incomplete session stays incomplete: what it missed is still missing.
        let state = if cancelled || self.append.is_some_and(Extension::was_incomplete) {
            SessionState::Incomplete
        } else {
            SessionState::Ready
        };
        let recorded_state = if failure.is_some() {
            SessionState::Failed
        } else {
            state
        };
        let meta = (&reader, stats.as_slice(), recorded_state, blob_bytes);
        tail.extend(
            self.run_meta(meta, shards, junction.len())
                .into_iter()
                .map(StoreRecord::Meta),
        );
        // A send error is reported by `finish` below.
        let _ = sender.send_batch(tail);
        drop(sender);
        // A cancelled import skips the thumbnails: the API renders what is missing on demand.
        let thumbnails = !cancelled && failure.is_none() && self.target.is_none();
        let finalizing = self.finalizing_progress(&reader);
        let (writer_stats, steps) = self
            .finish_writer(writer, &finalizing, thumbnails, progress)
            .map_err(|e| e.to_string())?;
        if let Some(reason) = failure {
            return Err(reason);
        }
        if thumbnails {
            self.thumbnails(&finalizing, steps, progress);
        }

        let panicked = usize::try_from(panicked).unwrap_or(usize::MAX);
        let anomaly_kinds = anomaly_kinds(anomalies.iter().chain(&junction), panicked);
        let (flows, hosts) = self.counts().map_err(|e| e.to_string())?;
        let report = IngestReport {
            session: self.session.clone(),
            name: String::new(),
            state,
            group: self.group.label.clone(),
            chunks: self.group.members.len(),
            chunks_read: self.group.active().count(),
            anomalies: anomalies
                .len()
                .saturating_add(junction.len())
                .saturating_add(panicked),
            anomaly_kinds,
            packets: reader.packets,
            bytes_read: reader.source.bytes_read(),
            flows,
            hosts,
            shards,
            duration: self.started.elapsed(),
            writer: writer_stats,
        };
        progress(&self.done_progress(&report, reader.source.total_bytes()));
        Ok(report)
    }

    /// Opens the session for the run and starts its writer (which drops the secondary indexes,
    /// unless a small append keeps them).
    fn open_writer(&self) -> netsift_store::Result<StoreWriter> {
        let mode = if self.append.is_some() {
            OpenMode::Append
        } else {
            OpenMode::Import
        };
        let session = self.open_session(mode)?;
        if self.append.is_some() {
            // Before the writer drops the indexes: steps to replay, next frame unknown (ADR-040).
            let readable = self.group.active().next().is_some();
            netsift_store::append::begin(session.conn(), readable, self.base.chunk)?;
        }
        self.begun.set(true);
        let mut config = self.options.writer;
        if let Some(ext) = self.append {
            config.defer_indexes &= ext.defer_indexes;
        }
        StoreWriter::spawn(session, config)
    }

    /// The database the run writes: the session's, or the temporary one of a re-analysis.
    fn open_session(&self, mode: OpenMode) -> netsift_store::Result<netsift_store::Session> {
        match self.target {
            None => self.catalog.open_session(self.session, mode),
            Some(file) => {
                let dir = self.catalog.session_dir(self.session);
                // Never recreate the folder of a session deleted meanwhile.
                if self.catalog.get(self.session)?.is_none() || !dir.is_dir() {
                    return Err(StoreError::SessionNotFound(self.session.to_string()));
                }
                netsift_store::Session::open_at(dir, file, mode)
            }
        }
    }

    /// Continuity findings between the chunks of the session and the new ones, in session ids
    /// (none for an import).
    fn junction(&self, stats: &[ChunkStats]) -> Vec<Anomaly> {
        self.append
            .map(|ext| ext.junction(stats, &self.options.read.continuity))
            .unwrap_or_default()
    }

    /// `anomalies` rows of the run: the findings of the source (ids of the run, moved to session
    /// ids), then those of the junction.
    fn anomaly_rows(
        &self,
        anomalies: &[Anomaly],
        junction: &[Anomaly],
        stats: &[ChunkStats],
    ) -> Vec<AnomalyRow> {
        let start = |c: u32| stats.get(usize::try_from(c).ok()?).and_then(|s| s.min_ts);
        let mut rows: Vec<AnomalyRow> = anomalies
            .iter()
            .map(|a| shift_anomaly_row(anomaly_row_with(a, start), self.base.chunk))
            .collect();
        if let Some(ext) = self.append {
            rows.extend(
                junction
                    .iter()
                    .map(|a| anomaly_row_with(a, |c| ext.chunk_start(c, stats))),
            );
        }
        rows
    }

    /// Progress of the end-of-import steps, before the first one (reading is over).
    fn finalizing_progress(&self, reader: &ReaderOutcome) -> Progress {
        Progress {
            session: self.session.clone(),
            phase: Phase::Finalizing,
            bytes_read: reader.source.bytes_read(),
            bytes_total: reader.source.total_bytes(),
            packets: reader.packets,
            chunk: None,
            chunk_name: None,
            chunks_total: self.group.active().count(),
            elapsed: self.started.elapsed(),
            new_anomalies: Vec::new(),
            finalize: None,
        }
    }

    /// Waits for the writer (last rows, then end-of-import steps), reporting the steps every
    /// progress interval from the calling thread, then their end. With `thumbnails`, the
    /// thumbnails count as one more step, run after the writer's ([`THUMBNAILS_STEP`]). Returns
    /// the last progress of the steps reported.
    fn finish_writer(
        &self,
        writer: StoreWriter,
        base: &Progress,
        thumbnails: bool,
        progress: &mut dyn FnMut(&Progress),
    ) -> netsift_store::Result<(WriterStats, Option<StepProgress>)> {
        let extra = usize::from(thumbnails);
        let watch_steps = writer.finalize_watch();
        // A cancelled re-analysis is discarded: its writer need not finish its steps.
        let abandon = self.target.map(|_| writer.abandon_handle());
        let watch = move || {
            watch_steps.get().map(|s| StepProgress {
                total: s.total + extra,
                ..s
            })
        };
        let interval = self.options.progress_interval.max(Duration::from_millis(1));
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        thread::scope(|s| {
            let handle = s.spawn(move || {
                let stats = writer.finish();
                drop(done_tx);
                stats
            });
            let mut last = None;
            while let Err(RecvTimeoutError::Timeout) = done_rx.recv_timeout(interval) {
                if let Some(abandon) = &abandon
                    && self.cancel.is_cancelled()
                    && !abandon.is_abandoned()
                {
                    abandon.abandon();
                }
                let step = watch();
                if step.is_some() && step != last {
                    last = step;
                    progress(&Progress {
                        elapsed: self.started.elapsed(),
                        finalize: step,
                        ..base.clone()
                    });
                }
            }
            let stats = handle
                .join()
                .unwrap_or(Err(netsift_store::StoreError::WriterPanicked));
            // A failed end-of-import step leaves the session usable; it runs again at the next
            // opening (ADR-014).
            for (step, error) in stats.iter().flat_map(|s| &s.finalize.failed) {
                tracing::warn!(
                    step,
                    "end-of-import step failed, retried at the next opening: {error}"
                );
            }
            // The end of the steps is always reported, however short they were.
            let end = watch().filter(|_| stats.is_ok());
            if let Some(step) = end {
                progress(&Progress {
                    elapsed: self.started.elapsed(),
                    finalize: Some(step),
                    ..base.clone()
                });
            }
            stats.map(|s| (s, end))
        })
    }

    /// Thumbnails, once `objects` is built (end-of-import steps), outside the shards, reported as
    /// the last step ([`THUMBNAILS_STEP`]) after `steps`, the end of the writer's steps.
    fn thumbnails(
        &self,
        base: &Progress,
        steps: Option<StepProgress>,
        progress: &mut dyn FnMut(&Progress),
    ) {
        let total = steps.map_or(1, |s| s.total.max(1));
        let mut report = |done, step| {
            progress(&Progress {
                elapsed: self.started.elapsed(),
                finalize: Some(StepProgress { done, total, step }),
                ..base.clone()
            });
        };
        report(total - 1, Some(THUMBNAILS_STEP));
        let dir = self.catalog.session_dir(self.session);
        match crate::thumbs::generate_pending(&dir, self.cancel, crate::thumbs::PASS_TIME_LIMIT) {
            Ok(r) if r.left > 0 => {
                tracing::info!(left = r.left, "thumbnails left for on-demand rendering");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("cannot generate thumbnails: {e}"),
        }
        report(total, None);
    }

    /// Last callback, once everything is written.
    fn done_progress(&self, report: &IngestReport, bytes_total: u64) -> Progress {
        Progress {
            session: self.session.clone(),
            phase: Phase::Done,
            bytes_read: report.bytes_read,
            bytes_total,
            packets: report.packets,
            chunk: None,
            chunk_name: None,
            chunks_total: report.chunks_read,
            elapsed: report.duration,
            new_anomalies: Vec::new(),
            finalize: None,
        }
    }

    fn counts(&self) -> netsift_store::Result<(u64, u64)> {
        let session = self.open_session(OpenMode::ReadOnly)?;
        let conn = session.conn();
        let flows = netsift_store::query::count_flows(conn)?;
        let hosts: u64 = conn.query_row("SELECT count(*) FROM hosts", [], |r| r.get(0))?;
        Ok((flows, hosts))
    }

    fn source(&self) -> ChunkSetSource {
        match &self.options.opener {
            Some(opener) => {
                ChunkSetSource::with_opener(self.group, self.options.read, opener.clone())
            }
            None => ChunkSetSource::new(self.group, self.options.read),
        }
    }

    fn progress_snapshot(&self, shared: &Shared, total: u64, phase: Phase) -> Progress {
        use std::sync::atomic::Ordering;
        let chunk = shared.chunk();
        Progress {
            session: self.session.clone(),
            phase,
            bytes_read: shared.bytes_read.load(Ordering::Relaxed),
            bytes_total: total,
            packets: shared.packets.load(Ordering::Relaxed),
            chunk,
            chunk_name: chunk
                .and_then(|c| self.group.members.get(usize::try_from(c).ok()?))
                .map(|m| m.entry.name.clone()),
            chunks_total: self.group.active().count(),
            elapsed: self.started.elapsed(),
            new_anomalies: shared.take_anomalies(),
            finalize: None,
        }
    }

    /// Settings shared by the threads of one run.
    fn parts(&self, shards: usize) -> Parts {
        let o = self.options;
        let mut registry = o.analyzers.clone();
        registry.config_mut().blobs_dir = Some(Arc::new(
            self.catalog.session_dir(self.session).join(BLOBS_DIR),
        ));
        if registry.config().geo.is_none() {
            let path = o
                .geoip_path
                .clone()
                .unwrap_or_else(|| geo::default_path(self.catalog.root()));
            registry.config_mut().geo = geo::open_or_warn(&path);
        }
        // Flow bounds are global: each shard's table gets its share.
        let mut flow = o.flow;
        flow.max_flows = (flow.max_flows / shards.max(1)).max(1);
        flow.max_defrag_bytes = (flow.max_defrag_bytes / shards.max(1)).max(MIN_DEFRAG_BYTES);
        // At least one full stream per table: a shard can always reassemble its largest flow.
        flow.max_buffered_bytes =
            (flow.max_buffered_bytes / shards.max(1)).max(flow.max_stream_buffer);
        // So are the memory bounds of the analyzers (HTTP, FTP, MQTT: P4.2, ADR-032), each
        // group crate sharing its own (ADR-034); shared budgets are fresh for each import.
        registry.config_mut().for_import(shards);
        // The objects of a session share one budget, an append taking what the session left
        // (P6.7).
        let blob_allowance = o
            .max_blob_bytes
            .saturating_sub(self.append.map_or(0, Extension::blob_bytes));
        Parts {
            capacity: o.channel_batches.max(1),
            limits: BatchLimits {
                packets: o.batch_packets.max(1),
                bytes: o.batch_bytes.max(1),
            },
            budget: Arc::new(Budget::new(o.max_in_flight_bytes)),
            blob_budget: Arc::new(BlobBudget::new(blob_allowance)),
            blob_allowance,
            fault: o.fail_writer_after_records.map(|n| {
                Arc::new(WriterFault {
                    remaining: AtomicU64::new(n),
                })
            }),
            registry,
            flow,
        }
    }

    /// Calls `progress` periodically until the reader signals its end.
    fn report_until_done(
        &self,
        done: &std::sync::mpsc::Receiver<()>,
        shared: &Shared,
        total: u64,
        progress: &mut dyn FnMut(&Progress),
    ) {
        let interval = self.options.progress_interval.max(Duration::from_millis(1));
        loop {
            progress(&self.progress_snapshot(shared, total, Phase::Reading));
            match done.recv_timeout(interval) {
                Err(RecvTimeoutError::Timeout) => {}
                Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    }

    fn run_threads(
        &self,
        sender: &StoreSender,
        shards: usize,
        progress: &mut dyn FnMut(&Progress),
    ) -> Result<Threads, String> {
        let source = self.source();
        let total = source.total_bytes();
        let shared = Shared::new(self.base.chunk);
        // Inventory findings (missing files, duplicates...) reach the first progress callback.
        shared.update(&source, 0);
        let parts = self.parts(shards);
        let capacity = parts.capacity;
        let limits = parts.limits;
        let budget = Arc::clone(&parts.budget);
        let end_ts = Arc::new(OnceLock::new());
        let (raw_tx, raw_rx) = sync_channel::<Batch>(capacity);
        let (done_tx, done_rx) = sync_channel::<()>(1);

        // Every spawned thread is joined explicitly below, whatever happens: no `?` leaves the
        // scope early, and joined panics do not propagate out of `thread::scope`.
        thread::scope(|s| {
            let mut failure: Option<String> = None;
            let spawn_err = |e: std::io::Error| format!("cannot start a thread: {e}");

            let mut shard_txs = Vec::with_capacity(shards);
            let mut shard_handles = Vec::with_capacity(shards);
            for index in 0..shards {
                let (tx, rx) = sync_channel::<Batch>(capacity);
                let setup = ShardSetup {
                    index,
                    table: FlowTable::new(parts.flow),
                    analyzers: parts.registry.build_shard(),
                    sender: sender.clone(),
                    max_records: self.options.record_batch,
                    max_record_bytes: self.options.record_batch_bytes,
                    fault: parts.fault.clone(),
                    end_ts: Arc::clone(&end_ts),
                    blobs_dir: parts.registry.config().blobs_dir.clone(),
                    blob_budget: Arc::clone(&parts.blob_budget),
                };
                match thread::Builder::new()
                    .name(format!("netsift-shard-{index}"))
                    .spawn_scoped(s, move || run_shard(&rx, setup))
                {
                    Ok(handle) => {
                        shard_txs.push(tx);
                        shard_handles.push(handle);
                    }
                    Err(e) => {
                        note(&mut failure, spawn_err(e));
                        break;
                    }
                }
            }

            // Decoder and reader only start when every shard is running.
            let mut decoder = None;
            let mut reader = None;
            if shard_handles.len() == shards {
                let decoder_budget = Arc::clone(&budget);
                match thread::Builder::new()
                    .name("netsift-decoder".into())
                    .spawn_scoped(s, move || {
                        run_decoder(&raw_rx, &shard_txs, &decoder_budget, limits)
                    }) {
                    Ok(handle) => decoder = Some(handle),
                    Err(e) => note(&mut failure, spawn_err(e)),
                }
            } else {
                drop(shard_txs);
                drop(raw_rx);
            }
            if decoder.is_some() {
                let setup = ReaderSetup {
                    tx: raw_tx,
                    shared: &shared,
                    cancel: self.cancel,
                    budget: Arc::clone(&budget),
                    limits,
                    end_ts: Arc::clone(&end_ts),
                    frame_base: self.base.frame,
                };
                match thread::Builder::new()
                    .name("netsift-reader".into())
                    .spawn_scoped(s, move || {
                        let outcome = run_reader(source, setup);
                        drop(done_tx);
                        outcome
                    }) {
                    Ok(handle) => reader = Some(handle),
                    Err(e) => note(&mut failure, spawn_err(e)),
                }
            } else {
                drop(raw_tx);
                drop(done_tx);
            }

            if reader.is_some() {
                self.report_until_done(&done_rx, &shared, total, progress);
            }
            let reader = match reader.map(thread::ScopedJoinHandle::join) {
                Some(Ok(outcome)) => Some(outcome),
                Some(Err(_)) => {
                    note(&mut failure, "the reader thread panicked".to_owned());
                    None
                }
                None => None,
            };
            progress(&self.progress_snapshot(&shared, total, Phase::Finishing));

            join_rest(reader, decoder, shard_handles, failure, &parts)
        })
    }

    /// `meta` rows of the run: those of an import, or of an append.
    fn run_meta(
        &self,
        (reader, stats, state, blob_bytes): (&ReaderOutcome, &[ChunkStats], SessionState, u64),
        shards: usize,
        junction: usize,
    ) -> Vec<MetaRow> {
        match self.append {
            Some(ext) => self.append_meta(ext, reader, stats, state, junction, blob_bytes),
            None => self.meta(reader, stats, shards, state, blob_bytes),
        }
    }

    fn meta(
        &self,
        reader: &ReaderOutcome,
        stats: &[ChunkStats],
        shards: usize,
        state: SessionState,
        blob_bytes: u64,
    ) -> Vec<MetaRow> {
        let o = self.options;
        let selection = match o.selection {
            GroupSelection::Single => "single".to_owned(),
            GroupSelection::Index(i) => format!("index:{i}"),
            GroupSelection::MergeAll => "merge_all".to_owned(),
        };
        let analyzers: Vec<&str> = o.analyzers.ids().iter().map(|id| id.as_str()).collect();
        let first_ts = stats.iter().filter_map(|s| s.min_ts).min();
        let last_ts = stats.iter().filter_map(|s| s.max_ts).max();
        let captured: u64 = stats.iter().map(|s| s.captured_bytes).sum();
        let opt = |v: Option<i64>| v.map_or_else(String::new, |v| v.to_string());
        let pairs: Vec<(&str, String)> = vec![
            ("engine.version", env!("CARGO_PKG_VERSION").to_owned()),
            ("import.source", path_text(self.root)),
            ("import.group", self.group.label.clone()),
            ("import.group_kind", kind_name(self.group.kind).to_owned()),
            ("import.selection", selection),
            ("import.recursive", o.recursive.to_string()),
            ("import.shards", shards.to_string()),
            ("import.analyzers", analyzers.join(",")),
            // Read by the end-of-import pairing of the store (ADR-014).
            (
                netsift_store::dns::PAIR_WINDOW_META_KEY,
                o.analyzers.config().web.dns.pair_window_ns.to_string(),
            ),
            ("import.state", state.as_str().to_owned()),
            ("stats.packets", reader.packets.to_string()),
            ("stats.bytes_read", reader.source.bytes_read().to_string()),
            ("stats.captured_bytes", captured.to_string()),
            ("stats.chunks", self.group.members.len().to_string()),
            ("stats.chunks_read", self.group.active().count().to_string()),
            (
                "stats.anomalies",
                reader.source.anomalies().len().to_string(),
            ),
            ("stats.first_ts", opt(first_ts)),
            ("stats.last_ts", opt(last_ts)),
            (
                "stats.duration_ms",
                self.started.elapsed().as_millis().to_string(),
            ),
            // Base of the frame indexes of a later append (ADR-022, ADR-040).
            (
                netsift_store::append::NEXT_FRAME_KEY,
                reader.packets.to_string(),
            ),
            // What a later append may still store (P6.7).
            (
                netsift_store::append::BLOB_BYTES_KEY,
                blob_bytes.to_string(),
            ),
        ];
        pairs
            .into_iter()
            .map(|(k, v)| MetaRow {
                key: k.to_owned(),
                value: v,
            })
            .collect()
    }
}

pub(crate) fn meta_rows(pairs: Vec<(&str, String)>) -> Vec<MetaRow> {
    pairs
        .into_iter()
        .map(|(k, v)| MetaRow {
            key: k.to_owned(),
            value: v,
        })
        .collect()
}

fn path_text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Anomalies of an import by kind code, analyzers that panicked included.
fn anomaly_kinds<'a>(
    anomalies: impl Iterator<Item = &'a Anomaly>,
    panicked: usize,
) -> BTreeMap<&'static str, usize> {
    let mut kinds = BTreeMap::new();
    for a in anomalies {
        *kinds.entry(a.kind.code()).or_insert(0) += 1;
    }
    if panicked > 0 {
        kinds.insert(ANALYZER_PANICKED, panicked);
    }
    kinds
}
