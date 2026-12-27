//! Batched writer: a single thread owns the session connection and commits records in
//! transactions of ~`batch_rows` rows or every `flush_interval`, whichever comes first.
//!
//! Producers (decoder, flow shards) send through cloneable [`StoreSender`]s over a bounded
//! channel, so a slow disk applies backpressure instead of growing memory.
//!
//! The writer is generic over the records it writes ([`WriteRecord`]) and runs the end-of-import
//! steps it is given: `netsift-store` instantiates it with the enum of every record and the
//! steps of every group (`netsift_store::StoreWriter`, ADR-036).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::Connection;

use crate::error::{Result, StoreError};
use crate::finalize::Finalizer;
use crate::records::{WriteRecord, is_row_level};
use crate::session::{OpenMode, Session};

/// Tuning of the writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriterConfig {
    /// Commit once this many rows are pending.
    pub batch_rows: usize,
    /// Commit pending rows at the latest this long after the first one of the batch.
    pub flush_interval: Duration,
    /// Capacity of the channel, in messages (a message is one record or one `Vec`).
    pub channel_capacity: usize,
    /// For a session opened for an import or an append: drop the secondary indexes before the
    /// first record, the step `indexes` creating them again (ADR-023). An append of few rows
    /// next to many keeps them instead, maintaining them row by row (P6.7).
    pub defer_indexes: bool,
    /// Tests only, never set by the application: `false` skips the end-of-import steps after
    /// the last record, leaving what an import interrupted before its steps leaves (ADR-014).
    /// Always `true` outside tests.
    #[doc(hidden)]
    pub run_steps: bool,
}

impl Default for WriterConfig {
    fn default() -> Self {
        Self {
            batch_rows: 200_000,
            flush_interval: Duration::from_secs(1),
            channel_capacity: 4096,
            defer_indexes: true,
            run_steps: true,
        }
    }
}

/// Counters returned by [`StoreWriter::finish`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriterStats {
    /// Rows written per record kind ([`WriteRecord::kind`]).
    pub rows: BTreeMap<&'static str, u64>,
    /// Records rejected one by one (invalid value, constraint violation), per kind. They do
    /// not abort the batch; the rest of the import goes on.
    pub rejected: BTreeMap<&'static str, u64>,
    /// Committed transactions.
    pub batches: u64,
    /// Time spent inserting rows, per record kind (commits excluded): where the writer spends
    /// its time (`netsift bench ingest`).
    pub insert_time: BTreeMap<&'static str, std::time::Duration>,
    /// Time spent committing transactions.
    pub commit_time: std::time::Duration,
    /// End-of-import steps run after the last record (ADR-014).
    pub finalize: crate::finalize::FinalizeReport,
}

impl WriterStats {
    /// Total rows written.
    pub fn total_rows(&self) -> u64 {
        self.rows.values().sum()
    }

    /// Rows written for one kind.
    pub fn rows_of(&self, kind: &str) -> u64 {
        self.rows.get(kind).copied().unwrap_or(0)
    }

    /// Total records rejected.
    pub fn total_rejected(&self) -> u64 {
        self.rejected.values().sum()
    }
}

enum Msg<R> {
    One(R),
    Many(Vec<R>),
    Finish,
}

/// Cloneable handle used by producers to feed the writer.
#[derive(Debug)]
pub struct StoreSender<R> {
    tx: SyncSender<Msg<R>>,
}

impl<R> Clone for StoreSender<R> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

impl<R> std::fmt::Debug for Msg<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::One(_) => f.write_str("One"),
            Self::Many(v) => write!(f, "Many({})", v.len()),
            Self::Finish => f.write_str("Finish"),
        }
    }
}

impl<R: WriteRecord> StoreSender<R> {
    /// Sends one record, blocking while the channel is full. Fails with
    /// [`StoreError::WriterClosed`] once the writer has stopped (the cause is reported by
    /// [`StoreWriter::finish`]).
    pub fn send(&self, record: R) -> Result<()> {
        self.tx
            .send(Msg::One(record))
            .map_err(|_| StoreError::WriterClosed)
    }

    /// Sends several records as one message (cheaper for producers that buffer).
    pub fn send_batch(&self, records: Vec<R>) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        self.tx
            .send(Msg::Many(records))
            .map_err(|_| StoreError::WriterClosed)
    }
}

/// Progress of the end-of-import steps run by the writer once its last record is written
/// (ADR-014), readable from another thread while [`StoreWriter::finish`] blocks.
#[derive(Debug, Clone, Default)]
pub struct FinalizeWatch(Arc<Mutex<Option<crate::finalize::StepProgress>>>);

impl FinalizeWatch {
    /// Latest progress; `None` until the steps start.
    pub fn get(&self) -> Option<crate::finalize::StepProgress> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, progress: crate::finalize::StepProgress) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(progress);
    }
}

/// Stops a writer whose database is going to be discarded (a cancelled re-analysis, ADR-069):
/// the statement running is interrupted (the writer then ends on an error) and no further
/// end-of-import step starts. Cloneable, usable from any thread.
#[derive(Clone)]
pub struct Abandon {
    flag: Arc<AtomicBool>,
    interrupt: Arc<rusqlite::InterruptHandle>,
}

impl std::fmt::Debug for Abandon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Abandon")
            .field("abandoned", &self.is_abandoned())
            .finish_non_exhaustive()
    }
}

impl Abandon {
    pub fn abandon(&self) {
        self.flag.store(true, Ordering::Release);
        self.interrupt.interrupt();
    }

    pub fn is_abandoned(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

/// Owner of the writer thread.
#[derive(Debug)]
pub struct StoreWriter<R> {
    sender: StoreSender<R>,
    handle: JoinHandle<Result<WriterStats>>,
    watch: FinalizeWatch,
    abandon: Abandon,
}

impl<R: WriteRecord> StoreWriter<R> {
    /// Moves the session connection to a new writer thread, which runs `steps` (in their order)
    /// after the last record. A session opened for an import ([`OpenMode::Import`]) or an append
    /// ([`OpenMode::Append`]) first drops its secondary indexes, except those of the tables
    /// `steps` fill (step `indexes`, ADR-023), unless `config` keeps them
    /// ([`WriterConfig::defer_indexes`]).
    pub fn spawn(
        session: Session,
        config: WriterConfig,
        steps: &'static [Finalizer],
    ) -> Result<Self> {
        if config.defer_indexes && matches!(session.mode(), OpenMode::Import | OpenMode::Append) {
            crate::deferred::defer(session.conn(), steps)?;
        }
        let conn = session.into_conn();
        let abandon = Abandon {
            flag: Arc::new(AtomicBool::new(false)),
            interrupt: Arc::new(conn.get_interrupt_handle()),
        };
        let (tx, rx) = sync_channel(config.channel_capacity.max(1));
        let watch = FinalizeWatch::default();
        let published = watch.clone();
        let flag = Arc::clone(&abandon.flag);
        let handle = std::thread::Builder::new()
            .name("netsift-store-writer".into())
            .spawn(move || run(conn, &rx, config, steps, &published, &flag))
            .map_err(|e| StoreError::io("<writer thread>", e))?;
        Ok(Self {
            sender: StoreSender { tx },
            handle,
            watch,
            abandon,
        })
    }

    /// Handle that stops this writer when its database is to be discarded ([`Abandon`]).
    pub fn abandon_handle(&self) -> Abandon {
        self.abandon.clone()
    }

    /// Progress of the end-of-import steps, published by the writer thread while they run.
    pub fn finalize_watch(&self) -> FinalizeWatch {
        self.watch.clone()
    }

    /// A new producer handle.
    pub fn sender(&self) -> StoreSender<R> {
        self.sender.clone()
    }

    /// Sends one record (see [`StoreSender::send`]).
    pub fn send(&self, record: R) -> Result<()> {
        self.sender.send(record)
    }

    /// Sends several records (see [`StoreSender::send_batch`]).
    pub fn send_batch(&self, records: Vec<R>) -> Result<()> {
        self.sender.send_batch(records)
    }

    /// Writes everything still queued, commits, closes the connection and returns the
    /// statistics, or the first error met by the writer. Producers must be done: records
    /// sent through other senders after this call are dropped.
    pub fn finish(self) -> Result<WriterStats> {
        // If the thread already stopped on an error, the send fails and join reports it.
        let _ = self.sender.tx.send(Msg::Finish);
        drop(self.sender);
        self.handle.join().map_err(|_| StoreError::WriterPanicked)?
    }
}

struct Batch<'c> {
    conn: &'c Connection,
    config: WriterConfig,
    pending: usize,
    deadline: Option<Instant>,
    stats: WriterStats,
}

impl Batch<'_> {
    fn write<R: WriteRecord>(&mut self, record: &R) -> Result<()> {
        if self.deadline.is_none() {
            self.conn.execute_batch("BEGIN")?;
            self.deadline = Some(Instant::now() + self.config.flush_interval);
        }
        // A failed statement only rolls itself back: the transaction stays usable.
        let started = Instant::now();
        let result = record.insert(self.conn);
        *self.stats.insert_time.entry(record.kind()).or_default() += started.elapsed();
        match result {
            Ok(()) => *self.stats.rows.entry(record.kind()).or_insert(0) += 1,
            Err(e) if is_row_level(&e) => {
                *self.stats.rejected.entry(record.kind()).or_insert(0) += 1;
            }
            Err(e) => return Err(e),
        }
        self.pending += 1;
        if self.pending >= self.config.batch_rows {
            self.commit()?;
        }
        Ok(())
    }

    fn commit(&mut self) -> Result<()> {
        if self.deadline.take().is_some() {
            let started = Instant::now();
            self.conn.execute_batch("COMMIT")?;
            self.stats.commit_time += started.elapsed();
            self.stats.batches += 1;
        }
        self.pending = 0;
        Ok(())
    }

    fn handle<R: WriteRecord>(&mut self, msg: Msg<R>) -> Result<bool> {
        match msg {
            Msg::One(r) => self.write(&r)?,
            Msg::Many(v) => {
                for r in &v {
                    self.write(r)?;
                }
            }
            Msg::Finish => return Ok(false),
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            self.commit()?;
        }
        Ok(true)
    }
}

/// Prepared statements kept per connection: core tables plus every analyzer's upserts.
const STATEMENT_CACHE: usize = 128;

fn run<R: WriteRecord>(
    conn: Connection,
    rx: &Receiver<Msg<R>>,
    config: WriterConfig,
    steps: &[Finalizer],
    watch: &FinalizeWatch,
    abandoned: &AtomicBool,
) -> Result<WriterStats> {
    conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE);
    let mut batch = Batch {
        conn: &conn,
        config: WriterConfig {
            batch_rows: config.batch_rows.max(1),
            ..config
        },
        pending: 0,
        deadline: None,
        stats: WriterStats::default(),
    };
    let result = event_loop(&mut batch, rx);
    if result.is_err() && !conn.is_autocommit() {
        // Keep the database consistent; the original error is what matters.
        let _ = conn.execute_batch("ROLLBACK");
    }
    result?;
    let abandoned = || abandoned.load(Ordering::Acquire);
    if config.run_steps && !abandoned() {
        // The steps sort large tables (index builds, ADR-023): temporary data goes to files
        // rather than memory, sorted by a few worker threads.
        conn.pragma_update(None, "temp_store", "FILE")?;
        conn.pragma_update(None, "threads", 4)?;
        // A failed end-of-import step does not fail the import (ADR-014): it is reported in the
        // statistics, its marker stays absent and the next opening of the session runs it again.
        batch.stats.finalize =
            crate::finalize::run_steps_until(&conn, steps, &mut |p| watch.set(p), &abandoned)
                .unwrap_or_else(|e| crate::finalize::FinalizeReport {
                    failed: vec![("finalizers", e.to_string())],
                    ..crate::finalize::FinalizeReport::default()
                });
        // Planner statistics for the read side.
        conn.execute_batch("PRAGMA optimize")?;
    }
    // Fold the WAL back into the main file (best effort: concurrent readers may prevent a full
    // checkpoint).
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    let stats = std::mem::take(&mut batch.stats);
    drop(batch);
    conn.close().map_err(|(_, e)| StoreError::Sqlite(e))?;
    Ok(stats)
}

fn event_loop<R: WriteRecord>(batch: &mut Batch<'_>, rx: &Receiver<Msg<R>>) -> Result<()> {
    loop {
        let msg = match batch.deadline {
            None => match rx.recv() {
                Ok(m) => m,
                Err(_) => break, // every sender dropped
            },
            Some(deadline) => {
                let wait = deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(wait) {
                    Ok(m) => m,
                    Err(RecvTimeoutError::Timeout) => {
                        batch.commit()?;
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        };
        if !batch.handle(msg)? {
            // Finish: drain what was queued before it, best effort.
            loop {
                match rx.try_recv() {
                    Ok(Msg::Finish) => {}
                    Ok(m) => {
                        batch.handle(m)?;
                    }
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                }
            }
            break;
        }
    }
    batch.commit()
}
