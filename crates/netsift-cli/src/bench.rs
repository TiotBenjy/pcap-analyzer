//! `netsift bench` (feature `bench`): measurements of `docs/PERFORMANCE.md`.
//!
//! - `bench ingest`: imports a capture like `netsift ingest`, sampling the CPU time of every
//!   thread of the process (`/proc/self/task/*/stat`) and reading the peak resident memory
//!   (`VmHWM` of `/proc/self/status`) at the end. Linux only.
//! - `bench append`: appends a capture to a session (ADR-040) and reports the time of the run,
//!   of its reading and of each end-of-import step.
//! - `bench queries`: calls every view endpoint of the API in-process (the axum router, no
//!   socket) on a session, with representative filters and sorts, and prints the median, p95
//!   and maximum time of each.
//!
//! `./x.sh bench` (`scripts/ct/bench.sh`) generates the data set and runs both.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use clap::{Args, Subcommand};
use netsift_engine::{CancelToken, IngestOptions, Phase, Progress, ingest};
use netsift_store::Catalog;
use tower::ServiceExt as _;

#[derive(Debug, Subcommand)]
pub enum BenchCommand {
    /// Import a capture and report throughput, CPU per thread and peak memory.
    Ingest(IngestArgs),
    /// Append a capture to a session and report the time of the run and of each step.
    Append(AppendArgs),
    /// Time the view endpoints of the API on a session.
    Queries(QueriesArgs),
    /// Time SQL statements on a session (read-only) and print their query plans.
    Sql(SqlArgs),
    /// Run end-of-import steps again on a session (a copy: it is modified) and time them.
    Steps(StepsArgs),
}

#[derive(Debug, Args)]
pub struct StepsArgs {
    /// Data directory holding the session (modified: use a copy).
    #[arg(long)]
    pub data_dir: PathBuf,
    /// Session id (default: the most recent session).
    #[arg(long)]
    pub session: Option<String>,
    /// Steps to run again (default: every step). `indexes` drops the secondary indexes first.
    #[arg(long = "step")]
    pub steps: Vec<String>,
    /// Run them as an opening of the session does (`run_steps_unless_appending`: the indexes in
    /// one transaction) instead of the writer of an import.
    #[arg(long)]
    pub opening: bool,
    /// Pragmas set on the connection after those of an import (`mmap_size=2147483648`...).
    #[arg(long = "pragma")]
    pub pragmas: Vec<String>,
}

#[derive(Debug, Args)]
pub struct SqlArgs {
    /// Data directory holding the session.
    #[arg(long)]
    pub data_dir: PathBuf,
    /// Session id (default: the most recent session).
    #[arg(long)]
    pub session: Option<String>,
    /// Timed runs per statement.
    #[arg(long, default_value_t = 5)]
    pub repeat: usize,
    /// Pragmas run first (`mmap_size=268435456`...).
    #[arg(long = "pragma")]
    pub pragmas: Vec<String>,
    /// Statements run once before the timed ones, on a writable connection (`DROP INDEX ...`):
    /// the session is modified, use a copy.
    #[arg(long = "exec")]
    pub exec: Vec<String>,
    /// Statements (no parameters).
    pub sql: Vec<String>,
}

#[derive(Debug, Args)]
pub struct IngestArgs {
    /// Capture file or folder of chunks.
    pub input: PathBuf,
    /// Data directory (created if needed).
    #[arg(long)]
    pub out: PathBuf,
    /// Number of flow shards (default: cores - 2).
    #[arg(long)]
    pub shards: Option<usize>,
    #[arg(long, default_value = "bench")]
    pub name: String,
}

#[derive(Debug, Args)]
pub struct AppendArgs {
    /// Capture file or folder of chunks to append.
    pub input: PathBuf,
    /// Data directory holding the session.
    #[arg(long)]
    pub data_dir: PathBuf,
    /// Session id (default: the most recent session).
    #[arg(long)]
    pub session: Option<String>,
    /// Number of flow shards (default: cores - 2).
    #[arg(long)]
    pub shards: Option<usize>,
}

#[derive(Debug, Args)]
pub struct QueriesArgs {
    /// Data directory holding the session.
    #[arg(long)]
    pub data_dir: PathBuf,
    /// Session id (default: the most recent session).
    #[arg(long)]
    pub session: Option<String>,
    /// Timed calls per endpoint (after one untimed call).
    #[arg(long, default_value_t = 9)]
    pub repeat: usize,
    /// Only the cases whose name contains this text.
    #[arg(long)]
    pub only: Option<String>,
}

pub fn run(command: &BenchCommand, out: &mut dyn Write) -> Result<()> {
    match command {
        BenchCommand::Ingest(args) => bench_ingest(args, out),
        BenchCommand::Append(args) => bench_append(args, out),
        BenchCommand::Queries(args) => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            runtime.block_on(bench_queries(args, out))
        }
        BenchCommand::Sql(args) => bench_sql(args, out),
        BenchCommand::Steps(args) => bench_steps(args, out),
    }
}

fn session_dir(data_dir: &Path, session: Option<&str>) -> Result<PathBuf> {
    let sessions = data_dir.join("sessions");
    if let Some(id) = session {
        return Ok(sessions.join(id));
    }
    // ULIDs sort by creation time: the last one is the most recent.
    let mut ids: Vec<PathBuf> = std::fs::read_dir(&sessions)
        .with_context(|| format!("cannot list {}", sessions.display()))?
        .flatten()
        .map(|e| e.path())
        .collect();
    ids.sort();
    ids.pop().context("no session in the data directory")
}

/// Data folder of the desktop application (`<local data>/NetSift`, `apps/desktop/src/paths.rs`).
fn app_data_dir() -> Option<PathBuf> {
    dirs::data_local_dir().map(|d| d.join("NetSift"))
}

/// Refuses a data folder that is, or is inside, `app_dir`: `bench steps` and `bench sql --exec`
/// rewrite a session, which must be a bench copy, never one of the user's sessions.
fn refuse_app_data(data_dir: &Path, app_dir: Option<&Path>) -> Result<()> {
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if let Some(app) = app_dir {
        let (dir, app) = (canonical(data_dir), canonical(app));
        if dir.starts_with(&app) {
            bail!(
                "refusing to modify a session of the application data folder {}: \
                 copy the session elsewhere and pass that folder with --data-dir",
                app.display()
            );
        }
    }
    Ok(())
}

fn bench_sql(args: &SqlArgs, out: &mut dyn Write) -> Result<()> {
    let dir = session_dir(&args.data_dir, args.session.as_deref())?;
    if !args.exec.is_empty() {
        refuse_app_data(&args.data_dir, app_data_dir().as_deref())?;
        let session = netsift_store::Session::open(&dir, netsift_store::OpenMode::ReadWrite)?;
        for sql in &args.exec {
            let t = Instant::now();
            session.conn().execute_batch(sql)?;
            writeln!(out, "{} ms (une exécution) : {sql}", ms(t.elapsed()))?;
        }
    }
    let session = netsift_store::Session::open(&dir, netsift_store::OpenMode::ReadOnly)?;
    let conn = session.conn();
    for pragma in &args.pragmas {
        conn.execute_batch(&format!("PRAGMA {pragma}"))?;
    }
    for sql in &args.sql {
        let mut times = Vec::new();
        let mut rows = 0usize;
        for _ in 0..=args.repeat.max(1) {
            let t = Instant::now();
            let mut stmt = conn.prepare(sql)?;
            let mut q = stmt.query([])?;
            rows = 0;
            while q.next()?.is_some() {
                rows += 1;
            }
            times.push(t.elapsed());
        }
        times.remove(0);
        times.sort();
        writeln!(
            out,
            "{} ms (médiane de {}, {rows} lignes) : {sql}",
            ms(percentile(&times, 0.5)),
            times.len()
        )?;
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
        let plan = stmt.query_map([], |r| r.get::<_, String>(3))?;
        for line in plan {
            writeln!(out, "    {}", line?)?;
        }
    }
    Ok(())
}

/// Largest sizes seen of `session.db-wal` and of `session.db` + `session.db-wal` under
/// `sessions/*/` of a data directory (bytes), sampled while a run writes.
#[derive(Debug, Default, Clone, Copy)]
struct DiskPeak {
    wal: u64,
    total: u64,
}

impl DiskPeak {
    fn sample(&mut self, data_dir: &Path) {
        let Ok(entries) = std::fs::read_dir(data_dir.join("sessions")) else {
            return;
        };
        for entry in entries.flatten() {
            let size =
                |name: &str| std::fs::metadata(entry.path().join(name)).map_or(0, |m| m.len());
            let wal = size("session.db-wal");
            self.wal = self.wal.max(wal);
            self.total = self.total.max(wal + size("session.db"));
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn describe(self) -> String {
        format!(
            "WAL {:.0} Mo, base + WAL {:.0} Mo",
            self.wal as f64 / 1e6,
            self.total as f64 / 1e6
        )
    }
}

/// Samples [`DiskPeak`] every 20 ms on a thread until the returned flag is set.
fn sample_disk(data_dir: &Path) -> Result<(Arc<AtomicBool>, std::thread::JoinHandle<DiskPeak>)> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let dir = data_dir.to_path_buf();
    let handle = std::thread::Builder::new()
        .name("bench-disk".into())
        .spawn(move || {
            let mut peak = DiskPeak::default();
            while !flag.load(Ordering::Relaxed) {
                peak.sample(&dir);
                std::thread::sleep(Duration::from_millis(20));
            }
            peak.sample(&dir);
            peak
        })?;
    Ok((stop, handle))
}

fn bench_steps(args: &StepsArgs, out: &mut dyn Write) -> Result<()> {
    use netsift_store::finalize::{MARKER_KEY, SESSION_FINALIZERS, finalizers_done};
    refuse_app_data(&args.data_dir, app_data_dir().as_deref())?;
    let dir = session_dir(&args.data_dir, args.session.as_deref())?;
    let session = netsift_store::Session::open(&dir, netsift_store::OpenMode::ReadWrite)?;
    let conn = session.conn();
    for step in &args.steps {
        if !SESSION_FINALIZERS.iter().any(|f| f.id == step) {
            bail!("unknown step: {step}");
        }
    }
    let chosen = |id: &str| args.steps.is_empty() || args.steps.iter().any(|s| s == id);
    // Same settings as the writer of an import (`OpenMode::Import`, `writer.rs`).
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "cache_size", -262_144)?;
    conn.pragma_update(None, "wal_autocheckpoint", 16_384)?;
    conn.pragma_update(None, "temp_store", "FILE")?;
    conn.pragma_update(None, "threads", 4)?;
    for pragma in &args.pragmas {
        conn.execute_batch(&format!("PRAGMA {pragma}"))?;
    }
    if chosen("indexes") {
        let n = netsift_store::deferred::defer(conn, SESSION_FINALIZERS)?;
        writeln!(out, "{n} index secondaires supprimés")?;
    }
    let kept: Vec<String> = finalizers_done(conn)?
        .into_iter()
        .filter(|m| !chosen(m.split(':').next().unwrap_or_default()))
        .collect();
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        [MARKER_KEY, kept.join(",").as_str()],
    )?;
    let (stop, disk) = sample_disk(&args.data_dir)?;
    let started = Instant::now();
    // CPU time of the process (sorter threads included) at the start of each step.
    let mut cpu: Vec<(Option<&'static str>, u64)> = vec![(None, process_ticks())];
    let report = if args.opening {
        netsift_store::finalize::run_steps_unless_appending(conn, SESSION_FINALIZERS)?
    } else {
        netsift_store::finalize::run_finalizers_with_progress(conn, &mut |p| {
            cpu.push((p.step, process_ticks()));
        })?
    };
    let checkpoint = Instant::now();
    conn.execute_batch("PRAGMA optimize")?;
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    let checkpoint = checkpoint.elapsed();
    let total = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let peak = disk
        .join()
        .map_err(|_| anyhow::anyhow!("disk sampler panicked"))?;
    // Ticks spent between the progress of a step and the next one.
    let cpu_of = |id: &str| {
        let at = cpu.iter().position(|(s, _)| *s == Some(id))?;
        let (start, end) = (cpu.get(at)?.1, cpu.get(at + 1)?.1);
        #[allow(clippy::cast_precision_loss)]
        Some((end.saturating_sub(start)) as f64 / TICKS_PER_SEC as f64)
    };
    for (id, d) in &report.timings {
        let cpu = cpu_of(id).map_or_else(String::new, |c| format!(" (CPU {c:.2} s)"));
        writeln!(out, "{id} {:.2} s{cpu}", d.as_secs_f64())?;
    }
    for (id, e) in &report.failed {
        writeln!(out, "{id} ÉCHEC : {e}")?;
    }
    writeln!(
        out,
        "total {:.2} s (optimize + checkpoint {:.2} s), pic {}",
        total.as_secs_f64(),
        checkpoint.as_secs_f64(),
        peak.describe()
    )?;
    Ok(())
}

// --- ingest -------------------------------------------------------------------------------

/// CPU ticks per thread, keyed by thread id: (name, ticks).
type Ticks = BTreeMap<u32, (String, u64)>;

/// Linux `USER_HZ`: clock ticks per second of `/proc/<pid>/stat` (100 on every mainstream
/// architecture; `sysconf` would need `unsafe` code).
const TICKS_PER_SEC: u64 = 100;

fn sample_threads(into: &mut Ticks) {
    let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(tid) = entry.file_name().to_str().and_then(|s| s.parse().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // `pid (comm) state ...`: the name may hold spaces, the fields follow the last ')'.
        let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else {
            continue;
        };
        let name = stat.get(open + 1..close).unwrap_or_default().to_owned();
        let fields: Vec<&str> = stat
            .get(close + 2..)
            .unwrap_or_default()
            .split(' ')
            .collect();
        // utime and stime are fields 14 and 15 of the line, 12 and 13 after the state.
        let ticks = fields
            .get(11)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            + fields
                .get(12)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        let slot = into.entry(tid).or_insert((name, 0));
        slot.1 = slot.1.max(ticks);
    }
}

/// CPU ticks (user + system) of the whole process so far.
fn process_ticks() -> u64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let fields: Vec<&str> = stat
        .rfind(')')
        .and_then(|close| stat.get(close + 2..))
        .unwrap_or_default()
        .split(' ')
        .collect();
    let field = |i: usize| {
        fields
            .get(i)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    field(11) + field(12)
}

/// Thread group of a thread name: shards are summed together.
fn group(name: &str) -> String {
    let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.ends_with('-') && trimmed.len() < name.len() {
        format!("{trimmed}*")
    } else {
        name.to_owned()
    }
}

/// `VmHWM` (peak resident set) of this process, in KiB.
pub fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()
}

fn dir_size(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_size(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
fn bench_ingest(args: &IngestArgs, out: &mut dyn Write) -> Result<()> {
    std::fs::create_dir_all(&args.out)
        .with_context(|| format!("cannot create {}", args.out.display()))?;
    let catalog = Catalog::open(&args.out)?;
    let options = IngestOptions {
        name: Some(args.name.clone()),
        shards: args.shards,
        ..IngestOptions::default()
    };

    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let stop = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("bench-sampler".into())
            .spawn(move || {
                let mut ticks = Ticks::new();
                while !stop.load(Ordering::Relaxed) {
                    sample_threads(&mut ticks);
                    std::thread::sleep(Duration::from_millis(50));
                }
                sample_threads(&mut ticks);
                ticks
            })?
    };
    let (disk_stop, disk) = sample_disk(&args.out)?;
    let start = Instant::now();
    let mut reading_done: Option<Duration> = None;
    let report = ingest(
        &catalog,
        &args.input,
        &options,
        &CancelToken::new(),
        &mut |p: &Progress| {
            if p.phase != Phase::Reading && reading_done.is_none() {
                reading_done = Some(start.elapsed());
            }
        },
    );
    let total = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    let ticks = sampler
        .join()
        .map_err(|_| anyhow::anyhow!("sampler panicked"))?;
    disk_stop.store(true, Ordering::Relaxed);
    let disk = disk
        .join()
        .map_err(|_| anyhow::anyhow!("disk sampler panicked"))?;
    let report = report?;

    let mut cpu: BTreeMap<String, u64> = BTreeMap::new();
    for (name, t) in ticks.values() {
        *cpu.entry(group(name)).or_insert(0) += t;
    }
    let mb = report.bytes_read as f64 / 1e6;
    let secs = total.as_secs_f64();
    let reading = reading_done.unwrap_or(total);
    let session_dir = args.out.join("sessions").join(report.session.to_string());
    writeln!(out, "| Mesure | Valeur |")?;
    writeln!(out, "|---|---|")?;
    let rows = [
        ("session", report.session.to_string()),
        ("shards", report.shards.to_string()),
        (
            "fichiers lus",
            format!("{} ({mb:.0} Mo)", report.chunks_read),
        ),
        ("paquets", report.packets.to_string()),
        ("flux", report.flows.to_string()),
        ("hôtes", report.hosts.to_string()),
        ("durée totale", format!("{secs:.1} s")),
        ("débit (total)", format!("{:.1} Mo/s", mb / secs.max(1e-9))),
        (
            "lecture + analyse",
            format!(
                "{:.1} s ({:.1} Mo/s)",
                reading.as_secs_f64(),
                mb / reading.as_secs_f64().max(1e-9)
            ),
        ),
        (
            "fin d'import",
            format!("{:.1} s", (total.saturating_sub(reading)).as_secs_f64()),
        ),
        (
            "étapes de fin d'import",
            report
                .writer
                .finalize
                .timings
                .iter()
                .map(|(id, d)| format!("{id} {:.1} s", d.as_secs_f64()))
                .collect::<Vec<_>>()
                .join(", "),
        ),
        (
            "pic mémoire (VmHWM)",
            peak_rss_kib().map_or_else(|| "?".to_owned(), |k| format!("{} Mio", k / 1024)),
        ),
        (
            "taille de la session",
            format!("{:.0} Mo", dir_size(&session_dir) as f64 / 1e6),
        ),
        ("pic disque de la base", disk.describe()),
        ("lignes écrites", report.writer.total_rows().to_string()),
    ];
    for (k, v) in rows {
        writeln!(out, "| {k} | {v} |")?;
    }
    writeln!(out)?;
    writeln!(out, "| Thread | CPU (s) | Occupation |")?;
    writeln!(out, "|---|---|---|")?;
    for (name, t) in &cpu {
        let s = *t as f64 / TICKS_PER_SEC as f64;
        if s >= 0.05 {
            writeln!(
                out,
                "| {name} | {s:.1} | {:.0} % |",
                100.0 * s / secs.max(1e-9)
            )?;
        }
    }
    let rows_by_kind: Vec<String> = report
        .writer
        .rows
        .iter()
        .map(|(k, n)| format!("{k} {n}"))
        .collect();
    writeln!(out, "\nlignes par type : {}", rows_by_kind.join(", "))?;
    let mut by_time: Vec<(&str, Duration)> = report
        .writer
        .insert_time
        .iter()
        .map(|(k, d)| (*k, *d))
        .collect();
    by_time.sort_by_key(|(_, d)| std::cmp::Reverse(*d));
    let times: Vec<String> = by_time
        .iter()
        .map(|(k, d)| format!("{k} {:.1} s", d.as_secs_f64()))
        .collect();
    writeln!(
        out,
        "temps d'insertion par type : {} ; commits {:.1} s ({} transactions)",
        times.join(", "),
        report.writer.commit_time.as_secs_f64(),
        report.writer.batches
    )?;
    Ok(())
}

// --- append -------------------------------------------------------------------------------

#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
fn bench_append(args: &AppendArgs, out: &mut dyn Write) -> Result<()> {
    let dir = session_dir(&args.data_dir, args.session.as_deref())?;
    let id: netsift_store::SessionId = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid session directory")?
        .parse()
        .context("invalid session id")?;
    let catalog = Catalog::open(&args.data_dir)?;
    // Pending migrations and steps first (a session imported by an older build), not timed.
    let opened = std::time::Instant::now();
    drop(netsift_store::Session::open_finished(
        &dir,
        netsift_store::Upgrade::Apply,
        netsift_store::finalize::SESSION_FINALIZERS,
    )?);
    let upgrade = opened.elapsed();
    let options = IngestOptions {
        shards: args.shards,
        ..IngestOptions::default()
    };
    let start = Instant::now();
    let mut reading_done: Option<Duration> = None;
    let report = netsift_engine::append(
        &catalog,
        &id,
        &args.input,
        &options,
        &CancelToken::new(),
        &mut |p: &Progress| {
            if p.phase != Phase::Reading && reading_done.is_none() {
                reading_done = Some(start.elapsed());
            }
        },
    )?;
    let total = start.elapsed();
    let reading = reading_done.unwrap_or(total);
    let finalize = &report.report.writer.finalize;
    let steps: Duration = finalize.timings.iter().map(|(_, d)| *d).sum();
    writeln!(out, "| Mesure | Valeur |")?;
    writeln!(out, "|---|---|")?;
    let rows = [
        ("session", id.to_string()),
        (
            "mise à niveau préalable (non comptée)",
            format!("{:.1} s", upgrade.as_secs_f64()),
        ),
        (
            "fichiers ajoutés",
            format!(
                "{} ({:.1} Mo)",
                report.report.chunks_read,
                report.report.bytes_read as f64 / 1e6
            ),
        ),
        ("paquets ajoutés", report.report.packets.to_string()),
        (
            "index secondaires différés",
            if report.indexes_deferred {
                "oui"
            } else {
                "non"
            }
            .to_owned(),
        ),
        ("flux de la session", report.report.flows.to_string()),
        (
            "durée totale de l'ajout",
            format!("{:.1} s", total.as_secs_f64()),
        ),
        (
            "lecture + analyse",
            format!("{:.1} s", reading.as_secs_f64()),
        ),
        (
            "fin d'ajout",
            format!("{:.1} s", total.saturating_sub(reading).as_secs_f64()),
        ),
        (
            "étapes de fin d'import",
            format!(
                "{:.1} s : {}",
                steps.as_secs_f64(),
                finalize
                    .timings
                    .iter()
                    .map(|(id, d)| {
                        let mode = if finalize.incremental.contains(id) {
                            " (incrémentale)"
                        } else {
                            ""
                        };
                        format!("{id} {:.2} s{mode}", d.as_secs_f64())
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
    ];
    for (k, v) in rows {
        writeln!(out, "| {k} | {v} |")?;
    }
    Ok(())
}

// --- queries ------------------------------------------------------------------------------

const TOKEN: &str = "bench-token-0123456789abcdef";

/// One timed endpoint: `path` is relative to `/api/v1/sessions/{id}`; `{name}` placeholders
/// are filled from [`PLACEHOLDERS`].
struct Case {
    view: &'static str,
    path: &'static str,
}

const fn case(view: &'static str, path: &'static str) -> Case {
    Case { view, path }
}

/// Placeholders: name, list endpoint, JSON pointer of the value in its response.
const PLACEHOLDERS: &[(&str, &str, &str)] = &[
    ("conn_cursor", "/connections?limit=50", "/next_cursor"),
    ("dns_cursor", "/dns/messages?limit=50", "/next_cursor"),
    ("http_cursor", "/http/transactions?limit=50", "/next_cursor"),
    ("tls_cursor", "/tls/sessions?limit=50", "/next_cursor"),
    ("http_tid", "/http/transactions?limit=1", "/items/0/id"),
    ("tls_flow", "/tls/sessions?limit=1", "/items/0/id"),
    (
        "cert",
        "/tls/certificates?limit=1",
        "/items/0/certificate/sha256",
    ),
    ("cred", "/credentials?limit=1", "/items/0/id"),
    ("host", "/connections?limit=1", "/items/0/src/ip"),
    ("server", "/connections?limit=1", "/items/0/dst/ip"),
];

#[rustfmt::skip]
const CASES: &[Case] = &[
    case("session", ""),
    case("session", "/anomalies?limit=100"),
    case("session", "/chunks?limit=100"),
    case("overview", "/summary"),
    case("overview", "/timeseries?points=500"),
    case("overview", "/timeseries?points=2000&metric=packets"),
    case("overview", "/timeseries?points=500&protocols=dns%2Ctls"),
    case("connections", "/connections?limit=50"),
    case("connections", "/connections?limit=50&cursor={conn_cursor}"),
    case("connections", "/connections?limit=50&sort=packets"),
    case("connections", "/connections?limit=50&sort=first_ts&order=asc"),
    case("connections", "/connections?limit=50&from={host}"),
    case("connections", "/connections?limit=50&to={server}"),
    case("connections", "/connections?limit=50&protocol=dns"),
    case("connections", "/connections?limit=50&category=public"),
    case("connections", "/connections/stats"),
    case("connections", "/connections/top?n=20"),
    case("connections", "/connections/top?n=20&exclude_dns=true"),
    case("open-ports", "/open-ports?limit=50"),
    case("open-ports", "/open-ports?limit=50&port=443"),
    case("open-ports", "/open-ports?limit=50&q=ssh"),
    case("open-ports", "/open-ports?limit=50&category=public"),
    case("open-ports", "/open-ports/stats"),
    case("open-ports", "/open-ports/stats?category=public"),
    case("dns", "/dns/stats"),
    case("dns", "/dns/servers"),
    case("dns", "/dns/pairs?limit=50"),
    case("dns", "/dns/messages?limit=50"),
    case("dns", "/dns/messages?limit=50&cursor={dns_cursor}"),
    case("dns", "/dns/messages?limit=50&q=cdn1"),
    case("dns", "/dns/messages?limit=50&q=ab"),
    case("dns", "/dns/messages?limit=50&errors=true"),
    case("dns", "/dns/messages?limit=50&protocols=nbns"),
    case("ethernet", "/ethernet/stats"),
    case("ethernet", "/ethernet/macs?limit=100"),
    case("ethernet", "/ethernet/macs?limit=100&sort=bytes&class=unicast"),
    case("ethernet", "/ethernet/macs?limit=100&q=02-00-5e"),
    case("ethernet", "/ethernet/pairs?limit=100"),
    case("ethernet", "/ethernet/pairs?limit=100&sort=last_seen&q=02:00:5e:30"),
    case("http", "/http/stats"),
    case("http", "/http/transactions?limit=50"),
    case("http", "/http/transactions?limit=50&cursor={http_cursor}"),
    case("http", "/http/transactions?limit=50&sort=size"),
    case("http", "/http/transactions?limit=50&status=404"),
    case("http", "/http/transactions?limit=50&method=POST"),
    case("http", "/http/transactions?limit=50&q=news"),
    case("http", "/http/transactions/{http_tid}"),
    case("http-headers", "/http/headers/stats"),
    case("http-headers", "/http/headers?limit=50"),
    case("http-headers", "/http/headers?limit=50&name=user-agent"),
    case("http-headers", "/http/headers?limit=50&q=curl"),
    case("tls", "/tls/stats"),
    case("tls", "/tls/sessions?limit=50"),
    case("tls", "/tls/sessions?limit=50&cursor={tls_cursor}"),
    case("tls", "/tls/sessions?limit=50&version=772"),
    case("tls", "/tls/sessions?limit=50&q=video"),
    case("tls", "/tls/sessions?limit=50&weak=true"),
    case("tls", "/tls/sessions?limit=50&cert_issues=true"),
    case("tls", "/tls/sessions/{tls_flow}"),
    case("tls", "/tls/certificates?limit=50"),
    case("tls", "/tls/certificates?limit=50&problems=true"),
    case("tls", "/tls/certificates/{cert}"),
    case("smb", "/smb/stats"),
    case("smb", "/smb/announces"),
    case("smb", "/smb/auth"),
    case("credentials", "/credentials?limit=50"),
    case("credentials", "/credentials?limit=50&protocol=ftp"),
    case("credentials", "/credentials/stats"),
    case("credentials", "/credentials/paths"),
    case("credentials", "/credentials/{cred}"),
    case("pictures", "/objects/stats"),
    case("pictures", "/objects?limit=50"),
    case("pictures", "/objects?limit=50&kind=all"),
    case("pictures", "/objects?limit=50&sort=size&order=desc"),
    case("pictures", "/objects?limit=50&q=img"),
    case("servers", "/servers"),
    case("servers", "/servers?role=dns"),
    case("network", "/network/graph"),
    case("network", "/network/graph?mode=countries"),
    case("network", "/network/graph?protocols=https"),
    case("network", "/network/graph?include_orphans=true"),
    case("network", "/network/node/{host}"),
];

struct Api {
    app: axum::Router,
    base: String,
}

impl Api {
    async fn get(&self, path: &str) -> Result<(StatusCode, Vec<u8>)> {
        let request = Request::get(format!("{}{path}", self.base))
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())?;
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
        Ok((status, body.to_vec()))
    }
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let index = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted.get(index).copied().unwrap_or_default()
}

fn ms(d: Duration) -> String {
    format!("{:.1}", d.as_secs_f64() * 1e3)
}

#[allow(clippy::too_many_lines)] // Setup, placeholders, then one row per case.
async fn bench_queries(args: &QueriesArgs, out: &mut dyn Write) -> Result<()> {
    let config = netsift_api::ApiConfig {
        token: TOKEN.to_owned(),
        data_dir: args.data_dir.clone(),
        captures_roots: Vec::new(),
        read_only: false,
        cors_origins: Vec::new(),
        allow_any_path: false,
        max_imports: 1,
        geoip_fallback_path: None,
    };
    let mut api = Api {
        app: netsift_api::router(config),
        base: "/api/v1".to_owned(),
    };
    // First opening of the session (list, then details): migrations and pending end-of-import
    // steps of an older session run here (ADR-013, ADR-014).
    let t = Instant::now();
    let session = if let Some(s) = &args.session {
        s.clone()
    } else {
        let (status, body) = api.get("/sessions").await?;
        if !status.is_success() {
            bail!("GET /sessions: {status}");
        }
        let list: serde_json::Value = serde_json::from_slice(&body)?;
        list.pointer("/items/0/id")
            .and_then(serde_json::Value::as_str)
            .context("no session in the data directory")?
            .to_owned()
    };
    api.base = format!("/api/v1/sessions/{session}");
    // Time range databases of a previous run (P5.2b): the first request of a range builds its own.
    let ranges = args.data_dir.join("sessions").join(&session).join("ranges");
    if ranges.exists() {
        std::fs::remove_dir_all(&ranges)
            .with_context(|| format!("removing {}", ranges.display()))?;
    }
    let (status, _) = api.get("").await?;
    writeln!(
        out,
        "session {session} : première ouverture {} ms ({status})\n",
        ms(t.elapsed())
    )?;

    let mut values: BTreeMap<&str, String> = BTreeMap::new();
    for (name, list, pointer) in PLACEHOLDERS {
        let (_, body) = api.get(list).await?;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let value = match json.pointer(pointer) {
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(serde_json::Value::Number(n)) => Some(n.to_string()),
            _ => None,
        };
        if let Some(v) = value {
            values.insert(name, encode(&v));
        }
    }

    // Time ranges centered on the session (first and last packet of the summary).
    let (_, body) = api.get("/summary").await?;
    let summary: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    if let (Some(first), Some(last)) = (
        summary["first_ts_us"].as_i64(),
        summary["last_ts_us"].as_i64(),
    ) {
        let mid = first + (last - first) / 2;
        for (name, hours) in RANGES {
            let half = hours * 3_600_000_000 / 2;
            values.insert(name, format!("from_us={}&to_us={}", mid - half, mid + half));
        }
    }
    let mut cases: Vec<(String, String)> = CASES
        .iter()
        .map(|c| (c.view.to_owned(), c.path.to_owned()))
        .collect();
    for (name, _) in RANGES {
        for (view, route) in RANGE_ROUTES {
            let sep = if route.contains('?') { '&' } else { '?' };
            cases.push(((*view).to_owned(), format!("{route}{sep}{{{name}}}")));
        }
    }

    writeln!(
        out,
        "| Vue | Requête | 1re (ms) | Médiane (ms) | p95 (ms) | Max (ms) | Statut | Taille |"
    )?;
    writeln!(out, "|---|---|---|---|---|---|---|---|")?;
    let mut slow = Vec::new();
    // Peak resident memory before the first time range (P5.2b: range databases are built after).
    let mut before_ranges: Option<u64> = None;
    for (view, case_path) in &cases {
        if before_ranges.is_none() && case_path.contains("{r") {
            before_ranges = peak_rss_kib();
        }
        if args
            .only
            .as_ref()
            .is_some_and(|o| !case_path.contains(o.as_str()) && view != o)
        {
            continue;
        }
        let Some(path) = fill(case_path, &values) else {
            writeln!(
                out,
                "| {view} | `{case_path}` | - | - | - | - | sans donnée | - |"
            )?;
            continue;
        };
        // The first call is not counted in the median: it may build a time range database.
        let t = Instant::now();
        let (status, body) = api.get(&path).await?;
        let first = t.elapsed();
        let mut times = Vec::with_capacity(args.repeat);
        for _ in 0..args.repeat.max(1) {
            let t = Instant::now();
            api.get(&path).await?;
            times.push(t.elapsed());
        }
        times.sort();
        let median = percentile(&times, 0.5);
        let p95 = percentile(&times, 0.95);
        let max = times.last().copied().unwrap_or_default();
        let flag = if median >= Duration::from_millis(300) {
            slow.push(case_path.clone());
            " **lent**"
        } else {
            ""
        };
        writeln!(
            out,
            "| {} | `{}` | {} | {}{flag} | {} | {} | {} | {} o |",
            view,
            case_path,
            ms(first),
            ms(median),
            ms(p95),
            ms(max),
            status.as_u16(),
            body.len()
        )?;
    }
    writeln!(out, "\n{} requêtes au-dessus de 300 ms", slow.len())?;
    let mib = |k: Option<u64>| k.map_or_else(|| "-".to_owned(), |k| format!("{} Mio", k / 1024));
    writeln!(
        out,
        "pic de mémoire résidente (VmHWM) : {} avant les plages, {} à la fin",
        mib(before_ranges),
        mib(peak_rss_kib())
    )?;
    Ok(())
}

/// Percent-encodes a query value (cursors are base64-like, addresses may hold ':').
fn encode(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Replaces the `{name}` placeholders; `None` if one has no value.
/// Routes measured under the time ranges `{r1h}`, `{r24h}` and `{r6d}` (P5.2, ADR-030):
/// windows of one hour, one day and six days centered on the session. The first one builds the
/// range database of the aggregated views (its first call is the cost of a new range).
const RANGE_ROUTES: &[(&str, &str)] = &[
    ("connections", "/connections?limit=50"),
    ("connections", "/connections?limit=50&sort=packets"),
    ("connections", "/connections?limit=50&category=public"),
    ("connections", "/connections/stats"),
    ("connections", "/connections/top?n=20"),
    ("open-ports", "/open-ports?limit=50"),
    ("open-ports", "/open-ports/stats"),
    ("servers", "/servers"),
    ("network", "/network/graph"),
    ("network", "/network/graph?mode=countries"),
    ("network", "/network/node/{host}"),
    ("overview", "/summary"),
    ("overview", "/timeseries?points=500"),
    ("dns", "/dns/stats"),
    ("dns", "/dns/pairs?limit=50"),
    ("dns", "/dns/servers?limit=500"),
    ("dns", "/dns/messages?limit=50"),
    ("ethernet", "/ethernet/stats"),
    ("ethernet", "/ethernet/macs?limit=100"),
    ("ethernet", "/ethernet/pairs?limit=100"),
    ("http", "/http/stats"),
    ("http", "/http/transactions?limit=50"),
    ("http", "/http/transactions?limit=50&sort=size&order=desc"),
    ("http-headers", "/http/headers/stats"),
    ("http-headers", "/http/headers?limit=50"),
    ("tls", "/tls/stats"),
    ("tls", "/tls/sessions?limit=50"),
    ("tls", "/tls/certificates?limit=50"),
    ("smb", "/smb/stats"),
    ("smb", "/smb/announces"),
    ("credentials", "/credentials?limit=50"),
    ("credentials", "/credentials/stats"),
    ("credentials", "/credentials/paths"),
    ("pictures", "/objects/stats"),
    ("pictures", "/objects?limit=50"),
];

/// Names and widths (hours) of the ranges of [`RANGE_ROUTES`].
const RANGES: &[(&str, i64)] = &[("r1h", 1), ("r24h", 24), ("r6d", 144)];

fn fill(path: &str, values: &BTreeMap<&str, String>) -> Option<String> {
    let mut out = String::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let close = rest.get(open..)?.find('}')? + open;
        out.push_str(rest.get(..open)?);
        out.push_str(values.get(rest.get(open + 1..close)?)?);
        rest = rest.get(close + 1..)?;
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_of_the_application_data_folder_are_never_modified() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("NetSift");
        let inside = app.join("sessions");
        std::fs::create_dir_all(&inside).unwrap();
        for dir in [&app, &inside] {
            let err = refuse_app_data(dir, Some(&app)).unwrap_err().to_string();
            assert!(err.contains("refusing to modify"), "{err}");
            assert!(err.contains("--data-dir"), "{err}");
        }
        // The same folder through a relative path.
        let relative = app.join("sessions").join("..");
        assert!(refuse_app_data(&relative, Some(&app)).is_err());
        let copy = tmp.path().join("bench");
        refuse_app_data(&copy, Some(&app)).unwrap();
        refuse_app_data(&app, None).unwrap();
    }

    #[test]
    fn placeholders_and_groups() {
        let mut values = BTreeMap::new();
        values.insert("a", "1".to_owned());
        assert_eq!(fill("/x/{a}?b={a}", &values).as_deref(), Some("/x/1?b=1"));
        assert_eq!(fill("/x/{missing}", &values), None);
        assert_eq!(group("netsift-shard-12"), "netsift-shard-*");
        assert_eq!(group("netsift-reader"), "netsift-reader");
        assert_eq!(encode("a b:c"), "a%20b%3Ac");
        assert!(peak_rss_kib().is_some());
        let mut ticks = Ticks::new();
        sample_threads(&mut ticks);
        assert!(!ticks.is_empty());
    }

    #[test]
    fn every_placeholder_is_declared() {
        let names: Vec<&str> = PLACEHOLDERS.iter().map(|p| p.0).collect();
        for c in CASES {
            let mut rest = c.path;
            while let Some(open) = rest.find('{') {
                let close = rest[open..].find('}').unwrap() + open;
                assert!(names.contains(&&rest[open + 1..close]), "{}", c.path);
                rest = &rest[close + 1..];
            }
        }
    }
}
