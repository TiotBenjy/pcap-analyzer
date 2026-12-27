//! Re-analysis of a session by this build (P7.13, ADR-069): same id and name, every recorded
//! chunk read again in order, the database replaced only on success; refusals, cancellation and
//! failures leave the session as it was, without temporary files.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

mod common;

use common::{diff, dump};
use netsift_capture::chunkset::Opener;
use netsift_capture::{CaptureError, CaptureInfo, PacketSource, RawPacket, ReadWarning, reader};
use netsift_engine::{
    CancelToken, EngineError, IngestOptions, IngestReport, ReanalyzeRefusal, SourceIssue,
    SourceProblem, append, ingest, plan_reanalysis, reanalyze,
};
use netsift_fixtures::scenarios::{Kind, generate};
use netsift_fixtures::{Naming, Packet, SplitBy, SplitOptions, split_to_dir};
use netsift_store::query::get_meta;
use netsift_store::reanalysis::RUN_ID_KEY;
use netsift_store::{Catalog, OpenMode, SessionId, SessionState};
use tempfile::TempDir;

const SEC: i64 = 1_000_000_000;
/// Longer than every state that outlives a flow (see `tests/append.rs`).
const GAP: i64 = 7_200 * SEC;

fn options() -> IngestOptions {
    IngestOptions {
        shards: Some(2),
        ..IngestOptions::default()
    }
}

fn import(catalog: &Catalog, input: &Path) -> IngestReport {
    ingest(catalog, input, &options(), &CancelToken::new(), &mut |_| {}).unwrap()
}

fn run(catalog: &Catalog, id: &SessionId, options: &IngestOptions) -> Result<(), EngineError> {
    reanalyze(catalog, id, options, &CancelToken::new(), &mut |_| {}).map(|_| ())
}

fn chunks(dir: &Path, packets: &[Packet], parts: usize) -> Vec<PathBuf> {
    let opts = SplitOptions::new(
        SplitBy::Packets(packets.len().div_ceil(parts)),
        Naming::Dumpcap,
    );
    split_to_dir(dir, packets, &opts).unwrap().1
}

fn shifted(packets: &[Packet], by: i64) -> Vec<Packet> {
    packets
        .iter()
        .map(|p| Packet {
            ts_ns: p.ts_ns + by,
            ..p.clone()
        })
        .collect()
}

fn meta(catalog: &Catalog, id: &SessionId, key: &str) -> Option<String> {
    let session = catalog.open_session(id, OpenMode::ReadOnly).unwrap();
    get_meta(session.conn(), key).unwrap()
}

/// The tables of the session, its `meta` aside (run id, timings and versions of each run).
fn tables(catalog: &Catalog, id: &SessionId) -> BTreeMap<String, Vec<String>> {
    let mut tables = dump(catalog, id);
    tables.remove("meta");
    tables
}

/// Files of the session folder left by a re-analysis.
fn temporaries(catalog: &Catalog, id: &SessionId) -> Vec<String> {
    std::fs::read_dir(catalog.session_dir(id))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("reanalyze-"))
        .collect()
}

fn refusal(catalog: &Catalog, id: &SessionId) -> ReanalyzeRefusal {
    match run(catalog, id, &options()) {
        Err(EngineError::ReanalyzeRefused(r)) => r,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_reanalysis_replaces_the_database_under_the_same_id_and_name() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let packets = generate(Kind::Demo, 3, 7);
    let input = tmp.path().join("in");
    chunks(&input, &packets, 3);
    let reference = import(&catalog, &input);
    let expected = tables(&catalog, &reference.session);

    let id = import(&catalog, &input).session;
    catalog.rename(&id, "renamed").unwrap();
    // What an older version left: rows it never wrote, a range database of its own.
    {
        let session = catalog.open_session(&id, OpenMode::ReadWrite).unwrap();
        session
            .conn()
            .execute_batch(
                "DELETE FROM dns_messages; \
                 INSERT INTO meta (key, value) VALUES ('older.marker', '1')",
            )
            .unwrap();
    }
    let ranges = catalog.session_dir(&id).join("ranges");
    std::fs::create_dir_all(&ranges).unwrap();
    std::fs::write(ranges.join("old.db"), b"x").unwrap();
    let run_id = meta(&catalog, &id, RUN_ID_KEY);
    assert!(run_id.is_some());

    let mut calls = 0;
    let report = reanalyze(&catalog, &id, &options(), &CancelToken::new(), &mut |_| {
        calls += 1;
    })
    .unwrap();
    assert!(calls > 0);
    assert_eq!(report.report.session, id);
    assert_eq!(report.report.state, SessionState::Ready);
    assert_eq!(report.report.packets, packets.len() as u64);

    let info = catalog.get(&id).unwrap().unwrap();
    assert_eq!(info.name, "renamed");
    assert_eq!(info.state, SessionState::Ready);
    assert_eq!(catalog.list().unwrap().len(), 2, "no other session");
    let actual = tables(&catalog, &id);
    assert!(actual == expected, "{}", diff(&expected, &actual));
    assert_eq!(meta(&catalog, &id, "older.marker"), None);
    assert_ne!(meta(&catalog, &id, RUN_ID_KEY), run_id);
    assert!(!ranges.exists());
    assert_eq!(temporaries(&catalog, &id), Vec::<String>::new());
    let session = catalog.open_session(&id, OpenMode::ReadOnly).unwrap();
    let status = netsift_store::reanalysis::status(session.conn()).unwrap();
    assert!(!status.is_outdated(), "{status:?}");
}

#[test]
fn a_session_fed_by_appends_reads_all_its_chunks_again() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let a = generate(Kind::Demo, 3, 7);
    let span = a.last().unwrap().ts_ns - a[0].ts_ns;
    let b = shifted(&a, span + GAP);
    let first = tmp.path().join("first");
    let later = tmp.path().join("later");
    chunks(&first, &a, 2);
    let opts = SplitOptions::new(SplitBy::Packets(b.len().div_ceil(2)), Naming::Dumpcap)
        .with_prefix("later");
    split_to_dir(&later, &b, &opts).unwrap();
    let id = import(&catalog, &first).session;
    append(
        &catalog,
        &id,
        &later,
        &options(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap();
    let before = tables(&catalog, &id);
    assert_eq!(before["chunks"].len(), 4);

    run(&catalog, &id, &options()).unwrap();
    let actual = tables(&catalog, &id);
    assert!(actual == before, "{}", diff(&before, &actual));
    assert_eq!(catalog.get(&id).unwrap().unwrap().sources.len(), 2);
    assert_eq!(
        meta(&catalog, &id, "stats.packets"),
        Some((2 * a.len()).to_string())
    );
}

#[test]
fn chunks_appended_from_the_same_set_keep_their_numbers() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let first = tmp.path().join("first");
    let later = tmp.path().join("later");
    // Two chunks of one set, far apart in time (no flow continues from one to the other, which
    // an append would split and an import of both would not).
    let a = generate(Kind::Demo, 3, 7);
    let span = a.last().unwrap().ts_ns - a[0].ts_ns;
    let all = [a.clone(), shifted(&a, span + GAP)].concat();
    let opts = SplitOptions::new(SplitBy::Packets(a.len()), Naming::Dumpcap);
    let mut files = split_to_dir(&first, &all, &opts).unwrap().1;
    assert_eq!(files.len(), 2);
    // The last chunk of the set, written after the import (a watched folder): appended.
    let last = files.pop().unwrap();
    std::fs::create_dir_all(&later).unwrap();
    std::fs::rename(&last, later.join(last.file_name().unwrap())).unwrap();
    let id = import(&catalog, &first).session;
    append(
        &catalog,
        &id,
        &later,
        &options(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap();
    let before = tables(&catalog, &id);
    assert_eq!(before["chunks"].len(), 2);

    run(&catalog, &id, &options()).unwrap();
    let actual = tables(&catalog, &id);
    assert!(actual == before, "{}", diff(&before, &actual));
    assert_eq!(meta(&catalog, &id, "import.appends").as_deref(), Some("1"));
}

#[test]
fn an_append_during_the_reanalysis_fails_it_and_keeps_the_append() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let catalog = Catalog::open(&data).unwrap();
    let a = generate(Kind::Demo, 3, 7);
    let span = a.last().unwrap().ts_ns - a[0].ts_ns;
    let first = tmp.path().join("first");
    let later = tmp.path().join("later");
    chunks(&first, &a, 2);
    let opts = SplitOptions::new(SplitBy::Packets(a.len()), Naming::Dumpcap).with_prefix("later");
    split_to_dir(&later, &shifted(&a, span + GAP), &opts).unwrap();
    let id = import(&catalog, &first).session;

    // Once the plan is made (the first chunk opened by the re-analysis), an append of the same
    // session ends: the old database and its catalog entry changed before the swap.
    let appended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let opener: Arc<Opener> = {
        let (appended, data, id, later) =
            (appended.clone(), data.clone(), id.clone(), later.clone());
        Arc::new(move |path: &Path| {
            if !appended.swap(true, Ordering::SeqCst) {
                let catalog = Catalog::open(&data).unwrap();
                append(
                    &catalog,
                    &id,
                    &later,
                    &options(),
                    &CancelToken::new(),
                    &mut |_| {},
                )
                .unwrap();
            }
            reader::open(path)
        })
    };
    let opts = IngestOptions {
        opener: Some(opener),
        ..options()
    };
    let result = run(&catalog, &id, &opts);
    assert!(
        matches!(result, Err(EngineError::ReanalyzeFailed { .. })),
        "{result:?}"
    );
    assert!(appended.load(Ordering::SeqCst));
    // The append is there, nothing of the re-analysis.
    assert_eq!(tables(&catalog, &id)["chunks"].len(), 3);
    assert_eq!(catalog.get(&id).unwrap().unwrap().sources.len(), 2);
    assert_eq!(temporaries(&catalog, &id), Vec::<String>::new());
    let session = catalog.open_session(&id, OpenMode::ReadOnly).unwrap();
    let mode: String = session
        .conn()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

#[test]
fn an_append_from_the_same_root_whose_sizes_are_not_recorded_fails_the_reanalysis() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let catalog = Catalog::open(&data).unwrap();
    let a = generate(Kind::Demo, 3, 7);
    let span = a.last().unwrap().ts_ns - a[0].ts_ns;
    let staging = tmp.path().join("staging");
    let root = tmp.path().join("ring");
    let all = [a.clone(), shifted(&a, span + GAP)].concat();
    let opts = SplitOptions::new(SplitBy::Packets(a.len()), Naming::Dumpcap);
    let files = split_to_dir(&staging, &all, &opts).unwrap().1;
    std::fs::create_dir_all(&root).unwrap();
    let name = |f: &PathBuf| f.file_name().unwrap().to_owned();
    std::fs::rename(&files[0], root.join(name(&files[0]))).unwrap();
    let id = import(&catalog, &root).session;
    let entry = catalog.get(&id).unwrap().unwrap();

    // Once the plan is made, the capture tool writes the next chunk of the same folder and another
    // process (`netsift watch`) appends it; its catalog entry ends as the plan read it (ready, same
    // sources), its sizes not recorded yet: only the database tells.
    let appended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let opener: Arc<Opener> = {
        let (appended, data, id, root) = (appended.clone(), data.clone(), id.clone(), root.clone());
        let next = files[1].clone();
        let entry = entry.clone();
        Arc::new(move |path: &Path| {
            if !appended.swap(true, Ordering::SeqCst) {
                std::fs::rename(&next, root.join(next.file_name().unwrap())).unwrap();
                let other = Catalog::open(&data).unwrap();
                append(
                    &other,
                    &id,
                    &root,
                    &options(),
                    &CancelToken::new(),
                    &mut |_| {},
                )
                .unwrap();
                other
                    .set_sizes(&id, entry.source_bytes, entry.session_bytes)
                    .unwrap();
                let now = other.get(&id).unwrap().unwrap();
                assert_eq!(
                    (now.state, &now.sources, now.source_bytes),
                    (entry.state, &entry.sources, entry.source_bytes)
                );
            }
            reader::open(path)
        })
    };
    let result = run(
        &catalog,
        &id,
        &IngestOptions {
            opener: Some(opener),
            ..options()
        },
    );
    assert!(
        matches!(result, Err(EngineError::ReanalyzeFailed { .. })),
        "{result:?}"
    );
    assert!(appended.load(Ordering::SeqCst));
    assert_eq!(tables(&catalog, &id)["chunks"].len(), 2);
    assert_eq!(temporaries(&catalog, &id), Vec::<String>::new());
}

#[test]
fn missing_or_modified_chunks_are_refused_without_change() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let packets = generate(Kind::Demo, 2, 7);
    let input = tmp.path().join("in");
    let files = chunks(&input, &packets, 3);
    let id = import(&catalog, &input).session;
    let before = dump(&catalog, &id);

    let mut bytes = std::fs::read(&files[0]).unwrap();
    bytes.extend_from_slice(&[0; 16]);
    std::fs::write(&files[0], bytes).unwrap();
    std::fs::remove_file(&files[2]).unwrap();
    let name = |i: usize| files[i].file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(
        refusal(&catalog, &id),
        ReanalyzeRefusal::Sources {
            issues: vec![
                SourceIssue {
                    chunk: 0,
                    name: name(0),
                    problem: SourceProblem::Modified,
                },
                SourceIssue {
                    chunk: 2,
                    name: name(2),
                    problem: SourceProblem::Missing,
                },
            ],
            total: 2,
        }
    );
    assert_eq!(dump(&catalog, &id), before);
    assert_eq!(temporaries(&catalog, &id), Vec::<String>::new());
    assert_eq!(
        catalog.get(&id).unwrap().unwrap().state,
        SessionState::Ready
    );
}

#[test]
fn only_a_finished_session_is_reanalyzed() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let input = tmp.path().join("in");
    chunks(&input, &generate(Kind::Demo, 1, 7), 1);
    let id = import(&catalog, &input).session;
    for state in [SessionState::Importing, SessionState::Failed] {
        catalog.set_state(&id, state, None).unwrap();
        assert_eq!(
            refusal(&catalog, &id),
            ReanalyzeRefusal::NotFinished { state }
        );
    }
    catalog
        .set_state(&id, SessionState::Incomplete, None)
        .unwrap();
    assert!(plan_reanalysis(&catalog, &id).is_ok());
    // An incomplete session read all its chunks again ends ready.
    run(&catalog, &id, &options()).unwrap();
    assert_eq!(
        catalog.get(&id).unwrap().unwrap().state,
        SessionState::Ready
    );
}

/// Source wrapper that cancels the run once 50 packets have been read.
struct CancelAfter {
    inner: Box<dyn PacketSource>,
    read: Arc<AtomicU64>,
    cancel: CancelToken,
}

impl PacketSource for CancelAfter {
    fn info(&self) -> &CaptureInfo {
        self.inner.info()
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let packet = self.inner.next_packet()?;
        if packet.is_some() && self.read.fetch_add(1, Ordering::SeqCst) + 1 >= 50 {
            self.cancel.cancel();
        }
        Ok(packet)
    }

    fn bytes_read(&self) -> u64 {
        self.inner.bytes_read()
    }

    fn warnings(&self) -> &[ReadWarning] {
        self.inner.warnings()
    }
}

#[test]
fn a_cancelled_reanalysis_leaves_the_session_unchanged() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let input = tmp.path().join("in");
    chunks(&input, &generate(Kind::Demo, 3, 7), 3);
    let id = import(&catalog, &input).session;
    let before = dump(&catalog, &id);

    let cancel = CancelToken::new();
    let opener: Arc<Opener> = {
        let cancel = cancel.clone();
        let read = Arc::new(AtomicU64::new(0));
        Arc::new(move |path: &Path| {
            Ok(Box::new(CancelAfter {
                inner: reader::open(path)?,
                read: read.clone(),
                cancel: cancel.clone(),
            }) as Box<dyn PacketSource>)
        })
    };
    let opts = IngestOptions {
        opener: Some(opener),
        ..options()
    };
    let result = reanalyze(&catalog, &id, &opts, &cancel, &mut |_| {});
    assert!(
        matches!(result, Err(EngineError::ReanalyzeCancelled { .. })),
        "{result:?}"
    );
    assert_eq!(dump(&catalog, &id), before);
    assert_eq!(temporaries(&catalog, &id), Vec::<String>::new());
    assert_eq!(
        catalog.get(&id).unwrap().unwrap().state,
        SessionState::Ready
    );
}

#[test]
fn a_chunk_changed_during_the_reanalysis_fails_it_without_change() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let input = tmp.path().join("in");
    chunks(&input, &generate(Kind::Demo, 3, 7), 3);
    let id = import(&catalog, &input).session;
    let before = dump(&catalog, &id);

    // The capture tool (or the user) touches the first chunk once it is open.
    let opener: Arc<Opener> = Arc::new(move |path: &Path| {
        let source = reader::open(path)?;
        if path.to_string_lossy().contains("00001") {
            let later = SystemTime::now() + Duration::from_secs(3_600);
            std::fs::File::options()
                .append(true)
                .open(path)
                .and_then(|f| f.set_modified(later))
                .unwrap();
        }
        Ok(source)
    });
    let opts = IngestOptions {
        opener: Some(opener),
        ..options()
    };
    let result = run(&catalog, &id, &opts);
    assert!(
        matches!(result, Err(EngineError::ReanalyzeFailed { .. })),
        "{result:?}"
    );
    assert_eq!(dump(&catalog, &id), before);
    assert_eq!(temporaries(&catalog, &id), Vec::<String>::new());
    // Now refused before anything starts.
    assert!(matches!(
        refusal(&catalog, &id),
        ReanalyzeRefusal::Sources { total: 1, .. }
    ));
}
