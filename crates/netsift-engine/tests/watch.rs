//! Watching a folder of chunks (P5.14, ADR-041): a folder that grows gives the session of a single
//! import; the file being written is never read; files that arrive during an append, or within
//! the interval, are appended together; stop, cancellation, a folder that disappears, refusals.
//!
//! The clock is simulated: a sleep advances it at once and runs the file events that fall due.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use common::{diff, dump};
use netsift_capture::chunkset::Opener;
use netsift_capture::{CaptureError, CaptureInfo, PacketSource, RawPacket, ReadWarning, reader};
use netsift_engine::watch::{
    Watch, WatchClock, WatchError, WatchObserver, WatchOutcome, WatchSettings, WatchStatus,
    folder_files,
};
use netsift_engine::{
    AppendRefusal, AppendReport, CancelToken, EngineError, IngestOptions, Progress, append, ingest,
    ingest_files,
};
use netsift_fixtures::scenarios::Kind;
use netsift_fixtures::{Naming, Packet, Scenario, SplitBy, SplitOptions, split_to_dir};
use netsift_store::query::chunks_page;
use netsift_store::{Catalog, OpenMode, PageRequest, SessionId, SessionState};
use tempfile::TempDir;

const SEC: i64 = 1_000_000_000;

fn options() -> IngestOptions {
    IngestOptions {
        shards: Some(2),
        ..IngestOptions::default()
    }
}

/// `blocks` rounds of demo traffic, each one 10 minutes after the end of the previous one (no
/// flow continues from one block to the next), and the index of the first packet of each block.
fn traffic(blocks: usize) -> (Vec<Packet>, Vec<usize>) {
    let mut sc = Scenario::new().with_seed(11);
    for i in 0..blocks {
        if i > 0 {
            sc.advance(600 * SEC);
        }
        Kind::Demo.append_to(&mut sc);
    }
    let mut packets = sc.into_packets();
    packets.sort_by_key(|p| p.ts_ns);
    let mut starts = vec![0];
    starts.extend(
        (1..packets.len()).filter(|&i| packets[i].ts_ns - packets[i - 1].ts_ns > 300 * SEC),
    );
    assert_eq!(starts.len(), blocks);
    (packets, starts)
}

/// One dumpcap chunk per block, written in `dir`.
fn chunk_files(dir: &Path, blocks: usize) -> Vec<PathBuf> {
    let (packets, starts) = traffic(blocks);
    let opts = SplitOptions::new(
        SplitBy::At(starts.into_iter().skip(1).collect()),
        Naming::Dumpcap,
    );
    let files = split_to_dir(dir, &packets, &opts).unwrap().1;
    assert_eq!(files.len(), blocks);
    files
}

/// Base modification time of the files of the live folder.
fn base_time() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_hours(500_000)
}

/// Writes `bytes` to `path` with the modification time `base + at_ms`.
fn put(path: &Path, bytes: &[u8], at_ms: u64) {
    std::fs::write(path, bytes).unwrap();
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(base_time() + Duration::from_millis(at_ms))
        .unwrap();
}

/// The live folder: copies of the source chunks, the last one possibly cut in the middle (the
/// capture tool is writing it).
struct Live {
    dir: PathBuf,
    sources: Vec<PathBuf>,
}

impl Live {
    fn new(tmp: &TempDir, sources: Vec<PathBuf>) -> Self {
        let dir = tmp.path().join("live");
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir, sources }
    }

    fn path(&self, i: usize) -> PathBuf {
        self.dir.join(self.sources[i].file_name().unwrap())
    }

    fn name(&self, i: usize) -> String {
        self.sources[i]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    /// Chunk `i` complete (closed by the tool at `at_ms`).
    fn close(&self, i: usize, at_ms: u64) {
        put(
            &self.path(i),
            &std::fs::read(&self.sources[i]).unwrap(),
            at_ms,
        );
    }

    /// Chunk `i` half written (cut in the middle of a packet), modified at `at_ms`.
    fn open(&self, i: usize, at_ms: u64) {
        let bytes = std::fs::read(&self.sources[i]).unwrap();
        put(&self.path(i), &bytes[..bytes.len() / 2 + 3], at_ms);
    }

    /// Closes chunk `i` and opens chunk `i + 1`, at `at_s` seconds.
    fn rotate(&self, i: usize, at_s: u64) {
        self.close(i, at_s * 1000);
        self.open(i + 1, at_s * 1000 + 1);
    }
}

type Event = Box<dyn FnOnce() + Send>;

/// Simulated clock: `sleep` advances the time at once and runs the events that fall due, in order.
#[derive(Default)]
struct FakeClock {
    now: Mutex<Duration>,
    events: Mutex<Vec<(Duration, Event)>>,
}

impl FakeClock {
    fn at(&self, s: u64, event: impl FnOnce() + Send + 'static) {
        self.events
            .lock()
            .unwrap()
            .push((Duration::from_secs(s), Box::new(event)));
    }
}

impl WatchClock for FakeClock {
    fn now(&self) -> Duration {
        *self.now.lock().unwrap()
    }

    fn utc_ns(&self) -> i64 {
        1_800_000_000 * SEC + i64::try_from(self.now().as_nanos()).unwrap()
    }

    fn sleep(&self, duration: Duration, wake: &dyn Fn() -> bool) {
        if wake() {
            return;
        }
        let now = {
            let mut now = self.now.lock().unwrap();
            *now += duration;
            *now
        };
        loop {
            let due = {
                let mut events = self.events.lock().unwrap();
                events.sort_by_key(|(t, _)| *t);
                if events.first().is_some_and(|(t, _)| *t <= now) {
                    Some(events.remove(0).1)
                } else {
                    None
                }
            };
            match due {
                Some(event) => event(),
                None => break,
            }
        }
    }
}

/// Records what the watch did; `on_progress` runs at the first progress of each append.
#[derive(Default)]
struct Recorder {
    statuses: Vec<WatchStatus>,
    /// Chunks read by each append (refusals: `None`).
    appends: Vec<Option<usize>>,
    on_progress: Vec<Box<dyn FnOnce()>>,
    progressed: bool,
}

impl WatchObserver for Recorder {
    fn status(&mut self, status: &WatchStatus) {
        self.statuses.push(status.clone());
    }

    fn progress(&mut self, _progress: &Progress) {
        if !self.progressed {
            self.progressed = true;
            if !self.on_progress.is_empty() {
                (self.on_progress.remove(0))();
            }
        }
    }

    fn appended(&mut self, result: &Result<AppendReport, EngineError>) {
        self.progressed = false;
        self.appends
            .push(result.as_ref().ok().map(|r| r.report.chunks_read));
    }
}

fn settings() -> WatchSettings {
    WatchSettings {
        interval: Duration::from_secs(60),
        poll: Duration::from_secs(5),
        ..WatchSettings::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    catalog: &Catalog,
    session: &SessionId,
    folder: &Path,
    settings: WatchSettings,
    clock: &FakeClock,
    stop: &CancelToken,
    cancel: &CancelToken,
    observer: &mut dyn WatchObserver,
) -> WatchOutcome {
    let options = options();
    Watch {
        catalog,
        session,
        folder,
        options: &options,
        settings,
        clock,
        stop,
        cancel,
        finish: &CancelToken::new(),
    }
    .run(observer)
}

/// Imports the closed chunks of the live folder (the open one excluded), as the API does before
/// it starts a watch.
fn import_closed(catalog: &Catalog, live: &Live) -> SessionId {
    let files = folder_files(&live.dir, 1000, Duration::ZERO).unwrap();
    let report = ingest_files(
        catalog,
        &live.dir,
        &files.closed_paths(),
        &options(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(report.state, SessionState::Ready);
    report.session
}

/// File names of the chunks of the session.
fn chunk_names(catalog: &Catalog, id: &SessionId) -> Vec<String> {
    let session = catalog.open_session(id, OpenMode::ReadOnly).unwrap();
    let page = chunks_page(
        session.conn(),
        &PageRequest {
            limit: 1000,
            cursor: None,
        },
    )
    .unwrap();
    page.items
        .into_iter()
        .map(|c| {
            Path::new(&c.path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

fn state(catalog: &Catalog, id: &SessionId) -> SessionState {
    catalog.get(id).unwrap().unwrap().state
}

#[test]
fn a_growing_folder_gives_the_session_of_a_single_import() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let sources = chunk_files(&tmp.path().join("src"), 5);
    let reference = ingest(
        &catalog,
        &tmp.path().join("src"),
        &options(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap();
    let expected = dump(&catalog, &reference.session);

    // The capture runs: chunk 0 is closed, chunk 1 is being written.
    let live = Live::new(&tmp, sources);
    live.rotate(0, 0);
    let session = import_closed(&catalog, &live);
    assert_eq!(chunk_names(&catalog, &session), [live.name(0)]);

    let clock = FakeClock::default();
    let stop = CancelToken::new();
    // Chunk 1 closes at 10 s: appended at once (no append yet).
    let l = clone(&live);
    clock.at(10, move || l.rotate(1, 10));
    // Chunks 2 and 3 close within the interval: appended together at 70 s.
    let l = clone(&live);
    clock.at(20, move || l.rotate(2, 20));
    let l = clone(&live);
    clock.at(30, move || l.rotate(3, 30));
    // The capture stops: chunk 4 is complete, but stays the newest file.
    let l = clone(&live);
    clock.at(100, move || l.close(4, 100_000));
    let s = stop.clone();
    clock.at(300, move || s.cancel());

    let mut recorder = Recorder::default();
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        settings(),
        &clock,
        &stop,
        &CancelToken::new(),
        &mut recorder,
    );
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, [Some(1), Some(2)]);
    assert_eq!(outcome.status.appends, 2);
    assert_eq!(outcome.status.chunks_added, 3);
    assert_eq!(
        outcome.status.open_file.as_deref(),
        Some(live.name(4).as_str())
    );
    assert_eq!(outcome.status.pending, 0);
    assert!(outcome.status.passes > 50);
    // While chunk 2 waited for the interval, it was pending.
    assert!(
        recorder
            .statuses
            .iter()
            .any(|s| s.pending == 2 && s.appends == 1)
    );
    // The newest file is never read.
    assert_eq!(
        chunk_names(&catalog, &session),
        (0..4).map(|i| live.name(i)).collect::<Vec<_>>()
    );
    assert_eq!(state(&catalog, &session), SessionState::Ready);

    // Once the capture is over, the user appends the last chunk: the session of a single import.
    append(
        &catalog,
        &session,
        &live.dir,
        &options(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap();
    let actual = dump(&catalog, &session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}

/// Live folder with chunks 0 imported and chunk 1 open, the session, and the clock.
fn started(tmp: &TempDir, blocks: usize) -> (Catalog, Live, SessionId) {
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let live = Live::new(tmp, chunk_files(&tmp.path().join("src"), blocks));
    live.rotate(0, 0);
    let session = import_closed(&catalog, &live);
    (catalog, live, session)
}

fn clone(live: &Live) -> Live {
    Live {
        dir: live.dir.clone(),
        sources: live.sources.clone(),
    }
}

#[test]
fn files_that_arrive_during_an_append_are_appended_together() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 5);
    let clock = FakeClock::default();
    let stop = CancelToken::new();
    let l = clone(&live);
    clock.at(5, move || l.rotate(1, 5));
    let s = stop.clone();
    clock.at(400, move || s.cancel());
    let mut recorder = Recorder::default();
    // During the first append, chunks 2 and 3 close and chunk 4 opens.
    let l = clone(&live);
    recorder.on_progress.push(Box::new(move || {
        l.rotate(2, 6);
        l.rotate(3, 7);
    }));
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        settings(),
        &clock,
        &stop,
        &CancelToken::new(),
        &mut recorder,
    );
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, [Some(1), Some(2)]);
    assert_eq!(
        chunk_names(&catalog, &session),
        (0..4).map(|i| live.name(i)).collect::<Vec<_>>()
    );
    // The second append came one interval after the end of the first.
    let first_end = recorder
        .statuses
        .iter()
        .position(|s| s.appends == 1)
        .unwrap();
    let second = recorder
        .statuses
        .iter()
        .position(|s| s.appending && s.appends == 1)
        .unwrap();
    assert!(second - first_end >= 11, "{first_end} {second}");
}

#[test]
fn the_open_file_is_read_once_a_newer_file_appears() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    let stop = CancelToken::new();
    // Chunk 1 grows for a while (still the newest file), then chunk 2 appears.
    let l = clone(&live);
    clock.at(10, move || l.open(1, 10_000));
    let l = clone(&live);
    clock.at(20, move || l.close(1, 20_000));
    let l = clone(&live);
    clock.at(50, move || l.open(2, 50_000));
    let s = stop.clone();
    clock.at(100, move || s.cancel());
    let mut recorder = Recorder::default();
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        settings(),
        &clock,
        &stop,
        &CancelToken::new(),
        &mut recorder,
    );
    assert_eq!(outcome.error, None);
    // Until 50 s, chunk 1 is open and nothing is appended.
    let before: Vec<_> = recorder
        .statuses
        .iter()
        .filter(|s| s.passes <= 10)
        .collect();
    assert!(before.iter().all(|s| s.appends == 0 && s.pending == 0));
    assert!(
        before
            .iter()
            .all(|s| s.open_file.as_deref() == Some(live.name(1).as_str()))
    );
    // Then it is read whole: all its packets.
    assert_eq!(recorder.appends, [Some(1)]);
    assert_eq!(
        chunk_names(&catalog, &session),
        [live.name(0), live.name(1)]
    );
    let appended = catalog.get(&session).unwrap().unwrap();
    let size = |i: usize| std::fs::metadata(live.sources[i].as_path()).unwrap().len();
    assert_eq!(appended.source_bytes, size(0) + size(1));
}

#[test]
fn settle_waits_for_unchanged_files() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    let stop = CancelToken::new();
    let l = clone(&live);
    clock.at(10, move || l.rotate(1, 10));
    let s = stop.clone();
    clock.at(100, move || s.cancel());
    let mut recorder = Recorder::default();
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        WatchSettings {
            settle: Duration::from_secs(30),
            ..settings()
        },
        &clock,
        &stop,
        &CancelToken::new(),
        &mut recorder,
    );
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, [Some(1)]);
    // Seen closed at 10 s, appended at 40 s: 6 passes later.
    let at = recorder
        .statuses
        .iter()
        .find(|s| s.appending)
        .map(|s| s.passes)
        .unwrap();
    let closed = recorder
        .statuses
        .iter()
        .find(|s| s.pending == 1)
        .map(|s| s.passes)
        .unwrap();
    assert_eq!(at - closed, 6);
}

#[test]
fn copies_and_other_files_are_skipped_without_error() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    let stop = CancelToken::new();
    let l = clone(&live);
    clock.at(10, move || {
        put(&l.dir.join("notes.txt"), b"not a capture at all", 5_000);
        // A copy of chunk 0 under another name.
        put(
            &l.dir.join("copy-of-first.pcapng"),
            &std::fs::read(&l.sources[0]).unwrap(),
            6_000,
        );
        // Chunk 1 is still being written: the newest file.
        l.open(1, 10_000);
    });
    let s = stop.clone();
    clock.at(200, move || s.cancel());
    let mut recorder = Recorder::default();
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        settings(),
        &clock,
        &stop,
        &CancelToken::new(),
        &mut recorder,
    );
    assert_eq!(outcome.error, None);
    // One attempt, refused as holding nothing new, never retried.
    assert_eq!(recorder.appends, [None]);
    assert_eq!(outcome.status.pending, 0);
    assert_eq!(chunk_names(&catalog, &session), [live.name(0)]);
    assert_eq!(state(&catalog, &session), SessionState::Ready);
}

/// Source that cancels `cancel` once it has given a packet: the reader stops before the next one.
struct CancelAfterFirst {
    inner: Box<dyn PacketSource>,
    cancel: CancelToken,
}

impl PacketSource for CancelAfterFirst {
    fn info(&self) -> &CaptureInfo {
        self.inner.info()
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let packet = self.inner.next_packet()?;
        if packet.is_some() {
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

fn cancel_after_first_packet(cancel: &CancelToken) -> Arc<Opener> {
    let cancel = cancel.clone();
    Arc::new(move |path: &Path| {
        Ok(Box::new(CancelAfterFirst {
            inner: reader::open(path)?,
            cancel: cancel.clone(),
        }) as Box<dyn PacketSource>)
    })
}

#[test]
fn stop_ends_the_watch_and_cancel_cancels_the_append() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    // Stopped before the first pass.
    let stop = CancelToken::new();
    stop.cancel();
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        settings(),
        &FakeClock::default(),
        &stop,
        &CancelToken::new(),
        &mut (),
    );
    assert_eq!(outcome.error, None);
    assert_eq!(outcome.status.passes, 0);

    // Cancelled during an append, once its first packet is read (not at its first progress: the
    // reader may already have read the whole chunk by then): the session keeps what was read,
    // incomplete.
    let clock = FakeClock::default();
    let l = clone(&live);
    clock.at(5, move || l.rotate(1, 5));
    let cancel = CancelToken::new();
    let options = IngestOptions {
        opener: Some(cancel_after_first_packet(&cancel)),
        ..options()
    };
    let outcome = Watch {
        catalog: &catalog,
        session: &session,
        folder: &live.dir,
        options: &options,
        settings: settings(),
        clock: &clock,
        stop: &CancelToken::new(),
        cancel: &cancel,
        finish: &CancelToken::new(),
    }
    .run(&mut Recorder::default());
    assert_eq!(outcome.error, Some(WatchError::Cancelled));
    assert!(!outcome.status.appending);
    assert_eq!(state(&catalog, &session), SessionState::Incomplete);
}

#[test]
fn a_folder_that_disappears_ends_the_watch() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    let dir = live.dir.clone();
    clock.at(20, move || std::fs::remove_dir_all(dir).unwrap());
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        settings(),
        &clock,
        &CancelToken::new(),
        &CancelToken::new(),
        &mut (),
    );
    assert!(matches!(
        outcome.error,
        Some(WatchError::FolderUnavailable { .. })
    ));
    assert_eq!(outcome.status.passes, 4);
    assert_eq!(state(&catalog, &session), SessionState::Ready);
    assert_eq!(chunk_names(&catalog, &session), [live.name(0)]);

    // A folder missing from the start, or a deleted session.
    let outcome = run(
        &catalog,
        &session,
        &tmp.path().join("nowhere"),
        settings(),
        &FakeClock::default(),
        &CancelToken::new(),
        &CancelToken::new(),
        &mut (),
    );
    assert_eq!(outcome.error.unwrap().code(), "folder-unavailable");
    std::fs::create_dir_all(&live.dir).unwrap();
    catalog.delete(&session).unwrap();
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        settings(),
        &FakeClock::default(),
        &CancelToken::new(),
        &CancelToken::new(),
        &mut (),
    );
    assert_eq!(outcome.error, Some(WatchError::SessionGone));
}

/// Named before chunk 1 (not the last capture by name), with packets inside the session.
const BAD: &str = "capture_00001_19990101000000.pcapng";

#[test]
fn a_refused_chunk_ends_the_watch_without_touching_the_session() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let before = dump(&catalog, &session);
    let clock = FakeClock::default();
    // A closed file whose packets start 1 µs after those of the session (before its end), while
    // chunk 1 is still being written.
    let (packets, _) = traffic(1);
    let shifted: Vec<Packet> = packets
        .into_iter()
        .map(|p| Packet {
            ts_ns: p.ts_ns + 1_000,
            ..p
        })
        .collect();
    let opts = SplitOptions::new(SplitBy::At(Vec::new()), Naming::Dumpcap);
    let other = split_to_dir(&tmp.path().join("other"), &shifted, &opts)
        .unwrap()
        .1;
    let l = clone(&live);
    clock.at(10, move || {
        put(&l.dir.join(BAD), &std::fs::read(&other[0]).unwrap(), 9_000);
        l.open(1, 10_000);
    });
    // Safety net: the watch must have ended long before.
    let stop = CancelToken::new();
    let s = stop.clone();
    clock.at(600, move || s.cancel());
    let mut recorder = Recorder::default();
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        settings(),
        &clock,
        &stop,
        &CancelToken::new(),
        &mut recorder,
    );
    match outcome.error {
        Some(WatchError::Refused(AppendRefusal::Overlap { name })) => {
            assert_eq!(name, BAD);
        }
        other => panic!("expected an overlap refusal, got {other:?}"),
    }
    assert_eq!(state(&catalog, &session), SessionState::Ready);
    assert_eq!(dump(&catalog, &session), before);
}

/// Runs a watch of the live folder until `stop_at` seconds, with `events` scheduled before.
fn watch_until(
    catalog: &Catalog,
    session: &SessionId,
    live: &Live,
    clock: &FakeClock,
    stop_at: u64,
) -> (WatchOutcome, Recorder) {
    let stop = CancelToken::new();
    let s = stop.clone();
    clock.at(stop_at, move || s.cancel());
    let mut recorder = Recorder::default();
    let outcome = run(
        catalog,
        session,
        &live.dir,
        settings(),
        clock,
        &stop,
        &CancelToken::new(),
        &mut recorder,
    );
    (outcome, recorder)
}

#[test]
fn a_newer_file_that_is_not_a_capture_does_not_close_the_open_chunk() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    // A log written after chunk 1 was opened: the newest file of the folder.
    let l = clone(&live);
    clock.at(10, move || {
        put(&l.dir.join("capture.log"), b"rotating soon", 10_000);
    });
    let l = clone(&live);
    clock.at(50, move || l.rotate(1, 50));
    let (outcome, recorder) = watch_until(&catalog, &session, &live, &clock, 150);
    assert_eq!(outcome.error, None);
    // The log is tried once (not a capture), chunk 1 only once closed, whole.
    assert_eq!(recorder.appends, [None, Some(1)]);
    assert!(
        recorder
            .statuses
            .iter()
            .filter(|s| s.passes <= 10)
            .all(|s| s.open_file.as_deref() == Some(live.name(1).as_str()))
    );
    assert_eq!(
        chunk_names(&catalog, &session),
        [live.name(0), live.name(1)]
    );
    let size = |i: usize| std::fs::metadata(&live.sources[i]).unwrap().len();
    assert_eq!(
        catalog.get(&session).unwrap().unwrap().source_bytes,
        size(0) + size(1)
    );
}

#[test]
fn a_file_dated_in_the_future_does_not_close_the_open_chunk() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    // A capture copied with a date in the future: the newest by date, not the last by name.
    let l = clone(&live);
    clock.at(10, move || {
        put(
            &l.dir.join("a-future.pcapng"),
            &std::fs::read(&l.sources[2]).unwrap(),
            100 * 365 * 86_400_000,
        );
    });
    let l = clone(&live);
    clock.at(50, move || l.rotate(1, 50));
    let (outcome, recorder) = watch_until(&catalog, &session, &live, &clock, 150);
    assert_eq!(outcome.error, None);
    // Chunk 1 is read once closed, whole; the future file stays the newest, never read.
    assert_eq!(recorder.appends, [Some(1)]);
    assert_eq!(
        chunk_names(&catalog, &session),
        [live.name(0), live.name(1)]
    );
    assert_eq!(outcome.status.pending, 0);
}

#[test]
fn a_chunk_older_than_the_previous_one_is_not_read_while_open() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 4);
    let clock = FakeClock::default();
    // The clock steps back: chunk 2 (being written) is dated before chunk 1 (closed).
    let l = clone(&live);
    clock.at(10, move || {
        l.close(1, 20_000);
        l.open(2, 15_000);
    });
    // Chunk 3 appears, dated after both: chunks 1 and 2 are closed.
    let l = clone(&live);
    clock.at(100, move || {
        l.close(2, 25_000);
        l.open(3, 30_000);
    });
    let (outcome, recorder) = watch_until(&catalog, &session, &live, &clock, 250);
    assert_eq!(outcome.error, None);
    // Nothing is read before 100 s (neither the newest by date nor the last by name). Then
    // chunk 1, unchanged for long, is read at once; chunk 2, just completed, one interval later.
    assert!(
        recorder
            .statuses
            .iter()
            .filter(|s| s.passes <= 20)
            .all(|s| s.appends == 0 && !s.appending)
    );
    assert_eq!(recorder.appends, [Some(1), Some(1)]);
    assert_eq!(
        chunk_names(&catalog, &session),
        [live.name(0), live.name(1), live.name(2)]
    );
}

#[test]
fn a_compressed_copy_of_a_chunk_of_the_session_is_skipped() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    // gzip after the rotation (tcpdump -z): chunk 0 compressed next to chunk 1 being written.
    let l = clone(&live);
    clock.at(10, move || {
        // Its content does not matter: a copy is recognized by its name, never opened.
        let name = format!("{}.gz", l.name(0));
        put(&l.dir.join(name), b"\x1f\x8b compressed copy", 9_000);
        std::fs::remove_file(l.path(0)).unwrap();
    });
    let (outcome, recorder) = watch_until(&catalog, &session, &live, &clock, 100);
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, Vec::<Option<usize>>::new());
    assert_eq!(outcome.status.pending, 0);
}

/// Session dump without what depends on the file names and the runs: chunk rows (names,
/// numbers) and `meta` (import options, statistics of the runs).
fn content(catalog: &Catalog, id: &SessionId) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut d = dump(catalog, id);
    d.remove("chunks");
    d.remove("meta");
    d
}

/// Chunks written by a capture tool under the names it gives them (several chunks may share a
/// name: a ring), in capture order.
struct Named {
    dir: PathBuf,
    chunks: Vec<(String, Vec<u8>)>,
}

impl Named {
    fn new(tmp: &TempDir, chunks: Vec<netsift_fixtures::Chunk>) -> Self {
        let dir = tmp.path().join("live");
        std::fs::create_dir_all(&dir).unwrap();
        let chunks = chunks
            .into_iter()
            .map(|c| (c.file_name.clone(), c.encode().unwrap()))
            .collect();
        Self { dir, chunks }
    }

    fn name(&self, i: usize) -> String {
        self.chunks[i].0.clone()
    }

    fn path(&self, i: usize) -> PathBuf {
        self.dir.join(&self.chunks[i].0)
    }

    fn close(&self, i: usize, at_ms: u64) {
        put(&self.path(i), &self.chunks[i].1, at_ms);
    }

    /// The tool (re)creates the file of chunk `i` and writes half of it.
    fn open(&self, i: usize, at_ms: u64) {
        let bytes = &self.chunks[i].1;
        put(&self.path(i), &bytes[..bytes.len() / 2 + 3], at_ms);
    }

    fn rotate(&self, i: usize, at_s: u64) {
        self.close(i, at_s * 1000);
        self.open(i + 1, at_s * 1000 + 1);
    }

    /// The tool writes more of chunk `i` (three quarters of it).
    fn grow(&self, i: usize, at_ms: u64) {
        let bytes = &self.chunks[i].1;
        put(&self.path(i), &bytes[..=bytes.len() * 3 / 4], at_ms);
    }

    fn clone(&self) -> Self {
        Self {
            dir: self.dir.clone(),
            chunks: self.chunks.clone(),
        }
    }
}

/// Reference session: one dumpcap chunk per block of `packets`, imported at once.
fn reference(catalog: &Catalog, tmp: &TempDir, packets: &[Packet], starts: &[usize]) -> SessionId {
    let opts = SplitOptions::new(
        SplitBy::At(starts.iter().copied().skip(1).collect()),
        Naming::Dumpcap,
    );
    let dir = tmp.path().join("reference");
    split_to_dir(&dir, packets, &opts).unwrap();
    ingest(catalog, &dir, &options(), &CancelToken::new(), &mut |_| {})
        .unwrap()
        .session
}

/// Imports the closed files of a live folder, as the API does before it starts a watch.
fn import_closed_dir(catalog: &Catalog, dir: &Path) -> SessionId {
    let files = folder_files(dir, 1000, Duration::ZERO).unwrap();
    ingest_files(
        catalog,
        dir,
        &files.closed_paths(),
        &options(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap()
    .session
}

/// Runs a watch of `dir` that is asked to finish at `finish_at` seconds (and stopped at 900 s
/// if it did not end by then).
fn watch_and_finish(
    catalog: &Catalog,
    session: &SessionId,
    dir: &Path,
    clock: &FakeClock,
    finish_at: u64,
) -> (WatchOutcome, Recorder) {
    let stop = CancelToken::new();
    let s = stop.clone();
    clock.at(900, move || s.cancel());
    let finish = CancelToken::new();
    let f = finish.clone();
    clock.at(finish_at, move || f.cancel());
    let mut recorder = Recorder::default();
    let options = options();
    let outcome = Watch {
        catalog,
        session,
        folder: dir,
        options: &options,
        settings: settings(),
        clock,
        stop: &stop,
        cancel: &CancelToken::new(),
        finish: &finish,
    }
    .run(&mut recorder);
    assert!(!stop.is_cancelled(), "the watch did not finish");
    (outcome, recorder)
}

/// The capture of `named`: chunk 0 closed, chunk 1 open, then one rotation every 80 s from 10 s
/// on; the last chunk closes 80 s after it opened. The watch finishes 10 s later.
fn ring_timeline(named: &Named, clock: &FakeClock) -> u64 {
    named.rotate(0, 0);
    let last = named.chunks.len() - 1;
    for i in 1..last {
        let n = named.clone();
        let at = 10 + 80 * (i as u64 - 1);
        clock.at(at, move || n.rotate(i, at));
    }
    let n = named.clone();
    let end = 10 + 80 * (last as u64 - 1);
    clock.at(end, move || n.close(last, end * 1000));
    end + 10
}

#[test]
fn a_tcpdump_ring_that_reuses_its_names_gives_every_chunk() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (packets, starts) = traffic(6);
    let expected = content(&catalog, &reference(&catalog, &tmp, &packets, &starts));
    // tcpdump -C -W 3: ring.pcapng0, 1, 2, then 0, 1, 2 again.
    let opts = SplitOptions::new(
        SplitBy::At(starts.into_iter().skip(1).collect()),
        Naming::TcpdumpRing { files: 3 },
    )
    .with_prefix("ring");
    let named = Named::new(&tmp, netsift_fixtures::split(&packets, &opts));
    assert_eq!(named.name(0), named.name(3));
    let clock = FakeClock::default();
    let finish_at = ring_timeline(&named, &clock);
    let session = import_closed_dir(&catalog, &named.dir);
    assert_eq!(chunk_names(&catalog, &session), [named.name(0)]);

    let (outcome, recorder) = watch_and_finish(&catalog, &session, &named.dir, &clock, finish_at);
    assert_eq!(outcome.error, None);
    assert!(outcome.status.finishing);
    // One chunk per append, each rewritten name read once closed, the last one by the finish.
    assert_eq!(recorder.appends, [Some(1); 5]);
    // While ring.pcapng1 is rewritten, it is the file being written.
    assert!(recorder.statuses.iter().any(|s| s.appends == 3
        && !s.appending
        && s.open_file.as_deref() == Some(named.name(4).as_str())));
    assert_eq!(
        chunk_names(&catalog, &session),
        (0..6).map(|i| named.name(i)).collect::<Vec<_>>()
    );
    assert_eq!(state(&catalog, &session), SessionState::Ready);
    let actual = content(&catalog, &session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}

/// `blocks` rounds of demo traffic starting `period` seconds apart, the first at minute `minute`
/// of an hour, and the index of the first packet of each block: a tcpdump
/// `-G 1200 -w cap-%M.pcapng` capture of 20-minute blocks from minute 5 names them `cap-05`,
/// `cap-25`, `cap-45`, then again `cap-05`...
fn timed_traffic(blocks: usize, minute: i64, period: i64) -> (Vec<Packet>, Vec<usize>) {
    let mut sc = Scenario::new().with_seed(13);
    let hour = 3600 * SEC;
    let first = (sc.now().div_euclid(hour) + 1) * hour + minute * 60 * SEC;
    let targets: Vec<i64> = (0..blocks)
        .map(|i| first + i64::try_from(i).unwrap() * period * SEC)
        .collect();
    for target in &targets {
        sc.advance(target - sc.now());
        Kind::Demo.append_to(&mut sc);
    }
    let mut packets = sc.into_packets();
    packets.sort_by_key(|p| p.ts_ns);
    let starts: Vec<usize> = targets
        .iter()
        .map(|t| packets.iter().position(|p| p.ts_ns >= *t).unwrap())
        .collect();
    // Each block ends before the next one starts.
    assert_eq!(starts[0], 0);
    for w in starts.windows(2) {
        assert!(w[0] < w[1]);
    }
    (packets, starts)
}

#[test]
fn a_tcpdump_g_pattern_that_repeats_its_names_gives_every_chunk() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (packets, starts) = timed_traffic(5, 5, 1200);
    let expected = content(&catalog, &reference(&catalog, &tmp, &packets, &starts));
    let opts = SplitOptions::new(
        SplitBy::At(starts.into_iter().skip(1).collect()),
        Naming::TcpdumpG("cap-%M.pcapng"),
    );
    let named = Named::new(&tmp, netsift_fixtures::split(&packets, &opts));
    let names: Vec<String> = (0..5).map(|i| named.name(i)).collect();
    assert_eq!(
        names,
        [
            "cap-05.pcapng",
            "cap-25.pcapng",
            "cap-45.pcapng",
            "cap-05.pcapng",
            "cap-25.pcapng"
        ]
    );
    let clock = FakeClock::default();
    let finish_at = ring_timeline(&named, &clock);
    let session = import_closed_dir(&catalog, &named.dir);

    let (outcome, recorder) = watch_and_finish(&catalog, &session, &named.dir, &clock, finish_at);
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, [Some(1); 4]);
    assert_eq!(chunk_names(&catalog, &session), names);
    let actual = content(&catalog, &session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}

/// A tcpdump `-G` capture of `blocks` rounds of traffic `period` seconds apart from minute
/// `minute`, named by `pattern`. The session holds the first block, imported from another folder;
/// the watch starts while the tool writes the first file of the folder (the second block). The
/// tool opens a file at each rotation (every 80 s), writes more of it 20 s later when `grows`,
/// and closes the last one; the watch finishes 10 s later. Returns the names of the files of the
/// folder, in capture order.
fn watch_g_capture(
    blocks: usize,
    minute: i64,
    period: i64,
    pattern: &'static str,
    grows: bool,
) -> (Vec<String>, WatchOutcome, Recorder) {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (packets, starts) = timed_traffic(blocks, minute, period);
    let expected = content(&catalog, &reference(&catalog, &tmp, &packets, &starts));
    let first = tmp.path().join("first");
    split_to_dir(
        &first,
        &packets[..starts[1]],
        &SplitOptions::new(SplitBy::At(Vec::new()), Naming::Dumpcap),
    )
    .unwrap();
    let session = ingest(
        &catalog,
        &first,
        &options(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap()
    .session;
    let rest: Vec<usize> = starts[2..].iter().map(|s| s - starts[1]).collect();
    let opts = SplitOptions::new(SplitBy::At(rest), Naming::TcpdumpG(pattern));
    let named = Named::new(&tmp, netsift_fixtures::split(&packets[starts[1]..], &opts));
    let names: Vec<String> = (0..blocks - 1).map(|i| named.name(i)).collect();

    let clock = FakeClock::default();
    named.open(0, 0);
    let last = names.len() - 1;
    for i in 0..last {
        let at = 10 + 80 * i as u64;
        let n = named.clone();
        clock.at(at, move || n.rotate(i, at));
        if grows {
            let n = named.clone();
            clock.at(at + 20, move || n.grow(i + 1, (at + 20) * 1000));
        }
    }
    let end = 10 + 80 * last as u64;
    let n = named.clone();
    clock.at(end, move || n.close(last, end * 1000));
    let (outcome, recorder) = watch_and_finish(&catalog, &session, &named.dir, &clock, end + 10);
    assert_eq!(outcome.error, None);
    assert_eq!(outcome.status.pending, 0);
    let mut session_names = vec![
        std::fs::read_dir(&first)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .file_name()
            .to_string_lossy()
            .into_owned(),
    ];
    session_names.extend(names.iter().cloned());
    assert_eq!(chunk_names(&catalog, &session), session_names);
    assert_eq!(state(&catalog, &session), SessionState::Ready);
    let actual = content(&catalog, &session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
    (names, outcome, recorder)
}

#[test]
fn a_tcpdump_g_pattern_whose_first_lap_goes_back_to_a_smaller_name_gives_every_chunk() {
    // tcpdump -G 1200 -w cap-%M.pcapng from minute 45: cap-05 follows cap-45, which is
    // rewritten an hour later.
    let (names, _, recorder) = watch_g_capture(6, 25, 1200, "cap-%M.pcapng", true);
    assert_eq!(
        names,
        [
            "cap-45.pcapng",
            "cap-05.pcapng",
            "cap-25.pcapng",
            "cap-45.pcapng",
            "cap-05.pcapng"
        ]
    );
    // cap-45 is read once cap-05 grows, each file once closed, the last one by the finish.
    assert_eq!(recorder.appends, [Some(1); 5]);
    // While cap-05 is written, cap-45 is no longer held for its name.
    assert!(recorder.statuses.iter().any(|s| s.appends == 1
        && !s.appending
        && s.open_file.as_deref() == Some("cap-05.pcapng")));
}

#[test]
fn a_tcpdump_g_minute_pattern_that_wraps_around_the_hour_gives_every_chunk() {
    // tcpdump -G 600 -w cap-%M.pcapng from minute 40: cap-40, cap-50, cap-00, cap-10 (blocks
    // farther apart than the flow timeouts, so that the appends match the single import).
    let (names, _, recorder) = watch_g_capture(5, 30, 600, "cap-%M.pcapng", true);
    assert_eq!(
        names,
        [
            "cap-40.pcapng",
            "cap-50.pcapng",
            "cap-00.pcapng",
            "cap-10.pcapng"
        ]
    );
    assert_eq!(recorder.appends, [Some(1); 4]);
}

#[test]
fn a_quiet_g_capture_whose_first_file_is_the_last_name_loses_nothing() {
    // tcpdump -G 1200 -w cap-%M.pcapng started at minute 59 on a quiet link (no write visible
    // between two listings): cap-19 appears once cap-59 is closed, which is read before the tool
    // comes back to its name.
    let (names, _, recorder) = watch_g_capture(5, 39, 1200, "cap-%M.pcapng", false);
    assert_eq!(
        names,
        [
            "cap-59.pcapng",
            "cap-19.pcapng",
            "cap-39.pcapng",
            "cap-59.pcapng"
        ]
    );
    assert_eq!(recorder.appends, [Some(1); 4]);
}

#[test]
fn a_quiet_g_capture_that_goes_back_to_a_smaller_name_gives_every_chunk() {
    let (_, _, recorder) = watch_g_capture(6, 25, 1200, "cap-%M.pcapng", false);
    assert_eq!(recorder.appends, [Some(1); 5]);
}

/// tcpdump `-G 600 -w cap-%M.pcapng` from minute 30, past the hour when the watch starts:
/// cap-30, cap-40, cap-50, cap-00 closed, cap-10 written last (complete when `complete`). The
/// reference session of the five blocks, and the folder.
fn wrapped_g_folder(tmp: &TempDir, catalog: &Catalog, complete: bool) -> (Named, SessionId) {
    let (packets, starts) = timed_traffic(5, 30, 600);
    let reference = reference(catalog, tmp, &packets, &starts);
    let opts = SplitOptions::new(
        SplitBy::At(starts.into_iter().skip(1).collect()),
        Naming::TcpdumpG("cap-%M.pcapng"),
    );
    let named = Named::new(tmp, netsift_fixtures::split(&packets, &opts));
    for i in 0..4 {
        named.close(i, 1000 * (i as u64 + 1));
    }
    if complete {
        named.close(4, 5000);
    } else {
        named.open(4, 5000);
    }
    (named, reference)
}

#[test]
fn files_closed_after_a_name_held_open_wait_for_it() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    // The capture stopped: cap-10 is complete and never changes again.
    let (named, reference) = wrapped_g_folder(&tmp, &catalog, true);
    let expected = content(&catalog, &reference);
    // cap-50 is held for its name (cap-10 never grew while listed): cap-00, closed after it,
    // waits; the import takes cap-30 and cap-40 only.
    let files = folder_files(&named.dir, 1000, Duration::ZERO).unwrap();
    let names = |files: &[netsift_engine::watch::ListedFile]| {
        files.iter().map(|f| f.name.clone()).collect::<Vec<_>>()
    };
    assert_eq!(names(&files.closed), ["cap-30.pcapng", "cap-40.pcapng"]);
    assert_eq!(names(&files.open), ["cap-10.pcapng", "cap-50.pcapng"]);
    let session = import_closed_dir(&catalog, &named.dir);

    // Finished while cap-50 is still held: cap-50, cap-00 and cap-10 are read together, in
    // capture order.
    let clock = FakeClock::default();
    let (outcome, recorder) = watch_and_finish(&catalog, &session, &named.dir, &clock, 30);
    assert_eq!(outcome.error, None);
    assert!(
        recorder
            .statuses
            .iter()
            .any(|s| s.pending == 1 && s.open_file.as_deref() == Some("cap-50.pcapng"))
    );
    assert_eq!(recorder.appends, [Some(3)]);
    assert_eq!(
        chunk_names(&catalog, &session),
        (0..5).map(|i| named.name(i)).collect::<Vec<_>>()
    );
    let actual = content(&catalog, &session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}

#[test]
fn the_import_takes_a_held_name_once_the_tool_writes_the_next_file() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (named, _) = wrapped_g_folder(&tmp, &catalog, false);
    // cap-10 grows between the two listings: cap-50 and cap-00 are closed.
    let n = named.clone();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        n.grow(4, 6000);
    });
    let files = folder_files(&named.dir, 1000, Duration::from_millis(600)).unwrap();
    writer.join().unwrap();
    let names: Vec<_> = files.closed.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "cap-00.pcapng",
            "cap-30.pcapng",
            "cap-40.pcapng",
            "cap-50.pcapng"
        ]
    );
    assert_eq!(files.open.len(), 1);
    assert_eq!(files.open[0].name, "cap-10.pcapng");
}

#[test]
fn a_copy_in_progress_does_not_release_the_idle_open_chunk() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    let l = clone(&live);
    clock.at(10, move || {
        let bytes = std::fs::read(&l.sources[0]).unwrap();
        put(
            &l.dir.join("a-copy.pcapng"),
            &bytes[..bytes.len() / 2],
            10_000,
        );
    });
    let l = clone(&live);
    clock.at(15, move || {
        put(
            &l.dir.join("a-copy.pcapng"),
            &std::fs::read(&l.sources[0]).unwrap(),
            15_000,
        );
    });
    let l = clone(&live);
    clock.at(50, move || l.rotate(1, 50));
    let (outcome, _) = watch_until(&catalog, &session, &live, &clock, 200);
    assert_eq!(outcome.error, None);
    assert_eq!(
        chunk_names(&catalog, &session),
        [live.name(0), live.name(1)]
    );
}

#[test]
fn a_g_rotation_in_the_same_second_keeps_the_new_file_open() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (named, _) = wrapped_g_folder(&tmp, &catalog, false);
    // Coarse timestamps: cap-10 created in the second cap-00 closed; nothing grows after.
    named.close(3, 4000);
    named.open(4, 4000);
    let files = folder_files(&named.dir, 1000, Duration::ZERO).unwrap();
    let open: Vec<_> = files.open.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(open, ["cap-00.pcapng", "cap-10.pcapng", "cap-50.pcapng"]);
}

#[test]
fn a_rewritten_chunk_that_does_not_start_later_is_still_a_modification() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    // Chunk 0, already read, is replaced by a copy of itself with one more packet at its end.
    let l = clone(&live);
    clock.at(10, move || {
        let (packets, starts) = traffic(3);
        let mut first: Vec<Packet> = packets[..starts[1]].to_vec();
        let mut extra = first.last().unwrap().clone();
        extra.ts_ns += 1_000;
        first.push(extra);
        let opts = SplitOptions::new(SplitBy::At(Vec::new()), Naming::Dumpcap);
        let chunks = netsift_fixtures::split(&first, &opts);
        put(&l.path(0), &chunks[0].encode().unwrap(), 9_000);
        l.open(1, 10_000);
    });
    let (outcome, _) = watch_until(&catalog, &session, &live, &clock, 300);
    match outcome.error {
        Some(WatchError::Refused(AppendRefusal::Modified { name })) => {
            assert_eq!(name, live.name(0));
        }
        other => panic!("expected a modification refusal, got {other:?}"),
    }
}

#[test]
fn a_file_being_compressed_is_not_read_and_its_copy_is_skipped() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 4);
    let clock = FakeClock::default();
    let l = clone(&live);
    clock.at(10, move || l.rotate(1, 10));
    // gzip runs on chunk 1 (read at 15 s) while chunk 2 is written: the partial .gz is neither the
    // newest file nor the last by name.
    let gz = |i: usize| {
        netsift_fixtures::writer::gzip(&std::fs::read(&live.sources[i]).unwrap()).unwrap()
    };
    let (gz1, gz2) = (gz(1), gz(2));
    let l = clone(&live);
    let partial = gz1[..gz1.len() / 2].to_vec();
    clock.at(30, move || {
        put(&l.dir.join(format!("{}.gz", l.name(1))), &partial, 30_000);
        l.open(2, 31_000);
    });
    // Done: the date of the original is kept, the original removed.
    let l = clone(&live);
    clock.at(50, move || {
        put(&l.dir.join(format!("{}.gz", l.name(1))), &gz1, 10_000);
        std::fs::remove_file(l.path(1)).unwrap();
    });
    // Chunk 2 closes and is compressed before the watch reads it (an interval later): the .gz
    // is read, once complete.
    let l = clone(&live);
    clock.at(100, move || {
        l.rotate(2, 100);
    });
    let l = clone(&live);
    clock.at(101, move || {
        put(&l.dir.join(format!("{}.gz", l.name(2))), &gz2, 100_000);
        std::fs::remove_file(l.path(2)).unwrap();
    });
    let (outcome, recorder) = watch_until(&catalog, &session, &live, &clock, 300);
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, [Some(1), Some(1)]);
    assert_eq!(outcome.status.pending, 0);
    assert_eq!(
        chunk_names(&catalog, &session),
        [live.name(0), live.name(1), format!("{}.gz", live.name(2))]
    );
}

#[test]
fn a_compressed_copy_with_another_date_is_compared_by_content() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    let l = clone(&live);
    clock.at(10, move || l.rotate(1, 10));
    // A compressor that does not keep the date: the copy is newer than the chunk it holds.
    let gz1 = netsift_fixtures::writer::gzip(&std::fs::read(&live.sources[1]).unwrap()).unwrap();
    let l = clone(&live);
    clock.at(30, move || {
        put(&l.dir.join(format!("{}.gz", l.name(1))), &gz1, 30_000);
        std::fs::remove_file(l.path(1)).unwrap();
        l.open(2, 31_000);
    });
    let (outcome, recorder) = watch_until(&catalog, &session, &live, &clock, 200);
    assert_eq!(outcome.error, None);
    // Tried once, nothing new, never again.
    assert_eq!(recorder.appends, [Some(1), None]);
    assert_eq!(outcome.status.pending, 0);
    assert_eq!(
        chunk_names(&catalog, &session),
        [live.name(0), live.name(1)]
    );
}

#[test]
fn finish_appends_the_chunk_the_tool_wrote_last() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let sources = chunk_files(&tmp.path().join("src"), 3);
    let reference = ingest(
        &catalog,
        &tmp.path().join("src"),
        &options(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap();
    let expected = dump(&catalog, &reference.session);
    let live = Live::new(&tmp, sources);
    live.rotate(0, 0);
    let session = import_closed(&catalog, &live);
    let clock = FakeClock::default();
    let l = clone(&live);
    clock.at(10, move || l.rotate(1, 10));
    // The capture stops: chunk 2 is complete, still the newest and the last file.
    let l = clone(&live);
    clock.at(50, move || l.close(2, 50_000));
    let (outcome, recorder) = watch_and_finish(&catalog, &session, &live.dir, &clock, 70);
    assert_eq!(outcome.error, None);
    assert!(outcome.status.finishing);
    // Appended at once, though the interval since the previous append is not over.
    assert_eq!(recorder.appends, [Some(1), Some(1)]);
    let finished_at = recorder.statuses.last().unwrap().passes;
    assert!(finished_at <= 16, "{finished_at}");
    assert_eq!(outcome.status.pending, 0);
    let actual = dump(&catalog, &session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}

#[test]
fn finish_leaves_out_a_file_that_keeps_changing() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    // The capture goes on: chunk 1 changes every 5 s.
    for at in (2..200).step_by(5) {
        let l = clone(&live);
        clock.at(at, move || l.open(1, at * 1000));
    }
    let (outcome, recorder) = watch_and_finish(&catalog, &session, &live.dir, &clock, 10);
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, Vec::<Option<usize>>::new());
    assert_eq!(outcome.status.pending, 1);
    assert_eq!(
        outcome.status.open_file.as_deref(),
        Some(live.name(1).as_str())
    );
    // Ended once `finish_wait` (60 s) was over.
    let passes = outcome.status.passes;
    assert!((13..=16).contains(&passes), "{passes}");
    assert_eq!(chunk_names(&catalog, &session), [live.name(0)]);
}

#[test]
fn finish_with_nothing_new_ends_at_once() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    // The capture stopped long ago: chunk 1 is half written and does not change.
    let (outcome, recorder) = watch_and_finish(&catalog, &session, &live.dir, &clock, 30);
    assert_eq!(outcome.error, None);
    // Chunk 1 unchanged since its last write: read by the finish (as the tool left it).
    assert_eq!(recorder.appends.len(), 1);
    assert_eq!(
        chunk_names(&catalog, &session),
        [live.name(0), live.name(1)]
    );

    // A second watch, finished at once: nothing left.
    let clock = FakeClock::default();
    let (outcome, recorder) = watch_and_finish(&catalog, &session, &live.dir, &clock, 0);
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, Vec::<Option<usize>>::new());
    // The pass before the finish, and the one that ends it.
    assert_eq!(outcome.status.passes, 2);
}

/// Runs a watch of `dir` with the given tokens until it ends on its own.
fn watch_with(
    catalog: &Catalog,
    session: &SessionId,
    dir: &Path,
    clock: &FakeClock,
    stop: &CancelToken,
    finish: &CancelToken,
    recorder: &mut Recorder,
) -> WatchOutcome {
    let options = options();
    Watch {
        catalog,
        session,
        folder: dir,
        options: &options,
        settings: settings(),
        clock,
        stop,
        cancel: &CancelToken::new(),
        finish,
    }
    .run(recorder)
}

#[test]
fn finish_asked_during_an_append_appends_the_last_files_after_it() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    let l = clone(&live);
    clock.at(10, move || l.rotate(1, 10));
    // While chunk 1 is appended, the capture stops (chunk 2 complete) and the user finishes.
    let finish = CancelToken::new();
    let mut recorder = Recorder::default();
    let (f, l) = (finish.clone(), clone(&live));
    recorder.on_progress.push(Box::new(move || {
        l.close(2, 12_000);
        f.cancel();
    }));
    let stop = CancelToken::new();
    let s = stop.clone();
    clock.at(900, move || s.cancel());
    let outcome = watch_with(
        &catalog,
        &session,
        &live.dir,
        &clock,
        &stop,
        &finish,
        &mut recorder,
    );
    assert!(!stop.is_cancelled(), "the watch did not finish");
    assert_eq!(outcome.error, None);
    assert!(outcome.status.finishing);
    assert_eq!(recorder.appends, [Some(1), Some(1)]);
    assert_eq!(outcome.status.pending, 0);
    assert_eq!(
        chunk_names(&catalog, &session),
        [live.name(0), live.name(1), live.name(2)]
    );
    assert_eq!(state(&catalog, &session), SessionState::Ready);
}

#[test]
fn stop_during_a_finish_ends_the_watch_without_appending() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 3);
    let clock = FakeClock::default();
    // The capture goes on: chunk 1 changes every 5 s, so the finish waits for it.
    for at in (2..200).step_by(5) {
        let l = clone(&live);
        clock.at(at, move || l.open(1, at * 1000));
    }
    let finish = CancelToken::new();
    let f = finish.clone();
    clock.at(10, move || f.cancel());
    let stop = CancelToken::new();
    let s = stop.clone();
    clock.at(30, move || s.cancel());
    let mut recorder = Recorder::default();
    let outcome = watch_with(
        &catalog,
        &session,
        &live.dir,
        &clock,
        &stop,
        &finish,
        &mut recorder,
    );
    assert_eq!(outcome.error, None);
    assert!(outcome.status.finishing);
    assert_eq!(recorder.appends, Vec::<Option<usize>>::new());
    // Ended at the stop, before `finish_wait` (60 s) was over.
    assert!(outcome.status.passes <= 7, "{}", outcome.status.passes);
    assert_eq!(chunk_names(&catalog, &session), [live.name(0)]);
}

#[test]
fn files_that_arrive_during_the_last_append_are_left_pending() {
    let tmp = TempDir::new().unwrap();
    let (catalog, live, session) = started(&tmp, 4);
    let clock = FakeClock::default();
    let l = clone(&live);
    clock.at(5, move || l.close(1, 5_000));
    let finish = CancelToken::new();
    let f = finish.clone();
    clock.at(10, move || f.cancel());
    // The tool starts chunk 2 while the last append runs (the capture was not stopped).
    let mut recorder = Recorder::default();
    let l = clone(&live);
    recorder
        .on_progress
        .push(Box::new(move || l.close(2, 30_000)));
    let stop = CancelToken::new();
    let s = stop.clone();
    clock.at(900, move || s.cancel());
    let outcome = watch_with(
        &catalog,
        &session,
        &live.dir,
        &clock,
        &stop,
        &finish,
        &mut recorder,
    );
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, [Some(1)]);
    assert_eq!(outcome.status.pending, 1);
}

#[test]
fn a_tcpdump_ring_compressed_after_each_rotation_gives_every_chunk() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (packets, starts) = traffic(6);
    let expected = content(&catalog, &reference(&catalog, &tmp, &packets, &starts));
    // tcpdump -C -W 3 -z gzip: each closed file is replaced by its .gz (date kept), next to the
    // name the ring rewrites; the .gz of the previous lap is replaced in turn.
    let opts = SplitOptions::new(
        SplitBy::At(starts.into_iter().skip(1).collect()),
        Naming::TcpdumpRing { files: 3 },
    )
    .with_prefix("ring");
    let named = Named::new(&tmp, netsift_fixtures::split(&packets, &opts));
    let gzip = |n: &Named, i: usize, at_ms: u64| {
        let gz = netsift_fixtures::writer::gzip(&n.chunks[i].1).unwrap();
        put(&n.dir.join(format!("{}.gz", n.name(i))), &gz, at_ms);
        std::fs::remove_file(n.path(i)).unwrap();
    };
    named.rotate(0, 0);
    gzip(&named, 0, 0);
    let clock = FakeClock::default();
    let n = named.clone();
    clock.at(5, move || n.grow(1, 5_000));
    let last = named.chunks.len() - 1;
    for i in 1..last {
        let at = 10 + 80 * (i as u64 - 1);
        let n = named.clone();
        clock.at(at, move || {
            n.rotate(i, at);
            gzip(&n, i, at * 1000);
        });
        let n = named.clone();
        clock.at(at + 20, move || n.grow(i + 1, (at + 20) * 1000));
    }
    let end = 10 + 80 * (last as u64 - 1);
    let n = named.clone();
    clock.at(end, move || {
        n.close(last, end * 1000);
        gzip(&n, last, end * 1000);
    });
    let session = import_closed_dir(&catalog, &named.dir);
    assert_eq!(
        chunk_names(&catalog, &session),
        [format!("{}.gz", named.name(0))]
    );

    let (outcome, recorder) = watch_and_finish(&catalog, &session, &named.dir, &clock, end + 10);
    assert_eq!(outcome.error, None);
    assert_eq!(recorder.appends, [Some(1); 5]);
    assert_eq!(outcome.status.pending, 0);
    assert_eq!(
        chunk_names(&catalog, &session),
        (0..6)
            .map(|i| format!("{}.gz", named.name(i)))
            .collect::<Vec<_>>()
    );
    let actual = content(&catalog, &session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}

/// Replaces chunk `i` of `n` by its gzip copy dated `at_ms` (the date of the original).
fn gzip_chunk(n: &Named, i: usize, at_ms: u64) {
    let gz = netsift_fixtures::writer::gzip(&n.chunks[i].1).unwrap();
    put(&n.dir.join(format!("{}.gz", n.name(i))), &gz, at_ms);
    std::fs::remove_file(n.path(i)).unwrap();
}

#[test]
fn a_ring_compressed_in_the_second_of_its_rotation_never_reads_the_open_file() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (packets, starts) = traffic(6);
    let expected = content(&catalog, &reference(&catalog, &tmp, &packets, &starts));
    // tcpdump -C -W 3 -z gzip on a file system dated to the second: the tool closes a file and
    // opens the next one in the same second, gzip replaces the closed one 2 s later with its
    // date. ring.pcapng2.gz is then the newest and the last by name; ring.pcapng0, rewritten, is
    // the one written.
    let opts = SplitOptions::new(
        SplitBy::At(starts.into_iter().skip(1).collect()),
        Naming::TcpdumpRing { files: 3 },
    )
    .with_prefix("ring");
    let named = Named::new(&tmp, netsift_fixtures::split(&packets, &opts));
    named.close(0, 0);
    named.open(1, 1);
    gzip_chunk(&named, 0, 0);
    let clock = FakeClock::default();
    let last = named.chunks.len() - 1;
    for i in 1..last {
        let at = 10 + 80 * (i as u64 - 1);
        let n = named.clone();
        clock.at(at, move || {
            n.close(i, at * 1000);
            n.open(i + 1, at * 1000);
        });
        let n = named.clone();
        clock.at(at + 2, move || gzip_chunk(&n, i, at * 1000));
    }
    let end = 10 + 80 * (last as u64 - 1);
    let n = named.clone();
    clock.at(end, move || n.close(last, end * 1000));
    let session = import_closed_dir(&catalog, &named.dir);

    let (outcome, _) = watch_and_finish(&catalog, &session, &named.dir, &clock, end + 10);
    assert_eq!(outcome.error, None);
    assert_eq!(outcome.status.pending, 0);
    let actual = content(&catalog, &session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}

#[test]
fn a_slow_compression_of_the_last_name_never_reads_the_open_file() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    // tcpdump -G 600 -z gzip -w cap-%M.pcapng from minute 30: cap-30, cap-40, cap-50, cap-00.
    let (packets, starts) = timed_traffic(4, 30, 600);
    let expected = content(&catalog, &reference(&catalog, &tmp, &packets, &starts));
    let opts = SplitOptions::new(
        SplitBy::At(starts.into_iter().skip(1).collect()),
        Naming::TcpdumpG("cap-%M.pcapng"),
    );
    let named = Named::new(&tmp, netsift_fixtures::split(&packets, &opts));
    named.close(0, 0);
    gzip_chunk(&named, 0, 0);
    named.open(1, 1);
    let clock = FakeClock::default();
    let last = named.chunks.len() - 1;
    for i in 1..last {
        let at = 10 + 80 * (i as u64 - 1);
        let n = named.clone();
        clock.at(at, move || {
            n.close(i, at * 1000);
            n.open(i + 1, at * 1000 + 1);
        });
        // gzip takes more than a listing: its file, dated now, is the newest and (cap-50) the
        // last by name while the tool writes the next file, which does not grow meanwhile.
        let n = named.clone();
        clock.at(at + 3, move || {
            let gz = netsift_fixtures::writer::gzip(&n.chunks[i].1).unwrap();
            put(
                &n.dir.join(format!("{}.gz", n.name(i))),
                &gz[..gz.len() / 2],
                (at + 3) * 1000,
            );
        });
        let n = named.clone();
        clock.at(at + 8, move || gzip_chunk(&n, i, at * 1000));
    }
    let end = 10 + 80 * (last as u64 - 1);
    let n = named.clone();
    clock.at(end, move || n.close(last, end * 1000));
    let session = import_closed_dir(&catalog, &named.dir);

    let (outcome, recorder) = watch_and_finish(&catalog, &session, &named.dir, &clock, end + 10);
    assert_eq!(outcome.error, None);
    // While cap-50.pcapng.gz is written, the tool's file is shown as the one written.
    assert!(recorder.statuses.iter().all(|s| {
        s.open_file
            .as_deref()
            .is_none_or(|f| f.ends_with(".pcapng"))
    }));
    assert_eq!(outcome.status.pending, 0);
    let actual = content(&catalog, &session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}
