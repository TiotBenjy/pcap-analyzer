//! Watching a folder of chunks (P5.14, ADR-041): a folder that grows gives the session of a single
//! import; the file being written is never read; files that arrive during an append, or within
//! the interval, are appended together; stop, cancellation, a folder that disappears, refusals.
//!
//! The clock is simulated: a sleep advances it at once and runs the file events that fall due.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use common::{diff, dump};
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

    // Cancelled during an append: the session keeps what was read, incomplete.
    let clock = FakeClock::default();
    let l = clone(&live);
    clock.at(5, move || l.rotate(1, 5));
    let cancel = CancelToken::new();
    let mut recorder = Recorder::default();
    let c = cancel.clone();
    recorder.on_progress.push(Box::new(move || c.cancel()));
    let outcome = run(
        &catalog,
        &session,
        &live.dir,
        settings(),
        &clock,
        &CancelToken::new(),
        &cancel,
        &mut recorder,
    );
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
