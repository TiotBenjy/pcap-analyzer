//! The cache alone, with a stand-in build: file names, cancellation, panics. The builds of the
//! aggregated views are tested in `netsift-store-traffic` (`ranges/tests.rs`) and over a real
//! import in `netsift-api` (`range/aggregate_tests.rs`).

use super::*;
use crate::session::OpenMode;

/// A build that writes an empty database with its `range_meta` table.
fn build(
    _session_db: &Path,
    file: &Path,
    _range: TimeRange,
    abandoned: &(dyn Fn() -> bool + Sync),
) -> Result<()> {
    if abandoned() {
        return Err(StoreError::Cancelled);
    }
    let conn = Connection::open(file)?;
    conn.execute_batch("CREATE TABLE range_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")?;
    Ok(())
}

const BUILDER: RangeBuilder = RangeBuilder { version: 1, build };

fn session(tmp: &tempfile::TempDir) -> Session {
    Session::open(tmp.path().join("s"), OpenMode::ReadWrite).unwrap()
}

#[test]
fn a_range_is_built_once_then_opened() {
    let tmp = tempfile::tempdir().unwrap();
    let session = session(&tmp);
    let dir = tmp.path().join("ranges");
    let cache = RangeCache::new(BUILDER);
    let range = TimeRange::new(10, 20).unwrap();
    for _ in 0..2 {
        let view = cache
            .open(&session, &dir, range, &CancelFlag::new())
            .unwrap();
        assert_eq!(view.range(), range);
        assert!(is_range_db(view.conn()).unwrap());
    }
    assert_eq!(cache.builds(), 1);
    assert!(!is_range_db(session.conn()).unwrap());
    // Another version of the build writes other files.
    let other = RangeCache::new(RangeBuilder { version: 2, build });
    other
        .open(&session, &dir, range, &CancelFlag::new())
        .unwrap();
    assert_eq!(other.builds(), 1);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
}

#[test]
fn session_paths_become_read_only_uris() {
    assert_eq!(
        sqlite_uri(Path::new("/data/a b/s?#%.db")),
        "file:/data/a%20b/s%3F%23%25.db?mode=ro"
    );
    #[cfg(windows)]
    assert_eq!(
        sqlite_uri(Path::new(r"C:\Users\x\session.db")),
        "file:/C:/Users/x/session.db?mode=ro"
    );
    // Relative paths are resolved from the working directory.
    let relative = sqlite_uri(Path::new("data/session.db"));
    assert!(relative.starts_with("file:/") && relative.ends_with("/data/session.db?mode=ro"));
}

#[test]
fn a_build_that_panics_releases_its_waiters() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = RangeCache::new(BUILDER);
    let file = tmp.path().join("x.db");
    let (flight, builder) = cache.join(&file, &CancelFlag::new()).unwrap();
    assert!(builder);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = BuildGuard {
            cache: &cache,
            file: &file,
            flight: &flight,
            outcome: None,
        };
        panic!("build failure");
    }));
    assert!(result.is_err());
    assert!(cache.lock_flights().is_empty());
    assert!(matches!(
        flight.wait(&CancelFlag::new()),
        Some(Outcome::Failed(_))
    ));
}

/// Sets the time of last use of every range database of `dir` to `age` seconds after the epoch,
/// in name order plus `step` each (deterministic LRU order, whatever the clock resolution).
fn age_files(dir: &Path, age: u64) {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(EXTENSION))
        .collect();
    files.sort();
    for (i, f) in files.iter().enumerate() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(age + i as u64);
        std::fs::File::options()
            .write(true)
            .open(f)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }
}

fn db_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|r| {
            r.map(|e| e.unwrap().path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(EXTENSION))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

fn range(i: i64) -> TimeRange {
    TimeRange::new(i * 10, i * 10 + 5).unwrap()
}

#[test]
fn the_total_size_is_bounded_over_every_session() {
    let tmp = tempfile::tempdir().unwrap();
    let session = session(&tmp);
    let (one, two) = (tmp.path().join("one"), tmp.path().join("two"));
    let cache = RangeCache::new(BUILDER);
    cache
        .open(&session, &one, range(1), &CancelFlag::new())
        .unwrap();
    let size = std::fs::metadata(&db_files(&one)[0]).unwrap().len();
    // Room for two databases and a half.
    cache.set_max_total_bytes(size * 5 / 2);
    cache
        .open(&session, &one, range(2), &CancelFlag::new())
        .unwrap();
    assert_eq!(db_files(&one).len(), 2);
    age_files(&one, 1_000);
    let oldest = db_files(&one)[0].clone();
    // A third database, in another session: the least recently used one goes.
    cache
        .open(&session, &two, range(3), &CancelFlag::new())
        .unwrap();
    assert_eq!(db_files(&two).len(), 1);
    assert_eq!(db_files(&one).len(), 1);
    assert!(!oldest.exists());
    let total: u64 = [&one, &two]
        .iter()
        .flat_map(|d| db_files(d))
        .map(|f| std::fs::metadata(f).unwrap().len())
        .sum();
    assert!(total <= cache.max_total_bytes());
}

#[test]
fn a_database_read_now_is_never_evicted() {
    let tmp = tempfile::tempdir().unwrap();
    let session = session(&tmp);
    let dir = tmp.path().join("ranges");
    let cache = RangeCache::new(BUILDER);
    cache.set_max_total_bytes(1);
    let reading = cache
        .open(&session, &dir, range(1), &CancelFlag::new())
        .unwrap();
    age_files(&dir, 1_000);
    let read = db_files(&dir)[0].clone();
    cache
        .open(&session, &dir, range(2), &CancelFlag::new())
        .unwrap();
    assert!(read.exists(), "read by a request: kept above the bound");
    drop(reading);
    age_files(&dir, 1_000);
    // Unused now: the next eviction removes it (the newest one stays, alone above the bound).
    cache
        .open(&session, &dir, range(3), &CancelFlag::new())
        .unwrap();
    let files = db_files(&dir);
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(!read.exists());
}

#[test]
fn a_database_just_built_is_kept_for_its_builder_under_a_tight_bound() {
    let tmp = tempfile::tempdir().unwrap();
    let session = session(&tmp);
    let dir = tmp.path().join("ranges");
    let cache = RangeCache::new(BUILDER);
    cache.set_max_total_bytes(1);
    let first = dir.join(file_name(range(1), 7));
    // Built and published, not opened by its builder yet...
    let flight = Flight::default();
    flight.lock().waiters.push(CancelFlag::new());
    let reader = cache
        .build(&session.db_path(), &dir, &first, range(1), &flight)
        .unwrap();
    age_files(&dir, 1_000);
    // ...when a concurrent build of another range evicts everything it can.
    cache
        .open(&session, &dir, range(2), &CancelFlag::new())
        .unwrap();
    assert!(first.is_file(), "evicted before its builder opened it");
    let view = RangeView::open(&first, &session.db_path(), range(1), reader).unwrap();
    drop(view);
    age_files(&dir, 1_000);
    cache
        .open(&session, &dir, range(3), &CancelFlag::new())
        .unwrap();
    assert!(!first.exists(), "unused once read: evicted");
}

#[test]
fn concurrent_builds_under_a_tight_bound_all_succeed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ranges");
    drop(session(&tmp));
    let cache = Arc::new(RangeCache::new(BUILDER));
    cache.set_max_total_bytes(1);
    let requests: Vec<_> = (0..4)
        .map(|t| {
            let (cache, dir, path) = (Arc::clone(&cache), dir.clone(), tmp.path().join("s"));
            std::thread::spawn(move || {
                let session = Session::open(path, OpenMode::ReadWrite).unwrap();
                for i in 0..8 {
                    cache
                        .open(&session, &dir, range(t * 8 + i), &CancelFlag::new())
                        .map(|_| ())?;
                }
                Ok::<(), StoreError>(())
            })
        })
        .collect();
    for r in requests {
        r.join().unwrap().unwrap();
    }
}

#[test]
fn a_database_alone_above_the_bound_is_published_and_served() {
    let tmp = tempfile::tempdir().unwrap();
    let session = session(&tmp);
    let dir = tmp.path().join("ranges");
    let cache = RangeCache::new(BUILDER);
    cache.set_max_total_bytes(1);
    let view = cache
        .open(&session, &dir, range(1), &CancelFlag::new())
        .unwrap();
    assert!(is_range_db(view.conn()).unwrap());
    drop(view);
    assert_eq!(db_files(&dir).len(), 1);
    // Opened again without a build: still there until the next eviction.
    cache
        .open(&session, &dir, range(1), &CancelFlag::new())
        .unwrap();
    assert_eq!(cache.builds(), 1);
}

#[test]
fn databases_of_earlier_runs_count_through_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let session = session(&tmp);
    let root = tmp.path().join("sessions");
    let earlier = root.join("earlier").join("ranges");
    std::fs::create_dir_all(&earlier).unwrap();
    let old = earlier.join("1_2_0000000000000000.db");
    std::fs::File::create(&old)
        .unwrap()
        .set_len(1 << 20)
        .unwrap();
    let partial_of_another_run = earlier.join("1_2_0000000000000000.7-0000.db.partial");
    std::fs::write(&partial_of_another_run, b"x").unwrap();
    let ours = root.join("now").join("ranges");
    std::fs::create_dir_all(ours.parent().unwrap()).unwrap();
    let cache = RangeCache::new(BUILDER);
    cache.set_max_total_bytes(1 << 20);
    cache.set_root(root.clone(), "ranges");
    cache
        .open(&session, &ours, range(1), &CancelFlag::new())
        .unwrap();
    assert!(!old.exists(), "unused database of an earlier run removed");
    assert!(
        partial_of_another_run.exists(),
        "a recent partial file is never touched"
    );
    assert_eq!(db_files(&ours).len(), 1);
}

/// A build that runs until it is abandoned (at most 10 s).
fn slow_build(
    _session_db: &Path,
    file: &Path,
    _range: TimeRange,
    abandoned: &(dyn Fn() -> bool + Sync),
) -> Result<()> {
    std::fs::write(file, b"partial").map_err(|e| StoreError::io(file, e))?;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if abandoned() {
            return Err(StoreError::Cancelled);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Err(StoreError::RangeBuild("never abandoned".to_owned()))
}

#[test]
fn a_shutdown_stops_running_and_queued_builds() {
    let tmp = tempfile::tempdir().unwrap();
    let session = session(&tmp);
    let dir = tmp.path().join("ranges");
    let cache = Arc::new(RangeCache::new(RangeBuilder {
        version: 1,
        build: slow_build,
    }));
    // Two builds run (`MAX_BUILDS`), one waits for its turn, one request waits for a running one.
    let requests: Vec<_> = [1, 2, 3, 1]
        .into_iter()
        .map(|i| {
            let (cache, dir, path) = (Arc::clone(&cache), dir.clone(), tmp.path().join("s"));
            std::thread::spawn(move || {
                let session = Session::open(path, OpenMode::ReadWrite).unwrap();
                cache
                    .open(&session, &dir, range(i), &CancelFlag::new())
                    .map(|_| ())
            })
        })
        .collect();
    let start = std::time::Instant::now();
    while cache.active_builds() < 3 {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "builds not started"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    cache.shutdown();
    assert!(cache.wait_idle(Duration::from_secs(5)));
    for r in requests {
        assert!(matches!(r.join().unwrap(), Err(StoreError::Cancelled)));
    }
    assert_eq!(cache.active_builds(), 0);
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "nothing left in the directory: it can be removed"
    );
    // No new build once stopped.
    assert!(matches!(
        cache.open(&session, &dir, range(4), &CancelFlag::new()),
        Err(StoreError::Cancelled)
    ));
    assert_eq!(cache.builds(), 2);
}
