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
