//! Catalog CRUD.

use std::path::PathBuf;

use netsift_store::{Catalog, OpenMode, SessionId, SessionInfo, SessionState, StoreError};

#[test]
fn create_get_list() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    assert!(tmp.path().join("catalog.db").is_file());
    assert!(tmp.path().join("sessions").is_dir());
    assert_eq!(catalog.list().unwrap().len(), 0);

    let sources = vec![
        PathBuf::from("/captures/a_00001_20260101000000.pcapng"),
        PathBuf::from("/captures/a_00002_20260101001000.pcapng"),
    ];
    let a = catalog.create("  first  ", &sources, 1234).unwrap();
    assert_eq!(a.name, "first");
    assert_eq!(a.sources, sources);
    assert_eq!(a.state, SessionState::Importing);
    assert_eq!(a.state_detail, None);
    assert_eq!(a.source_bytes, 1234);
    assert_eq!(a.session_bytes, 0);
    assert_eq!(a.created_ns, a.updated_ns);
    assert!(a.created_ns > 0);
    assert_eq!(catalog.get(&a.id).unwrap().as_ref(), Some(&a));

    std::thread::sleep(std::time::Duration::from_millis(2));
    let b = catalog.create("second", &[], 0).unwrap();
    assert!(b.id > a.id, "ids sort by creation time");
    let ids: Vec<SessionId> = catalog.list().unwrap().into_iter().map(|s| s.id).collect();
    assert_eq!(ids, vec![b.id, a.id.clone()], "newest first");

    // Reopening the catalog keeps everything.
    drop(catalog);
    let catalog = Catalog::open(tmp.path()).unwrap();
    assert_eq!(catalog.list().unwrap().len(), 2);
    assert_eq!(catalog.get(&a.id).unwrap().unwrap(), a);
}

#[test]
fn rename_state_and_sizes() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    let s = catalog.create("name", &[], 0).unwrap();

    catalog.rename(&s.id, "renamed").unwrap();
    catalog
        .set_state(&s.id, SessionState::Failed, Some("disk full"))
        .unwrap();
    catalog.set_sizes(&s.id, 10, 20).unwrap();
    let got = catalog.get(&s.id).unwrap().unwrap();
    assert_eq!(got.name, "renamed");
    assert_eq!(got.state, SessionState::Failed);
    assert_eq!(got.state_detail.as_deref(), Some("disk full"));
    assert_eq!((got.source_bytes, got.session_bytes), (10, 20));
    assert!(got.updated_ns >= got.created_ns);

    for state in [
        SessionState::Ready,
        SessionState::Incomplete,
        SessionState::Importing,
    ] {
        catalog.set_state(&s.id, state, None).unwrap();
        let got = catalog.get(&s.id).unwrap().unwrap();
        assert_eq!(got.state, state);
        assert_eq!(got.state_detail, None);
        assert_eq!(state.as_str().parse::<SessionState>().unwrap(), state);
    }

    for bad in ["", "   ", "a\nb", &"x".repeat(300)] {
        assert!(matches!(
            catalog.rename(&s.id, bad).unwrap_err(),
            StoreError::InvalidValue { field: "name", .. }
        ));
    }
}

#[test]
fn unknown_sessions_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    let ghost = SessionId::generate();
    assert_eq!(catalog.get(&ghost).unwrap(), None);
    for err in [
        catalog.rename(&ghost, "x").unwrap_err(),
        catalog
            .set_state(&ghost, SessionState::Ready, None)
            .unwrap_err(),
        catalog.set_sizes(&ghost, 1, 1).unwrap_err(),
        catalog.delete(&ghost).unwrap_err(),
        catalog.open_session(&ghost, OpenMode::Import).unwrap_err(),
    ] {
        assert!(matches!(err, StoreError::SessionNotFound(_)), "{err}");
    }
}

#[test]
fn create_makes_an_empty_session_ready_for_import() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    let s = catalog.create("new", &[], 0).unwrap();
    let dir = catalog.session_dir(&s.id);
    assert!(dir.join("session.db").is_file());
    assert!(dir.join("blobs").is_dir());
    drop(catalog.open_session(&s.id, OpenMode::Import).unwrap());
    drop(catalog.open_session(&s.id, OpenMode::ReadOnly).unwrap());
}

#[test]
fn open_session_does_not_recreate_missing_files() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    let no_db = catalog.create("no-db", &[], 0).unwrap();
    std::fs::remove_file(catalog.session_dir(&no_db.id).join("session.db")).unwrap();
    let no_dir = catalog.create("no-dir", &[], 0).unwrap();
    std::fs::remove_dir_all(catalog.session_dir(&no_dir.id)).unwrap();
    for id in [&no_db.id, &no_dir.id] {
        for mode in [OpenMode::Import, OpenMode::ReadWrite, OpenMode::ReadOnly] {
            let err = catalog.open_session(id, mode).unwrap_err();
            assert!(
                matches!(err, StoreError::SessionFilesMissing { .. }),
                "{err}"
            );
        }
    }
    assert!(!catalog.session_dir(&no_db.id).join("session.db").exists());
    assert!(!catalog.session_dir(&no_dir.id).exists());
}

#[test]
fn trash_left_by_an_interrupted_delete_is_cleaned_at_opening() {
    let tmp = tempfile::tempdir().unwrap();
    let leftover = tmp
        .path()
        .join("sessions")
        .join(".trash")
        .join("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    std::fs::create_dir_all(leftover.join("blobs")).unwrap();
    std::fs::write(leftover.join("session.db"), b"x").unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    assert!(!leftover.exists());
    assert_eq!(catalog.list().unwrap().len(), 0);
}

#[test]
fn delete_removes_the_session_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    let keep = catalog.create("keep", &[], 0).unwrap();
    let gone = catalog.create("gone", &[], 0).unwrap();

    let session = catalog.open_session(&gone.id, OpenMode::Import).unwrap();
    std::fs::write(session.blobs_dir().join("blob"), b"data").unwrap();
    drop(session);
    let gone_dir = catalog.session_dir(&gone.id);
    assert!(gone_dir.join("session.db").is_file());

    catalog.delete(&gone.id).unwrap();
    assert!(!gone_dir.exists());
    assert!(
        !tmp.path()
            .join("sessions/.trash")
            .join(gone.id.as_str())
            .exists()
    );
    assert_eq!(catalog.get(&gone.id).unwrap(), None);
    assert!(catalog.session_dir(&keep.id).join("session.db").is_file());
    assert_eq!(catalog.list().unwrap().len(), 1);

    // A session whose directory has disappeared can be deleted too.
    let empty = catalog.create("empty", &[], 0).unwrap();
    std::fs::remove_dir_all(catalog.session_dir(&empty.id)).unwrap();
    catalog.delete(&empty.id).unwrap();
    assert_eq!(catalog.list().unwrap().len(), 1);
}

#[test]
fn begin_append_moves_finished_sessions_only() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    let first = PathBuf::from("/captures/a");
    let s = catalog
        .create("s", std::slice::from_ref(&first), 10)
        .unwrap();
    let entry = |catalog: &Catalog| catalog.get(&s.id).unwrap().unwrap();
    // `importing`, then `failed`: refused, nothing changes.
    for state in [SessionState::Importing, SessionState::Failed] {
        catalog.set_state(&s.id, state, Some("x")).unwrap();
        assert!(!catalog.begin_append(&entry(&catalog), &first).unwrap());
        let info = entry(&catalog);
        assert_eq!(
            (info.state, info.state_detail.as_deref()),
            (state, Some("x"))
        );
    }
    for state in [SessionState::Ready, SessionState::Incomplete] {
        catalog.set_state(&s.id, state, Some("detail")).unwrap();
        let second = PathBuf::from("/captures/b");
        let before = entry(&catalog);
        assert!(catalog.begin_append(&before, &second).unwrap());
        let info = entry(&catalog);
        assert_eq!(info.state, SessionState::Importing);
        assert_eq!(info.state_detail, None);
        // A source already listed is not repeated.
        assert_eq!(info.sources, vec![first.clone(), second]);
        assert!(info.updated_ns > before.updated_ns);
        // The entry read before is stale: refused.
        assert!(
            !catalog.begin_append(&before, &first).unwrap(),
            "already importing"
        );
        // Failed before writing anything: back as it was.
        catalog.restore(&before).unwrap();
        let back = entry(&catalog);
        assert_eq!(
            (back.state, back.state_detail.clone(), back.sources.clone()),
            (state, Some("detail".to_owned()), before.sources.clone())
        );
        catalog.set_state(&s.id, state, Some("detail")).unwrap();
    }
    let ghost = SessionInfo {
        id: SessionId::generate(),
        ..entry(&catalog)
    };
    assert!(matches!(
        catalog.begin_append(&ghost, &first),
        Err(StoreError::SessionNotFound(_))
    ));
}

#[test]
fn begin_append_refuses_an_entry_changed_since_it_was_read() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    let source = PathBuf::from("/captures/a");
    let s = catalog
        .create("s", std::slice::from_ref(&source), 10)
        .unwrap();
    catalog.set_state(&s.id, SessionState::Ready, None).unwrap();
    // Read by an append that then computes what the session holds...
    let read = catalog.get(&s.id).unwrap().unwrap();
    // ... while another append starts and ends: same state, later `updated_ns`.
    let other = catalog.get(&s.id).unwrap().unwrap();
    assert!(catalog.begin_append(&other, &source).unwrap());
    catalog.set_state(&s.id, SessionState::Ready, None).unwrap();
    assert_eq!(
        catalog.get(&s.id).unwrap().unwrap().state,
        SessionState::Ready
    );
    assert!(!catalog.begin_append(&read, &source).unwrap());
    assert_eq!(
        catalog.get(&s.id).unwrap().unwrap().state,
        SessionState::Ready
    );
}

/// The write lock of a re-analysis swap (ADR-069): an append of another process that starts
/// meanwhile waits, then sees the entry the swap recorded and is refused; a lock dropped without
/// commit changes nothing.
#[test]
fn an_append_waits_for_the_write_lock_then_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let swap = Catalog::open(tmp.path()).unwrap();
    let first = PathBuf::from("/captures/a");
    let s = swap.create("s", std::slice::from_ref(&first), 10).unwrap();
    swap.set_state(&s.id, SessionState::Ready, None).unwrap();
    let before = swap.get(&s.id).unwrap().unwrap();

    // Rolled back when dropped: the entry is unchanged and the lock released.
    {
        let lock = swap.write_lock().unwrap();
        swap.set_state(&s.id, SessionState::Incomplete, None)
            .unwrap();
        drop(lock);
    }
    assert_eq!(swap.get(&s.id).unwrap().unwrap(), before);

    // Another process, its catalog open before the lock is taken.
    let other = Catalog::open(tmp.path()).unwrap();
    let lock = swap.write_lock().unwrap();
    let appender = std::thread::spawn({
        let before = before.clone();
        move || {
            let started = std::time::Instant::now();
            let begun = other.begin_append(&before, &PathBuf::from("/captures/b"));
            (begun.unwrap(), started.elapsed())
        }
    });
    std::thread::sleep(std::time::Duration::from_millis(300));
    std::thread::sleep(std::time::Duration::from_millis(2));
    swap.set_state(&s.id, SessionState::Ready, None).unwrap();
    lock.commit().unwrap();
    let (begun, waited) = appender.join().unwrap();
    assert!(!begun, "the append saw the entry the swap recorded");
    assert!(
        waited >= std::time::Duration::from_millis(250),
        "{waited:?}"
    );
    let after = swap.get(&s.id).unwrap().unwrap();
    assert_eq!(after.state, SessionState::Ready);
    assert_eq!(after.sources, vec![first]);
}

#[test]
fn a_touched_entry_refuses_the_appends_that_expected_it() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(tmp.path()).unwrap();
    let s = catalog
        .create("s", &[PathBuf::from("/captures/a")], 10)
        .unwrap();
    catalog.set_state(&s.id, SessionState::Ready, None).unwrap();
    let before = catalog.get(&s.id).unwrap().unwrap();
    catalog.touch(&s.id).unwrap();
    let after = catalog.get(&s.id).unwrap().unwrap();
    assert!(after.updated_ns > before.updated_ns);
    assert_eq!(after.state, before.state);
    assert_eq!(after.sources, before.sources);
    assert!(
        !catalog
            .begin_append(&before, &PathBuf::from("/captures/b"))
            .unwrap()
    );
    assert!(matches!(
        catalog.touch(&SessionId::generate()),
        Err(StoreError::SessionNotFound(_))
    ));
}
