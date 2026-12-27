//! What an older session lacks, and the swap of a re-analyzed database (P7.13, ADR-069).

use super::*;
use crate::session::{OpenMode, Session, TABLES_ADDED_AFTER_IMPORT};

fn meta(conn: &Connection, key: &str) -> Option<String> {
    get_meta(conn, key).unwrap()
}

fn set_meta(conn: &Connection, key: &str, value: &str) {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .unwrap();
}

/// A session imported by this build, with `value` under the meta key `marker`.
fn imported(dir: &Path, file: &str, value: &str) {
    let session = Session::open_at(dir, file, OpenMode::Import).unwrap();
    set_meta(session.conn(), "marker", value);
    session
        .conn()
        .execute_batch("INSERT INTO chunks (id, path, linktypes) VALUES (0, 'a.pcap', '[1]')")
        .unwrap();
}

fn marker(dir: &Path) -> Option<String> {
    let session = Session::open(dir, OpenMode::ReadOnly).unwrap();
    meta(session.conn(), "marker")
}

#[test]
fn notes_are_read_from_the_sql_of_a_migration() {
    let m = |sql: &'static str| Migration {
        version: 1,
        name: "x",
        sql,
    };
    assert_eq!(
        note(&m("-- a\n-- reanalyze: starttls\nCREATE TABLE t (x);")),
        Some("starttls")
    );
    assert_eq!(
        note(&m("  -- reanalyze:   tls_sessions  \n")),
        Some("tls_sessions")
    );
    assert_eq!(note(&m("-- reanalyze:\n")), None);
    assert_eq!(note(&m("-- reanalyze: Bad Code\n")), None);
    assert_eq!(note(&m("CREATE TABLE t (x);")), None);
    // The migrations marked in the registry have valid codes, each one once.
    let codes: Vec<_> = SESSION_SCHEMA.migrations.iter().filter_map(note).collect();
    assert!(codes.contains(&"starttls") && codes.contains(&"tls_sessions"));
    let unique: BTreeSet<_> = codes.iter().collect();
    assert_eq!(unique.len(), codes.len());
}

/// Keys of the `features` block of each language of `ui/src/i18n/reanalyze.ts`.
fn ui_feature_labels() -> Vec<(&'static str, BTreeSet<String>)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/src/i18n/reanalyze.ts");
    let text = std::fs::read_to_string(&path).unwrap();
    let (en, fr) = text.split_once("export const reanalyzeFr").unwrap();
    let keys = |block: &str| -> BTreeSet<String> {
        let start = block.find("  features: {").unwrap();
        let body = &block[start..];
        let body = &body[..body.find("\n  },").unwrap()];
        body.lines()
            .skip(1)
            .filter_map(|line| Some(line.trim().split_once(':')?.0.to_owned()))
            .collect()
    };
    vec![("en", keys(en)), ("fr", keys(fr))]
}

#[test]
fn every_note_has_a_label_in_the_ui() {
    let mut codes: BTreeSet<&str> = SESSION_SCHEMA.migrations.iter().filter_map(note).collect();
    codes.insert(GENERATION_FEATURE);
    for (lang, labels) in ui_feature_labels() {
        for code in &codes {
            assert!(
                labels.contains(*code),
                "`-- reanalyze: {code}` has no label in ui/src/i18n/reanalyze.ts ({lang})"
            );
        }
    }
}

#[test]
fn temporary_database_names_are_exact() {
    assert_eq!(temp_db_name(42), "reanalyze-42.db");
    assert_eq!(temp_file_pid("reanalyze-42.db"), Some(42));
    for companion in ["-wal", "-shm", "-journal"] {
        assert_eq!(
            temp_file_pid(&format!("reanalyze-42.db{companion}")),
            Some(42)
        );
    }
    for other in [
        "session.db",
        "reanalyze-.db",
        "reanalyze-4a.db",
        "reanalyze-42.db-wal-shm",
        "reanalyze-42.db.tmp",
        "xreanalyze-42.db",
        "reanalyze-42",
    ] {
        assert_eq!(temp_file_pid(other), None, "{other}");
    }
}

#[test]
fn a_session_imported_by_this_build_lacks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    imported(dir.path(), SESSION_DB, "x");
    let session = Session::open(dir.path(), OpenMode::ReadOnly).unwrap();
    let conn = session.conn();
    let status = status(conn).unwrap();
    assert!(!status.is_outdated(), "{status:?}");
    assert_eq!(status.version, None);
    assert_eq!(
        meta(conn, GENERATION_KEY),
        Some(ANALYSIS_GENERATION.to_string())
    );
    let latest = SESSION_SCHEMA.migrations.last().unwrap().version;
    assert_eq!(meta(conn, SCHEMA_VERSION_KEY), Some(latest.to_string()));
    assert!(meta(conn, RUN_ID_KEY).is_some_and(|id| id.len() == 26));
}

#[test]
fn an_older_session_lists_what_it_lacks() {
    let dir = tempfile::tempdir().unwrap();
    imported(dir.path(), SESSION_DB, "x");
    let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
    let conn = session.conn();
    set_meta(conn, APP_VERSION_KEY, "0.4.0");
    let starttls = SESSION_SCHEMA
        .migrations
        .iter()
        .find(|m| note(m) == Some("starttls"))
        .unwrap()
        .version;
    // Recorded time of the import: the migrations applied after it.
    let ns: i64 = meta(conn, SCHEMA_NS_KEY).unwrap().parse().unwrap();
    conn.execute(
        "UPDATE schema_migrations SET applied_ns = ?1 WHERE version = ?2",
        params![ns + 1, starttls],
    )
    .unwrap();
    set_meta(
        conn,
        TABLES_ADDED_AFTER_IMPORT,
        "ftp_sessions,mqtt_connections",
    );
    let status = status(conn).unwrap();
    assert!(status.is_outdated());
    assert_eq!(status.version.as_deref(), Some("0.4.0"));
    assert_eq!(status.features, ["starttls"]);
    assert_eq!(
        status
            .not_run
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["ftp_sessions", "mqtt_connections"]
    );

    // A session imported before P7.13: the import time is inferred from the first migration.
    conn.execute(
        "DELETE FROM meta WHERE key IN (?1, ?2, ?3)",
        params![SCHEMA_NS_KEY, GENERATION_KEY, TABLES_ADDED_AFTER_IMPORT],
    )
    .unwrap();
    let window = i64::try_from(INFERRED_IMPORT_WINDOW.as_nanos()).unwrap();
    conn.execute(
        "UPDATE schema_migrations SET applied_ns = 1000 WHERE version <> ?1",
        [starttls],
    )
    .unwrap();
    conn.execute(
        "UPDATE schema_migrations SET applied_ns = ?1 WHERE version = ?2",
        params![1000 + window, starttls],
    )
    .unwrap();
    // Within the window: applied with the import.
    assert!(!super::status(conn).unwrap().is_outdated());
    conn.execute(
        "UPDATE schema_migrations SET applied_ns = ?1 WHERE version = ?2",
        params![1001 + window, starttls],
    )
    .unwrap();
    assert_eq!(super::status(conn).unwrap().features, ["starttls"]);

    // An older generation of the analyzers.
    set_meta(conn, GENERATION_KEY, "0");
    assert_eq!(
        super::status(conn).unwrap().features,
        ["starttls", GENERATION_FEATURE]
    );
}

/// [`replace_database`] with `limit` and `cancelled`, verifying nothing.
fn swap(dir: &Path, temp: &str, limit: Duration, cancelled: bool) -> Result<()> {
    let mut swapped = |()| {};
    replace_database::<StoreError, ()>(
        dir,
        temp,
        Swap {
            limit,
            cancelled: &|| cancelled,
            verify: &mut || Ok(()),
            swapped: &mut swapped,
        },
    )
    .map_err(|e| match e {
        SwapError::Store(e) | SwapError::Refused(e) => e,
    })
}

fn journal_mode(dir: &Path) -> String {
    Session::open(dir, OpenMode::ReadOnly)
        .unwrap()
        .conn()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn the_swap_replaces_the_database_under_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    imported(dir, SESSION_DB, "old");
    let temp = temp_db_name(7);
    imported(dir, &temp, "new");
    let old_run = Session::open(dir, OpenMode::ReadOnly)
        .unwrap()
        .conn()
        .query_row("SELECT value FROM meta WHERE key = ?1", [RUN_ID_KEY], |r| {
            r.get::<_, String>(0)
        })
        .unwrap();
    // A journal SQLite would have left next to the old database: never read with the new one.
    std::fs::write(dir.join(format!("{SESSION_DB}-journal")), b"").unwrap();
    let mut swapped = false;
    replace_database::<String, ()>(
        dir,
        &temp,
        Swap {
            limit: Duration::from_secs(5),
            cancelled: &|| false,
            verify: &mut || Ok(()),
            swapped: &mut |()| swapped = true,
        },
    )
    .unwrap();
    assert!(swapped);
    assert_eq!(marker(dir).as_deref(), Some("new"));
    for path in temp_files(dir, &temp) {
        assert!(!path.exists(), "{}", path.display());
    }
    assert!(!dir.join(format!("{SESSION_DB}-journal")).exists());
    let session = Session::open(dir, OpenMode::ReadOnly).unwrap();
    assert_ne!(meta(session.conn(), RUN_ID_KEY), Some(old_run));
    assert_eq!(journal_mode(dir), "wal");
}

#[test]
fn an_open_connection_keeps_the_old_database() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    imported(dir, SESSION_DB, "old");
    let temp = temp_db_name(8);
    imported(dir, &temp, "new");
    // A reader that stays open (a long request, a range build attached to the session).
    let reader = Session::open(dir, OpenMode::ReadOnly).unwrap();
    let err = swap(dir, &temp, Duration::from_millis(300), false).unwrap_err();
    assert!(matches!(err, StoreError::SessionBusy), "{err}");
    assert_eq!(meta(reader.conn(), "marker").as_deref(), Some("old"));
    drop(reader);
    assert_eq!(marker(dir).as_deref(), Some("old"));
    assert!(dir.join(&temp).is_file());
    // Cancelled while it waits: unchanged too; then the caller removes the temporary database.
    let reader = Session::open(dir, OpenMode::ReadOnly).unwrap();
    let err = swap(dir, &temp, Duration::from_secs(5), true).unwrap_err();
    assert!(matches!(err, StoreError::Cancelled), "{err}");
    drop(reader);
    assert_eq!(marker(dir).as_deref(), Some("old"));
    assert_eq!(journal_mode(dir), "wal");
    assert!(remove_temp(dir, &temp));
    for path in temp_files(dir, &temp) {
        assert!(!path.exists());
    }
}

#[test]
fn a_refused_verification_leaves_the_session_in_wal_mode() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    imported(dir, SESSION_DB, "old");
    let temp = temp_db_name(9);
    imported(dir, &temp, "new");
    // A reader closes while the swap waits; then the verification sees a change (an append of
    // another process finished meanwhile): nothing is replaced.
    let reader = Session::open(dir, OpenMode::ReadOnly).unwrap();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        drop(reader);
    });
    let mut verified = 0;
    let mut swapped = false;
    let err = replace_database(
        dir,
        &temp,
        Swap {
            limit: Duration::from_secs(5),
            cancelled: &|| false,
            verify: &mut || {
                verified += 1;
                Err("changed")
            },
            swapped: &mut |()| swapped = true,
        },
    )
    .unwrap_err();
    closer.join().unwrap();
    assert!(matches!(err, SwapError::Refused("changed")), "{err}");
    assert_eq!(verified, 1);
    assert!(!swapped);
    assert_eq!(marker(dir).as_deref(), Some("old"));
    // Back in WAL mode, as every session.
    assert_eq!(journal_mode(dir), "wal");
    assert!(dir.join(&temp).is_file());
}

#[test]
fn a_failed_rename_leaves_the_session_in_wal_mode() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    imported(dir, SESSION_DB, "old");
    let temp = temp_db_name(10);
    imported(dir, &temp, "new");
    // The temporary database disappears once checked: every rename fails until the limit.
    let held = dir.join("held.db");
    let err = replace_database::<String, ()>(
        dir,
        &temp,
        Swap {
            limit: Duration::from_millis(300),
            cancelled: &|| false,
            verify: &mut || {
                let _ = std::fs::rename(dir.join(&temp), &held);
                Ok(())
            },
            swapped: &mut |()| {},
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, SwapError::Store(StoreError::Io { .. })),
        "{err}"
    );
    assert_eq!(marker(dir).as_deref(), Some("old"));
    assert_eq!(journal_mode(dir), "wal");
}

#[test]
fn a_refused_rename_starts_the_whole_cycle_again() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    imported(dir, SESSION_DB, "old");
    let temp = temp_db_name(11);
    imported(dir, &temp, "new");
    let held = dir.join("held.db");
    let chunks = |dir: &Path| -> i64 {
        Connection::open(dir.join(SESSION_DB))
            .unwrap()
            .query_row("SELECT count(*) FROM chunks", [], |r| r.get(0))
            .unwrap()
    };
    // First cycle: verified, then another process appends to the session (its database out of
    // WAL mode, nothing locked) and the rename fails (the file held elsewhere). The second cycle
    // verifies again and sees the append: nothing is replaced, the append is kept.
    let mut verified = 0;
    let err = replace_database(
        dir,
        &temp,
        Swap {
            limit: Duration::from_secs(5),
            cancelled: &|| false,
            verify: &mut || {
                verified += 1;
                if verified > 1 {
                    std::fs::rename(&held, dir.join(&temp)).unwrap();
                }
                if chunks(dir) != 1 {
                    return Err("appended");
                }
                Connection::open(dir.join(SESSION_DB))
                    .unwrap()
                    .execute_batch(
                        "INSERT INTO chunks (id, path, linktypes) VALUES (1, 'b.pcap', '[1]')",
                    )
                    .unwrap();
                std::fs::rename(dir.join(&temp), &held).unwrap();
                Ok(())
            },
            swapped: &mut |()| {},
        },
    )
    .unwrap_err();
    assert!(matches!(err, SwapError::Refused("appended")), "{err}");
    assert_eq!(verified, 2);
    assert_eq!(marker(dir).as_deref(), Some("old"));
    assert_eq!(chunks(dir), 2);
    assert_eq!(journal_mode(dir), "wal");
    assert!(dir.join(&temp).is_file());
}

#[test]
fn openings_wait_for_the_swap() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join(SESSION_DB);
    imported(dir.path(), SESSION_DB, "old");
    let gate = SwapGate::try_new(&db).unwrap();
    // A second swap of the same database waits.
    assert!(SwapGate::try_new(&db).is_none());
    assert!(is_swapping(&db));
    let opener = std::thread::spawn({
        let dir = dir.path().to_path_buf();
        move || {
            let started = Instant::now();
            Session::open(&dir, OpenMode::ReadOnly).unwrap();
            started.elapsed()
        }
    });
    std::thread::sleep(Duration::from_millis(200));
    drop(gate);
    assert!(opener.join().unwrap() >= Duration::from_millis(150));
    assert!(!is_swapping(&db));
    // An opening in progress keeps a swap out until its connection is open.
    let opening = wait_swap(&db).unwrap();
    assert!(SwapGate::try_new(&db).is_none());
    drop(opening);
    assert!(SwapGate::try_new(&db).is_some());
}

/// The guard of a cycle (the write lock of the catalog) is released when its rename is refused:
/// while the swap tries again (a reader of another process keeps the old file), the other
/// sessions still write the catalog.
#[test]
fn the_catalog_is_written_while_a_refused_rename_is_tried_again() {
    use crate::catalog::{Catalog, SessionState};
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    imported(dir, SESSION_DB, "old");
    let temp = temp_db_name(12);
    imported(dir, &temp, "new");
    let held = dir.join("held.db");
    let data = tempfile::tempdir().unwrap();
    let catalog = Catalog::open(data.path()).unwrap();
    let other = Catalog::open(data.path()).unwrap();
    let session = other.create("other", &[], 0).unwrap();

    let refused = std::sync::atomic::AtomicBool::new(false);
    let written = std::thread::scope(|scope| {
        let (refused, held, temp) = (&refused, &held, &temp);
        let writer = scope.spawn(move || {
            while !refused.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            // A reader of another process keeps the old file meanwhile.
            let reader = Connection::open(dir.join(SESSION_DB)).unwrap();
            let started = Instant::now();
            other
                .set_state(&session.id, SessionState::Ready, None)
                .unwrap();
            let waited = started.elapsed();
            std::thread::sleep(Duration::from_millis(1_500));
            drop(reader);
            std::fs::rename(held, dir.join(temp)).unwrap();
            waited
        });
        let mut swapped = false;
        replace_database::<String, _>(
            dir,
            temp,
            Swap {
                limit: Duration::from_secs(10),
                cancelled: &|| false,
                verify: &mut || {
                    let lock = catalog.write_lock().map_err(|e| e.to_string())?;
                    if !refused.load(std::sync::atomic::Ordering::SeqCst) {
                        // The first rename is refused (the file held elsewhere).
                        std::fs::rename(dir.join(temp), held).unwrap();
                        refused.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    Ok(lock)
                },
                swapped: &mut |lock| {
                    lock.commit().unwrap();
                    swapped = true;
                },
            },
        )
        .unwrap();
        assert!(swapped);
        writer.join().unwrap()
    });
    assert!(written < Duration::from_secs(1), "{written:?}");
    assert_eq!(marker(dir).as_deref(), Some("new"));
}
