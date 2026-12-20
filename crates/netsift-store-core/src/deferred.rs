//! Secondary indexes built once, at the end of the import (P4.2, ADR-023).
//!
//! Maintaining every secondary index row by row was most of the writer's time on large captures
//! (the flows table alone has ten, filled in random order): the writer of an import
//! ([`crate::OpenMode::Import`]) drops them before its first record ([`defer`]), after recording
//! their definitions in `meta`, and the first end-of-import step (`indexes`, [`finalize`]) creates
//! them again, each with one sort, before the other steps read them. Unique indexes and the indexes of primary keys and
//! `UNIQUE` constraints stay: the upserts need them.
//!
//! An interrupted import leaves the definitions in `meta` and the step unmarked: the next opening
//! of the session runs it (ADR-014), like any pending step. Until then the session is complete
//! but its queries are slow.

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{Result, StoreError};
use crate::finalize::Finalizer;

/// `meta` key of the definitions of the dropped indexes (JSON array of `[name, sql]`).
pub const META_KEY: &str = "import.deferred_indexes";

/// The step `indexes`: first of every list of steps (`netsift_store::finalize::SESSION_FINALIZERS`).
pub const FINALIZER: Finalizer = Finalizer {
    // First: the secondary indexes dropped by the import (ADR-023), read by the steps after it.
    id: "indexes",
    version: 1,
    after: &[],
    fills: &[],
    reads: &[],
    run: finalize,
    // Creates whatever is recorded, deferred by this run or an earlier one.
    incremental: None,
};

/// Drops every non-unique secondary index of a session being imported or appended to and records
/// its definition (next to those still recorded by an earlier run), in one transaction. Returns the number of indexes dropped. The indexes of the tables that the
/// end-of-import steps fill ([`Finalizer::fills`] of `steps`) stay: those tables are empty
/// during the import, and a step may name its index (`INDEXED BY`) even when `indexes` failed.
pub fn defer(conn: &Connection, steps: &[Finalizer]) -> Result<usize> {
    let filled: Vec<&str> = steps.iter().flat_map(|f| f.fills.iter().copied()).collect();
    let defs: Vec<(String, String)> = conn
        .prepare(
            "SELECT name, sql, tbl_name FROM sqlite_master WHERE type = 'index' \
             AND sql IS NOT NULL AND sql NOT LIKE 'CREATE UNIQUE %' ORDER BY name",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .filter(|(_, _, table)| !filled.contains(&table.as_str()))
        .map(|(name, sql, _)| (name, sql))
        .collect();
    if defs.is_empty() {
        return Ok(0);
    }
    // Definitions still pending from an earlier run (an import or append whose step `indexes`
    // has not run yet) are kept: an append to such a session must not forget them (ADR-040).
    // An index that exists now has the definition of this build (a migration may have replaced
    // the one an older build recorded before it was interrupted): that one wins.
    let mut recorded: Vec<(String, String)> = match conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [META_KEY], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
    {
        Some(raw) => serde_json::from_str(&raw)?,
        None => Vec::new(),
    };
    for def in &defs {
        match recorded.iter_mut().find(|(name, _)| *name == def.0) {
            Some(old) => old.1.clone_from(&def.1),
            None => recorded.push(def.clone()),
        }
    }
    recorded.sort();
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| -> Result<()> {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![META_KEY, serde_json::to_string(&recorded)?],
        )?;
        for (name, _) in &defs {
            conn.execute_batch(&format!("DROP INDEX {}", quote(name)))?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            crate::finalize::commit_or_rollback(conn)?;
            Ok(defs.len())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// End-of-import step `indexes` ([`FINALIZER`], first): creates the recorded indexes that do not
/// exist, then forgets them, in the transaction of the caller. Idempotent; nothing to do on a
/// session imported without deferred indexes. The writer of an import creates them first by
/// [`build_by_parts`]: the step then only forgets them.
pub fn finalize(conn: &Connection) -> Result<()> {
    let Some(defs) = recorded(conn)? else {
        return Ok(());
    };
    for (name, sql) in defs {
        create(conn, &name, &sql)?;
    }
    conn.execute("DELETE FROM meta WHERE key = ?1", [META_KEY])?;
    Ok(())
}

/// Creates the recorded indexes that do not exist, each in its own transaction (P7.6), and
/// leaves their definitions for the step `indexes` ([`finalize`]). In one transaction, the
/// write-ahead log grows by the size of every index before any checkpoint can copy them into the
/// database (several hundred megabytes on top of the session); one index at a time, it holds at
/// most the largest one, its pages copied back by the automatic checkpoints in between. Requires
/// a writable connection outside any transaction; an index whose creation fails is left to the
/// step, which reports the error.
pub fn build_by_parts(conn: &Connection) -> Result<()> {
    let Some(defs) = recorded(conn)? else {
        return Ok(());
    };
    for (name, sql) in defs {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        // A failed commit is rolled back and ends the parts: what is left goes to the step.
        match create(conn, &name, &sql) {
            Ok(()) => crate::finalize::commit_or_rollback(conn)?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                tracing::debug!(index = %name, "deferred index left to the step: {e}");
            }
        }
    }
    Ok(())
}

/// Definitions recorded by [`defer`], if any.
fn recorded(conn: &Connection) -> Result<Option<Vec<(String, String)>>> {
    let Some(raw) = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [META_KEY], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
    else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_str(&raw)?))
}

/// Creates the recorded index `name` from its definition `sql` unless it exists.
fn create(conn: &Connection, name: &str, sql: &str) -> Result<()> {
    let exists = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1",
            [name],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if exists {
        return Ok(());
    }
    // Only a plain index definition is ever executed (one statement, `prepare` refuses a
    // tail), whatever the content of `meta`.
    if !sql.starts_with("CREATE INDEX ") {
        return Err(StoreError::InvalidValue {
            field: META_KEY,
            reason: "not an index definition",
        });
    }
    // A definition recorded by an older build whose table or column a later migration
    // removed (migrations drop indexes with `IF EXISTS`, see `schema.rs`): skipped, or the
    // step would fail at every opening and hold back the steps that come after it.
    match conn.prepare(sql) {
        Ok(mut stmt) => {
            crate::finalize::timed("indexes", name, || Ok(stmt.execute([])?))?;
        }
        Err(e) if is_missing_object(&e) => {
            tracing::warn!(index = %name, "deferred index skipped: {e}");
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// Error of preparing a recorded definition that no longer fits the schema (a table or column
/// that does not exist): the generic `SQLITE_ERROR` code, which SQLite returns for the errors of
/// the statement itself, never for those of the database (busy, locked, I/O, corruption, memory:
/// codes of their own, which fail the step and are retried at the next opening).
fn is_missing_object(e: &rusqlite::Error) -> bool {
    let code = match e {
        rusqlite::Error::SqliteFailure(f, _) => f,
        // What `prepare` returns: the same code, with the offending offset in the statement.
        rusqlite::Error::SqlInputError { error, .. } => error,
        _ => return false,
    };
    code.code == rusqlite::ErrorCode::Unknown && code.extended_code == rusqlite::ffi::SQLITE_ERROR
}

/// SQL identifier quoting.
fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{OpenMode, Session};

    fn indexes(conn: &Connection) -> Vec<(String, String)> {
        conn.prepare(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL \
             ORDER BY name",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    #[test]
    fn definitions_of_removed_tables_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
        let conn = session.conn();
        let defs = [
            ("gone_idx", "CREATE INDEX gone_idx ON gone_table (x)"),
            (
                "flows_gone",
                "CREATE INDEX flows_gone ON flows (gone_column)",
            ),
            ("flows_kept", "CREATE INDEX flows_kept ON flows (src_port)"),
        ];
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)",
            params![META_KEY, serde_json::to_string(&defs).unwrap()],
        )
        .unwrap();
        finalize(conn).unwrap();
        let names: Vec<String> = indexes(conn).into_iter().map(|(n, _)| n).collect();
        assert!(names.contains(&"flows_kept".to_owned()));
        assert!(!names.contains(&"flows_gone".to_owned()));
        assert!(crate::query::get_meta(conn, META_KEY).unwrap().is_none());
    }

    #[test]
    fn indexes_built_by_parts_are_forgotten_by_the_step() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
        let conn = session.conn();
        let all = indexes(conn);
        assert!(defer(conn, &[]).unwrap() > 0);
        let raw = crate::query::get_meta(conn, META_KEY).unwrap().unwrap();
        let mut defs: Vec<(String, String)> = serde_json::from_str(&raw).unwrap();
        // A definition whose table went is skipped, as by the step.
        defs.push((
            "gone_idx".to_owned(),
            "CREATE INDEX gone_idx ON gone_table (x)".to_owned(),
        ));
        conn.execute(
            "UPDATE meta SET value = ?2 WHERE key = ?1",
            params![META_KEY, serde_json::to_string(&defs).unwrap()],
        )
        .unwrap();
        build_by_parts(conn).unwrap();
        assert!(conn.is_autocommit(), "every part committed");
        assert_eq!(indexes(conn), all);
        assert!(crate::query::get_meta(conn, META_KEY).unwrap().is_some());
        // The step finds them all and forgets the definitions.
        conn.execute_batch("BEGIN").unwrap();
        finalize(conn).unwrap();
        conn.execute_batch("COMMIT").unwrap();
        assert_eq!(indexes(conn), all);
        assert!(crate::query::get_meta(conn, META_KEY).unwrap().is_none());
        // Nothing recorded: nothing to do.
        build_by_parts(conn).unwrap();
    }

    #[test]
    fn only_schema_errors_skip_a_definition() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
        let conn = session.conn();
        for sql in [
            "CREATE INDEX x ON gone_table (a)",
            "CREATE INDEX x ON flows (gone_column)",
        ] {
            let e = conn.prepare(sql).unwrap_err();
            assert!(is_missing_object(&e), "{sql}: {e}");
        }
        // Errors of the database, whatever their text, fail the step (retried later).
        for code in [
            rusqlite::ffi::SQLITE_BUSY,
            rusqlite::ffi::SQLITE_IOERR,
            rusqlite::ffi::SQLITE_CORRUPT,
        ] {
            let e = rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(code),
                Some("no such table: flows".to_owned()),
            );
            assert!(!is_missing_object(&e), "{code}");
        }
    }

    #[test]
    fn a_second_deferral_keeps_the_definitions_still_pending() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
        let conn = session.conn();
        let all = indexes(conn);
        let first = defer(conn, &[]).unwrap();
        assert!(first > 0);
        // An append starts before the step `indexes` ran: nothing left to drop, nothing forgotten.
        assert_eq!(defer(conn, &[]).unwrap(), 0);
        conn.execute_batch("CREATE INDEX flows_extra ON flows (src_port)")
            .unwrap();
        assert_eq!(defer(conn, &[]).unwrap(), 1);
        finalize(conn).unwrap();
        let mut expected = all;
        expected.push((
            "flows_extra".to_owned(),
            "CREATE INDEX flows_extra ON flows (src_port)".to_owned(),
        ));
        expected.sort();
        assert_eq!(indexes(conn), expected);
    }

    #[test]
    fn the_definition_of_an_existing_index_replaces_the_one_recorded_before() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
        let conn = session.conn();
        let current = indexes(conn);
        let (name, sql) = current
            .iter()
            .find(|(name, _)| name == "hosts_country")
            .cloned()
            .unwrap();
        // An older build recorded another definition under the same name, then stopped before
        // its step `indexes`; a migration of this build created the index again since.
        let old = format!("CREATE INDEX {name} ON hosts (country, ip)");
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)",
            params![META_KEY, serde_json::to_string(&[(&name, &old)]).unwrap()],
        )
        .unwrap();
        assert!(defer(conn, &[]).unwrap() > 0);
        finalize(conn).unwrap();
        let after = indexes(conn);
        assert_eq!(
            after.iter().find(|(n, _)| *n == name).map(|(_, s)| s),
            Some(&sql)
        );
        assert_eq!(after, current);
    }

    #[test]
    fn only_index_definitions_are_executed() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
        let conn = session.conn();
        for sql in [
            "DROP TABLE flows",
            "CREATE INDEX x ON flows (src_ip); DROP TABLE flows",
        ] {
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![META_KEY, serde_json::to_string(&[("x", sql)]).unwrap()],
            )
            .unwrap();
            assert!(finalize(conn).is_err(), "{sql}");
            let flows: i64 = conn
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name = 'flows'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(flows, 1, "{sql}");
        }
    }
}
