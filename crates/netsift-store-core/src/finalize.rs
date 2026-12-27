//! End-of-import steps of the analyzers (ADR-014): cross-shard pairing, derived tables, search
//! indexes. They run once every record is written, on the writer connection, in the order of
//! the list they are given: `netsift_store::finalize::SESSION_FINALIZERS`, assembled by
//! `netsift-store` from the steps of the core ([`crate::deferred::FINALIZER`]) and of the crates
//! of groups, each declared next to its tables (ADR-036).
//!
//! A `meta` marker ([`MARKER_KEY`]: `id:version` of every step done, comma separated) records
//! what ran, so that [`run_steps`] only runs the missing steps: after an interrupted import
//! (crash, `STOP_LIMIT` exceeded, session recovered as `incomplete`), after a failed step, or
//! when a new version of a step comes with an update. A failed step never fails the import: it
//! is reported, its marker stays absent, and the next run (at the next opening of the session)
//! tries again.
//!
//! After an append (ADR-040), a step that has an incremental form ([`Finalizer::incremental`]) and
//! was done before the append derives only what the new rows change, from the base the append
//! recorded ([`crate::append::AppendBase`], P6.7); the others run again over the whole session.
//!
//! Cost: each step is set-based SQL over its own tables (the DNS one is linear in the
//! transactions, plus one indexed lookup per group query). [`run_steps`]
//! reports the step running and the number of steps done: the writer publishes it, and the
//! import reports a `finalizing` phase while the steps run (P4.8).

use rusqlite::{Connection, OptionalExtension, params};

use crate::append::AppendBase;
use crate::error::Result;

/// End-of-import step of an analyzer.
#[derive(Debug, Clone, Copy)]
pub struct Finalizer {
    /// Stable identifier (the analyzer id).
    pub id: &'static str,
    /// Bumped when the step changes in a way that existing sessions must replay.
    pub version: u32,
    /// Steps that must have succeeded before this one runs (their ids).
    pub after: &'static [&'static str],
    /// Tables the step fills from `reads` (their indexes are never deferred, ADR-023). On a
    /// session upgraded after its import (ADR-013), they leave
    /// [`crate::session::TABLES_ADDED_AFTER_IMPORT`] once filled, unless one of
    /// `reads` is still listed there (its analyzer did not run: nothing to derive).
    pub fills: &'static [&'static str],
    /// Tables the step derives its content from.
    pub reads: &'static [&'static str],
    /// The step, run inside a transaction (it must not control transactions itself).
    /// Idempotent, independent of the arrival order of the records.
    pub run: fn(&Connection) -> Result<()>,
    /// Incremental form of `run` after an append (P6.7), same transaction: given what the session
    /// held when the append started ([`AppendBase`]), with the step done then, it derives only what
    /// the rows added since change, and leaves the tables `run` would leave. `None`: the step runs
    /// in full after every append.
    pub incremental: Option<fn(&Connection, &AppendBase) -> Result<()>>,
}

impl Finalizer {
    /// `id:version`, recorded under [`MARKER_KEY`] once the step is done.
    pub fn marker(&self) -> String {
        format!("{}:{}", self.id, self.version)
    }

    /// True when the current version of the step is recorded as done. Readers of a table that
    /// only a step fills fall back to its sources while it is not (session served read-only before
    /// its steps ran, or a failed step): slower, never wrong (ADR-023).
    pub fn done(&self, conn: &Connection) -> Result<bool> {
        Ok(finalizers_done(conn)?.contains(&self.marker()))
    }
}

/// `meta` key of the steps done.
pub const MARKER_KEY: &str = "finalizers";

/// Runs `part` of the step `step` and logs its wall-clock time at debug level (target
/// `netsift_store_core::finalize`), so that a long step can be split by its parts
/// (`RUST_LOG=netsift_store_core::finalize=debug netsift bench ingest|steps`).
pub fn timed<T>(step: &str, part: &str, run: impl FnOnce() -> Result<T>) -> Result<T> {
    let started = std::time::Instant::now();
    let result = run();
    tracing::debug!(
        step,
        part,
        ms = started.elapsed().as_millis(),
        "end-of-import part"
    );
    result
}

/// Progress of [`run_steps`], reported before each step and once at the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepProgress {
    /// Steps finished (run, failed or skipped) out of `total`.
    pub done: usize,
    /// Steps that were pending when the run started.
    pub total: usize,
    /// Identifier of the step running ([`Finalizer::id`]); `None` once every step is finished.
    pub step: Option<&'static str>,
}

/// Outcome of [`run_steps`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FinalizeReport {
    /// Steps run now and recorded as done.
    pub ran: Vec<&'static str>,
    /// Steps that failed (rolled back, marker absent), with the error message.
    pub failed: Vec<(&'static str, String)>,
    /// Steps not run because a step they come after is not done.
    pub skipped: Vec<&'static str>,
    /// Wall-clock time of every step run (succeeded or failed), in order.
    pub timings: Vec<(&'static str, std::time::Duration)>,
    /// Steps run from the base of an append ([`Finalizer::incremental`]), in order.
    pub incremental: Vec<&'static str>,
    /// The run stopped before its pending steps because an append started meanwhile
    /// ([`run_steps_unless_appending`]): its writer runs them.
    pub stopped: bool,
}

impl FinalizeReport {
    pub fn is_complete(&self) -> bool {
        self.failed.is_empty() && self.skipped.is_empty() && !self.stopped
    }
}

/// Memory of the terms an FTS5 table holds before writing them as a segment, while
/// [`rebuild_search_index`] runs (FTS5 option `hashsize`).
pub const REBUILD_HASH_SIZE: i64 = 64 * 1024 * 1024;

/// Default of the FTS5 option `hashsize` (1 MiB, `FTS5_DEFAULT_HASHSIZE` of SQLite).
pub const FTS5_DEFAULT_HASH_SIZE: i64 = 1024 * 1024;

/// Rebuilds the FTS5 index `table` (external content) from its content table, in the
/// transaction of the caller, with [`REBUILD_HASH_SIZE`] of pending terms instead of 1 MiB:
/// fewer and larger segments to write and merge (P7.6: 2.4 s instead of 4.8 s for `dns_fts` on the
/// bench). The option is then set back, by the same FTS5 command, to its former value (read in
/// the `<table>_config` shadow table), else to the default: the inserts of later transactions
/// (an append) keep the small buffer.
pub fn rebuild_search_index(conn: &Connection, table: &str) -> Result<()> {
    let quoted = format!("\"{}\"", table.replace('"', "\"\""));
    let config = format!("\"{}\"", format!("{table}_config").replace('"', "\"\""));
    let former: i64 = conn
        .query_row(
            &format!("SELECT v FROM {config} WHERE k = 'hashsize'"),
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(FTS5_DEFAULT_HASH_SIZE);
    let set = format!("INSERT INTO {quoted} ({quoted}, rank) VALUES ('hashsize', ?1)");
    conn.execute(&set, [REBUILD_HASH_SIZE])?;
    conn.execute(
        &format!("INSERT INTO {quoted} ({quoted}) VALUES ('rebuild')"),
        [],
    )?;
    conn.execute(&set, [former])?;
    Ok(())
}

/// Runs `run` with the indexes of `table` that hold one of `columns` dropped, then creates them
/// again from their definitions, in the transaction of the caller (P7.6): for a step that writes
/// those columns on most rows, one sort per index instead of moving an entry of each index for
/// every row written. Nothing is dropped when `run` fails: the transaction is rolled back.
pub fn with_indexes_dropped<T>(
    conn: &Connection,
    table: &str,
    columns: &[&str],
    run: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let columns = serde_json::to_string(columns)?;
    let defs: Vec<(String, String)> = conn
        .prepare(
            "SELECT m.name, m.sql FROM sqlite_master m \
             WHERE m.type = 'index' AND m.tbl_name = ?1 AND m.sql IS NOT NULL \
             AND EXISTS (SELECT 1 FROM pragma_index_xinfo(m.name) x \
                         WHERE x.name IN (SELECT value FROM json_each(?2))) \
             ORDER BY m.name",
        )?
        .query_map(params![table, columns], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (name, _) in &defs {
        conn.execute_batch(&format!("DROP INDEX \"{}\"", name.replace('"', "\"\"")))?;
    }
    let out = run()?;
    for (_, sql) in &defs {
        conn.execute_batch(sql)?;
    }
    Ok(out)
}

/// Commits the transaction opened by `BEGIN IMMEDIATE`, or rolls it back when the commit fails
/// (deferred constraint, full disk, I/O error): SQLite keeps the transaction open after a failed
/// `COMMIT`, and the next `BEGIN` of the connection would fail ("cannot start a transaction
/// within a transaction").
pub fn commit_or_rollback(conn: &Connection) -> Result<()> {
    if let Err(e) = conn.execute_batch("COMMIT") {
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        return Err(e.into());
    }
    Ok(())
}

/// Markers of the steps done (`id:version`), from `meta`.
pub fn finalizers_done(conn: &Connection) -> Result<Vec<String>> {
    let value: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [MARKER_KEY], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(value
        .unwrap_or_default()
        .split(',')
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
        .collect())
}

/// True when step `id` is recorded as done in version `version` or a later one: for the readers
/// of a table that a later version of the step still fills the same way (the roles of `servers`
/// since version 2), so that a session waiting for the replay of a newer version keeps reading it.
pub fn step_done_since(conn: &Connection, id: &str, version: u32) -> Result<bool> {
    Ok(finalizers_done(conn)?.iter().any(|m| {
        m.split_once(':')
            .is_some_and(|(step, v)| step == id && v.parse::<u32>().is_ok_and(|v| v >= version))
    }))
}

/// True when every step of `steps` is recorded as done.
pub fn steps_complete(conn: &Connection, steps: &[Finalizer]) -> Result<bool> {
    let done = finalizers_done(conn)?;
    Ok(steps.iter().all(|f| done.contains(&f.marker())))
}

/// Runs the steps of `steps` that are not recorded as done, in order, each in its own transaction
/// with its marker, calling `progress` before each pending step and once after the last one
/// (`step` = `None`, `done` = `total`). Idempotent: a second call does nothing. Errors of a step
/// are reported in the result; only an error outside the steps (reading `meta`) is returned.
/// Requires a writable connection outside any transaction. A step owed by an append runs from its
/// base when it can ([`Finalizer::incremental`]).
pub fn run_steps(
    conn: &Connection,
    steps: &[Finalizer],
    progress: &mut dyn FnMut(StepProgress),
) -> Result<FinalizeReport> {
    run_steps_with(conn, steps, progress, false, &|| false)
}

/// [`run_steps`] that stops before the next step once `stop` returns true (`stopped` in the
/// report): the writer of a run whose database is discarded (a cancelled re-analysis, ADR-069).
pub fn run_steps_until(
    conn: &Connection,
    steps: &[Finalizer],
    progress: &mut dyn FnMut(StepProgress),
    stop: &dyn Fn() -> bool,
) -> Result<FinalizeReport> {
    run_steps_with(conn, steps, progress, false, stop)
}

/// [`run_steps`] for an opening of the session (ADR-014, ADR-040): stops before the next step as
/// soon as an append runs (`import.append_running`), checked in the transaction of each step,
/// which holds the write lock from its start: an append that starts after a check
/// (`append::begin`, which takes the same lock) only does so once that step is committed, and no
/// step of the opening runs while its writer writes (`stopped` in the report).
pub fn run_steps_unless_appending(
    conn: &Connection,
    steps: &[Finalizer],
) -> Result<FinalizeReport> {
    run_steps_with(conn, steps, &mut |_| {}, true, &|| false)
}

fn run_steps_with(
    conn: &Connection,
    steps: &[Finalizer],
    progress: &mut dyn FnMut(StepProgress),
    unless_appending: bool,
    stop: &dyn Fn() -> bool,
) -> Result<FinalizeReport> {
    let mut done = finalizers_done(conn)?;
    let mut report = FinalizeReport::default();
    let total = steps.iter().filter(|s| !done.contains(&s.marker())).count();
    let mut finished = 0;
    for step in steps {
        let marker = step.marker();
        if done.contains(&marker) {
            continue;
        }
        if stop() {
            report.stopped = true;
            break;
        }
        let ready = step.after.iter().all(|dep| {
            steps
                .iter()
                .any(|s| s.id == *dep && done.contains(&s.marker()))
        });
        if !ready {
            report.skipped.push(step.id);
            finished += 1;
            continue;
        }
        progress(StepProgress {
            done: finished,
            total,
            step: Some(step.id),
        });
        let started = std::time::Instant::now();
        if !unless_appending && step.id == crate::deferred::FINALIZER.id {
            // The writer of a run: one index per transaction, so that the write-ahead log never
            // holds them all (P7.6); the step then only forgets their definitions. An opening
            // keeps a single transaction, which an append starting meanwhile waits for.
            // On an error, the step creates what is missing and reports it.
            if let Err(e) = crate::deferred::build_by_parts(conn) {
                tracing::debug!("indexes left to the step: {e}");
            }
        }
        let outcome = run_one(conn, step, unless_appending);
        match outcome {
            Ok(Outcome::Ran {
                markers,
                incremental,
            }) => {
                report.timings.push((step.id, started.elapsed()));
                done = markers;
                report.ran.push(step.id);
                if incremental {
                    report.incremental.push(step.id);
                }
            }
            Ok(Outcome::AlreadyDone { markers }) => done = markers,
            Ok(Outcome::Appending) => {
                report.stopped = true;
                break;
            }
            Err(e) => {
                report.timings.push((step.id, started.elapsed()));
                report.failed.push((step.id, e.to_string()));
            }
        }
        finished += 1;
    }
    progress(StepProgress {
        done: finished,
        total,
        step: None,
    });
    Ok(report)
}

/// What [`run_one`] did.
enum Outcome {
    /// The step ran (from the base of an append when `incremental`); `markers` are those now
    /// recorded.
    Ran {
        markers: Vec<String>,
        incremental: bool,
    },
    /// Another connection ran it meanwhile.
    AlreadyDone { markers: Vec<String> },
    /// An append runs: nothing done.
    Appending,
}

/// Runs one step in a transaction that takes the write lock first, with what it reads of `meta`
/// (markers, bases of appends) read inside it.
fn run_one(conn: &Connection, step: &Finalizer, unless_appending: bool) -> Result<Outcome> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| -> Result<Outcome> {
        if unless_appending && crate::append::is_running(conn)? {
            return Ok(Outcome::Appending);
        }
        let done = finalizers_done(conn)?;
        let marker = step.marker();
        if done.contains(&marker) {
            return Ok(Outcome::AlreadyDone { markers: done });
        }
        let base = crate::append::base_of(conn, step)?;
        let incremental = if let (Some(run), Some(base)) = (step.incremental, &base) {
            run(conn, base)?;
            true
        } else {
            (step.run)(conn)?;
            false
        };
        crate::append::forget_step(conn, step.id)?;
        unlist_filled(conn, step)?;
        // Older versions of the same step are replaced by the new marker.
        let mut markers: Vec<String> = done
            .into_iter()
            .filter(|m| m.split(':').next() != Some(step.id))
            .collect();
        markers.push(marker);
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![MARKER_KEY, markers.join(",")],
        )?;
        Ok(Outcome::Ran {
            markers,
            incremental,
        })
    })();
    match result {
        Ok(outcome @ Outcome::Ran { .. }) => {
            commit_or_rollback(conn)?;
            Ok(outcome)
        }
        Ok(other) => {
            let _ = conn.execute_batch("ROLLBACK");
            Ok(other)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Removes the tables a step filled from the "added after the import" list (see
/// [`Finalizer::fills`]), in the transaction of the step.
fn unlist_filled(conn: &Connection, step: &Finalizer) -> Result<()> {
    use crate::session::{TABLES_ADDED_AFTER_IMPORT, tables_added_after_import};
    let mut tables = tables_added_after_import(conn)?;
    if step.fills.is_empty() || step.reads.iter().any(|t| tables.contains(*t)) {
        return Ok(());
    }
    let before = tables.len();
    tables.retain(|t| !step.fills.contains(&t.as_str()));
    if tables.len() == before {
        return Ok(());
    }
    if tables.is_empty() {
        conn.execute(
            "DELETE FROM meta WHERE key = ?1",
            [TABLES_ADDED_AFTER_IMPORT],
        )?;
    } else {
        let value = tables.into_iter().collect::<Vec<_>>().join(",");
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![TABLES_ADDED_AFTER_IMPORT, value],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreError;
    use crate::session::{OpenMode, Session};

    fn session() -> (tempfile::TempDir, Session) {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
        (dir, session)
    }

    fn ok(conn: &Connection) -> Result<()> {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('ok.count', '1') \
             ON CONFLICT (key) DO UPDATE SET value = value + 1",
            [],
        )?;
        Ok(())
    }

    fn fails(conn: &Connection) -> Result<()> {
        conn.execute("INSERT INTO meta (key, value) VALUES ('half', 'done')", [])?;
        Err(StoreError::InvalidValue {
            field: "test",
            reason: "failing step",
        })
    }

    fn meta(conn: &Connection, key: &str) -> Option<String> {
        crate::query::get_meta(conn, key).unwrap()
    }

    #[test]
    fn a_failed_step_is_rolled_back_and_retried_and_blocks_its_dependents() {
        let (_dir, session) = session();
        let conn = session.conn();
        let steps = [
            Finalizer {
                id: "first",
                version: 1,
                after: &[],
                fills: &[],
                reads: &[],
                run: ok,
                incremental: None,
            },
            Finalizer {
                id: "broken",
                version: 1,
                after: &[],
                fills: &[],
                reads: &[],
                run: fails,
                incremental: None,
            },
            Finalizer {
                id: "dependent",
                version: 1,
                after: &["broken"],
                fills: &[],
                reads: &[],
                run: ok,
                incremental: None,
            },
        ];
        let mut seen = Vec::new();
        let report = run_steps(conn, &steps, &mut |p| seen.push(p)).unwrap();
        assert_eq!(report.ran, vec!["first"]);
        // Progress: before each step run, skipped steps counted as finished, then the end.
        let p = |done, step| StepProgress {
            done,
            total: 3,
            step,
        };
        assert_eq!(
            seen,
            vec![p(0, Some("first")), p(1, Some("broken")), p(3, None)]
        );
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].0, "broken");
        assert_eq!(report.skipped, vec!["dependent"]);
        assert_eq!(meta(conn, "half"), None, "rolled back");
        assert_eq!(meta(conn, MARKER_KEY).as_deref(), Some("first:1"));

        // Next opening: the step is fixed; only the missing ones run.
        let fixed = [
            steps[0],
            Finalizer {
                run: ok,
                ..steps[1]
            },
            steps[2],
        ];
        let mut seen = Vec::new();
        let report = run_steps(conn, &fixed, &mut |p| seen.push(p)).unwrap();
        assert_eq!(report.ran, vec!["broken", "dependent"]);
        // Only the pending steps count.
        assert_eq!(seen.first().map(|p| (p.done, p.total)), Some((0, 2)));
        assert_eq!(seen.last().map(|p| (p.done, p.step)), Some((2, None)));
        assert_eq!(meta(conn, "ok.count").as_deref(), Some("3"));
        assert_eq!(
            meta(conn, MARKER_KEY).as_deref(),
            Some("first:1,broken:1,dependent:1")
        );
    }

    #[test]
    fn a_step_is_done_since_a_version_when_any_later_version_is_recorded() {
        let (_dir, session) = session();
        let conn = session.conn();
        let set = |markers: &str| {
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![MARKER_KEY, markers],
            )
            .unwrap();
        };
        assert!(!step_done_since(conn, "servers", 2).unwrap(), "no marker");
        set("dns:1,servers:2,objects:1");
        assert!(step_done_since(conn, "servers", 2).unwrap());
        assert!(step_done_since(conn, "servers", 1).unwrap());
        assert!(!step_done_since(conn, "servers", 3).unwrap());
        let servers = Finalizer {
            id: "servers",
            version: 3,
            after: &[],
            fills: &[],
            reads: &[],
            run: ok,
            incremental: None,
        };
        assert!(!servers.done(conn).unwrap(), "the current version is 3");
        set("servers:10");
        assert!(
            step_done_since(conn, "servers", 3).unwrap(),
            "compared as numbers"
        );
        // Another step with the same prefix, a malformed version: not this step.
        set("servers_extra:5,servers:x,servers");
        assert!(!step_done_since(conn, "servers", 1).unwrap());
        assert!(!step_done_since(conn, "nope", 0).unwrap());
    }

    fn record(conn: &Connection, key: &str) -> Result<()> {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, '1') \
             ON CONFLICT (key) DO UPDATE SET value = value + 1",
            [key],
        )?;
        Ok(())
    }

    fn full(conn: &Connection) -> Result<()> {
        record(conn, "full")
    }

    fn since(conn: &Connection, base: &AppendBase) -> Result<()> {
        record(conn, &format!("since.{}", base.chunk))
    }

    const STEP: Finalizer = Finalizer {
        id: "step",
        version: 1,
        after: &[],
        fills: &[],
        reads: &[],
        run: full,
        incremental: Some(since),
    };

    #[test]
    fn a_step_done_before_an_append_runs_from_its_base() {
        let (_dir, session) = session();
        let conn = session.conn();
        let plain = Finalizer {
            id: "plain",
            incremental: None,
            ..STEP
        };
        let steps = [STEP, plain];
        run_steps(conn, &steps, &mut |_| {}).unwrap();
        assert_eq!(meta(conn, "full").as_deref(), Some("2"));
        crate::append::begin(conn, false, 1).unwrap();
        assert!(meta(conn, crate::append::BASES_KEY).is_some());
        let report = run_steps(conn, &steps, &mut |_| {}).unwrap();
        assert_eq!(report.ran, ["step", "plain"]);
        assert_eq!(report.incremental, ["step"]);
        assert_eq!(meta(conn, "since.1").as_deref(), Some("1"));
        assert_eq!(meta(conn, "full").as_deref(), Some("3"), "plain in full");
        assert_eq!(
            meta(conn, crate::append::BASES_KEY),
            None,
            "every entry used"
        );

        // A step not done when an append starts (failed, new version) has no base: in full.
        conn.execute(
            "UPDATE meta SET value = 'plain:1' WHERE key = ?1",
            [MARKER_KEY],
        )
        .unwrap();
        crate::append::begin(conn, false, 2).unwrap();
        let report = run_steps(conn, &steps, &mut |_| {}).unwrap();
        assert_eq!(report.ran, ["step", "plain"]);
        assert_eq!(report.incremental, Vec::<&str>::new());
        assert_eq!(meta(conn, "full").as_deref(), Some("5"));
    }

    #[test]
    fn a_step_owed_by_an_earlier_append_keeps_its_older_base() {
        let (_dir, session) = session();
        let conn = session.conn();
        let other = Finalizer {
            id: "other",
            ..STEP
        };
        let steps = [STEP, other];
        run_steps(conn, &steps, &mut |_| {}).unwrap();
        let set_next_frame = |n: &str| {
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![crate::append::NEXT_FRAME_KEY, n],
            )
            .unwrap();
        };
        set_next_frame("100");
        crate::append::begin(conn, false, 1).unwrap();
        // The first append ended (next frame written) and only `other` ran since, then another
        // append starts: `step` still owes the rows from the first base.
        set_next_frame("150");
        run_steps(conn, &steps[1..], &mut |_| {}).unwrap();
        crate::append::begin(conn, false, 2).unwrap();
        let report = run_steps(conn, &steps, &mut |_| {}).unwrap();
        assert_eq!(report.incremental, ["step", "other"]);
        assert_eq!(meta(conn, "since.1").as_deref(), Some("2"));
        assert_eq!(meta(conn, "since.2").as_deref(), Some("1"));

        // After an interrupted run (no next frame index), what was owed runs in full.
        run_steps(conn, &steps[1..], &mut |_| {}).unwrap();
        conn.execute("DELETE FROM meta WHERE key = ?1", [MARKER_KEY])
            .unwrap();
        run_steps(conn, &steps[1..], &mut |_| {}).unwrap();
        set_next_frame("200");
        crate::append::begin(conn, false, 3).unwrap();
        let owed = meta(conn, crate::append::BASES_KEY).unwrap();
        assert!(
            owed.contains("\"other:1\"") && !owed.contains("\"step:1\""),
            "{owed}"
        );
        conn.execute(
            "DELETE FROM meta WHERE key = ?1",
            [crate::append::NEXT_FRAME_KEY],
        )
        .unwrap();
        crate::append::begin(conn, false, 4).unwrap();
        assert_eq!(meta(conn, crate::append::BASES_KEY), None);
        let report = run_steps(conn, &steps, &mut |_| {}).unwrap();
        assert_eq!(report.incremental, Vec::<&str>::new());
    }

    #[test]
    fn an_opening_stops_its_steps_once_an_append_started() {
        // The first step ends just as an append begins (it takes the write lock once the step
        // commits): the next steps are left to its writer.
        fn starts_an_append(conn: &Connection) -> Result<()> {
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, '1')",
                [crate::append::RUNNING_KEY],
            )?;
            Ok(())
        }
        let (_dir, session) = session();
        let conn = session.conn();
        let steps = [
            Finalizer {
                id: "first",
                run: starts_an_append,
                incremental: None,
                ..STEP
            },
            Finalizer {
                id: "second",
                incremental: None,
                ..STEP
            },
        ];
        let report = run_steps_unless_appending(conn, &steps).unwrap();
        assert_eq!(report.ran, ["first"]);
        assert!(report.stopped && !report.is_complete());
        assert_eq!(meta(conn, "full"), None);
        // The writer of the append runs them whatever the flag.
        let report = run_steps(conn, &steps, &mut |_| {}).unwrap();
        assert_eq!(report.ran, ["second"]);
        assert_eq!(meta(conn, "full").as_deref(), Some("1"));
    }

    #[test]
    fn a_new_version_replays_the_step() {
        let (_dir, session) = session();
        let conn = session.conn();
        let v1 = [Finalizer {
            id: "step",
            version: 1,
            after: &[],
            fills: &[],
            reads: &[],
            run: ok,
            incremental: None,
        }];
        run_steps(conn, &v1, &mut |_| {}).unwrap();
        let v2 = [Finalizer {
            version: 2,
            ..v1[0]
        }];
        assert_eq!(run_steps(conn, &v2, &mut |_| {}).unwrap().ran, vec!["step"]);
        assert_eq!(meta(conn, MARKER_KEY).as_deref(), Some("step:2"));
    }

    #[test]
    fn a_search_index_is_rebuilt_without_keeping_its_larger_hash() {
        let (_dir, session) = session();
        let conn = session.conn();
        conn.execute_batch(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
             CREATE VIRTUAL TABLE notes_fts USING fts5 (
                 body, content = 'notes', content_rowid = 'id', tokenize = 'trigram');
             INSERT INTO notes (body) VALUES ('example.com'), ('other.net'), ('Example.org');",
        )
        .unwrap();
        rebuild_search_index(conn, "notes_fts").unwrap();
        let ids: Vec<i64> = conn
            .prepare("SELECT rowid FROM notes_fts WHERE notes_fts MATCH '\"xampl\"' ORDER BY rowid")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(ids, [1, 3]);
        let hash_size = |conn: &Connection| -> i64 {
            conn.query_row(
                "SELECT v FROM notes_fts_config WHERE k = 'hashsize'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(hash_size(conn), FTS5_DEFAULT_HASH_SIZE);
        // A value set before is kept.
        conn.execute(
            "INSERT INTO notes_fts (notes_fts, rank) VALUES ('hashsize', 4096)",
            [],
        )
        .unwrap();
        rebuild_search_index(conn, "notes_fts").unwrap();
        assert_eq!(hash_size(conn), 4096);
        conn.execute(
            "INSERT INTO notes_fts (notes_fts) VALUES ('integrity-check')",
            [],
        )
        .unwrap();
    }

    #[test]
    fn indexes_dropped_for_a_step_are_created_again_as_they_were() {
        let (_dir, session) = session();
        let conn = session.conn();
        conn.execute_batch(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, b INTEGER, c INTEGER);
             CREATE INDEX t_a ON t (a, c);
             CREATE INDEX t_b ON t (b) WHERE b IS NOT NULL;
             CREATE INDEX t_c ON t (c);
             INSERT INTO t (a, b, c) VALUES (1, NULL, 3), (2, NULL, 4);",
        )
        .unwrap();
        let schema = |conn: &Connection| -> Vec<(String, String)> {
            conn.prepare(
                "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 't' \
                 ORDER BY name",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        let before = schema(conn);
        let seen = with_indexes_dropped(conn, "t", &["b", "c"], || {
            let left: Vec<String> = schema(conn).into_iter().map(|(n, _)| n).collect();
            conn.execute("UPDATE t SET b = a * 10", [])?;
            Ok(left)
        })
        .unwrap();
        // `t_a` holds `c`, `t_b` and `t_c` hold `b` and `c`: none is left while the step runs.
        assert!(seen.is_empty(), "{seen:?}");
        assert_eq!(schema(conn), before);
        let b: i64 = conn
            .query_row("SELECT b FROM t INDEXED BY t_b WHERE b = 20", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(b, 20);
        // A failing step leaves the caller to roll back: nothing to restore here.
        let failed = with_indexes_dropped(conn, "t", &["a"], || -> Result<()> {
            Err(StoreError::InvalidValue {
                field: "test",
                reason: "failing step",
            })
        });
        assert!(failed.is_err());
    }

    /// A step whose writes break a deferred foreign key: its `COMMIT` fails.
    fn breaks_a_deferred_key(conn: &Connection) -> Result<()> {
        conn.execute("INSERT INTO child (parent) VALUES (42)", [])?;
        Ok(())
    }

    #[test]
    fn a_failed_commit_is_rolled_back_and_the_next_steps_run() {
        let (_dir, session) = session();
        let conn = session.conn();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE parent (id INTEGER PRIMARY KEY);
             CREATE TABLE child (parent INTEGER REFERENCES parent (id)
                                 DEFERRABLE INITIALLY DEFERRED);",
        )
        .unwrap();
        let step = |id, run| Finalizer {
            id,
            version: 1,
            after: &[],
            fills: &[],
            reads: &[],
            run,
            incremental: None,
        };
        let steps = [
            step("commit_fails", breaks_a_deferred_key),
            step("next", ok),
        ];
        let report = run_steps(conn, &steps, &mut |_| {}).unwrap();
        assert_eq!(report.ran, vec!["next"]);
        assert_eq!(report.failed.len(), 1, "{report:?}");
        assert!(conn.is_autocommit(), "transaction left open");
        let rows: i64 = conn
            .query_row("SELECT count(*) FROM child", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0, "rolled back");

        // The helper alone, as `deferred::build_by_parts` and `deferred::defer` use it.
        conn.execute_batch("BEGIN IMMEDIATE; INSERT INTO child (parent) VALUES (7);")
            .unwrap();
        assert!(commit_or_rollback(conn).is_err());
        assert!(conn.is_autocommit());
    }
}
