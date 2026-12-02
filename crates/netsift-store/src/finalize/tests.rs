//! The steps of every group, assembled: order, a full run, and the writer running them. The
//! runner itself is tested in `netsift-store-core` (`finalize.rs`).

use super::*;
use crate::session::{OpenMode, Session};

fn session() -> (tempfile::TempDir, Session) {
    let dir = tempfile::tempdir().unwrap();
    let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
    (dir, session)
}

fn meta(conn: &Connection, key: &str) -> Option<String> {
    crate::query::get_meta(conn, key).unwrap()
}

#[test]
fn registry_order_respects_dependencies_and_ids_are_unique() {
    for (i, step) in SESSION_FINALIZERS.iter().enumerate() {
        assert!(!step.id.contains([':', ',']), "{}", step.id);
        for dep in step.after {
            let pos = SESSION_FINALIZERS.iter().position(|s| s.id == *dep);
            assert!(
                pos.is_some_and(|p| p < i),
                "{} must come after {dep}",
                step.id
            );
        }
        assert_eq!(
            SESSION_FINALIZERS
                .iter()
                .filter(|s| s.id == step.id)
                .count(),
            1
        );
    }
}

#[test]
fn missing_steps_run_once_and_are_recorded() {
    let (_dir, session) = session();
    let conn = session.conn();
    assert!(!finalizers_complete(conn).unwrap());
    let report = run_finalizers(conn).unwrap();
    let ids: Vec<&str> = SESSION_FINALIZERS.iter().map(|f| f.id).collect();
    assert_eq!(report.ran, ids);
    assert!(report.is_complete());
    let markers: Vec<String> = SESSION_FINALIZERS.iter().map(Finalizer::marker).collect();
    assert_eq!(meta(conn, MARKER_KEY), Some(markers.join(",")));
    assert!(finalizers_complete(conn).unwrap());
    // Idempotent: nothing left to run.
    assert_eq!(run_finalizers(conn).unwrap(), FinalizeReport::default());
}

#[test]
fn a_failed_step_does_not_fail_the_import_and_runs_again_later() {
    use crate::writer::{StoreWriter, WriterConfig};
    let dir = tempfile::tempdir().unwrap();
    let writer = StoreWriter::spawn(
        Session::open(dir.path(), OpenMode::Import).unwrap(),
        WriterConfig::default(),
    )
    .unwrap();
    // Another connection breaks the DNS step before the end of the import (its search
    // index: the tables keep their name, so the deferred indexes can be built).
    let other = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
    other
        .conn()
        .execute_batch("ALTER TABLE dns_fts RENAME TO dns_fts_away")
        .unwrap();
    let stats = writer.finish().unwrap();
    assert!(!stats.finalize.ran.contains(&"dns"));
    assert_eq!(stats.finalize.failed.len(), 1);
    assert_eq!(stats.finalize.failed[0].0, "dns");
    assert!(!finalizers_complete(other.conn()).unwrap());

    // Repaired: the next opening runs the missing step.
    other
        .conn()
        .execute_batch("ALTER TABLE dns_fts_away RENAME TO dns_fts")
        .unwrap();
    // The steps that come after `dns` were postponed with it.
    let after_dns: Vec<&str> = SESSION_FINALIZERS
        .iter()
        .filter(|f| f.id == "dns" || f.after.contains(&"dns"))
        .map(|f| f.id)
        .collect();
    assert_eq!(run_finalizers(other.conn()).unwrap().ran, after_dns);
    assert!(finalizers_complete(other.conn()).unwrap());
}

#[test]
fn the_writer_publishes_the_progress_of_its_steps() {
    use crate::writer::{StoreWriter, WriterConfig};
    let dir = tempfile::tempdir().unwrap();
    let writer = StoreWriter::spawn(
        Session::open(dir.path(), OpenMode::Import).unwrap(),
        WriterConfig::default(),
    )
    .unwrap();
    let watch = writer.finalize_watch();
    assert_eq!(watch.get(), None, "nothing before the end of the records");
    writer.finish().unwrap();
    let n = SESSION_FINALIZERS.len();
    assert_eq!(
        watch.get(),
        Some(StepProgress {
            done: n,
            total: n,
            step: None
        })
    );
}
