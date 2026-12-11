//! Deferred indexes of an import over the tables of every group (ADR-023): the writer of an
//! import calls [`defer`] with the steps of [`SESSION_FINALIZERS`].

use netsift_store_core::Connection;

use crate::deferred::{META_KEY, defer, finalize};
use crate::finalize::SESSION_FINALIZERS;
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
fn an_import_drops_the_secondary_indexes_and_the_step_restores_them() {
    let dir = tempfile::tempdir().unwrap();
    let reference = {
        let rw = tempfile::tempdir().unwrap();
        let session = Session::open(rw.path(), OpenMode::ReadWrite).unwrap();
        indexes(session.conn())
    };
    assert!(reference.len() > 50, "{}", reference.len());
    let session = Session::open(dir.path(), OpenMode::Import).unwrap();
    defer(session.conn(), SESSION_FINALIZERS).unwrap();
    let conn = session.conn();
    // Only unique indexes, and those of the tables the steps fill, are left while the
    // import runs.
    let during = indexes(conn);
    assert_ne!(during, Vec::new());
    assert!(
        during
            .iter()
            .all(|(name, sql)| sql.starts_with("CREATE UNIQUE")
                || name.starts_with("network_")
                || name.starts_with("dns_pairs")
                || name.starts_with("server_")
                || name.starts_with("open_port_hosts")
                || name.starts_with("sip_dialogs")
                || name.starts_with("sip_bucket_")
                || name.starts_with("mqtt_topics")
                || name.starts_with("mqtt_topic_spans")
                || name.starts_with("mq_queue_managers")),
        "{during:?}"
    );
    finalize(conn).unwrap();
    assert_eq!(indexes(conn), reference);
    // Idempotent.
    finalize(conn).unwrap();
    assert_eq!(indexes(conn), reference);
    assert!(
        crate::query::get_meta(conn, META_KEY).unwrap().is_none(),
        "definitions forgotten"
    );
}

#[test]
fn indexes_of_tables_filled_by_steps_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let session = Session::open(dir.path(), OpenMode::Import).unwrap();
    defer(session.conn(), SESSION_FINALIZERS).unwrap();
    let names: Vec<String> = indexes(session.conn())
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert!(
        names.contains(&"network_hosts_bytes".to_owned()),
        "{names:?}"
    );
    assert!(!names.contains(&"flows_host_src".to_owned()), "{names:?}");
}
