//! Reading the tail of a session and starting an append (ADR-040).

use super::*;
use crate::session::{OpenMode, Session};

fn session() -> (tempfile::TempDir, Session) {
    let dir = tempfile::tempdir().unwrap();
    let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
    (dir, session)
}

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

/// A finished import of two chunks (the second one never read), 10 frames, flows up to id 7.
fn imported(conn: &Connection) {
    conn.execute_batch(
        "INSERT INTO chunks (id, seq, path, linktypes, first_ts, last_ts, packets, bytes, status) \
             VALUES (0, 1, '/c/a_00001.pcapng', '[1]', 1000, 5000, 10, 900, 'ok'), \
                    (1, 2, '/c/a_00002.pcapng', '[1]', 9000, NULL, 0, 0, 'ok'); \
         INSERT INTO flows (id, transport, src_ip, dst_ip, first_ts, last_ts) \
             VALUES (0, 17, '10.0.0.1', '10.0.0.2', 1000, 2000), \
                    (7, 6, '10.0.0.1', '10.0.0.3', 3000, 5000); \
         INSERT INTO meta (key, value) VALUES ('stats.packets', '10'), \
             ('stats.bytes_read', '2000'), ('stats.captured_bytes', '900'), \
             ('stats.first_ts', '1000'), ('stats.last_ts', '5000'), ('stats.duration_ms', '12'), \
             ('import.state', 'incomplete'), ('import.group', 'a'), \
             ('import.group_kind', 'dumpcap'), ('import.next_frame', '10'), \
             ('finalizers', 'indexes:1');",
    )
    .unwrap();
}

#[test]
fn tail_of_a_finished_import() {
    let (_dir, session) = session();
    let conn = session.conn();
    imported(conn);
    let tail = read_tail(conn).unwrap();
    assert_eq!(tail.chunks.len(), 2);
    assert_eq!(tail.next_chunk, 2);
    assert_eq!((tail.next_frame, tail.recovered), (10, false));
    // The unread chunk counts: new chunks must start after it.
    assert_eq!(tail.last_ts, Some(9000));
    assert_eq!(tail.first_ts, Some(1000));
    assert_eq!(tail.group.as_deref(), Some("a"));
    assert_eq!(tail.group_kind.as_deref(), Some("dumpcap"));
    assert_eq!(
        tail.totals,
        Totals {
            packets: 10,
            bytes_read: 2000,
            captured_bytes: 900,
            chunks: 2,
            chunks_read: 2,
            anomalies: 0,
            first_ts: Some(1000),
            last_ts: Some(5000),
            duration_ms: 12,
        }
    );
    assert_eq!(tail.appends, 0);
}

#[test]
fn sessions_imported_before_the_key_use_their_packet_count() {
    let (_dir, session) = session();
    let conn = session.conn();
    imported(conn);
    conn.execute("DELETE FROM meta WHERE key = ?1", [NEXT_FRAME_KEY])
        .unwrap();
    let tail = read_tail(conn).unwrap();
    assert_eq!((tail.next_frame, tail.recovered), (10, false));
}

#[test]
fn an_interrupted_run_rebuilds_the_next_frame_from_the_rows() {
    let (_dir, session) = session();
    let conn = session.conn();
    imported(conn);
    begin(conn, false, 2).unwrap();
    // The interrupted append wrote a flow and an ARP message past the previous frames, and a
    // host seen later than any chunk.
    conn.execute_batch(
        "INSERT INTO flows (id, transport, src_ip, dst_ip, first_ts, last_ts) \
             VALUES (25, 17, '10.0.0.1', '10.0.0.9', 12000, 14000); \
         INSERT INTO hosts (ip, first_ts, last_ts) VALUES ('10.0.0.9', 12000, 15000);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO arp_messages (ts, frame, operation, kind) VALUES (13000, 31, 1, 'request')",
        [],
    )
    .unwrap();
    let floor = frame_floor(conn).unwrap();
    assert_eq!(floor, 32, "frame of the ARP message");
    let tail = read_tail(conn).unwrap();
    assert!(tail.recovered);
    assert_eq!(tail.next_frame, floor);
    assert_eq!(tail.last_ts, Some(15000));
    assert_eq!(tail.appends, 1);
}

#[test]
fn a_crashed_first_import_is_recovered_from_its_rows() {
    let (_dir, session) = session();
    let conn = session.conn();
    conn.execute_batch(
        "INSERT INTO flows (id, transport, src_ip, dst_ip, first_ts, last_ts) \
             VALUES (41, 17, '10.0.0.1', '10.0.0.2', 1000, 2000);",
    )
    .unwrap();
    let tail = read_tail(conn).unwrap();
    assert_eq!((tail.next_frame, tail.recovered), (42, true));
    assert_eq!(tail.next_chunk, 0);
}

#[test]
fn begin_forgets_the_steps_and_the_next_frame() {
    let (_dir, session) = session();
    let conn = session.conn();
    imported(conn);
    conn.execute_batch(
        "INSERT INTO anomalies (kind, chunk_id, detail) VALUES \
             ('empty_chunk', 1, '{\"last\":true}'), \
             ('unreadable_chunk', 1, '{\"reason\":\"x\",\"last\":true}'), \
             ('time_gap', 1, '{\"last\":true}');",
    )
    .unwrap();
    begin(conn, true, 2).unwrap();
    assert_eq!(meta(conn, MARKER_KEY), None);
    assert_eq!(meta(conn, NEXT_FRAME_KEY), None);
    assert_eq!(meta(conn, RUNNING_KEY).as_deref(), Some("1"));
    assert_eq!(meta(conn, APPENDS_KEY).as_deref(), Some("1"));
    let lasts: Vec<String> = conn
        .prepare("SELECT kind || '=' || json_extract(detail, '$.last') FROM anomalies ORDER BY id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(lasts, ["empty_chunk=0", "unreadable_chunk=0", "time_gap=1"]);
    set_meta(conn, NEXT_FRAME_KEY, "20");
    begin(conn, false, 2).unwrap();
    assert_eq!(meta(conn, APPENDS_KEY).as_deref(), Some("2"));
}

#[test]
fn openings_leave_the_steps_to_a_running_append() {
    let dir = tempfile::tempdir().unwrap();
    let steps = &[crate::deferred::FINALIZER];
    {
        let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
        imported(session.conn());
        begin(session.conn(), false, 2).unwrap();
        assert!(is_running(session.conn()).unwrap());
    }
    let opened = Session::open_finished(dir.path(), crate::Upgrade::Apply, steps).unwrap();
    assert_eq!(
        meta(opened.conn(), MARKER_KEY),
        None,
        "steps left to the writer"
    );
    drop(opened);
    {
        let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
        end(session.conn()).unwrap();
        assert!(!is_running(session.conn()).unwrap());
    }
    // Ended (or cleared after a crash): the next opening runs the pending steps.
    let opened = Session::open_finished(dir.path(), crate::Upgrade::Apply, steps).unwrap();
    assert_eq!(
        meta(opened.conn(), MARKER_KEY).as_deref(),
        Some("indexes:1")
    );
}

#[test]
fn a_base_records_the_tables_with_rowids_only() {
    let (_dir, session) = session();
    let conn = session.conn();
    conn.execute(
        "INSERT INTO hosts (ip, first_ts, last_ts) VALUES ('192.0.2.1', 0, 0), ('192.0.2.2', 0, 0)",
        [],
    )
    .unwrap();
    let base = AppendBase::capture(conn, 3).unwrap();
    assert_eq!(base.chunk, 3);
    assert_eq!(base.rowid("hosts"), Some(2));
    assert_eq!(base.rowid("flows"), Some(0), "empty");
    // `WITHOUT ROWID`, virtual and shadow tables, internal tables: not recorded.
    for table in [
        "meta",
        "timeseries",
        "dns_fts",
        "dns_fts_data",
        "sqlite_sequence",
    ] {
        assert_eq!(base.rowid(table), None, "{table}");
    }
    assert_eq!(AppendBase::from_json(&base.to_json()), Some(base));
}
