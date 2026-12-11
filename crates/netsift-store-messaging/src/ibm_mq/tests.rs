use std::net::{IpAddr, Ipv4Addr};

use rusqlite::Connection;

use super::queries::{ranged, stored};
use super::*;
use crate::migrate::migrate;
use crate::query::{Page, PageRequest};
use crate::range::{ModuleRows, TimeRange};
use crate::schema::SESSION_SCHEMA;

const S: i64 = 1_000_000_000;

fn db() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn, &SESSION_SCHEMA).unwrap();
    conn
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn connection(flow_id: i64, client: IpAddr, first: i64, last: i64) -> MqConnectionRow {
    MqConnectionRow {
        flow_id,
        first_ts: first * S,
        last_ts: last * S,
        client_ip: client,
        client_port: 50_000,
        server_ip: v4(10, 0, 0, 1),
        server_port: 1414,
        kind: "client",
        detected_by: "port",
        partial: false,
        channel: Some("APP1.SVRCONN".to_owned()),
        qmgr_requested: Some("QM1".to_owned()),
        qmgr: Some("QM1".to_owned()),
        fap_level: Some(13),
        client_product: Some("MQMM09040000".to_owned()),
        client_version: Some("9.4.0.0".to_owned()),
        server_product: Some("MQMM09040000".to_owned()),
        server_version: Some("9.4.0.0".to_owned()),
        max_trans_size: Some(32_748),
        max_msg_size: Some(4_194_304),
        heartbeat: Some(300),
        sharecnv: Some(10),
        negotiation_error: None,
        byte_order: Some("little"),
        encoding: Some(546),
        ccsid: Some(819),
        user_id: Some("appuser".to_owned()),
        long_user_id: None,
        has_password: false,
        password: None,
        password_len: None,
        appl_name: Some("orders".to_owned()),
        appl_type: Some(28),
        appl_type_name: Some("JAVA"),
        platform: Some("java"),
        csp_auth_type: None,
        conn_ts: Some(first * S),
        conn_cc: Some(0),
        conn_rc: Some(0),
        conn_rc_name: Some("NONE"),
        login: Some("accepted"),
        conversations: 1,
        calls: 3,
        puts: 1,
        gets: 0,
        put_bytes: 5,
        get_bytes: 0,
        failed_calls: 0,
        other_segments: vec![(9, 2)],
        bytes_c2s: 100,
        bytes_s2c: 50,
        stored_operations: 1,
        operations_truncated: false,
        malformed: 0,
        gaps: 0,
        end_kind: "disc",
    }
}

fn put(flow_id: i64, seq: u32, ts: i64, queue: &str, excerpt: &[u8]) -> MqOperationRow {
    MqOperationRow {
        flow_id,
        seq,
        conversation: 1,
        request_id: Some(seq + 1),
        ts: ts * S,
        reply_ts: Some(ts * S + 1_000_000),
        call: 0x86,
        call_name: Some("MQPUT"),
        hobj: Some(1),
        object_name: Some(queue.to_owned()),
        object_qmgr: Some("QM1".to_owned()),
        object_type: Some(1),
        object_type_name: Some("Q"),
        object_source: Some("handle"),
        alt_user: None,
        cc: Some(0),
        rc: Some(0),
        rc_name: Some("NONE"),
        msg_dir: Some("put"),
        msg_len: Some(u64::try_from(excerpt.len()).unwrap()),
        msg_len_known: true,
        msg_seen: Some(u64::try_from(excerpt.len()).unwrap()),
        msg_format: Some("MQSTR".to_owned()),
        msg_type: Some(8),
        persistence: Some(1),
        priority: Some(4),
        expiry: Some(-1),
        msg_ccsid: Some(1208),
        msg_encoding: Some(546),
        msg_id: Some("00".repeat(24)),
        correl_id: Some("00".repeat(24)),
        reply_to_q: None,
        reply_to_qmgr: None,
        md_user: Some("appuser".to_owned()),
        put_appl_name: Some("orders".to_owned()),
        put_appl_type: Some(28),
        put_appl_type_name: Some("JAVA"),
        put_datetime: Some("2026-12-01 09:30:00.00".to_owned()),
        remote_q: None,
        remote_qmgr: None,
        excerpt: Some(excerpt.to_vec()),
        excerpt_text: std::str::from_utf8(excerpt).ok().map(str::to_owned),
        options: Some(0x44),
    }
}

fn object(flow_id: i64, name: &str, first: i64, last: i64) -> MqObjectRow {
    MqObjectRow {
        flow_id,
        object_qmgr: "QM1".to_owned(),
        object_name: name.to_owned(),
        object_type: Some(1),
        appl_name: Some("orders".to_owned()),
        opens: 1,
        puts: 1,
        gets: 0,
        put_bytes: 5,
        get_bytes: 0,
        failures: 0,
        first_ts: first * S,
        last_ts: last * S,
        formats: vec![("MQSTR".to_owned(), 1)],
    }
}

fn insert(conn: &Connection, rows: &[IbmMqRow]) {
    for r in rows {
        r.insert(conn).unwrap();
    }
}

/// A session: three connections (one refused five times by the same client), operations and
/// objects, a password, a TLS session on 1414 and one announcing a channel elsewhere.
fn fixture() -> Connection {
    let conn = db();
    let mut a = connection(1, v4(10, 0, 0, 5), 10, 20);
    a.has_password = true;
    a.password = Some("fixture-pw".to_owned());
    a.password_len = Some(10);
    let mut rows = vec![
        IbmMqRow::Connection(Box::new(a)),
        IbmMqRow::Operation(Box::new(put(1, 0, 11, "ORDERS.IN", b"hello"))),
        IbmMqRow::Operation(Box::new(put(1, 1, 12, "ORDERS.IN", b"<script>"))),
        IbmMqRow::Object(Box::new(object(1, "ORDERS.IN", 11, 12))),
        IbmMqRow::Object(Box::new(object(1, "", 12, 12))),
    ];
    let mut b = connection(2, v4(10, 0, 0, 6), 30, 40);
    b.channel = Some("SYSTEM.ADMIN.SVRCONN".to_owned());
    b.user_id = Some("mqm".to_owned());
    rows.push(IbmMqRow::Connection(Box::new(b)));
    rows.push(IbmMqRow::Operation(Box::new(put(
        2, 0, 35, "PAY.OUT", b"pay",
    ))));
    rows.push(IbmMqRow::Object(Box::new(object(2, "PAY.OUT", 35, 35))));
    for i in 0..5 {
        let mut r = connection(10 + i, v4(10, 0, 0, 66), 50 + i, 50 + i);
        r.channel = Some("SYSTEM.DEF.SVRCONN".to_owned());
        r.login = Some("rejected");
        r.conn_cc = Some(2);
        r.conn_rc = Some(2035);
        r.conn_rc_name = Some("NOT_AUTHORIZED");
        rows.push(IbmMqRow::Connection(Box::new(r)));
    }
    insert(&conn, &rows);
    // Replay: no row doubles.
    insert(&conn, &rows);
    // The unfollowed counts of the shards add up (not idempotent, see `META_UNFOLLOWED`).
    insert(&conn, &[IbmMqRow::Unfollowed(2), IbmMqRow::Unfollowed(1)]);
    conn.execute_batch(
        "INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, sni, \
         outcome, cert_status, mq_channel) VALUES \
         (100, 15000000000, '10.0.0.5', 50001, '10.0.0.1', 1414, NULL, 'complete', 'none', NULL), \
         (101, 25000000000, '10.0.0.5', 50002, '10.0.0.2', 1420, 'to2e-qm2.chl.mq.ibm.com', \
          'complete', 'none', 'TO.QM2'), \
         (102, 26000000000, '10.0.0.5', 50003, '10.0.0.3', 443, 'www.example.test', 'complete', \
          'none', NULL)",
    )
    .unwrap();
    conn
}

fn range(from: i64, to: i64) -> Option<TimeRange> {
    TimeRange::new(from * S, to * S)
}

#[test]
fn rows_are_written_once_and_secrets_apart() {
    let conn = fixture();
    let n: i64 = conn
        .query_row("SELECT count(*) FROM mq_connections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 7);
    let n: i64 = conn
        .query_row("SELECT count(*) FROM mq_operations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 3);
    let page =
        connections_page(&conn, &ConnectionFilter::default(), &PageRequest::first(50)).unwrap();
    assert!(!format!("{page:?}").contains("fixture-pw"));
    let detail = connection_detail(&conn, 1).unwrap().unwrap();
    assert_eq!(detail.password.as_deref(), Some("fixture-pw"));
    assert!(!format!("{detail:?}").contains("fixture-pw"));
    assert_eq!(detail.objects.len(), 2);
    assert_eq!(detail.objects[1].name, None, "other objects last");
    assert_eq!(detail.entry.other_segments, vec![(9, 2)]);
    assert!(connection_detail(&conn, 999).unwrap().is_none());
}

#[test]
fn stats_and_module_counts_agree() {
    let conn = fixture();
    let s = stats(&conn, None).unwrap();
    assert_eq!(s.connections, 7);
    assert_eq!(s.accepted, 2);
    assert_eq!(s.rejected, 5);
    assert_eq!(s.queue_managers, 1);
    assert_eq!(s.channels, 3);
    assert_eq!(s.clients, 3);
    assert_eq!(s.queues, 2);
    assert_eq!(s.messages_put, 3);
    assert_eq!(s.unfollowed, 3);
    assert_eq!(s.encrypted, 2);
    assert_eq!(
        count_connections(&conn, &ConnectionFilter::default()).unwrap(),
        s.connections
    );
    let module = ModuleRows::IbmMq.count_all(&conn).unwrap()
        + ModuleRows::IbmMqTls.count_all(&conn).unwrap();
    assert_eq!(module, s.connections + s.encrypted);
    // Under a range: overlap for connections, point for messages and TLS sessions.
    let r = range(10, 13);
    let s = stats(&conn, r).unwrap();
    assert_eq!(s.connections, 1);
    assert_eq!(s.messages_put, 2);
    assert_eq!(s.encrypted, 0);
    let r = range(0, 100);
    assert_eq!(stats(&conn, r).unwrap(), stats(&conn, None).unwrap());
    let r = range(14, 26).unwrap();
    let s = stats(&conn, Some(r)).unwrap();
    assert_eq!(
        ModuleRows::IbmMq.count(&conn, r).unwrap() + ModuleRows::IbmMqTls.count(&conn, r).unwrap(),
        s.connections + s.encrypted
    );
}

#[test]
fn connection_filters_and_signals() {
    let conn = fixture();
    let count = |f: ConnectionFilter| count_connections(&conn, &f).unwrap();
    assert_eq!(
        count(ConnectionFilter {
            login: Some(LoginFilter::Rejected),
            ..ConnectionFilter::default()
        }),
        5
    );
    assert_eq!(
        count(ConnectionFilter {
            channel: Some("SYSTEM.ADMIN.SVRCONN".to_owned()),
            ..ConnectionFilter::default()
        }),
        1
    );
    assert_eq!(
        count(ConnectionFilter {
            user: Some("mqm".to_owned()),
            ..ConnectionFilter::default()
        }),
        1
    );
    assert_eq!(
        count(ConnectionFilter {
            q: Some("orders".to_owned()),
            ..ConnectionFilter::default()
        }),
        7
    );
    assert_eq!(
        count(ConnectionFilter {
            q: Some("%".to_owned()),
            ..ConnectionFilter::default()
        }),
        0,
        "wildcards are escaped"
    );
    let groups = signals(&conn, None).unwrap();
    let kinds: Vec<(&str, u64)> = groups
        .iter()
        .map(|g| (g.signal.as_str(), g.connections))
        .collect();
    assert_eq!(
        kinds,
        [
            ("cleartext-password", 1),
            ("admin-channel", 1),
            ("privileged-user", 1),
            ("auth-failures", 5)
        ]
    );
    let failures = groups.last().unwrap();
    assert_eq!(failures.items.len(), 1);
    assert_eq!(failures.items[0].connections, 5);
    // The signals of a row match the signal filter.
    let page = connections_page(
        &conn,
        &ConnectionFilter {
            signal: Some(Signal::AuthFailures),
            ..ConnectionFilter::default()
        },
        &PageRequest::first(10),
    )
    .unwrap();
    assert!(
        page.items
            .iter()
            .all(|c| c.signals.contains(&Signal::AuthFailures))
    );
    // Under a range that sees only two refusals, the pair is still signalled (whole session).
    let groups = signals(&conn, range(50, 52)).unwrap();
    assert_eq!(groups.last().unwrap().connections, 2);
}

#[test]
fn keyset_pages_without_gap_nor_duplicate() {
    let conn = fixture();
    let mut seen = Vec::new();
    let mut request = PageRequest::first(2);
    loop {
        let page = connections_page(&conn, &ConnectionFilter::default(), &request).unwrap();
        seen.extend(page.items.iter().map(|c| c.flow_id));
        match page.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, [1, 2, 10, 11, 12, 13, 14]);
    // Queues by (queue manager, name), one per page.
    let mut names = Vec::new();
    let mut request = PageRequest::first(1);
    loop {
        let page = queues_page(&conn, &QueueFilter::default(), &request).unwrap();
        names.extend(page.items.iter().map(|q| q.name.clone()));
        match page.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(names, ["ORDERS.IN", "PAY.OUT"]);
    let qm = queue_managers_page(&conn, &GroupFilter::default(), &PageRequest::first(10)).unwrap();
    assert_eq!(qm.items.len(), 1);
    assert_eq!(qm.items[0].connections, 7);
    assert_eq!(qm.items[0].rejected, 5);
    assert_eq!(qm.items[0].channels.len(), 3);
}

#[test]
fn messages_operations_and_tls() {
    let conn = fixture();
    let all = messages_page(&conn, &MessageFilter::default(), &PageRequest::first(10)).unwrap();
    assert_eq!(all.items.len(), 3);
    assert!(all.items.iter().all(|m| m.peer.is_some()));
    let queue = MessageFilter {
        queue: Some("PAY.OUT".to_owned()),
        ..MessageFilter::default()
    };
    assert_eq!(count_messages(&conn, &queue).unwrap(), 1);
    let ranged = MessageFilter {
        range: range(11, 12),
        ..MessageFilter::default()
    };
    assert_eq!(count_messages(&conn, &ranged).unwrap(), 1);
    let ops = operations_page(
        &conn,
        1,
        &OperationFilter::default(),
        &PageRequest::first(10),
    )
    .unwrap();
    assert_eq!(ops.items.iter().map(|o| o.seq).collect::<Vec<_>>(), [0, 1]);
    assert!(ops.items.iter().all(|o| o.peer.is_none()));
    let tls = tls_page(&conn, None, None, &PageRequest::first(10)).unwrap();
    let ids: Vec<i64> = tls.items.iter().map(|t| t.id).collect();
    assert_eq!(ids, [100, 101]);
    assert_eq!(tls.items[1].mq_channel.as_deref(), Some("TO.QM2"));
    assert_eq!(count_tls(&conn, Some("qm2"), None).unwrap(), 1);
}

#[test]
fn bad_cursor_is_an_error() {
    let conn = fixture();
    let request = PageRequest {
        limit: 10,
        cursor: Some("zz".to_owned()),
    };
    assert!(queues_page(&conn, &QueueFilter::default(), &request).is_err());
    assert!(queue_managers_page(&conn, &GroupFilter::default(), &request).is_err());
}

// ---- tables of the step `ibm_mq` and pass under a range (P6.5) -------------------------------------

/// The step `ibm_mq` run and recorded, as at the end of an import.
fn finalized(conn: &Connection) {
    crate::finalize::run_steps(
        conn,
        &[netsift_store_core::deferred::FINALIZER, FINALIZER],
        &mut |_| {},
    )
    .unwrap();
    assert!(FINALIZER.done(conn).unwrap());
}

/// A deterministic mix of connections (endpoints with and without queue manager name, versions,
/// channels, refusals) and object rows (empty names, types and applications sometimes absent,
/// formats, rows that outlast their connection, rows without connection).
fn mixed_session() -> Connection {
    let conn = db();
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let pick = |i: u64, xs: &[&str]| xs[usize::try_from(i).unwrap() % xs.len()].to_owned();
    let mut rows = Vec::new();
    for flow in 0..300_i64 {
        let first = i64::try_from(next(5_000)).unwrap();
        let len = i64::try_from(next(400)).unwrap();
        let mut c = connection(
            flow,
            v4(10, 0, 1, u8::try_from(next(20)).unwrap()),
            first,
            first + len,
        );
        c.server_ip = v4(10, 0, 0, u8::try_from(next(4)).unwrap());
        c.server_port = if next(5) == 0 { 1415 } else { 1414 };
        c.qmgr = (next(4) != 0).then(|| pick(next(3), &["QM1", "QM2", "QM 3"]));
        c.qmgr_requested = (next(3) != 0).then(|| pick(next(2), &["QM1", "QMX"]));
        c.channel = (next(6) != 0).then(|| format!("CH{}", next(12)));
        c.server_version = (next(3) != 0).then(|| pick(next(3), &["9.4.0.0", "9.3.0.5", "8.0"]));
        c.login = match next(3) {
            0 => Some("rejected"),
            1 => None,
            _ => Some("accepted"),
        };
        c.puts = next(5);
        c.gets = next(3);
        if flow != 13 {
            rows.push(IbmMqRow::Connection(Box::new(c)));
        }
        for _ in 0..next(5) {
            let name = pick(
                next(9),
                &["", "A.Q", "B.Q", "B.Q2", "C", "SYSTEM.ADMIN", "Z", "a", "B"],
            );
            let start = first + i64::try_from(next(u64::try_from(len + 20).unwrap())).unwrap() - 10;
            let mut o = object(flow, &name, start, start + i64::try_from(next(50)).unwrap());
            o.object_qmgr = pick(next(3), &["QM1", "QM2", ""]);
            o.object_type = [None, Some(1), Some(2), Some(8)][usize::try_from(next(4)).unwrap()];
            o.appl_name = (next(4) != 0).then(|| format!("app{}", next(7)));
            o.opens = next(3);
            o.puts = next(10);
            o.gets = next(10);
            o.put_bytes = next(1_000);
            o.get_bytes = next(1_000);
            o.failures = next(2);
            o.formats = (0..next(4))
                .map(|_| {
                    (
                        pick(
                            next(10),
                            &[
                                "MQSTR", "MQHRF2", "", "MQADMIN", "F4", "F5", "F6", "F7", "F8",
                                "F9",
                            ],
                        ),
                        1 + next(3),
                    )
                })
                .collect();
            o.formats.sort();
            o.formats.dedup_by(|a, b| a.0 == b.0);
            rows.push(IbmMqRow::Object(Box::new(o)));
        }
    }
    insert(&conn, &rows);
    conn
}

/// Every queue manager page (pages of `limit`), from the grouping or the public path.
fn qmgr_pages(conn: &Connection, filter: &GroupFilter, limit: u32) -> Vec<Page<QueueManagerEntry>> {
    let mut out = Vec::new();
    let mut request = PageRequest::first(limit);
    loop {
        let page = queue_managers_page(conn, filter, &request).unwrap();
        request.cursor.clone_from(&page.next_cursor);
        out.push(page);
        if request.cursor.is_none() {
            return out;
        }
    }
}

/// Every queue page (pages of `limit`) with `page`.
fn queue_pages(
    limit: u32,
    mut page: impl FnMut(&PageRequest) -> Page<QueueEntry>,
) -> Vec<Page<QueueEntry>> {
    let mut out = Vec::new();
    let mut request = PageRequest::first(limit);
    loop {
        let p = page(&request);
        request.cursor.clone_from(&p.next_cursor);
        out.push(p);
        if request.cursor.is_none() {
            return out;
        }
    }
}

fn queue_filters(range: Option<TimeRange>) -> Vec<QueueFilter> {
    vec![
        QueueFilter {
            range,
            ..QueueFilter::default()
        },
        QueueFilter {
            q: Some("B.".to_owned()),
            range,
            ..QueueFilter::default()
        },
        QueueFilter {
            qmgr: Some("QM2".to_owned()),
            range,
            ..QueueFilter::default()
        },
        QueueFilter {
            q: Some("nothing".to_owned()),
            qmgr: Some("QM1".to_owned()),
            range,
        },
    ]
}

/// The lists without range read from the tables of the step equal the grouping of the rows.
#[test]
fn tables_of_the_step_give_the_same_lists() {
    let conn = mixed_session();
    let groups = [
        GroupFilter::default(),
        GroupFilter {
            q: Some("CH1".to_owned()),
            range: None,
        },
    ];
    let lists = |conn: &Connection| {
        let mut out = Vec::new();
        for g in &groups {
            for limit in [1, 3, 500] {
                out.push(format!("{:?}", qmgr_pages(conn, g, limit)));
            }
            out.push(count_queue_managers(conn, g).unwrap().to_string());
        }
        for f in queue_filters(None) {
            for limit in [1, 3, 500] {
                out.push(format!(
                    "{:?}",
                    queue_pages(limit, |r| queues_page(conn, &f, r).unwrap())
                ));
            }
            out.push(count_queues(conn, &f).unwrap().to_string());
        }
        out.push(format!("{:?}", stats(conn, None).unwrap()));
        out
    };
    let before = lists(&conn);
    assert!(!stored::queues_stored(&conn, &QueueFilter::default()).unwrap());
    finalized(&conn);
    assert!(stored::queues_stored(&conn, &QueueFilter::default()).unwrap());
    let n: i64 = conn
        .query_row("SELECT count(*) FROM mq_queues", [], |r| r.get(0))
        .unwrap();
    assert!(n > 10);
    assert_eq!(before, lists(&conn));
    // Idempotent.
    build_tables(&conn).unwrap();
    assert_eq!(before, lists(&conn));
    // Stored rows: one per queue manager endpoint, one per named queue.
    let qmgrs: i64 = conn
        .query_row("SELECT count(*) FROM mq_queue_managers", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        u64::try_from(qmgrs).unwrap(),
        grouped_count_queue_managers(&conn, &GroupFilter::default()).unwrap()
    );
}

/// Under a range, the pass over the rows of the range gives the regrouping's pages and counts.
#[test]
fn queues_under_a_range_answer_like_the_regrouping() {
    let conn = mixed_session();
    finalized(&conn);
    let mut ranges = vec![
        (0, 6_000),
        (0, 1),
        (100, 200),
        (2_500, 2_600),
        (4_990, 5_500),
        (-50, 10),
        (6_000, 7_000),
    ];
    ranges.extend((0..20).map(|i| (i * 250, i * 250 + 40 * i + 1)));
    for (from, to) in ranges {
        for f in queue_filters(range(from, to)) {
            for limit in [1, 2, 7, 500] {
                let pass = queue_pages(limit, |r| {
                    ranged::queues(&conn, &f, Some(r), ranged::MAX_QUEUES)
                        .unwrap()
                        .unwrap()
                        .0
                });
                let grouped = queue_pages(limit, |r| grouped_queues_page(&conn, &f, r).unwrap());
                assert_eq!(pass, grouped, "{from}..{to} {f:?} limit {limit}");
                let first = PageRequest::first(limit);
                assert_eq!(
                    queues_page_counted(&conn, &f, &first).unwrap(),
                    (
                        grouped_queues_page(&conn, &f, &first).unwrap(),
                        grouped_count_queues(&conn, &f).unwrap()
                    ),
                    "{from}..{to} {f:?} limit {limit}"
                );
            }
            assert_eq!(
                count_queues(&conn, &f).unwrap(),
                grouped_count_queues(&conn, &f).unwrap(),
                "{from}..{to} {f:?}"
            );
        }
    }
    // Beyond the bound of queues in memory: the regrouping.
    let all = QueueFilter {
        range: range(0, 6_000),
        ..QueueFilter::default()
    };
    let distinct = grouped_count_queues(&conn, &all).unwrap();
    assert!(distinct > 10);
    let bound = usize::try_from(distinct).unwrap();
    let first = PageRequest::first(5);
    assert!(
        ranged::queues(&conn, &all, Some(&first), bound - 1)
            .unwrap()
            .is_none()
    );
    assert!(
        ranged::queues(&conn, &all, Some(&first), bound)
            .unwrap()
            .is_some()
    );
    // Without range, the pass does not apply.
    assert!(
        ranged::queues(&conn, &QueueFilter::default(), Some(&first), bound)
            .unwrap()
            .is_none()
    );
}

/// The lists of the tables walk their order (index of the queue managers, primary key of the
/// queues): no sort, no scan of the connections or of the objects.
#[test]
fn tables_of_the_step_plans() {
    let conn = fixture();
    finalized(&conn);
    let plan = |sql: &str| -> Vec<String> {
        conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let qmgrs = plan(
        "SELECT qkey FROM mq_queue_managers WHERE connections < 5 OR (connections = 5 AND \
         qkey > 'k') ORDER BY connections DESC, qkey LIMIT 201",
    );
    assert!(
        qmgrs.iter().all(|p| !p.contains("TEMP B-TREE")),
        "{qmgrs:?}"
    );
    let queues = plan(
        "SELECT o.object_name FROM mq_queues o WHERE (o.object_name != '') AND \
         ((o.object_qmgr, o.object_name) > ('QM1', 'A')) ORDER BY o.object_qmgr, o.object_name \
         LIMIT 201",
    );
    assert!(
        queues.iter().all(|p| !p.contains("TEMP B-TREE")),
        "{queues:?}"
    );
}

/// Query times on a large synthetic session: 100 000 connections (50 queue managers, 10 000
/// clients), 1 000 000 stored messages, 200 000 object aggregates over 2 000 queues and 10 000 TLS
/// sessions (`docs/perf/ibm-mq.md`): median of 5 calls after a first one, and the grouping of
/// the rows used before P6.5. Run with `./x.sh test --cargo-profile release -p
/// netsift-store-messaging --run-ignored only --no-capture ibm_mq::tests::timings`.
#[test]
#[ignore = "measurement, run on demand in release mode"]
#[allow(clippy::too_many_lines)] // Data generation, then one timing per query.
fn timings() {
    let conn = db();
    conn.execute_batch("BEGIN").unwrap();
    for i in 0..100_000_i64 {
        let n = u32::try_from(i).unwrap();
        let first = i * 10;
        let mut c = connection(
            i,
            IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n % 10_000)),
            first,
            first + 8,
        );
        c.server_ip = IpAddr::V4(Ipv4Addr::from(0xc0a8_0000 + n % 50));
        c.qmgr = Some(format!("QM{}", i % 50));
        c.channel = Some(format!("APP{}.SVRCONN", i % 40));
        c.puts = 10;
        if i % 7 == 0 {
            c.login = Some("rejected");
            c.conn_rc = Some(2035);
        }
        if i % 3 == 0 {
            c.has_password = true;
            c.password = Some("pw-fixture".to_owned());
        }
        IbmMqRow::Connection(Box::new(c)).insert(&conn).unwrap();
        for k in 0..10_u32 {
            let queue = format!("APP.Q{}", (i * 10 + i64::from(k)) % 2_000);
            IbmMqRow::Operation(Box::new(put(
                i,
                k,
                first + i64::from(k),
                &queue,
                b"hello world",
            )))
            .insert(&conn)
            .unwrap();
        }
        for k in 0..2 {
            let mut o = object(
                i,
                &format!("APP.Q{}", (i * 10 + k) % 2_000),
                first,
                first + 8,
            );
            o.object_qmgr = format!("QM{}", i % 50);
            IbmMqRow::Object(Box::new(o)).insert(&conn).unwrap();
        }
        if i % 10 == 0 {
            conn.execute(
                "INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, \
                 outcome, cert_status) VALUES (?1, ?2, '10.0.0.9', 50000, '10.0.0.1', 1414, \
                 'complete', 'none')",
                rusqlite::params![1_000_000 + i, first * S],
            )
            .unwrap();
        }
    }
    // Other TLS sessions, not of the view.
    for i in 0..100_000_i64 {
        conn.execute(
            "INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, \
             outcome, cert_status) VALUES (?1, ?2, '10.0.0.9', 50000, '10.0.0.2', 443, \
             'complete', 'none')",
            rusqlite::params![2_000_000 + i, i * 10 * S],
        )
        .unwrap();
    }
    conn.execute_batch("COMMIT; ANALYZE").unwrap();
    let t = std::time::Instant::now();
    finalized(&conn);
    println!("step ibm_mq (with the step indexes): {:?}", t.elapsed());
    let total = 1_000_000 * S;
    for (name, range) in [
        ("whole", None),
        ("1 h", TimeRange::new(total / 2, total / 2 + 3_600 * S)),
        ("half", TimeRange::new(total / 4, total * 3 / 4)),
    ] {
        // Median of 5 calls after a first one.
        let time = |f: &mut dyn FnMut()| {
            f();
            let mut runs: Vec<std::time::Duration> = (0..5)
                .map(|_| {
                    let t = std::time::Instant::now();
                    f();
                    t.elapsed()
                })
                .collect();
            runs.sort();
            runs[2]
        };
        let stats_time = time(&mut || {
            stats(&conn, range).unwrap();
        });
        let filter = ConnectionFilter {
            range,
            ..ConnectionFilter::default()
        };
        let list_time = time(&mut || {
            connections_page(&conn, &filter, &PageRequest::first(200)).unwrap();
            count_connections(&conn, &filter).unwrap();
        });
        let signal = ConnectionFilter {
            signal: Some(Signal::AuthFailures),
            range,
            ..ConnectionFilter::default()
        };
        let signal_time = time(&mut || {
            connections_page(&conn, &signal, &PageRequest::first(200)).unwrap();
            count_connections(&conn, &signal).unwrap();
        });
        let signals_time = time(&mut || {
            signals(&conn, range).unwrap();
        });
        let group = GroupFilter { q: None, range };
        let qmgr_time = time(&mut || {
            queue_managers_page(&conn, &group, &PageRequest::first(200)).unwrap();
            count_queue_managers(&conn, &group).unwrap();
        });
        let queues = QueueFilter {
            range,
            ..QueueFilter::default()
        };
        let queues_time = time(&mut || {
            queues_page_counted(&conn, &queues, &PageRequest::first(200)).unwrap();
        });
        // The grouping of the rows used before P6.5.
        let qmgr_before = time(&mut || {
            grouped_queue_managers(&conn, &group, None, 200).unwrap();
            grouped_count_queue_managers(&conn, &group).unwrap();
        });
        let queues_before = time(&mut || {
            grouped_queues_page(&conn, &queues, &PageRequest::first(200)).unwrap();
            grouped_count_queues(&conn, &queues).unwrap();
        });
        println!("{name} before P6.5: queue managers {qmgr_before:?}, queues {queues_before:?}");
        let messages = MessageFilter {
            range,
            ..MessageFilter::default()
        };
        let messages_time = time(&mut || {
            messages_page(&conn, &messages, &PageRequest::first(200)).unwrap();
            count_messages(&conn, &messages).unwrap();
        });
        let by_queue = MessageFilter {
            queue: Some("APP.Q7".to_owned()),
            range,
            ..MessageFilter::default()
        };
        let queue_time = time(&mut || {
            messages_page(&conn, &by_queue, &PageRequest::first(200)).unwrap();
            count_messages(&conn, &by_queue).unwrap();
        });
        let ops = OperationFilter { call: None, range };
        let ops_time = time(&mut || {
            operations_page(&conn, 50_000, &ops, &PageRequest::first(500)).unwrap();
            count_operations(&conn, 50_000, &ops).unwrap();
        });
        let tls_time = time(&mut || {
            tls_page(&conn, None, range, &PageRequest::first(200)).unwrap();
            count_tls(&conn, None, range).unwrap();
        });
        let detail_time = time(&mut || {
            connection_detail(&conn, 50_000).unwrap();
        });
        println!(
            "{name}: stats {stats_time:?}, connections {list_time:?}, signal filter \
             {signal_time:?}, signals {signals_time:?}, queue managers {qmgr_time:?}, queues \
             {queues_time:?}, messages {messages_time:?}, messages of a queue {queue_time:?}, \
             operations {ops_time:?}, tls {tls_time:?}, detail {detail_time:?}"
        );
    }
}
