use std::net::{IpAddr, Ipv4Addr};

use rusqlite::Connection;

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

fn connection(
    flow_id: i64,
    client: IpAddr,
    server: IpAddr,
    first: i64,
    last: i64,
) -> MqttConnectionRow {
    MqttConnectionRow {
        flow_id,
        first_ts: first * S,
        last_ts: last * S,
        client_ip: client,
        client_port: 50_000,
        server_ip: server,
        server_port: 1883,
        transport: "tcp",
        ws_path: None,
        ws_host: None,
        ws_subprotocol: None,
        ws_close_code: None,
        ws_compressed: false,
        version: Some(4),
        bridge: false,
        partial: false,
        protocol_name: Some("MQTT".to_owned()),
        client_id: Some(format!("dev-{flow_id}")),
        assigned_client_id: None,
        clean_start: Some(true),
        keep_alive: Some(60),
        server_keep_alive: None,
        session_expiry: None,
        username: None,
        username_token: None,
        password: None,
        password_len: None,
        auth_method: None,
        auth: Some("none"),
        will_topic: None,
        will_qos: None,
        will_retain: None,
        will_payload_len: None,
        will_payload: None,
        connect_props: Vec::new(),
        connack_ts: Some(first * S),
        connack_code: Some(0),
        session_present: Some(false),
        connack_props: Vec::new(),
        login: Some("accepted"),
        end_kind: "disconnect",
        disconnect_ts: None,
        disconnect_by: None,
        disconnect_reason: None,
        broker_software: None,
        packets_c2s: 3,
        packets_s2c: 1,
        publish_c2s: 2,
        publish_s2c: 0,
        payload_bytes_c2s: 10,
        payload_bytes_s2c: 0,
        subscribe_count: 0,
        pings: 0,
        last_ping_ts: None,
        bytes_c2s: 100,
        bytes_s2c: 50,
        stored_packets: 2,
        packets_truncated: false,
        malformed: 0,
        protocol_errors: 0,
        gaps: 0,
        state_dropped: 0,
    }
}

fn topic(
    flow_id: i64,
    dir: &'static str,
    topic: &str,
    messages: u64,
    first: i64,
) -> MqttTopicFlowRow {
    MqttTopicFlowRow {
        flow_id,
        dir,
        topic: topic.to_owned(),
        messages,
        payload_bytes: messages * 10,
        first_ts: first * S,
        last_ts: (first + 1) * S,
        qos: [messages, 0, 0],
        retained: 0,
        max_payload: 10,
    }
}

fn publish(flow_id: i64, seq: u32, ts: i64, topic: &str) -> MqttPacketRow {
    MqttPacketRow {
        flow_id,
        seq,
        ts: ts * S,
        dir: "c",
        ptype: 3,
        flags: 0,
        packet_id: None,
        qos: Some(0),
        retain: false,
        dup: false,
        topic: Some(topic.to_owned()),
        topic_alias: None,
        topic_source: Some("name"),
        size: 20,
        payload_len: Some(5),
        payload: Some(b"hello".to_vec()),
        payload_format: None,
        content_type: None,
        reason_code: None,
        reason_string: None,
        ack_state: Some("none"),
        ack_reason: None,
        ack_ns: None,
        filters: Vec::new(),
        props: Vec::new(),
        malformed: false,
    }
}

fn insert(conn: &Connection, rows: Vec<MqttRow>) {
    for r in rows {
        r.insert(conn).unwrap();
    }
}

/// Three connections: a sensor publishing under `a/b`, a second one under `a/c` and `/x`, and a
/// public client rejected five times plus once accepted by a LAN broker (one row each).
fn fixture() -> Connection {
    let conn = db();
    let lan = v4(192, 168, 1, 40);
    let public = v4(82, 165, 30, 12);
    conn.execute_batch(
        "INSERT INTO hosts (ip, first_ts, last_ts, category) VALUES \
         ('82.165.30.12', 0, 1, 'public'), ('91.198.174.12', 0, 1, 'public'), \
         ('192.168.1.40', 0, 1, 'private'), ('192.168.1.60', 0, 1, 'private');",
    )
    .unwrap();
    let mut c1 = connection(1, v4(192, 168, 1, 60), lan, 10, 20);
    c1.username = Some("sensor".to_owned());
    c1.password = Some("pw-fixture".to_owned());
    c1.auth = Some("password");
    let c2 = connection(2, v4(192, 168, 1, 60), public, 30, 40);
    let mut rows = vec![
        MqttRow::Connection(Box::new(c1)),
        MqttRow::Connection(Box::new(c2)),
        MqttRow::TopicFlow(topic(1, "c", "a/b", 3, 10)),
        MqttRow::TopicFlow(topic(1, "c", "a/b/c", 1, 11)),
        MqttRow::TopicFlow(topic(2, "c", "a/c", 2, 30)),
        MqttRow::TopicFlow(topic(2, "b", "a/c", 4, 31)),
        MqttRow::TopicFlow(topic(2, "c", "/x", 1, 32)),
        MqttRow::TopicFlow(topic(2, "c", "a/b!", 1, 33)),
        MqttRow::TopicFlow(topic(2, "c", "", 7, 33)),
        MqttRow::Packet(Box::new(publish(1, 2, 10, "a/b"))),
        MqttRow::Packet(Box::new(publish(1, 3, 11, "a/b/c"))),
        MqttRow::Packet(Box::new(publish(2, 2, 30, "a/c"))),
        MqttRow::Subscription(MqttSubscriptionRow {
            flow_id: 2,
            seq: 1,
            idx: 0,
            ts: 30 * S,
            filter: "#".to_owned(),
            qos: 0,
            options: 0,
            granted: Some(0),
            shared_group: None,
            wildcard: true,
            unsubscribed_ts: None,
        }),
    ];
    for i in 0..6 {
        let mut c = connection(10 + i, v4(91, 198, 174, 12), lan, 50 + i, 50 + i);
        c.client_id = Some("probe".to_owned());
        if i < 5 {
            c.login = Some("rejected");
            c.connack_code = Some(5);
        }
        rows.push(MqttRow::Connection(Box::new(c)));
    }
    insert(&conn, rows);
    finalize(&conn).unwrap();
    conn
}

#[test]
fn levels_are_bounded() {
    assert_eq!(levels("a/b/c"), vec!["a", "b", "c"]);
    assert_eq!(levels("/x"), vec!["", "x"]);
    assert_eq!(levels("a//b"), vec!["a", "", "b"]);
    let deep = (0..40).map(|i| i.to_string()).collect::<Vec<_>>().join("/");
    let l = levels(&deep);
    assert_eq!(l.len(), MAX_DEPTH);
    assert!(l.last().unwrap().contains('/'));
}

/// A row of `mqtt_topics` in the snapshot.
type Node = (String, Option<String>, i64, bool, i64, i64, i64, i64);

#[test]
fn topic_tree_of_the_step() {
    let conn = fixture();
    let nodes: Vec<Node> = conn
        .prepare(
            "SELECT path, parent, depth, is_topic, children, topics, messages_pub, messages_del \
             FROM mqtt_topics ORDER BY path",
        )
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    insta::assert_debug_snapshot!(nodes);
    // Idempotent.
    finalize(&conn).unwrap();
    let n: i64 = conn
        .query_row("SELECT count(*) FROM mqtt_topics", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, i64::try_from(nodes.len()).unwrap());
}

#[test]
fn children_with_and_without_range() {
    let conn = fixture();
    let names = |page: Page<TopicNode>| -> Vec<(String, u64, u64, u64)> {
        page.items
            .into_iter()
            .map(|n| (n.name, n.topics, n.messages_pub, n.children))
            .collect()
    };
    let root = topic_children(&conn, None, None, &PageRequest::first(100))
        .unwrap()
        .page;
    assert_eq!(
        names(root),
        vec![(String::new(), 1, 1, 1), ("a".to_owned(), 4, 7, 3)]
    );
    let a = topic_children(&conn, Some("a"), None, &PageRequest::first(100))
        .unwrap()
        .page;
    assert_eq!(
        names(a),
        vec![
            ("b".to_owned(), 2, 4, 1),
            ("b!".to_owned(), 1, 1, 0),
            ("c".to_owned(), 1, 2, 0)
        ]
    );
    // Covering range: same answer; narrow range: only the second connection's topics.
    let all = TimeRange::new(0, 100 * S).unwrap();
    let a_all = topic_children(&conn, Some("a"), Some(all), &PageRequest::first(100))
        .unwrap()
        .page;
    assert_eq!(names(a_all).len(), 3);
    let late = TimeRange::new(30 * S, 40 * S).unwrap();
    let a_late = topic_children(&conn, Some("a"), Some(late), &PageRequest::first(100))
        .unwrap()
        .page;
    assert_eq!(
        names(a_late),
        vec![("b!".to_owned(), 1, 1, 0), ("c".to_owned(), 1, 2, 0)]
    );
    // Pages without duplicate.
    let first = topic_children(&conn, Some("a"), Some(all), &PageRequest::first(2))
        .unwrap()
        .page;
    let rest = topic_children(
        &conn,
        Some("a"),
        Some(all),
        &PageRequest {
            limit: 2,
            cursor: first.next_cursor.clone(),
        },
    )
    .unwrap()
    .page;
    assert_eq!(first.items.len() + rest.items.len(), 3);
    assert!(rest.next_cursor.is_none());
}

#[test]
fn tree_beyond_its_bound_counts_the_topics_left_out() {
    let conn = fixture();
    build_tree(&conn, 2).unwrap();
    let topics: i64 = conn
        .query_row(
            "SELECT count(*) FROM mqtt_topics WHERE is_topic = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(topics, 2);
    let folded = crate::query::get_meta(&conn, META_TOPICS_FOLDED).unwrap();
    assert_eq!(folded.as_deref(), Some("3"));
    // The topic count of the statistics adds them back.
    assert_eq!(stats(&conn, None).unwrap().topics, 5);
}

#[test]
fn connections_not_followed_add_up_over_the_shards() {
    let conn = fixture();
    assert_eq!(stats(&conn, None).unwrap().unfollowed, 0);
    insert(&conn, vec![MqttRow::Unfollowed(3), MqttRow::Unfollowed(2)]);
    let kept = crate::query::get_meta(&conn, META_UNFOLLOWED).unwrap();
    assert_eq!(kept.as_deref(), Some("5"));
    assert_eq!(stats(&conn, None).unwrap().unfollowed, 5);
    // Not dated: the same under a range.
    let range = TimeRange::new(0, 1).unwrap();
    assert_eq!(stats(&conn, Some(range)).unwrap().unfollowed, 5);
}

#[test]
fn filter_matching() {
    assert!(topic_matches("#", "a/b"));
    assert!(topic_matches("a/#", "a"));
    assert!(topic_matches("a/+/c", "a/b/c"));
    assert!(!topic_matches("a/+", "a/b/c"));
    assert!(!topic_matches("#", "$SYS/broker/version"));
    assert!(topic_matches("$SYS/#", "$SYS/broker/version"));
    assert!(topic_matches("$share/g/a/+", "a/b"));
    assert!(topic_matches("+/x", "/x"));
}

#[test]
fn topic_detail_lists_peers() {
    let conn = fixture();
    let d = topic_detail(&conn, "a/c", None).unwrap().unwrap();
    assert_eq!((d.node.messages_pub, d.node.messages_del), (2, 4));
    assert!(d.node.is_topic);
    assert_eq!(d.publishers.len(), 1);
    assert_eq!(d.subscribers.len(), 1);
    assert_eq!(d.subscribers[0].filter, "#");
    assert_eq!(d.recent.len(), 1);
    let b = topic_detail(&conn, "a/b", None).unwrap().unwrap();
    assert_eq!(b.node.topics, 2);
    assert_eq!(b.recent.len(), 2);
    assert!(topic_detail(&conn, "nothing", None).unwrap().is_none());
}

#[test]
fn connections_filters_and_signals() {
    let conn = fixture();
    let all = ConnectionFilter::default();
    assert_eq!(count_connections(&conn, &all).unwrap(), 8);
    let page = connections_page(&conn, &all, &PageRequest::first(100)).unwrap();
    assert_eq!(page.items.len(), 8);
    assert_eq!(page.items.iter().filter(|e| e.auth_failures).count(), 5);
    let with = |signal| {
        count_connections(
            &conn,
            &ConnectionFilter {
                signal: Some(signal),
                ..ConnectionFilter::default()
            },
        )
        .unwrap()
    };
    assert_eq!(with(Signal::Anonymous), 2);
    assert_eq!(with(Signal::PublicBroker), 1);
    assert_eq!(with(Signal::ExposedBroker), 1);
    assert_eq!(with(Signal::Wildcard), 1);
    assert_eq!(with(Signal::AuthFailures), 5);
    assert_eq!(with(Signal::CleartextCredentials), 1);
    let groups = signals(&conn, None).unwrap();
    assert_eq!(groups.len(), 6);
    let failures = groups
        .iter()
        .find(|g| g.signal == Signal::AuthFailures)
        .unwrap();
    assert_eq!(failures.items.len(), 1);
    assert_eq!(failures.items[0].connections, 5);
    // Clients and brokers.
    let clients = clients_page(&conn, &GroupFilter::default(), &PageRequest::first(2)).unwrap();
    assert_eq!(clients.items.len(), 2);
    let more = clients_page(
        &conn,
        &GroupFilter::default(),
        &PageRequest {
            limit: 2,
            cursor: clients.next_cursor.clone(),
        },
    )
    .unwrap();
    assert_eq!(more.items.len(), 1);
    assert_eq!(count_clients(&conn, &GroupFilter::default()).unwrap(), 3);
    let probe = more
        .items
        .iter()
        .chain(&clients.items)
        .find(|c| c.key == "id:probe")
        .unwrap();
    assert_eq!((probe.connections, probe.rejected), (6, 5));
    let brokers = brokers_page(&conn, &GroupFilter::default(), &PageRequest::first(1)).unwrap();
    assert_eq!(brokers.items[0].connections, 7);
    assert_eq!(brokers.items[0].public_clients_accepted, 1);
    let second = brokers_page(
        &conn,
        &GroupFilter::default(),
        &PageRequest {
            limit: 1,
            cursor: brokers.next_cursor.clone(),
        },
    )
    .unwrap();
    assert_eq!(second.items.len(), 1);
    assert!(second.next_cursor.is_none());
    // Range: overlap.
    let r = TimeRange::new(0, 25 * S).unwrap();
    let ranged = ConnectionFilter {
        range: Some(r),
        ..ConnectionFilter::default()
    };
    assert_eq!(count_connections(&conn, &ranged).unwrap(), 1);
    assert_eq!(ModuleRows::Mqtt.count(&conn, r).unwrap(), 1);
    let s = stats(&conn, None).unwrap();
    assert_eq!(
        (
            s.connections,
            s.accepted,
            s.rejected,
            s.brokers,
            s.public_brokers
        ),
        (8, 3, 5, 2, 1)
    );
    assert_eq!(s.topics, 5);
}

#[test]
fn password_only_in_the_detail() {
    let conn = fixture();
    let d = connection_detail(&conn, 1).unwrap().unwrap();
    assert_eq!(d.password.as_deref(), Some("pw-fixture"));
    assert!(!format!("{d:?}").contains("pw-fixture"));
    assert!(d.entry.has_password);
    assert!(connection_detail(&conn, 999).unwrap().is_none());
    // The list never reads the secrets table.
    let page =
        connections_page(&conn, &ConnectionFilter::default(), &PageRequest::first(10)).unwrap();
    assert!(!format!("{page:?}").contains("pw-fixture"));
    let n: i64 = conn
        .query_row("SELECT count(*) FROM mqtt_connect_secrets", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(n, 1);
}

#[test]
fn messages_and_packets() {
    let conn = fixture();
    let all = MessageFilter::default();
    assert_eq!(count_messages(&conn, &all).unwrap(), 3);
    let prefix = MessageFilter {
        prefix: Some("a/b".to_owned()),
        ..MessageFilter::default()
    };
    assert_eq!(count_messages(&conn, &prefix).unwrap(), 2);
    let page = messages_page(&conn, &prefix, &PageRequest::first(10)).unwrap();
    assert_eq!(
        page.items[0].peer.as_ref().unwrap().client_id.as_deref(),
        Some("dev-1")
    );
    let packets =
        packets_page(&conn, 1, &PacketFilter::default(), &PageRequest::first(10)).unwrap();
    assert_eq!(packets.items.len(), 2);
    assert_eq!(
        count_packets(&conn, 1, &PacketFilter::default()).unwrap(),
        2
    );
}

// ---- rows by time of the step `mqtt` (P6.5) ------------------------------------------------------

/// The step `mqtt` run and recorded, as at the end of an import (the reads under a range then use
/// `mqtt_topic_spans`).
fn finalized(conn: &Connection) {
    crate::finalize::run_steps(
        conn,
        &[netsift_store_core::deferred::FINALIZER, FINALIZER],
        &mut |_| {},
    )
    .unwrap();
    assert!(FINALIZER.done(conn).unwrap());
}

/// Every page of a level (pages of `limit`), with the partial flag of each: from the rows by time
/// with children read by name up to `slack` beyond the page (`Some`), or from the regrouping.
fn level_pages(
    conn: &Connection,
    parent: Option<&str>,
    range: TimeRange,
    limit: u32,
    slack: Option<usize>,
) -> Vec<(Vec<TopicNode>, bool, Option<String>)> {
    let mut out = Vec::new();
    let mut request = PageRequest::first(limit);
    loop {
        let level = if let Some(slack) = slack {
            super::queries::spans::children_bounded(
                conn,
                parent,
                range,
                &request,
                super::queries::MAX_RANGE_TOPICS,
                slack,
            )
            .unwrap()
            .expect("the rows by time serve the level")
        } else {
            super::queries::regrouped_children(conn, parent, range, &request).unwrap()
        };
        let next = level.page.next_cursor.clone();
        out.push((level.page.items, level.partial, next.clone()));
        let Some(cursor) = next else { break };
        request = PageRequest {
            limit,
            cursor: Some(cursor),
        };
    }
    out
}

/// Paths of every node of the tree, plus paths that are not nodes.
fn parents(conn: &Connection) -> Vec<Option<String>> {
    let mut out: Vec<Option<String>> = conn
        .prepare("SELECT path FROM mqtt_topics ORDER BY path")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|p| Some(p.unwrap()))
        .collect();
    out.extend([None, Some("nothing".to_owned()), Some("a/".to_owned())]);
    out
}

/// The levels and the topic count under `range` read from the rows by time equal the regrouping
/// of `mqtt_topic_flows`, for every parent and page size, children read by name (default slack)
/// or found by rank (no slack).
fn assert_same_under(conn: &Connection, range: TimeRange) {
    for parent in parents(conn) {
        for limit in [1, 2, 500] {
            let regrouped = level_pages(conn, parent.as_deref(), range, limit, None);
            for slack in [super::queries::spans::WALK_SLACK, 0] {
                assert_eq!(
                    level_pages(conn, parent.as_deref(), range, limit, Some(slack)),
                    regrouped,
                    "parent {parent:?}, limit {limit}, slack {slack}, range {range:?}"
                );
            }
        }
    }
    assert_eq!(
        super::queries::spans::topic_count(conn, range).unwrap(),
        Some(u64::try_from(super::queries::regrouped_topic_count(conn, range).unwrap()).unwrap()),
        "range {range:?}"
    );
}

#[test]
fn rows_by_time_of_the_step() {
    let conn = fixture();
    finalized(&conn);
    // Ranks in tree order: a subtree is `[seq, seq + topics)`.
    let nodes: Vec<(String, i64, i64)> = conn
        .prepare("SELECT path, seq, topics FROM mqtt_topics ORDER BY seq, depth")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        nodes,
        [
            (String::new(), 0, 1),
            ("/x".to_owned(), 0, 1),
            ("a".to_owned(), 1, 4),
            ("a/b".to_owned(), 1, 2),
            ("a/b/c".to_owned(), 2, 1),
            ("a/b!".to_owned(), 3, 1),
            ("a/c".to_owned(), 4, 1),
        ]
    );
    // One row per topic aggregate of a topic of the tree (not the bucket of the other topics).
    let spans: Vec<(i64, i64, bool, i64, i64)> = conn
        .prepare(
            "SELECT span_first / 1000000000, flow_id, dir, seq, messages FROM mqtt_topic_spans \
             ORDER BY span_first, flow_id, dir, seq",
        )
        .unwrap()
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        spans,
        [
            (10, 1, true, 1, 3),
            (11, 1, true, 2, 1),
            (30, 2, true, 4, 2),
            (31, 2, false, 4, 4),
            (32, 2, true, 0, 1),
            (33, 2, true, 3, 1),
        ]
    );
    // Idempotent.
    finalize(&conn).unwrap();
    let n: i64 = conn
        .query_row("SELECT count(*) FROM mqtt_topic_spans", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 6);
    for (from, to) in [
        (0, 100),
        (0, 25),
        (11, 12),
        (30, 31),
        (32, 40),
        (21, 29),
        (0, 0),
    ] {
        assert_same_under(&conn, TimeRange::new(from * S, to * S).unwrap());
    }
    // The public functions take this path once the step is recorded.
    let late = TimeRange::new(30 * S, 40 * S).unwrap();
    let a_late = topic_children(&conn, Some("a"), Some(late), &PageRequest::first(100)).unwrap();
    let names: Vec<(String, u64, u64)> = a_late
        .page
        .items
        .iter()
        .map(|n| (n.name.clone(), n.topics, n.messages_pub))
        .collect();
    assert_eq!(names, [("b!".to_owned(), 1, 1), ("c".to_owned(), 1, 2)]);
    assert_eq!(stats(&conn, Some(late)).unwrap().topics, 3);
}

/// A deterministic mix: nested topics (some topics are prefixes of others, empty levels,
/// beyond `MAX_DEPTH`), rows that outlast their connection, rows longer than an hour, a row
/// without connection: the reads by time give the regrouping's answers under any range.
#[test]
fn rows_by_time_answer_like_the_regrouping() {
    let conn = db();
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let deep = (0..40).map(|i| i.to_string()).collect::<Vec<_>>().join("/");
    let vocabulary = [
        "a",
        "a/b",
        "a/b/c",
        "a/b/d",
        "a/bc",
        "a//e",
        "/x",
        "/x/y",
        "b/1/2/3",
        "b/1/2/4",
        "b/2",
        "c",
        "$SYS/broker/load",
        deep.as_str(),
    ];
    let mut rows = Vec::new();
    for flow in 0..200_i64 {
        let first = i64::try_from(next(20_000)).unwrap();
        let len = i64::try_from(next(if flow % 10 == 0 { 9_000 } else { 300 })).unwrap();
        let c = connection(
            flow,
            v4(10, 0, 0, u8::try_from(flow % 50).unwrap()),
            v4(192, 168, 1, 1),
            first,
            first + len,
        );
        if flow != 7 {
            rows.push(MqttRow::Connection(Box::new(c)));
        }
        let mut used = std::collections::BTreeSet::new();
        for _ in 0..next(6) {
            let name = vocabulary[usize::try_from(next(14)).unwrap()];
            let dir = if next(3) == 0 { "b" } else { "c" };
            if !used.insert((name, dir)) {
                continue;
            }
            // Mostly inside the connection, sometimes a few seconds past either end.
            let start = first + i64::try_from(next(u64::try_from(len + 20).unwrap())).unwrap() - 10;
            let mut t = topic(flow, dir, name, 1 + next(5), start);
            t.last_ts =
                (start + i64::try_from(next(u64::try_from(len + 10).unwrap())).unwrap()) * S;
            t.retained = next(2);
            rows.push(MqttRow::TopicFlow(t));
        }
    }
    insert(&conn, rows);
    finalized(&conn);
    // Rows longer than an hour exist (the second branch of the walk).
    let long: i64 = conn
        .query_row(
            "SELECT count(*) FROM mqtt_topic_spans WHERE span_last - span_first > 3600000000000",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(long > 0);
    for _ in 0..40 {
        let from = i64::try_from(next(30_000)).unwrap() - 2_000;
        let to = from + i64::try_from(next(12_000)).unwrap();
        assert_same_under(&conn, TimeRange::new(from * S, to * S).unwrap());
    }
    for (from, to) in [(i64::MIN, i64::MAX), (0, 1), (19_999, 20_001)] {
        let range = TimeRange::new(from.saturating_mul(S), to.saturating_mul(S)).unwrap();
        assert_same_under(&conn, range);
    }
}

/// Without the step of version 2, with topics left out of the tree, or beyond the bound of
/// topics in memory, the levels regroup `mqtt_topic_flows` (same answers, slower).
#[test]
fn levels_fall_back_to_the_regrouping() {
    let conn = fixture();
    let all = TimeRange::new(0, 100 * S).unwrap();
    let request = PageRequest::first(100);
    // Step run without its marker (an older session, or a session served before its steps).
    assert!(!super::queries::spans::ready(&conn).unwrap());
    assert!(
        super::queries::spans::children(&conn, None, all, &request)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        super::queries::spans::topic_count(&conn, all).unwrap(),
        None
    );
    finalized(&conn);
    assert!(super::queries::spans::ready(&conn).unwrap());
    // More topics in the range than the bound: the regrouping, which marks the level partial.
    assert!(
        super::queries::spans::children_bounded(&conn, Some("a"), all, &request, 3, 0)
            .unwrap()
            .is_none()
    );
    assert!(
        super::queries::spans::children_bounded(&conn, Some("a"), all, &request, 4, 0)
            .unwrap()
            .is_some()
    );
    // Topics left out of the tree.
    build_tree(&conn, 2).unwrap();
    assert!(!super::queries::spans::ready(&conn).unwrap());
    let root = topic_children(&conn, None, Some(all), &request).unwrap();
    assert_eq!(root.page.items.len(), 2);
    assert_eq!(stats(&conn, Some(all)).unwrap().topics, 5);
}

/// Many children, few of them in the range (at the end of the name order): a level reads its
/// children by name only up to its slack, then finds those of the range by rank, and counts the
/// children of its nodes the same way. Same answers as the regrouping.
#[test]
fn levels_of_many_children_read_few_nodes() {
    let conn = db();
    let mut rows = vec![MqttRow::Connection(Box::new(connection(
        1,
        v4(10, 0, 0, 1),
        v4(192, 168, 1, 1),
        0,
        100,
    )))];
    // 3 000 first-level topics and 3 000 children of `zz`, early; two of each late (on a second
    // connection).
    for i in 0..3_000_i64 {
        rows.push(MqttRow::TopicFlow(topic(
            1,
            "c",
            &format!("t{i:05}"),
            1,
            10,
        )));
        rows.push(MqttRow::TopicFlow(topic(
            1,
            "c",
            &format!("zz/{i:05}"),
            1,
            10,
        )));
    }
    rows.push(MqttRow::Connection(Box::new(connection(
        2,
        v4(10, 0, 0, 2),
        v4(192, 168, 1, 1),
        4_500,
        5_500,
    ))));
    for name in ["t02998", "t02999", "zz/00001", "zz/02999"] {
        rows.push(MqttRow::TopicFlow(topic(2, "c", name, 1, 5_000)));
    }
    insert(&conn, rows);
    finalized(&conn);
    let late = TimeRange::new(4_000 * S, 6_000 * S).unwrap();
    let request = PageRequest::first(100);
    for parent in [None, Some("zz")] {
        super::queries::spans::NODES_READ.with(|c| c.set(0));
        let level = super::queries::spans::children(&conn, parent, late, &request)
            .unwrap()
            .unwrap();
        let read = super::queries::spans::NODES_READ.with(std::cell::Cell::get);
        let limit = usize::try_from(request.limit).unwrap();
        assert!(
            read <= u64::try_from(super::queries::spans::WALK_SLACK + limit + 10).unwrap(),
            "{parent:?}: {read} nodes read"
        );
        assert_eq!(
            level_pages(
                &conn,
                parent,
                late,
                100,
                Some(super::queries::spans::WALK_SLACK)
            ),
            level_pages(&conn, parent, late, 100, None),
        );
        let names: Vec<(&str, u64)> = level
            .page
            .items
            .iter()
            .map(|n| (n.name.as_str(), n.children))
            .collect();
        match parent {
            None => assert_eq!(names, [("t02998", 0), ("t02999", 0), ("zz", 2)]),
            Some(_) => assert_eq!(names, [("00001", 0), ("02999", 0)]),
        }
    }
    // Without slack, by rank only: a few lookups.
    super::queries::spans::NODES_READ.with(|c| c.set(0));
    super::queries::spans::children_bounded(
        &conn,
        None,
        late,
        &request,
        super::queries::MAX_RANGE_TOPICS,
        0,
    )
    .unwrap()
    .unwrap();
    let read = super::queries::spans::NODES_READ.with(std::cell::Cell::get);
    assert!(read < 120, "{read} nodes read");
}

/// A topic holding U+0001 (the stand-in of `/` in the tree order) or U+0000 sorts inside the
/// subtree of another node and splits it: the step counts the nodes met again, writes no rows by
/// time, and the reads under a range regroup `mqtt_topic_flows`.
#[test]
fn split_subtrees_fall_back_to_the_regrouping() {
    for odd in ["a\u{1}c", "a\u{0}c"] {
        let conn = db();
        let mut rows = vec![MqttRow::Connection(Box::new(connection(
            1,
            v4(10, 0, 0, 1),
            v4(192, 168, 1, 1),
            0,
            100,
        )))];
        for (i, name) in ["a", "a/b", odd, "a/d"].into_iter().enumerate() {
            let at = 10 * i64::try_from(i).unwrap();
            rows.push(MqttRow::TopicFlow(topic(1, "c", name, 1, at)));
        }
        insert(&conn, rows);
        finalized(&conn);
        let split = crate::query::get_meta(&conn, META_TREE_SPLIT).unwrap();
        assert_eq!(split.as_deref(), Some("1"), "{odd:?}");
        assert!(!super::queries::spans::ready(&conn).unwrap());
        let n: i64 = conn
            .query_row("SELECT count(*) FROM mqtt_topic_spans", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        let range = TimeRange::new(5 * S, 100 * S).unwrap();
        assert!(
            super::queries::spans::children(&conn, None, range, &PageRequest::first(10))
                .unwrap()
                .is_none()
        );
        assert_eq!(stats(&conn, Some(range)).unwrap().topics, 3);
        let root = topic_children(&conn, None, Some(range), &PageRequest::first(10)).unwrap();
        assert_eq!(
            root.page.items,
            super::queries::regrouped_children(&conn, None, range, &PageRequest::first(10))
                .unwrap()
                .page
                .items
        );
    }
    // Topics left out of the tree: no rows by time either (they would never be read), the rows of
    // the previous run removed.
    let conn = fixture();
    finalized(&conn);
    let spans = |conn: &Connection| -> i64 {
        conn.query_row("SELECT count(*) FROM mqtt_topic_spans", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(spans(&conn), 6);
    finalize_with(&conn, 2).unwrap();
    assert_eq!(spans(&conn), 0);
    assert!(!super::queries::spans::ready(&conn).unwrap());
    finalize_with(&conn, MAX_TREE_TOPICS).unwrap();
    assert_eq!(spans(&conn), 6);
    assert!(super::queries::spans::ready(&conn).unwrap());
}

/// The walk reads the primary key (rows started at most an hour before the range) and the
/// partial index of the longer rows: never a scan of the table nor a sort.
#[test]
fn rows_by_time_plan() {
    let conn = fixture();
    finalized(&conn);
    let sql = super::queries::spans::plan_sql();
    let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
    let plan: Vec<String> = stmt
        .query_map([1_i64, 2, 1, 0, 9], |r| r.get::<_, String>(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|p| p.contains("USING PRIMARY KEY (span_first>? AND span_first<?)")),
        "{plan:?}"
    );
    assert!(
        plan.iter()
            .any(|p| p.contains("USING INDEX mqtt_topic_spans_long (span_last>?)")),
        "{plan:?}"
    );
    assert!(
        !plan
            .iter()
            .any(|p| p.starts_with("SCAN") || p.contains("TEMP B-TREE")),
        "{plan:?}"
    );
    // The child that holds a rank: one seek of `(parent, seq)`, first level included.
    for (root, parent) in [(true, None), (false, Some("a"))] {
        let sql = super::queries::spans::lookup_plan_sql(root);
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let plan: Vec<String> = stmt
            .query_map(rusqlite::params![parent, 3_i64], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            plan,
            ["SEARCH mqtt_topics USING INDEX mqtt_topics_seq (parent=? AND seq<?)"],
            "root {root}"
        );
    }
}

/// Timings of the queries of the view on 100 000 connections (200 brokers, 10 000 clients),
/// 1 000 000 stored PUBLISH and 100 000 topics (`docs/perf/mqtt.md`): median of 5 calls after a
/// first one; under a range, the regrouping of `mqtt_topic_flows` used before P6.5 too. Run with
/// `./x.sh test --cargo-profile release -p netsift-store-messaging --run-ignored only
/// --no-capture mqtt::tests::timings`.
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
            IpAddr::V4(Ipv4Addr::from(0xc0a8_0000 + n % 200)),
            first,
            first + 8,
        );
        c.client_id = Some(format!("dev-{}", i % 10_000));
        c.publish_c2s = 10;
        if i % 7 == 0 {
            c.login = Some("rejected");
        }
        if i % 3 == 0 {
            c.password = Some("pw-fixture".to_owned());
            c.auth = Some("password");
        }
        MqttRow::Connection(Box::new(c)).insert(&conn).unwrap();
        for k in 0..10_u32 {
            let topic_name = format!("site/{}/line{}/sensor{}", i % 50, k, (i / 50) % 200);
            MqttRow::TopicFlow(topic(i, "c", &topic_name, 1, first + i64::from(k)))
                .insert(&conn)
                .unwrap();
            MqttRow::Packet(Box::new(publish(
                i,
                k + 2,
                first + i64::from(k),
                &topic_name,
            )))
            .insert(&conn)
            .unwrap();
        }
    }
    conn.execute_batch("COMMIT; ANALYZE").unwrap();
    let t = std::time::Instant::now();
    finalized(&conn);
    println!("step mqtt (with the step indexes): {:?}", t.elapsed());
    let total = 1_000_000 * S;
    for (name, range) in [
        ("whole", None),
        ("1 h", TimeRange::new(total / 2, total / 2 + 3_600 * S)),
        ("half", TimeRange::new(total / 4, total * 3 / 4)),
    ] {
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
        if let Some(r) = range {
            let before_stats = time(&mut || {
                super::queries::regrouped_topic_count(&conn, r).unwrap();
            });
            let before_root = time(&mut || {
                super::queries::regrouped_children(&conn, None, r, &PageRequest::first(200))
                    .unwrap();
            });
            let before_deep = time(&mut || {
                super::queries::regrouped_children(
                    &conn,
                    Some("site/7/line3"),
                    r,
                    &PageRequest::first(200),
                )
                .unwrap();
            });
            println!(
                "{name} before P6.5: topic count {before_stats:?}, topics root {before_root:?}, \
                 topics deep {before_deep:?}"
            );
        }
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
        let clients_time = time(&mut || {
            clients_page(&conn, &group, &PageRequest::first(200)).unwrap();
            count_clients(&conn, &group).unwrap();
        });
        let brokers_time = time(&mut || {
            brokers_page(&conn, &group, &PageRequest::first(200)).unwrap();
            count_brokers(&conn, &group).unwrap();
        });
        let root_time = time(&mut || {
            topic_children(&conn, None, range, &PageRequest::first(200)).unwrap();
        });
        let deep_time = time(&mut || {
            topic_children(&conn, Some("site/7/line3"), range, &PageRequest::first(200)).unwrap();
        });
        let node_time = time(&mut || {
            topic_detail(&conn, "site/7", range).unwrap();
        });
        let messages = MessageFilter {
            range,
            ..MessageFilter::default()
        };
        let messages_time = time(&mut || {
            messages_page(&conn, &messages, &PageRequest::first(200)).unwrap();
            count_messages(&conn, &messages).unwrap();
        });
        let prefix = MessageFilter {
            prefix: Some("site/7".to_owned()),
            range,
            ..MessageFilter::default()
        };
        let prefix_time = time(&mut || {
            messages_page(&conn, &prefix, &PageRequest::first(200)).unwrap();
            count_messages(&conn, &prefix).unwrap();
        });
        println!(
            "{name}: stats {stats_time:?}, connections {list_time:?}, signal filter \
             {signal_time:?}, signals {signals_time:?}, clients {clients_time:?}, brokers \
             {brokers_time:?}, topics root {root_time:?}, topics deep {deep_time:?}, node \
             {node_time:?}, messages {messages_time:?}, messages below {prefix_time:?}"
        );
    }
}

/// TLS sessions of MQTT: port 8883, ALPN `mqtt` selected or offered, `x-amzn-mqtt-ca` offered;
/// not an HTTPS session, nor an ALPN that only contains `mqtt`.
#[test]
fn tls_sessions_of_mqtt() {
    let conn = db();
    conn.execute_batch(
        "INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, sni, \
         alpn_offered, alpn, outcome, cert_status) VALUES \
         (10, 10000000000, '10.0.0.5', 50001, '10.0.0.1', 8883, 'broker.test', '[]', NULL, \
          'complete', 'none'), \
         (11, 20000000000, '10.0.0.5', 50002, '52.1.2.3', 443, 'cloud.test', '[\"mqtt\"]', \
          'mqtt', 'complete', 'none'), \
         (12, 30000000000, '10.0.0.6', 50003, '52.1.2.3', 443, 'gw.iot.test', \
          '[\"x-amzn-mqtt-ca\"]', NULL, 'complete', 'none'), \
         (13, 40000000000, '10.0.0.6', 50004, '52.1.2.3', 443, 'www.test', \
          '[\"h2\",\"http/1.1\"]', 'h2', 'complete', 'none'), \
         (14, 50000000000, '10.0.0.6', 50005, '52.1.2.3', 443, 'other.test', '[\"mqttx\"]', \
          NULL, 'complete', 'none')",
    )
    .unwrap();
    let page = tls_page(&conn, None, None, &PageRequest::first(10)).unwrap();
    let ids: Vec<i64> = page.items.iter().map(|t| t.id).collect();
    assert_eq!(ids, [10, 11, 12]);
    assert_eq!(page.items[1].alpn.as_deref(), Some("mqtt"));
    assert_eq!(page.items[2].alpn_offered, ["x-amzn-mqtt-ca"]);
    assert_eq!(count_tls(&conn, None, None).unwrap(), 3);
    assert_eq!(count_tls(&conn, Some("iot"), None).unwrap(), 1);
    assert_eq!(
        count_tls(&conn, None, TimeRange::new(15 * S, 35 * S)).unwrap(),
        2
    );
    // Pages of one row: no duplicate, no hole.
    let mut seen = Vec::new();
    let mut request = PageRequest::first(1);
    loop {
        let p = tls_page(&conn, None, None, &request).unwrap();
        seen.extend(p.items.iter().map(|t| t.id));
        let Some(next) = p.next_cursor else { break };
        request = PageRequest {
            limit: 1,
            cursor: Some(next),
        };
    }
    assert_eq!(seen, [10, 11, 12]);
    // The statistics and the module count agree with the list.
    assert_eq!(stats(&conn, None).unwrap().encrypted, 3);
    assert_eq!(
        stats(&conn, TimeRange::new(15 * S, 35 * S))
            .unwrap()
            .encrypted,
        2
    );
    assert_eq!(ModuleRows::MqttTls.count_all(&conn).unwrap(), 3);
    assert_eq!(
        ModuleRows::MqttTls
            .count(&conn, TimeRange::new(15 * S, 35 * S).unwrap())
            .unwrap(),
        2
    );
    // The queries of the list, its total and the module count read through the partial index,
    // with and without range (the generated SQL, `?` unbound).
    let [page_sql, count_sql] = tls_queries_sql(None, None);
    let [ranged_page, ranged_count] = tls_queries_sql(None, TimeRange::new(15 * S, 35 * S));
    for sql in [
        page_sql,
        count_sql,
        ranged_page,
        ranged_count,
        "SELECT count(*) FROM tls_sessions WHERE (server_port = 8883 OR alpn IN ('mqtt', \
         'x-amzn-mqtt-ca') OR instr(alpn_offered, '\"mqtt\"') > 0 OR instr(alpn_offered, \
         '\"x-amzn-mqtt-ca\"') > 0) AND ts >= 1 AND ts < 2"
            .to_owned(),
    ] {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        // Parameters bound as integers, as the range bounds, cursor and limit are.
        let n = stmt.parameter_count();
        let plan: Vec<String> = stmt
            .query_map(
                rusqlite::params_from_iter(std::iter::repeat_n(1_i64, n)),
                |r| r.get::<_, String>(3),
            )
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            plan.iter().any(|p| p.contains("tls_sessions_mqtt")),
            "{sql}: {plan:?}"
        );
    }
}

/// Timings of the TLS sessions of MQTT among 1 000 000 TLS sessions, 1 in 20 of MQTT (port
/// 8883, ALPN selected or offered), over 1 000 000 s (`docs/perf/mqtt.md`). Run with
/// `./x.sh cargo test --release -p netsift-store-messaging mqtt::tests::tls_timings -- --ignored
/// --nocapture`.
#[test]
#[ignore = "measurement, run on demand in release mode"]
fn tls_timings() {
    let conn = db();
    conn.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 999999) \
         INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, sni, \
         alpn_offered, alpn, outcome, cert_status) \
         SELECT i, i * 1000000000, '10.0.' || (i % 250) || '.' || (i / 250 % 250), 40000 + i % 20000, \
         '52.1.' || (i % 100) || '.1', CASE WHEN i % 60 = 0 THEN 8883 ELSE 443 END, \
         'host' || (i % 5000) || '.example', \
         CASE WHEN i % 60 = 20 THEN '[\"mqtt\"]' WHEN i % 60 = 40 THEN '[\"x-amzn-mqtt-ca\"]' \
              ELSE '[\"h2\",\"http/1.1\"]' END, \
         CASE WHEN i % 60 = 20 THEN 'mqtt' ELSE 'h2' END, 'complete', 'none' FROM n; ANALYZE",
    )
    .unwrap();
    let total = 1_000_000 * S;
    for (name, range) in [
        ("whole", None),
        ("1 h", TimeRange::new(total / 2, total / 2 + 3_600 * S)),
        ("half", TimeRange::new(total / 4, total * 3 / 4)),
    ] {
        let t = std::time::Instant::now();
        let page = tls_page(&conn, None, range, &PageRequest::first(200)).unwrap();
        let n = count_tls(&conn, None, range).unwrap();
        let list = t.elapsed();
        let t = std::time::Instant::now();
        let m = match range {
            None => ModuleRows::MqttTls.count_all(&conn).unwrap(),
            Some(r) => ModuleRows::MqttTls.count(&conn, r).unwrap(),
        };
        let module = t.elapsed();
        let t = std::time::Instant::now();
        count_tls(&conn, Some("host42."), range).unwrap();
        let search = t.elapsed();
        assert_eq!(n, m);
        assert_ne!(page.items.len(), 0);
        println!("{name}: {n} sessions, list {list:?}, module {module:?}, search {search:?}");
    }
}
