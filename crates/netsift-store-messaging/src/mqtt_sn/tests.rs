use std::net::{IpAddr, Ipv4Addr};

use rusqlite::{Connection, params};

use super::*;
use crate::migrate::migrate;
use crate::query::PageRequest;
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

fn session(id: i64, client: IpAddr, gateway: IpAddr, first: i64, last: i64) -> MqttSnSessionRow {
    MqttSnSessionRow {
        id,
        first_ts: first * S,
        last_ts: last * S,
        client_ip: client,
        client_port: 40_000,
        gateway_ip: gateway,
        gateway_port: 1884,
        node_id: None,
        kind: "connected",
        client_id: Some(format!("dev-{id}")),
        clean_session: Some(true),
        keep_alive: Some(60),
        will_topic: None,
        will_qos: None,
        will_retain: None,
        will_payload_len: None,
        will_payload: None,
        will_updates: 0,
        connack_ts: Some(first * S),
        connack_code: Some(0),
        last_state: "active",
        expires_ts: last * S + 90 * S,
        end_kind: None,
        end_ts: None,
        sleeps: 0,
        sleep_max_s: None,
        last_sleep_s: None,
        wakeups: 0,
        port_changes: 0,
        inherited_from: None,
        inherited_topics: 0,
        pings: 0,
        last_ping_ts: None,
        flows: 1,
        datagrams_c2g: 2,
        datagrams_g2c: 1,
        bytes_c2g: 20,
        bytes_g2c: 3,
        publish_c2g: 1,
        publish_g2c: 0,
        qos_m1: 0,
        payload_bytes_c2g: 4,
        payload_bytes_g2c: 0,
        registered: 1,
        unresolved: 0,
        subscribe_count: 0,
        rejections: 0,
        stored_messages: 2,
        messages_truncated: false,
        malformed: 0,
        protocol_errors: 0,
        state_dropped: 0,
    }
}

fn publish(
    session_id: i64,
    seq: u32,
    ts: i64,
    topic: Option<&str>,
    topic_id: u16,
) -> MqttSnMessageRow {
    MqttSnMessageRow {
        session_id,
        seq,
        ts: ts * S,
        frame: ts,
        dir: "c",
        mtype: 12,
        qos: Some(0),
        retain: false,
        dup: false,
        topic_type: Some("normal"),
        topic_id: Some(topic_id),
        topic: topic.map(str::to_owned),
        topic_source: Some(if topic.is_some() {
            "client"
        } else {
            "unresolved"
        }),
        msg_id: Some(0),
        return_code: None,
        duration: None,
        client_id: None,
        size: 12,
        payload_len: Some(4),
        payload: Some(b"21.5".to_vec()),
        ack_state: Some("none"),
        ack_code: None,
        ack_ns: None,
        buffered: false,
        malformed: false,
    }
}

fn topic_row(session_id: i64, topic: Option<&str>, topic_id: u16, first: i64) -> MqttSnTopicRow {
    MqttSnTopicRow {
        session_id,
        dir: "c",
        topic_type: Some("normal"),
        topic_id: Some(topic_id),
        topic: topic.map(str::to_owned),
        messages: 1,
        payload_bytes: 4,
        qos_m1: 0,
        qos0: 1,
        qos1: 0,
        qos2: 0,
        retained: 0,
        buffered: 0,
        max_payload: 4,
        first_ts: first * S,
        last_ts: first * S,
    }
}

fn advertise(flow_id: i64, src: IpAddr, gw_id: u8, ts: i64) -> MqttSnDiscoveryRow {
    MqttSnDiscoveryRow {
        flow_id,
        mtype: 0,
        src_ip: src,
        src_port: 1884,
        dst_ip: v4(192, 168, 1, 255),
        dst_port: 1884,
        broadcast: true,
        gw_id: Some(gw_id),
        duration: Some(900),
        radius: None,
        gw_add: None,
        messages: 2,
        first_ts: ts * S,
        last_ts: ts * S,
    }
}

/// The step `mqttsn` run and recorded, as at the end of an import (the lists then read its tables).
fn finalized(conn: &Connection) {
    crate::finalize::run_steps(
        conn,
        &[netsift_store_core::deferred::FINALIZER, FINALIZER],
        &mut |_| {},
    )
    .unwrap();
    assert!(FINALIZER.done(conn).unwrap());
}

fn insert(conn: &Connection, rows: Vec<MqttSnRow>) {
    for r in rows {
        r.insert(conn).unwrap();
    }
}

fn host(conn: &Connection, ip: IpAddr, category: &str) {
    conn.execute(
        "INSERT INTO hosts (ip, first_ts, last_ts, category) VALUES (?1, 0, 0, ?2)",
        params![ip.to_string(), category],
    )
    .unwrap();
}

fn fixture() -> Connection {
    let conn = db();
    let (gw, cloud) = (v4(192, 168, 1, 50), v4(82, 165, 30, 13));
    host(&conn, cloud, "public");
    host(&conn, gw, "private");
    let mut sleepy = session(1, v4(192, 168, 1, 70), gw, 10, 700);
    sleepy.last_state = "asleep";
    sleepy.sleeps = 2;
    sleepy.expires_ts = 2_000 * S;
    let mut beacon = session(2, v4(192, 168, 1, 73), cloud, 20, 30);
    beacon.kind = "connectionless";
    beacon.client_id = None;
    beacon.connack_code = None;
    beacon.expires_ts = 330 * S;
    let mut done = session(3, v4(192, 168, 1, 71), gw, 40, 50);
    done.end_kind = Some("disconnect");
    done.end_ts = Some(50 * S);
    let mut lost = session(4, v4(192, 168, 1, 72), gw, 60, 70);
    lost.expires_ts = 160 * S;
    insert(
        &conn,
        vec![
            MqttSnRow::Session(Box::new(sleepy)),
            MqttSnRow::Session(Box::new(beacon)),
            MqttSnRow::Session(Box::new(done)),
            MqttSnRow::Session(Box::new(lost)),
            MqttSnRow::Message(Box::new(publish(1, 0, 11, Some("plant/t"), 1))),
            MqttSnRow::Message(Box::new(publish(3, 0, 41, None, 3))),
            MqttSnRow::Topic(topic_row(1, Some("plant/t"), 1, 11)),
            MqttSnRow::Topic(topic_row(3, None, 3, 41)),
            MqttSnRow::Discovery(advertise(100, gw, 7, 5)),
            MqttSnRow::Discovery(advertise(101, v4(192, 168, 1, 99), 7, 6)),
            MqttSnRow::Subscription(MqttSnSubscriptionRow {
                session_id: 3,
                seq: 1,
                ts: 42 * S,
                topic_type: "name",
                filter: Some("#".to_owned()),
                topic_id: None,
                qos: 0,
                granted_qos: Some(0),
                granted_topic_id: None,
                return_code: Some(0),
                wildcard: true,
                unsubscribed_ts: None,
            }),
            MqttSnRow::Counts {
                unfollowed: 2,
                not_mqtt_sn: 1,
                broadcast_errors: 0,
            },
            MqttSnRow::Counts {
                unfollowed: 3,
                not_mqtt_sn: 0,
                broadcast_errors: 0,
            },
        ],
    );
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('stats.last_ts', ?1)",
        params![(1_000 * S).to_string()],
    )
    .unwrap();
    conn
}

#[test]
fn the_step_resolves_the_ends_against_the_capture() {
    let conn = fixture();
    finalize(&conn).unwrap();
    finalize(&conn).unwrap();
    let ends: Vec<(i64, Option<String>, Option<i64>)> = conn
        .prepare("SELECT id, end_kind, end_ts FROM mqttsn_sessions ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        ends,
        [
            (1, Some("capture".to_owned()), None),
            (2, Some("timeout".to_owned()), Some(330 * S)),
            (3, Some("disconnect".to_owned()), Some(50 * S)),
            (4, Some("timeout".to_owned()), Some(160 * S)),
        ]
    );
}

#[test]
#[allow(clippy::too_many_lines)] // One fixture, every list.
fn counters_lists_and_signals_agree() {
    let conn = fixture();
    finalized(&conn);
    let st = stats(&conn, None).unwrap();
    assert_eq!((st.sessions, st.connected, st.connectionless), (4, 3, 1));
    assert_eq!(
        (st.gateways, st.gateways_announced, st.public_gateways),
        (2, 2, 1)
    );
    assert_eq!((st.asleep, st.sleeps, st.unfollowed), (1, 2, 5));
    assert_eq!((st.advertise, st.topics), (4, 2));
    let all = sessions_page(&conn, &SessionFilter::default(), &PageRequest::default()).unwrap();
    assert_eq!(all.items.len(), 4);
    assert_eq!(count_sessions(&conn, &SessionFilter::default()).unwrap(), 4);
    let clients = clients_page(&conn, &GroupFilter::default(), &PageRequest::default()).unwrap();
    assert_eq!(clients.items.len() as u64, st.clients);
    assert_eq!(
        clients
            .items
            .iter()
            .filter(|c| c.client_id.is_none())
            .count(),
        1
    );
    let gateways = gateways_page(&conn, &GroupFilter::default(), &PageRequest::default()).unwrap();
    let rows: Vec<_> = gateways
        .items
        .iter()
        .map(|g| {
            (
                g.ip.to_string(),
                g.sessions,
                g.advertise,
                g.id_conflict,
                g.public,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("192.168.1.50".to_owned(), 3, 2, true, false),
            ("82.165.30.13".to_owned(), 1, 0, false, true),
            ("192.168.1.99".to_owned(), 0, 2, true, false),
        ]
    );
    let kinds: Vec<_> = signals(&conn, None)
        .unwrap()
        .into_iter()
        .map(|g| (g.signal, g.count))
        .collect();
    assert_eq!(
        kinds,
        [
            (Signal::PublicGateway, 1),
            (Signal::Connectionless, 1),
            (Signal::GatewayIdConflict, 2),
            (Signal::Wildcard, 1),
        ]
    );
    let topics = topics_page(&conn, &TopicFilter::default(), &PageRequest::default()).unwrap();
    let t: Vec<_> = topics
        .items
        .iter()
        .map(|t| (t.topic.clone(), t.topic_id))
        .collect();
    assert_eq!(t, [(Some("plant/t".to_owned()), None), (None, Some(3))]);
    // Filters and keyset pages without gap nor duplicate.
    let page = PageRequest {
        limit: 1,
        cursor: None,
    };
    let mut seen = Vec::new();
    let mut request = page.clone();
    loop {
        let p = sessions_page(&conn, &SessionFilter::default(), &request).unwrap();
        seen.extend(p.items.iter().map(|s| s.id));
        match p.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, [1, 2, 3, 4]);
    let mut gw_seen = Vec::new();
    let mut request = page;
    loop {
        let p = gateways_page(&conn, &GroupFilter::default(), &request).unwrap();
        gw_seen.extend(p.items.iter().map(|g| g.ip.to_string()));
        match p.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(gw_seen.len(), 3);
    let asleep = SessionFilter {
        end: Some("capture"),
        ..SessionFilter::default()
    };
    assert_eq!(count_sessions(&conn, &asleep).unwrap(), 1);
    let client = SessionFilter {
        client: ClientKey::parse("ip:192.168.1.73"),
        ..SessionFilter::default()
    };
    assert_eq!(count_sessions(&conn, &client).unwrap(), 1);
}

#[test]
fn ranges_and_module_rows() {
    let conn = fixture();
    let range = TimeRange::new(15 * S, 35 * S).unwrap();
    let st = stats(&conn, Some(range)).unwrap();
    // The sleeping sensor (10-700) and the beacon (20-30) overlap; the unfollowed count stays.
    assert_eq!((st.sessions, st.unfollowed), (2, 5));
    let messages = messages_page(
        &conn,
        &MessageFilter {
            range: Some(range),
            ..MessageFilter::default()
        },
        &PageRequest::default(),
    )
    .unwrap();
    assert_eq!(messages.items.len(), 0);
    assert_eq!(ModuleRows::MqttSnSessions.count(&conn, range).unwrap(), 2);
    assert_eq!(ModuleRows::MqttSnDiscovery.count(&conn, range).unwrap(), 0);
    let all = TimeRange::new(0, 10_000 * S).unwrap();
    assert_eq!(
        stats(&conn, Some(all)).unwrap().sessions,
        stats(&conn, None).unwrap().sessions
    );
}

#[test]
fn detail_has_cycles_and_unknown_ids() {
    let conn = fixture();
    let sleep = |seq: u32, ts: i64, dir: &'static str, mtype: u8| MqttSnMessageRow {
        dir,
        mtype,
        duration: (mtype == 0x18 && dir == "c").then_some(300),
        client_id: (mtype == 0x16).then(|| "dev-1".to_owned()),
        buffered: dir == "g" && mtype == 12,
        ..publish(1, seq, ts, Some("plant/t"), 1)
    };
    insert(
        &conn,
        vec![
            MqttSnRow::Message(Box::new(sleep(1, 20, "c", 0x18))),
            MqttSnRow::Message(Box::new(sleep(2, 320, "c", 0x16))),
            MqttSnRow::Message(Box::new(sleep(3, 321, "g", 12))),
            MqttSnRow::Message(Box::new(sleep(4, 322, "c", 0x18))),
        ],
    );
    let d = session_detail(&conn, 1).unwrap().unwrap();
    assert_eq!(
        d.cycles,
        [
            SleepCycle {
                start_ts: 20 * S,
                duration_s: 300,
                wake_ts: Some(320 * S),
                delivered: 1
            },
            SleepCycle {
                start_ts: 322 * S,
                duration_s: 300,
                wake_ts: None,
                delivered: 0
            },
        ]
    );
    assert_eq!(session_detail(&conn, 3).unwrap().unwrap().unknown_ids, [3]);
    assert!(session_detail(&conn, 99).unwrap().is_none());
    let transcript = transcript_page(
        &conn,
        1,
        &TranscriptFilter::default(),
        &PageRequest::default(),
    )
    .unwrap();
    assert_eq!(transcript.items.len(), 5);
}

/// Query times on a large synthetic session (100 000 sessions, 1 000 000 stored messages,
/// 10 000 topics): `docs/perf/mqtt-sn.md`, median of 5 calls after a first one. Run with
/// `./x.sh test --cargo-profile release -p netsift-store-messaging --run-ignored only
/// --no-capture mqtt_sn::tests::timings`.
#[test]
#[ignore = "measure"]
#[allow(clippy::too_many_lines)] // One fixture, every query.
fn timings() {
    let conn = db();
    for i in 0..100_u32 {
        host(
            &conn,
            IpAddr::V4(Ipv4Addr::from(0xc0a8_0000 + i)),
            if i % 10 == 0 { "public" } else { "private" },
        );
    }
    conn.execute_batch("BEGIN").unwrap();
    for i in 0..100_000_i64 {
        let n = u32::try_from(i).unwrap();
        let first = i * 10;
        let mut s = session(
            i,
            IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n % 20_000)),
            IpAddr::V4(Ipv4Addr::from(0xc0a8_0000 + n % 100)),
            first,
            first + 8,
        );
        s.client_id = Some(format!("dev-{}", i % 20_000));
        s.publish_c2g = 10;
        if i % 13 == 0 {
            s.kind = "connectionless";
        }
        if i % 5 == 0 {
            s.last_state = "asleep";
            s.sleeps = 1;
        }
        MqttSnRow::Session(Box::new(s)).insert(&conn).unwrap();
        for k in 0..10_u32 {
            let ts = first + i64::from(k);
            let id = u16::try_from((i * 10 + i64::from(k)) % 10_000).unwrap();
            let name = format!("site/{}/sensor{}", id % 100, id);
            MqttSnRow::Topic(topic_row(i, Some(&name), id, ts))
                .insert(&conn)
                .unwrap();
            MqttSnRow::Message(Box::new(publish(i, k, ts, Some(&name), id)))
                .insert(&conn)
                .unwrap();
        }
        if i % 100 == 0 {
            MqttSnRow::Discovery(advertise(
                i,
                IpAddr::V4(Ipv4Addr::from(0xc0a8_0000 + n % 100)),
                u8::try_from(n % 50).unwrap(),
                first,
            ))
            .insert(&conn)
            .unwrap();
        }
    }
    conn.execute_batch("COMMIT; ANALYZE").unwrap();
    let total = 1_000_000 * S;
    let t = std::time::Instant::now();
    finalized(&conn);
    println!("step mqttsn: {:?}", t.elapsed());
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
        let first = PageRequest {
            limit: 200,
            cursor: None,
        };
        let stats_time = time(&mut || {
            stats(&conn, range).unwrap();
            for s in Signal::ALL {
                signal_count(&conn, s, range).unwrap();
            }
        });
        let filter = SessionFilter {
            range,
            ..SessionFilter::default()
        };
        let sessions_time = time(&mut || {
            sessions_page(&conn, &filter, &first).unwrap();
            count_sessions(&conn, &filter).unwrap();
            conflict_addresses(&conn).unwrap();
        });
        let signal = SessionFilter {
            signal: Some(Signal::GatewayIdConflict),
            range,
            ..SessionFilter::default()
        };
        let signal_time = time(&mut || {
            sessions_page(&conn, &signal, &first).unwrap();
            count_sessions(&conn, &signal).unwrap();
        });
        let signals_time = time(&mut || {
            signals(&conn, range).unwrap();
        });
        let group = GroupFilter { q: None, range };
        let clients_time = time(&mut || {
            clients_page(&conn, &group, &first).unwrap();
            count_clients(&conn, &group).unwrap();
        });
        // Before P6.5, the route computed the page and the count apart.
        let gateways_before = time(&mut || {
            gateways_page(&conn, &group, &first).unwrap();
            count_gateways(&conn, &group).unwrap();
        });
        let gateways_time = time(&mut || {
            gateways_page_counted(&conn, &group, &first).unwrap();
        });
        let discovery = DiscoveryFilter {
            gateway: None,
            range,
        };
        let discovery_time = time(&mut || {
            discovery_page(&conn, &discovery, &first).unwrap();
            count_discovery(&conn, &discovery).unwrap();
        });
        let topics = TopicFilter {
            range,
            ..TopicFilter::default()
        };
        let topics_time = time(&mut || {
            topics_page(&conn, &topics, &first).unwrap();
            count_topics(&conn, &topics).unwrap();
        });
        let messages = MessageFilter {
            range,
            ..MessageFilter::default()
        };
        let messages_time = time(&mut || {
            messages_page(&conn, &messages, &first).unwrap();
            count_messages(&conn, &messages).unwrap();
        });
        let by_topic = MessageFilter {
            topic: Some("site/7/sensor507".to_owned()),
            range,
            ..MessageFilter::default()
        };
        let topic_time = time(&mut || {
            messages_page(&conn, &by_topic, &first).unwrap();
            count_messages(&conn, &by_topic).unwrap();
        });
        let detail_time = time(&mut || {
            session_detail(&conn, 50_000).unwrap();
            transcript_page(
                &conn,
                50_000,
                &TranscriptFilter { mtype: None, range },
                &PageRequest {
                    limit: 500,
                    cursor: None,
                },
            )
            .unwrap();
        });
        println!(
            "{name}: stats {stats_time:?}, sessions {sessions_time:?}, signal filter {signal_time:?}, \
             signals {signals_time:?}, clients {clients_time:?}, gateways {gateways_time:?} (before P6.5 \
             {gateways_before:?}), discovery \
             {discovery_time:?}, topics {topics_time:?}, messages {messages_time:?}, messages of a topic \
             {topic_time:?}, detail and transcript {detail_time:?}"
        );
    }
}

#[test]
fn tables_of_the_step_give_the_same_lists() {
    let conn = fixture();
    let all = PageRequest::default();
    let topics = TopicFilter::default();
    let groups = GroupFilter::default();
    let before = (
        topics_page(&conn, &topics, &all).unwrap().items,
        count_topics(&conn, &topics).unwrap(),
        gateways_page(&conn, &groups, &all).unwrap().items,
        stats(&conn, None).unwrap().topics,
    );
    finalized(&conn);
    let after = (
        topics_page(&conn, &topics, &all).unwrap().items,
        count_topics(&conn, &topics).unwrap(),
        gateways_page(&conn, &groups, &all).unwrap().items,
        stats(&conn, None).unwrap().topics,
    );
    assert_eq!(before, after);
    // The route reads the page and the count from one computation, with or without range.
    for range in [
        None,
        TimeRange::new(0, 1_000 * S),
        TimeRange::new(i64::MIN, i64::MAX),
    ] {
        let groups = GroupFilter { q: None, range };
        for limit in [1, 500] {
            let first = PageRequest::first(limit);
            assert_eq!(
                gateways_page_counted(&conn, &groups, &first).unwrap(),
                (
                    gateways_page(&conn, &groups, &first).unwrap(),
                    count_gateways(&conn, &groups).unwrap()
                )
            );
        }
    }
    let unresolved = TopicFilter {
        kind: Some(TopicKind::Unresolved),
        ..TopicFilter::default()
    };
    assert_eq!(count_topics(&conn, &unresolved).unwrap(), 1);
}

#[test]
fn the_detail_recomposes_an_inherited_table_from_its_sources() {
    let conn = db();
    let (c, g) = (v4(192, 168, 1, 70), v4(192, 168, 1, 50));
    let reg = |session_id: i64, topic_id: u16, topic: &str, ts: i64| {
        MqttSnRow::Registration(MqttSnRegistrationRow {
            session_id,
            topic_id,
            topic: topic.to_owned(),
            source: "client",
            ts: ts * S,
            return_code: Some(0),
        })
    };
    let mut second = session(2, c, g, 20, 30);
    second.inherited_from = Some(1);
    second.inherited_topics = 2;
    let mut third = session(3, c, g, 40, 50);
    third.inherited_from = Some(2);
    third.inherited_topics = 3;
    insert(
        &conn,
        vec![
            MqttSnRow::Session(Box::new(session(1, c, g, 10, 15))),
            MqttSnRow::Session(Box::new(second)),
            MqttSnRow::Session(Box::new(third)),
            reg(1, 1, "a/one", 11),
            reg(1, 2, "a/two", 12),
            // Id 2 registered again by the second session: its name wins.
            reg(2, 2, "b/two", 21),
            reg(2, 3, "b/three", 22),
            reg(3, 4, "c/four", 41),
        ],
    );
    let d = session_detail(&conn, 3).unwrap().unwrap();
    let table: Vec<_> = d
        .registry
        .iter()
        .map(|r| (r.topic_id, r.topic.as_str(), r.source.as_str()))
        .collect();
    assert_eq!(
        table,
        [
            (1, "a/one", "inherited"),
            (2, "b/two", "inherited"),
            (3, "b/three", "inherited"),
            (4, "c/four", "client"),
        ]
    );
}
