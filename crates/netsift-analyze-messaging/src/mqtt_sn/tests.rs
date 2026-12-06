//! Tests of the `mqtt_sn` analyzer over synthetic captures (real flow layer: UDP flows expire
//! after 60 s of packet time, so sleeping sessions outlive their flows).

use std::fmt::Write as _;

use netsift_dissect::decode;
use netsift_fixtures::mqtt_sn::wire::{self, flags, rc};
use netsift_fixtures::mqtt_sn::{self as fx, mqtt_sn_hosts as hosts};
use netsift_fixtures::time::NS_PER_SEC;
use netsift_fixtures::{Host, Scenario};
use netsift_flow::shard_hash;

use super::{
    AckState, Dir, EndKind, MqttSnAnalyzer, MqttSnConfig, MqttSnCounts, MqttSnDiscovery,
    MqttSnMessage, MqttSnRecord, MqttSnRegistration, MqttSnSession, MqttSnSubscription,
    MqttSnTopicStat, SessionKind, SleepState, TopicSource,
};
use crate::MessagingConfig;
use crate::record::MessagingRecord;
use crate::testutil::run;

#[derive(Default)]
struct Out {
    sessions: Vec<MqttSnSession>,
    messages: Vec<MqttSnMessage>,
    registry: Vec<MqttSnRegistration>,
    subs: Vec<MqttSnSubscription>,
    topics: Vec<MqttSnTopicStat>,
    discovery: Vec<MqttSnDiscovery>,
    counts: MqttSnCounts,
}

fn records_with(sc: &Scenario, config: &MessagingConfig) -> Out {
    let mut analyzer = MqttSnAnalyzer::new(config);
    let mut out = Out::default();
    for r in run(&mut analyzer, sc.packets()) {
        let MessagingRecord::MqttSn(r) = r else {
            panic!("unexpected record {r:?}");
        };
        match r {
            MqttSnRecord::Session(s) => out.sessions.push(*s),
            MqttSnRecord::Message(m) => out.messages.push(*m),
            MqttSnRecord::Registration(r) => out.registry.push(r),
            MqttSnRecord::Subscription(s) => out.subs.push(s),
            MqttSnRecord::Topic(t) => out.topics.push(t),
            MqttSnRecord::Discovery(d) => out.discovery.push(d),
            MqttSnRecord::Counts(c) => {
                out.counts.unfollowed += c.unfollowed;
                out.counts.not_mqtt_sn += c.not_mqtt_sn;
                out.counts.broadcast_errors += c.broadcast_errors;
            }
        }
    }
    out.sessions.sort_by_key(|s| s.id);
    out.messages.sort_by_key(|m| (m.session_id, m.seq));
    out.registry
        .sort_by_key(|r| (r.session_id, r.ts, r.topic_id));
    out.subs.sort_by_key(|s| (s.session_id, s.seq));
    out.topics.sort_by(|a, b| {
        (a.session_id, a.dir, a.topic_type, a.topic_id, &a.topic).cmp(&(
            b.session_id,
            b.dir,
            b.topic_type,
            b.topic_id,
            &b.topic,
        ))
    });
    out.discovery.sort_by_key(|d| (d.flow_id, d.mtype, d.gw_id));
    out
}

fn records(sc: &Scenario) -> Out {
    records_with(sc, &MessagingConfig::default())
}

fn ep(e: netsift_flow::Endpoint) -> String {
    format!("{}:{}", e.ip, e.port)
}

fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

/// One line per session, message, table entry, subscription, topic aggregate and discovery
/// aggregate, timestamps relative to the first session.
#[allow(clippy::too_many_lines, clippy::cast_precision_loss)] // One block per record type.
fn render(out: &Out) -> String {
    let t0 = out.sessions.first().map_or(0, |s| s.first_ts);
    let rel = |ts: i64| format!("{:.3}", (ts - t0) as f64 / 1e9);
    let mut s = String::new();
    for x in &out.sessions {
        let node = x.node_id.as_ref().map(|n| {
            n.iter().fold(String::new(), |mut h, b| {
                let _ = write!(h, "{b:02x}");
                h
            })
        });
        let _ = writeln!(
            s,
            "== #{} {} -> {} node={} {} id={} clean={} ka={} will={}/{}/{} upd={} connack={} \
             state={} expires={} end={}@{} sleeps={}/{} wakeups={} ports={} pings={} flows={} \
             dg={}/{} pub={}/{} qos-1={} reg={} unresolved={} subs={} rej={} stored={} trunc={} \
             malformed={} errors={} inherited={}/{}",
            x.id,
            ep(x.client),
            ep(x.gateway),
            opt(node),
            x.kind.as_str(),
            opt(x.client_id.as_deref()),
            opt(x.clean_session),
            opt(x.keep_alive),
            opt(x.will_topic.as_deref()),
            opt(x.will_qos),
            opt(x.will_payload_len),
            x.will_updates,
            opt(x.connack_code),
            x.last_state.as_str(),
            rel(x.expires_ts),
            opt(x.end_kind.map(EndKind::as_str)),
            opt(x.end_ts.map(rel)),
            x.sleeps,
            opt(x.sleep_max_s),
            x.wakeups,
            x.port_changes,
            x.pings,
            x.flows,
            x.datagrams_c2g,
            x.datagrams_g2c,
            x.publish_c2g,
            x.publish_g2c,
            x.qos_m1,
            x.registered,
            x.unresolved,
            x.subscribe_count,
            x.rejections,
            x.stored_messages,
            x.messages_truncated,
            x.malformed,
            x.protocol_errors,
            opt(x.inherited_from),
            x.inherited_topics,
        );
        for m in out.messages.iter().filter(|m| m.session_id == x.id) {
            let _ = writeln!(
                s,
                "  {:>3} {} {} {:#04x} qos={} topic={}/{}/{}/{} msg={} rc={} dur={} cid={} size={} \
                 payload={} ack={}/{} buffered={} malformed={}",
                m.seq,
                rel(m.ts),
                m.dir.as_str(),
                m.mtype,
                opt(m.qos),
                opt(m.topic_type.map(super::TopicType::as_str)),
                opt(m.topic_id),
                opt(m.topic.as_deref()),
                opt(m.topic_source.map(TopicSource::as_str)),
                opt(m.msg_id),
                opt(m.return_code),
                opt(m.duration),
                opt(m.client_id.as_deref()),
                m.size,
                opt(m
                    .payload
                    .as_ref()
                    .map(|p| String::from_utf8_lossy(p).into_owned())),
                opt(m.ack_state.map(AckState::as_str)),
                opt(m.ack_code),
                m.buffered,
                m.malformed,
            );
        }
        for r in out.registry.iter().filter(|r| r.session_id == x.id) {
            let _ = writeln!(
                s,
                "  reg {} {} {} {} rc={}",
                r.topic_id,
                r.topic,
                r.source.as_str(),
                rel(r.ts),
                opt(r.return_code)
            );
        }
        for b in out.subs.iter().filter(|b| b.session_id == x.id) {
            let _ = writeln!(
                s,
                "  sub {} {} {} qos={} granted={}/{} rc={} wildcard={} unsub={}",
                b.topic_type.as_str(),
                opt(b.filter.as_deref()),
                opt(b.topic_id),
                b.qos,
                opt(b.granted_qos),
                opt(b.granted_topic_id),
                opt(b.return_code),
                b.wildcard,
                opt(b.unsubscribed_ts.map(rel)),
            );
        }
        for t in out.topics.iter().filter(|t| t.session_id == x.id) {
            let _ = writeln!(
                s,
                "  topic {} {}/{}/{} n={} bytes={} qos={}/{}/{}/{} retained={} buffered={}",
                t.dir.as_str(),
                opt(t.topic_type.map(super::TopicType::as_str)),
                opt(t.topic_id),
                opt(t.topic.as_deref()),
                t.messages,
                t.payload_bytes,
                t.qos_m1,
                t.qos0,
                t.qos1,
                t.qos2,
                t.retained,
                t.buffered,
            );
        }
    }
    for d in &out.discovery {
        let _ = writeln!(
            s,
            "disc {} {} -> {} bcast={} gw={} dur={} radius={} add={} n={}",
            d.mtype,
            ep(d.src),
            ep(d.dst),
            d.broadcast,
            opt(d.gw_id),
            opt(d.duration),
            opt(d.radius),
            opt(d.gw_add.as_deref()),
            d.messages,
        );
    }
    let _ = writeln!(s, "counts {:?}", out.counts);
    s
}

fn showcase() -> Scenario {
    let mut sc = Scenario::new();
    fx::mqtt_sn_showcase(&mut sc);
    sc
}

fn by_client_id<'a>(out: &'a Out, id: &str) -> Vec<&'a MqttSnSession> {
    out.sessions
        .iter()
        .filter(|s| s.client_id.as_deref() == Some(id))
        .collect()
}

#[test]
fn showcase_snapshot() {
    let out = records(&showcase());
    insta::assert_snapshot!(render(&out));
}

#[test]
fn sleeping_sensor_outlives_its_udp_flows_and_inherits_its_topics() {
    let out = records(&showcase());
    let sensor = by_client_id(&out, "sensor-node-17");
    assert_eq!(sensor.len(), 2, "{sensor:#?}");
    let (first, second) = (sensor[0], sensor[1]);
    // Two sleeps of 300 s, each longer than the UDP expiry: one session, three flows.
    assert_eq!((first.sleeps, first.wakeups, first.flows), (2, 2, 3));
    assert_eq!(first.end_kind, Some(EndKind::Reconnect));
    assert_eq!(first.last_state, SleepState::Asleep);
    assert_eq!(first.will_topic.as_deref(), Some("plant/sensors/17/status"));
    assert_eq!(first.kind, SessionKind::Connected);
    // The CONNECT without clean session inherits the table: the PUBLISH on id 1 is resolved.
    assert_eq!(second.clean_session, Some(false));
    assert_eq!(second.end_kind, Some(EndKind::Disconnect));
    assert_eq!(second.will_updates, 2);
    let publish = out
        .messages
        .iter()
        .find(|m| m.session_id == second.id && m.mtype == 0x0C)
        .unwrap();
    assert_eq!(publish.topic.as_deref(), Some("plant/line1/temperature"));
    assert_eq!(publish.topic_source, Some(TopicSource::Inherited));
    // The inherited entries are not written again: the session points at its source.
    assert_eq!(
        (second.inherited_from, second.inherited_topics),
        (Some(first.id), 4)
    );
    assert!(out.registry.iter().all(|r| r.session_id != second.id));
    // Buffered deliveries during the wake-ups.
    let buffered = out
        .messages
        .iter()
        .filter(|m| m.session_id == first.id && m.buffered)
        .count();
    assert_eq!(buffered, 4);
}

#[test]
fn acknowledgements_are_merged_and_sources_resolved() {
    let out = records(&showcase());
    let first = by_client_id(&out, "sensor-node-17")[0];
    let msgs: Vec<&MqttSnMessage> = out
        .messages
        .iter()
        .filter(|m| m.session_id == first.id)
        .collect();
    // No PUBACK, PUBREC, PUBREL, PUBCOMP, REGACK, SUBACK row: merged into their message.
    assert!(
        msgs.iter()
            .all(|m| ![0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x13].contains(&m.mtype)),
        "{msgs:#?}"
    );
    let qos: Vec<_> = msgs
        .iter()
        .filter(|m| m.mtype == 0x0C && m.dir == Dir::Client)
        .map(|m| (m.qos, m.ack_state))
        .collect();
    assert_eq!(
        qos,
        [
            (Some(0), Some(AckState::None)),
            (Some(1), Some(AckState::Acked)),
            (Some(2), Some(AckState::Acked)),
            (Some(1), Some(AckState::Acked)),
        ]
    );
    let sources: Vec<_> = msgs
        .iter()
        .filter(|m| m.mtype == 0x0C)
        .map(|m| m.topic_source.unwrap())
        .collect();
    assert!(sources.contains(&TopicSource::Client));
    assert!(sources.contains(&TopicSource::Gateway));
    assert!(sources.contains(&TopicSource::Short));
    // The actuator: a topic id given by a SUBACK, then a predefined topic.
    let valve = by_client_id(&out, "valve-03")[0];
    let delivered: Vec<_> = out
        .messages
        .iter()
        .filter(|m| m.session_id == valve.id && m.mtype == 0x0C)
        .map(|m| (m.topic.clone(), m.topic_source.unwrap()))
        .collect();
    assert_eq!(
        delivered,
        [
            (Some("plant/valves/03/set".to_owned()), TopicSource::Suback),
            (None, TopicSource::Predefined),
        ]
    );
    // Refusals.
    let refused = by_client_id(&out, "valve-04")[0];
    assert_eq!(refused.rejections, 3);
    let states: Vec<_> = out
        .messages
        .iter()
        .filter(|m| m.session_id == refused.id && m.ack_state.is_some())
        .map(|m| (m.mtype, m.ack_state.unwrap(), m.ack_code))
        .collect();
    assert_eq!(
        states,
        [
            (0x0A, AckState::Rejected, Some(rc::NOT_SUPPORTED)),
            (0x0C, AckState::Rejected, Some(rc::INVALID_TOPIC_ID)),
            (0x12, AckState::Rejected, Some(rc::CONGESTION)),
        ]
    );
}

#[test]
fn kinds_forwarder_and_discovery() {
    let out = records(&showcase());
    let beacon: Vec<_> = out
        .sessions
        .iter()
        .filter(|s| s.kind == SessionKind::Connectionless)
        .collect();
    assert_eq!(beacon.len(), 1);
    assert_eq!(beacon[0].qos_m1, 4);
    assert_eq!(beacon[0].gateway.ip, hosts::cloud_gateway().ip);
    let midstream: Vec<_> = out
        .sessions
        .iter()
        .filter(|s| s.kind == SessionKind::Partial)
        .collect();
    assert_eq!(midstream.len(), 1);
    assert_eq!(midstream[0].unresolved, 1);
    assert_eq!(midstream[0].end_kind, Some(EndKind::Disconnect));
    let nodes: Vec<_> = out
        .sessions
        .iter()
        .filter_map(|s| s.node_id.clone().map(|n| (n, s.connack_code)))
        .collect();
    assert_eq!(
        nodes,
        [
            (fx::NODE_A.to_vec(), Some(rc::ACCEPTED)),
            (fx::NODE_B.to_vec(), Some(rc::CONGESTION)),
        ]
    );
    // ADVERTISE of the gateway and of the rogue host, SEARCHGW, GWINFO of both kinds.
    let kinds: Vec<_> = out
        .discovery
        .iter()
        .map(|d| (d.mtype, d.gw_id, d.broadcast, d.gw_add.clone()))
        .collect();
    assert!(kinds.contains(&(0, Some(fx::GW_ID), true, None)));
    assert!(kinds.contains(&(1, None, true, None)));
    assert!(kinds.contains(&(2, Some(fx::GW_ID), false, None)));
    assert!(kinds.contains(&(
        2,
        Some(fx::GW_ID),
        false,
        Some("192.168.1.50:1884".to_owned())
    )));
    let advertisers: Vec<_> = out
        .discovery
        .iter()
        .filter(|d| d.mtype == 0)
        .map(|d| d.src.ip)
        .collect();
    assert_eq!(
        advertisers,
        [hosts::gateway().ip, hosts::rogue_gateway().ip]
    );
    assert_eq!(out.counts.not_mqtt_sn, 1);
    assert_eq!(out.counts.unfollowed, 0);
}

#[test]
fn a_new_flow_on_another_port_resumes_a_live_session() {
    let out = records(&showcase());
    let meter = by_client_id(&out, "meter-12");
    assert_eq!(meter.len(), 1, "{meter:#?}");
    assert_eq!(meter[0].gateway.port, fx::CUSTOM_PORT);
    assert_eq!((meter[0].flows, meter[0].wakeups), (2, 1));
    assert_eq!(meter[0].end_kind, Some(EndKind::Disconnect));
}

#[test]
fn nothing_else_is_taken_for_mqtt_sn() {
    let mut sc = Scenario::new();
    fx::not_mqtt_sn(&mut sc, hosts::beacon(), hosts::gateway());
    let out = records(&sc);
    assert!(out.sessions.is_empty() && out.discovery.is_empty());
    assert_eq!(out.counts.not_mqtt_sn, 1);
}

/// Sends `msg` and advances 10 ms.
fn send(sc: &mut Scenario, from: (Host, u16), to: (Host, u16), msg: &[u8]) {
    sc.udp(from.0, to.0, from.1, to.1, msg);
    sc.advance(10_000_000);
}

#[test]
fn wake_up_from_another_client_port() {
    let (c, g) = (hosts::sensor(), hosts::gateway());
    let gw = (g, fx::GATEWAY_PORT);
    let mut sc = Scenario::new();
    send(
        &mut sc,
        (c, 40_000),
        gw,
        &wire::connect(flags::CLEAN, 60, "s-1"),
    );
    send(&mut sc, gw, (c, 40_000), &wire::connack(rc::ACCEPTED));
    send(&mut sc, (c, 40_000), gw, &wire::disconnect(Some(200)));
    send(&mut sc, gw, (c, 40_000), &wire::disconnect(None));
    sc.advance(150 * NS_PER_SEC);
    send(&mut sc, (c, 40_001), gw, &wire::pingreq(Some("s-1")));
    send(&mut sc, gw, (c, 40_001), &wire::pingresp());
    let out = records(&sc);
    assert_eq!(out.sessions.len(), 1, "{}", render(&out));
    let s = &out.sessions[0];
    assert_eq!((s.port_changes, s.wakeups, s.client.port), (1, 1, 40_001));
    assert_eq!(s.last_state, SleepState::Asleep);
    // Another client id, or another address: a new session.
    let mut sc = Scenario::new();
    send(
        &mut sc,
        (c, 40_000),
        gw,
        &wire::connect(flags::CLEAN, 60, "s-1"),
    );
    send(&mut sc, (c, 40_000), gw, &wire::disconnect(Some(200)));
    send(&mut sc, (c, 40_001), gw, &wire::pingreq(Some("s-2")));
    send(
        &mut sc,
        (hosts::actuator(), 40_000),
        gw,
        &wire::pingreq(Some("s-1")),
    );
    assert_eq!(records(&sc).sessions.len(), 3);
}

#[test]
fn a_message_after_the_deadline_opens_a_new_session() {
    let (c, g) = (hosts::sensor(), hosts::gateway());
    let gw = (g, fx::GATEWAY_PORT);
    let cl = (c, 40_000);
    // Keep alive 60 s: deadline 90 s after the last message.
    for (late, sessions) in [(0, 1), (1, 2)] {
        let mut sc = Scenario::new();
        let t0 = sc.now();
        sc.udp(c, g, cl.1, gw.1, &wire::connect(flags::CLEAN, 60, "k"));
        sc.advance(t0 + 90 * NS_PER_SEC + late - sc.now());
        sc.udp(c, g, cl.1, gw.1, &wire::publish(flags::qos(0), 1, 0, b"x"));
        let out = records(&sc);
        assert_eq!(out.sessions.len(), sessions, "late={late}");
        assert_eq!(
            out.sessions[0].expires_ts - out.sessions[0].first_ts,
            if late == 0 { 180 } else { 90 } * NS_PER_SEC
        );
        if late > 0 {
            assert_eq!(out.sessions[1].kind, SessionKind::Partial);
        }
    }
    // Asleep for 1 000 s: 1 500 s.
    let mut sc = Scenario::new();
    sc.udp(c, g, cl.1, gw.1, &wire::connect(flags::CLEAN, 60, "k"));
    let t = sc.now();
    sc.udp(c, g, cl.1, gw.1, &wire::disconnect(Some(1000)));
    sc.advance(t + 1500 * NS_PER_SEC - sc.now());
    sc.udp(c, g, cl.1, gw.1, &wire::pingreq(Some("k")));
    let out = records(&sc);
    assert_eq!(out.sessions.len(), 1);
    assert_eq!(out.sessions[0].wakeups, 1);
}

#[test]
fn the_topic_table_is_inherited_within_one_hour() {
    let (c, g) = (hosts::sensor(), hosts::gateway());
    let gw = (g, fx::GATEWAY_PORT);
    for (late, resolved) in [(0, true), (1, false)] {
        let mut sc = Scenario::new();
        send(
            &mut sc,
            (c, 40_000),
            gw,
            &wire::connect(flags::CLEAN, 60, "h"),
        );
        send(&mut sc, (c, 40_000), gw, &wire::register(0, 1, "a/b"));
        send(&mut sc, gw, (c, 40_000), &wire::regack(7, 1, rc::ACCEPTED));
        send(&mut sc, (c, 40_000), gw, &wire::disconnect(None));
        // The gateway answer is the last message of the session.
        let last = sc.now();
        sc.udp(g, c, gw.1, 40_000, &wire::disconnect(None));
        sc.advance(last + super::INHERIT_WINDOW_NS + late - sc.now());
        // Another port: the same client identifier, same addresses, same gateway.
        send(&mut sc, (c, 40_002), gw, &wire::connect(0, 60, "h"));
        send(
            &mut sc,
            (c, 40_002),
            gw,
            &wire::publish(flags::qos(0), 7, 0, b"1"),
        );
        let out = records(&sc);
        assert_eq!(out.sessions.len(), 2);
        let publish = out.messages.iter().find(|m| m.mtype == 0x0C).unwrap();
        assert_eq!(
            publish.topic.is_some(),
            resolved,
            "late={late}: {}",
            render(&out)
        );
    }
}

#[test]
fn bounds_count_the_sessions_not_followed() {
    let config = MessagingConfig {
        mqtt_sn: MqttSnConfig {
            max_sessions: 2,
            ..MqttSnConfig::default()
        },
        ..MessagingConfig::default()
    };
    let g = hosts::gateway();
    let mut sc = Scenario::new();
    for port in 0..5u16 {
        for _ in 0..3 {
            send(
                &mut sc,
                (hosts::sensor(), 41_000 + port),
                (g, fx::GATEWAY_PORT),
                &wire::pingreq(None),
            );
        }
    }
    let out = records_with(&sc, &config);
    assert_eq!(out.sessions.len(), 2);
    assert_eq!(out.counts.unfollowed, 3);
}

#[test]
fn stored_messages_are_bounded() {
    let g = (hosts::gateway(), fx::GATEWAY_PORT);
    let c = (hosts::sensor(), 40_000);
    let mut sc = Scenario::new();
    send(&mut sc, c, g, &wire::connect(flags::CLEAN, 0, "many"));
    for _ in 0..super::session::MAX_STORED {
        sc.udp(
            c.0,
            g.0,
            c.1,
            g.1,
            &wire::publish(flags::qos(0), 1, 0, b"v"),
        );
        sc.advance(1_000);
    }
    let out = records(&sc);
    let s = &out.sessions[0];
    assert!(s.messages_truncated);
    assert_eq!(s.stored_messages, super::session::MAX_STORED);
    assert_eq!(s.publish_c2g, u64::from(super::session::MAX_STORED));
    assert_eq!(
        out.topics[0].messages,
        u64::from(super::session::MAX_STORED)
    );
}

#[test]
fn shard_hash_ignores_ports() {
    // ADR-038: a session continued by another UDP flow (another client port) must reach the
    // shard of the session.
    let (c, g) = (hosts::sensor(), hosts::gateway());
    let mut sc = Scenario::new();
    sc.udp(c, g, 40_000, fx::GATEWAY_PORT, &wire::pingreq(None));
    sc.udp(g, c, fx::GATEWAY_PORT, 40_000, &wire::pingresp());
    sc.udp(c, g, 51_234, fx::CUSTOM_PORT, &wire::pingreq(Some("x")));
    let hashes: Vec<u64> = sc
        .packets()
        .iter()
        .map(|p| shard_hash(&decode(p.linktype, &p.data)))
        .collect();
    assert!(hashes.windows(2).all(|w| w[0] == w[1]), "{hashes:?}");
}

#[test]
fn round_continues_the_sensor() {
    let mut sc = Scenario::new();
    for round in 0..4 {
        fx::mqtt_sn_round(&mut sc, round);
        sc.advance(30 * NS_PER_SEC);
    }
    let out = records(&sc);
    // One session per CONNECT; each wake-up before it is in the previous one, except the first.
    assert_eq!(
        out.sessions
            .iter()
            .filter(|s| s.kind == SessionKind::Connected)
            .count(),
        4
    );
    assert_eq!(out.discovery.len(), 1);
}

/// The session `h` ends silently with an empty topic table after an older session of the same
/// client that registered a topic; a CONNECT without clean session after the deadline of the
/// first. Whether the shard swept its expired sessions in between (here: a datagram of another
/// address pair) must not change what is inherited (ADR-038).
#[test]
fn the_inheritance_does_not_depend_on_the_sweep() {
    let (c, g) = (hosts::sensor(), hosts::gateway());
    let gw = (g, fx::GATEWAY_PORT);
    let run = |sweep: bool| {
        let mut sc = Scenario::new();
        send(
            &mut sc,
            (c, 40_000),
            gw,
            &wire::connect(flags::CLEAN, 60, "h"),
        );
        send(&mut sc, (c, 40_000), gw, &wire::register(0, 1, "a/b"));
        send(&mut sc, gw, (c, 40_000), &wire::regack(7, 1, rc::ACCEPTED));
        send(&mut sc, (c, 40_000), gw, &wire::disconnect(None));
        send(&mut sc, gw, (c, 40_000), &wire::disconnect(None));
        // A second session without any topic, silent past its deadline (90 s).
        let t = sc.now();
        send(
            &mut sc,
            (c, 40_001),
            gw,
            &wire::connect(flags::CLEAN, 60, "h"),
        );
        sc.advance(t + 95 * NS_PER_SEC - sc.now());
        if sweep {
            send(
                &mut sc,
                (hosts::actuator(), 41_000),
                gw,
                &wire::pingreq(None),
            );
        }
        sc.advance(t + 100 * NS_PER_SEC - sc.now());
        send(&mut sc, (c, 40_002), gw, &wire::connect(0, 60, "h"));
        send(
            &mut sc,
            (c, 40_002),
            gw,
            &wire::publish(flags::qos(0), 7, 0, b"1"),
        );
        let out = records(&sc);
        let last = out
            .sessions
            .iter()
            .find(|s| s.client.port == 40_002)
            .cloned()
            .unwrap();
        // Frame numbers differ with the extra datagram: the source by its client port.
        let source = out
            .sessions
            .iter()
            .find(|s| Some(s.id) == last.inherited_from)
            .map(|s| s.client.port);
        let publish = out
            .messages
            .iter()
            .find(|m| m.session_id == last.id && m.mtype == 0x0C)
            .map(|m| (m.topic.clone(), m.topic_source));
        (source, last.inherited_topics, publish)
    };
    let (quiet, busy) = (run(false), run(true));
    assert_eq!(quiet, busy);
    // The latest session of the client is the source, even with an empty table.
    assert_eq!(
        quiet,
        (Some(40_001), 0, Some((None, Some(TopicSource::Unresolved))))
    );
}
