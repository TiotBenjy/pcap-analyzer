//! Tests of the `mqtt` analyzer over synthetic captures (real flow layer).

use std::fmt::Write as _;

use netsift_dissect::mqtt::{PacketType, Version};
use netsift_fixtures::Scenario;
use netsift_fixtures::mqtt::wire::{ConnectSpec, Mqtt};
use netsift_fixtures::mqtt::{self as fx, SHOWCASE, mqtt_hosts};
use netsift_fixtures::scenario::TcpOptions;

use super::conn::render_secret;
use super::{
    AckState, AuthKind, Dir, EndKind, Login, MqttAnalyzer, MqttConnection, MqttPacket, MqttRecord,
    MqttSubscription, MqttTopicStat, TopicSource,
};
use crate::MessagingConfig;
use crate::record::{Credential, MessagingRecord, SecretState};
use crate::testutil::run;

#[derive(Default)]
struct Out {
    conns: Vec<MqttConnection>,
    packets: Vec<MqttPacket>,
    topics: Vec<MqttTopicStat>,
    subs: Vec<MqttSubscription>,
    creds: Vec<Credential>,
    unfollowed: u64,
}

fn records(sc: &Scenario) -> Out {
    let (mut out, _) = records_with(sc, &MessagingConfig::default());
    assert_eq!(out.unfollowed, 0);
    out.conns.sort_by_key(|c| c.flow_id);
    out.packets.sort_by_key(|p| (p.flow_id, p.seq));
    out.topics
        .sort_by(|a, b| (a.flow_id, a.dir, &a.topic).cmp(&(b.flow_id, b.dir, &b.topic)));
    out.subs.sort_by_key(|s| (s.flow_id, s.seq, s.idx));
    out.creds.sort_by_key(|c| (c.flow_id, c.ts));
    out
}

fn packets_of(out: &Out, c: &MqttConnection) -> Vec<MqttPacket> {
    out.packets
        .iter()
        .filter(|p| p.flow_id == c.flow_id)
        .cloned()
        .collect()
}

/// One line per connection and per stored packet (no secret).
fn render(out: &Out) -> String {
    let opt = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".to_owned());
    let mut s = String::new();
    for c in &out.conns {
        let _ = writeln!(
            s,
            "== {}:{} -> {}:{} v={} partial={} id={} user={} auth={} login={} code={:?} end={} \
             pub={}/{} bytes={}/{} subs={} pings={} stored={} malformed={} errors={} gaps={} \
             software={}",
            c.client.ip,
            c.client.port,
            c.server.ip,
            c.server.port,
            c.version.map_or("-", Version::label),
            c.partial,
            opt(&c.client_id),
            opt(&c.username),
            c.auth.map_or("-", AuthKind::as_str),
            c.login.map_or("-", Login::as_str),
            c.connack_code,
            c.end_kind.as_str(),
            c.publish_c2s,
            c.publish_s2c,
            c.payload_bytes_c2s,
            c.payload_bytes_s2c,
            c.subscribe_count,
            c.pings,
            c.stored_packets,
            c.malformed,
            c.protocol_errors,
            c.gaps,
            opt(&c.broker_software),
        );
        for p in packets_of(out, c) {
            let filters: Vec<String> = p
                .filters
                .iter()
                .map(|f| format!("{}:{:#04x}:{:?}", f.filter, f.options, f.granted))
                .collect();
            let _ = writeln!(
                s,
                "  {} {} {} id={:?} qos={:?} r={} d={} topic={} src={:?} alias={:?} size={} \
                 payload={:?} ack={:?}/{:?} reason={:?} filters=[{}] props={:?}",
                p.seq,
                p.dir.as_str(),
                p.ptype,
                p.packet_id,
                p.qos,
                p.retain,
                p.dup,
                opt(&p.topic),
                p.topic_source.map(TopicSource::as_str),
                p.topic_alias,
                p.size,
                p.payload_len,
                p.ack_state.map(AckState::as_str),
                p.ack_reason,
                p.reason_code,
                filters.join(","),
                p.props,
            );
        }
    }
    s
}

fn showcase() -> Scenario {
    let mut sc = Scenario::new();
    fx::mqtt_showcase(&mut sc);
    sc
}

#[test]
fn showcase_snapshot() {
    let out = records(&showcase());
    insta::assert_snapshot!(render(&out));
}

#[test]
fn showcase_counts() {
    let out = records(&showcase());
    assert_eq!(out.conns.len() as u64, SHOWCASE.connections);
    let count = |l: Option<Login>| out.conns.iter().filter(|c| c.login == l).count() as u64;
    assert_eq!(count(Some(Login::Accepted)), SHOWCASE.accepted);
    assert_eq!(count(Some(Login::Rejected)), SHOWCASE.rejected);
    assert_eq!(count(None), SHOWCASE.no_answer);
    // One credential per CONNECT carrying a user name (the attempts all differ).
    assert_eq!(out.creds.len() as u64, SHOWCASE.credentials);
    // The non-MQTT flows are not taken for MQTT.
    assert!(out.conns.iter().all(|c| c.server.port != 2000));
    assert!(
        out.conns
            .iter()
            .all(|c| c.client.ip != mqtt_hosts::legacy().ip || c.server.port == 1883)
    );
}

#[test]
fn sensor_qos_acks_will_and_subscription() {
    let mut sc = Scenario::new();
    fx::sensor_session(
        &mut sc,
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        "s3-fixture",
    );
    let out = records(&sc);
    let [c] = out.conns.as_slice() else {
        panic!("{:?}", out.conns)
    };
    assert_eq!(c.version, Some(Version::V311));
    assert_eq!(c.client_id.as_deref(), Some("sensor-01"));
    assert_eq!(c.keep_alive, Some(60));
    assert_eq!(
        c.will_topic.as_deref(),
        Some("plant/line1/sensor-01/status")
    );
    assert_eq!(c.will_payload.as_deref(), Some(&b"offline"[..]));
    assert_eq!((c.will_qos, c.will_retain), (Some(1), Some(true)));
    assert_eq!(c.auth, Some(AuthKind::Password));
    assert_eq!(c.login, Some(Login::Accepted));
    assert_eq!(c.end_kind, EndKind::Disconnect);
    assert_eq!(c.disconnect_by, Some(Dir::Client));
    assert_eq!(c.pings, 2);
    assert_eq!((c.publish_c2s, c.publish_s2c), (4, 1));
    // The password is there, never in Debug.
    assert_eq!(c.password.as_deref(), Some("s3-fixture"));
    assert!(!format!("{c:?}").contains("s3-fixture"));
    let packets = packets_of(&out, c);
    let publish: Vec<&MqttPacket> = packets
        .iter()
        .filter(|p| p.ptype == PacketType::Publish)
        .collect();
    let acks: Vec<_> = publish
        .iter()
        .map(|p| (p.topic.as_deref().unwrap(), p.ack_state))
        .collect();
    assert_eq!(
        acks,
        vec![
            ("plant/line1/temperature", Some(AckState::None)),
            ("plant/line1/humidity", Some(AckState::Acked)),
            ("plant/line1/alarm", Some(AckState::Acked)),
            ("plant/line1/sensor-01/status", Some(AckState::Acked)),
            ("plant/line1/sensor-01/cmd", Some(AckState::Acked)),
        ]
    );
    // Acknowledgements and pings are merged or counted, not stored.
    assert!(packets.iter().all(|p| !matches!(
        p.ptype,
        PacketType::Puback
            | PacketType::Pubrec
            | PacketType::Pubrel
            | PacketType::Pubcomp
            | PacketType::Suback
            | PacketType::Pingreq
            | PacketType::Pingresp
    )));
    let sub = packets
        .iter()
        .find(|p| p.ptype == PacketType::Subscribe)
        .unwrap();
    assert_eq!(sub.filters[0].granted, Some(1));
    assert_eq!(out.subs.len(), 1);
    assert_eq!(out.subs[0].granted, Some(1));
    assert!(!out.subs[0].wildcard);
    // Credential: plaintext, accepted.
    let [cred] = out.creds.as_slice() else {
        panic!()
    };
    assert_eq!(cred.kind, "mqtt");
    assert_eq!(cred.secret_state, SecretState::Plaintext);
    assert_eq!(cred.username.as_deref(), Some("sensor-01"));
    assert!(
        cred.details
            .contains(&("result".to_owned(), "accepted".to_owned()))
    );
    assert!(!format!("{cred:?}").contains("s3-fixture"));
}

#[test]
fn v5_properties_and_topic_aliases() {
    let mut sc = Scenario::new();
    fx::plc_session(
        &mut sc,
        mqtt_hosts::plc(),
        mqtt_hosts::broker(),
        "plc-fixture",
    );
    let out = records(&sc);
    let [c] = out.conns.as_slice() else { panic!() };
    assert_eq!(c.version, Some(Version::V5));
    assert_eq!(c.client_id.as_deref(), Some(""));
    assert_eq!(c.assigned_client_id.as_deref(), Some("auto-7f3a"));
    assert_eq!(c.session_expiry, Some(3600));
    assert!(
        c.connect_props
            .contains(&("user_property".to_owned(), "site: north".to_owned()))
    );
    assert_eq!(c.disconnect_by, Some(Dir::Broker));
    assert_eq!(c.disconnect_reason, Some(0x8E));
    assert_eq!(c.protocol_errors, 0);
    let packets = packets_of(&out, c);
    let aliases: Vec<_> = packets
        .iter()
        .filter(|p| p.ptype == PacketType::Publish && p.dir == Dir::Client)
        .map(|p| (p.topic.clone().unwrap(), p.topic_source.unwrap()))
        .collect();
    assert_eq!(
        aliases[..4],
        [
            ("plant/line2/pressure".to_owned(), TopicSource::Name),
            ("plant/line2/pressure".to_owned(), TopicSource::Alias),
            ("plant/line2/pressure".to_owned(), TopicSource::Alias),
            ("plant/line2/pressure".to_owned(), TopicSource::Alias),
        ]
    );
    let first = packets
        .iter()
        .find(|p| p.ptype == PacketType::Publish)
        .unwrap();
    assert_eq!(first.content_type.as_deref(), Some("application/json"));
    assert_eq!(first.payload_format, Some(1));
    let flow = packets
        .iter()
        .find(|p| p.topic.as_deref() == Some("plant/line2/flow"))
        .unwrap();
    assert_eq!(flow.ack_state, Some(AckState::Acked));
    assert_eq!(flow.ack_reason, Some(0x10));
    assert!(
        flow.props
            .iter()
            .any(|(k, v)| k == "correlation_data" && v.starts_with("deadbeef"))
    );
    // Topic aggregate: four messages on the aliased topic.
    let agg = out
        .topics
        .iter()
        .find(|t| t.topic.as_deref() == Some("plant/line2/pressure") && t.dir == Dir::Client)
        .unwrap();
    assert_eq!(agg.messages, 4);
    // Shared subscription.
    assert_eq!(out.subs[0].shared_group.as_deref(), Some("hmi"));
    assert_eq!(out.subs[1].options, 0x15);
}

#[test]
fn anonymous_legacy_and_wildcard_dashboard() {
    let mut sc = Scenario::new();
    fx::legacy_session(&mut sc, mqtt_hosts::legacy(), mqtt_hosts::cloud_broker());
    fx::dashboard_session(
        &mut sc,
        mqtt_hosts::dashboard(),
        mqtt_hosts::broker(),
        "d-fixture",
    );
    let out = records(&sc);
    let legacy = &out.conns[0];
    assert_eq!(legacy.version, Some(Version::V31));
    assert_eq!(legacy.protocol_name.as_deref(), Some("MQIsdp"));
    assert_eq!(legacy.auth, Some(AuthKind::None));
    assert_eq!(legacy.login, Some(Login::Accepted));
    let dash = &out.conns[1];
    assert_eq!(
        dash.broker_software.as_deref(),
        Some("mosquitto version 2.0.18")
    );
    let wild: Vec<_> = out
        .subs
        .iter()
        .filter(|s| s.flow_id == dash.flow_id)
        .map(|s| (s.filter.as_str(), s.wildcard, s.unsubscribed_ts.is_some()))
        .collect();
    assert_eq!(wild, vec![("#", true, false), ("$SYS/#", true, true)]);
    // The bidirectional control character of a topic payload stays in the payload bytes only.
    let note = out
        .packets
        .iter()
        .find(|p| p.topic.as_deref() == Some("plant/line1/note"))
        .unwrap();
    assert!(note.payload.as_ref().unwrap().starts_with(b"<script>"));
    assert!(out.creds.iter().all(|c| c.flow_id != Some(legacy.flow_id)));
}

#[test]
fn rejected_logins_and_username_only() {
    let mut sc = Scenario::new();
    fx::brute_force(
        &mut sc,
        mqtt_hosts::remote(),
        mqtt_hosts::broker(),
        &["g1-fixture", "g2-fixture", "g3-fixture", "g4-fixture"],
        "ok-fixture",
    );
    fx::gateway_session(&mut sc, mqtt_hosts::gateway(), mqtt_hosts::broker());
    let out = records(&sc);
    let codes: Vec<_> = out.conns.iter().map(|c| c.connack_code).collect();
    assert_eq!(
        codes,
        vec![Some(4), Some(4), Some(4), Some(0x86), Some(0), Some(0)]
    );
    let rejected: Vec<_> = out
        .creds
        .iter()
        .filter(|c| {
            c.details
                .contains(&("result".to_owned(), "rejected".to_owned()))
        })
        .collect();
    assert_eq!(rejected.len(), 4);
    let gw = out.conns.last().unwrap();
    assert_eq!(gw.server.port, fx::CUSTOM_PORT);
    assert_eq!(gw.auth, Some(AuthKind::Username));
    let cred = out.creds.last().unwrap();
    assert_eq!(cred.secret_state, SecretState::MetadataOnly);
    assert_eq!(cred.secret, None);
    // The accepted brute force ends without DISCONNECT.
    assert_eq!(out.conns[4].end_kind, EndKind::Close);
}

#[test]
fn large_and_split_messages() {
    let mut sc = Scenario::new();
    fx::gateway_session(&mut sc, mqtt_hosts::gateway(), mqtt_hosts::broker());
    let out = records(&sc);
    let [c] = out.conns.as_slice() else { panic!() };
    let topics: Vec<_> = packets_of(&out, c)
        .into_iter()
        .filter(|p| p.ptype == PacketType::Publish)
        .map(|p| {
            (
                p.topic.unwrap(),
                p.payload_len.unwrap(),
                p.payload.unwrap().len(),
            )
        })
        .collect();
    assert_eq!(
        topics,
        vec![
            (
                "firmware/gw-7/image".to_owned(),
                fx::LARGE_PAYLOAD as u64,
                512
            ),
            ("firmware/gw-7/state".to_owned(), 7, 7),
            ("firmware/gw-7/version".to_owned(), 5, 5),
        ]
    );
    assert_eq!(c.pings, 1);
    assert_eq!(c.malformed, 0);
}

#[test]
fn midstream_connection_on_1883() {
    let mut sc = Scenario::new();
    fx::midstream_session(
        &mut sc,
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        "x-fixture",
    );
    let out = records(&sc);
    let [c] = out.conns.as_slice() else {
        panic!("{:?}", out.conns)
    };
    assert!(c.partial);
    assert_eq!(c.version, Some(Version::V311));
    assert_eq!(c.client_id, None);
    assert_eq!(c.login, None);
    let packets = packets_of(&out, c);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].ack_state, Some(AckState::Acked));
    assert_eq!(out.creds.len(), 0);
}

#[test]
fn not_mqtt_is_ignored() {
    let mut sc = Scenario::new();
    fx::not_mqtt(&mut sc, mqtt_hosts::legacy(), mqtt_hosts::broker());
    // A TLS ClientHello-like start on 1883 and an HTTP request on 8080.
    let mut s = sc.tcp_open(
        mqtt_hosts::legacy(),
        mqtt_hosts::broker(),
        &TcpOptions::new(8080),
    );
    s.client_send(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    s.close();
    let out = records(&sc);
    assert!(out.conns.is_empty(), "{:?}", out.conns);
}

#[test]
fn lost_segment_resynchronizes() {
    let mut sc = Scenario::new();
    fx::lossy_session(&mut sc, mqtt_hosts::sensor(), mqtt_hosts::broker());
    let out = records(&sc);
    let [c] = out.conns.as_slice() else { panic!() };
    assert!(c.gaps >= 1, "{c:?}");
    let topics: Vec<_> = packets_of(&out, c)
        .into_iter()
        .filter_map(|p| p.topic)
        .collect();
    assert_eq!(topics, vec!["loss/a".to_owned(), "loss/c".to_owned()]);
    assert_eq!(c.end_kind, EndKind::Disconnect);
}

#[test]
fn stored_packets_are_bounded() {
    let mut sc = Scenario::new();
    let m = Mqtt::V311;
    let mut s = sc.tcp_open(
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        &TcpOptions::new(1883),
    );
    s.client_send(&ConnectSpec::v311("bulk").encode());
    s.server_send(&m.connack(false, 0, None));
    let mut burst = Vec::new();
    for i in 0..10_050u32 {
        burst.extend(m.publish(&format!("bulk/{}", i % 3), b"x"));
    }
    s.client_send(&burst);
    s.close();
    let out = records(&sc);
    let [c] = out.conns.as_slice() else { panic!() };
    assert!(c.packets_truncated);
    assert_eq!(c.stored_packets, super::MAX_STORED);
    assert_eq!(c.publish_c2s, 10_050);
    let total: u64 = out.topics.iter().map(|t| t.messages).sum();
    assert_eq!(total, 10_050);
}

#[test]
fn hostile_stream_never_panics() {
    let mut x: u32 = 0x9e37_79b9;
    for round in 0..200 {
        let mut sc = Scenario::new();
        let mut s = sc.tcp_open(
            mqtt_hosts::sensor(),
            mqtt_hosts::broker(),
            &TcpOptions::new(1883),
        );
        let mut data = ConnectSpec::v311("fuzz").encode();
        for _ in 0..(64 + round) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            data.push((x & 0xff) as u8);
        }
        s.client_send(&data);
        s.server_send(&data[..data.len() / 2]);
        s.close();
        let _ = records(&sc);
    }
}

#[test]
fn secrets_are_rendered_as_text_or_hex() {
    assert_eq!(render_secret(b"plain"), ("plain".to_owned(), "utf8"));
    assert_eq!(render_secret(&[0, 255]), ("hex:00ff".to_owned(), "hex"));
}

/// Runs `sc` through an analyzer built with `config`, returns the records and the analyzer
/// (its budgets, once every connection ended).
fn records_with(sc: &Scenario, config: &MessagingConfig) -> (Out, MqttAnalyzer) {
    let mut analyzer = MqttAnalyzer::new(config);
    let mut out = Out::default();
    for r in run(&mut analyzer, sc.packets()) {
        match r {
            MessagingRecord::Mqtt(MqttRecord::Connection(c)) => out.conns.push(*c),
            MessagingRecord::Mqtt(MqttRecord::Packet(p)) => out.packets.push(*p),
            MessagingRecord::Mqtt(MqttRecord::Topic(t)) => out.topics.push(t),
            MessagingRecord::Mqtt(MqttRecord::Subscription(s)) => out.subs.push(s),
            MessagingRecord::Mqtt(MqttRecord::Unfollowed(n)) => out.unfollowed += n,
            MessagingRecord::Credential(c) => out.creds.push(c),
            other => panic!("unexpected record {other:?}"),
        }
    }
    out.packets.sort_by_key(|p| (p.flow_id, p.seq));
    (out, analyzer)
}

fn initial_budgets(config: &MessagingConfig) -> (usize, usize, usize) {
    (
        config.mqtt.max_pending_bytes,
        config.mqtt.max_buffer_bytes,
        config.mqtt.max_state_bytes,
    )
}

#[test]
fn state_budget_sends_topics_to_the_other_bucket_and_is_given_back() {
    let mut config = MessagingConfig::default();
    // Room for two topics of the burst below, not more.
    config.mqtt.max_state_bytes = super::conn::BASE_COST + 2 * (super::conn::ENTRY_COST + 8);
    let mut sc = Scenario::new();
    let m = Mqtt::V311;
    let mut s = sc.tcp_open(
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        &TcpOptions::new(1883),
    );
    s.client_send(&ConnectSpec::v311("many").encode());
    s.server_send(&m.connack(false, 0, None));
    s.client_send(&m.subscribe(1, &[("cmd/#", 0)], None));
    s.server_send(&m.suback(1, &[0]));
    for i in 0..10 {
        s.client_send(&m.publish(&format!("t/{i:05}"), b"x"));
    }
    s.close();
    let (out, analyzer) = records_with(&sc, &config);
    let [c] = out.conns.as_slice() else { panic!() };
    assert!(c.state_dropped >= 8, "{c:?}");
    let named = out.topics.iter().filter(|t| t.topic.is_some()).count();
    assert!(named <= 2, "{:?}", out.topics);
    let other = out.topics.iter().find(|t| t.topic.is_none()).unwrap();
    assert_eq!(other.messages + named as u64, 10);
    // Every byte is given back once the connection ends.
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));
}

#[test]
fn buffer_budget_decodes_large_packets_from_a_short_prefix() {
    let mut config = MessagingConfig::default();
    // Room for a 4 KiB prefix, not for the whole one (64 KiB).
    config.mqtt.max_buffer_bytes = 2 * super::conn::SMALL_PACKET;
    let mut sc = Scenario::new();
    fx::gateway_session(&mut sc, mqtt_hosts::gateway(), mqtt_hosts::broker());
    let (out, analyzer) = records_with(&sc, &config);
    let image = out
        .packets
        .iter()
        .find(|p| p.topic.as_deref() == Some("firmware/gw-7/image"))
        .unwrap();
    assert_eq!(image.payload_len, Some(fx::LARGE_PAYLOAD as u64));
    assert_eq!(image.payload.as_ref().unwrap().len(), 512);
    // The following packets stay aligned.
    assert!(
        out.packets
            .iter()
            .any(|p| p.topic.as_deref() == Some("firmware/gw-7/version"))
    );
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));

    // No buffer budget at all: every packet is decoded from its first bytes (as truncated),
    // the stream stays aligned and nothing is lost.
    let full = records(&sc);
    config.mqtt.max_buffer_bytes = 0;
    let (out, analyzer) = records_with(&sc, &config);
    let [c] = out.conns.as_slice() else { panic!() };
    let [f] = full.conns.as_slice() else { panic!() };
    assert_eq!(
        (c.packets_c2s, c.packets_s2c, c.publish_c2s, c.publish_s2c),
        (f.packets_c2s, f.packets_s2c, f.publish_c2s, f.publish_s2c)
    );
    assert_eq!((c.gaps, c.malformed), (0, 0), "{c:?}");
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));
}

#[test]
fn pending_bounds_emit_without_waiting() {
    // No pending budget: a QoS 1 PUBLISH is emitted at once, its PUBACK stored on its own.
    let mut config = MessagingConfig::default();
    config.mqtt.max_pending_bytes = 0;
    let mut sc = Scenario::new();
    fx::sensor_session(
        &mut sc,
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        "p-fixture",
    );
    let (out, analyzer) = records_with(&sc, &config);
    let humidity = out
        .packets
        .iter()
        .find(|p| p.topic.as_deref() == Some("plant/line1/humidity"))
        .unwrap();
    assert_eq!(humidity.ack_state, Some(AckState::Missing));
    assert!(out.packets.iter().any(|p| p.ptype == PacketType::Puback));
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));

    // More unacknowledged packets than `MAX_PENDING`: the excess is emitted at once, the rest at
    // the end; every one is stored once.
    let mut sc = Scenario::new();
    let m = Mqtt::V311;
    let mut s = sc.tcp_open(
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        &TcpOptions::new(1883),
    );
    s.client_send(&ConnectSpec::v311("burst").encode());
    s.server_send(&m.connack(false, 0, None));
    let count = super::conn::MAX_PENDING + 50;
    let mut burst = Vec::new();
    for i in 0..count {
        let id = u16::try_from(i + 1).unwrap();
        burst.extend(m.publish_with("q/1", Some(id), 1, false, false, None, b"x"));
    }
    s.client_send(&burst);
    s.close();
    let config = MessagingConfig::default();
    let (out, analyzer) = records_with(&sc, &config);
    let publishes: Vec<_> = out
        .packets
        .iter()
        .filter(|p| p.ptype == PacketType::Publish)
        .collect();
    assert_eq!(publishes.len(), count);
    assert!(
        publishes
            .iter()
            .all(|p| p.ack_state == Some(AckState::Missing))
    );
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));
}

#[test]
fn probe_of_one_byte_segments_is_bounded() {
    // A CONNECT announcing 60 000 bytes, sent one byte per segment on 1883: given up after
    // `PROBE_MAX_SEGMENTS` segments, without quadratic copies.
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        &TcpOptions::new(1883),
    );
    let mut connect = vec![0x10];
    connect.extend(netsift_fixtures::mqtt::wire::varint(60_000));
    connect.extend(netsift_fixtures::mqtt::wire::string("MQTT"));
    connect.extend([4, 2, 0, 60]);
    connect.resize(2_000, b'a');
    for b in connect {
        s.client_send(&[b]);
    }
    s.close();
    let start = std::time::Instant::now();
    let (out, analyzer) = records_with(&sc, &MessagingConfig::default());
    assert_eq!(out.conns.len(), 0);
    assert_eq!(analyzer.probe_bytes, 0);
    assert!(start.elapsed() < std::time::Duration::from_secs(20));

    // A probe budget smaller than one segment: nothing is probed, nothing is held.
    let mut config = MessagingConfig::default();
    config.mqtt.max_probe_bytes = 16;
    let mut sc = Scenario::new();
    fx::sensor_session(
        &mut sc,
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        "b-fixture",
    );
    let (out, analyzer) = records_with(&sc, &config);
    assert_eq!(out.conns.len(), 0);
    assert_eq!(analyzer.probe_bytes, 0);
}

#[test]
fn cleaned_text_stays_within_its_bound() {
    let controls = "\u{1}".repeat(300);
    let cleaned = super::clean(&controls);
    assert!(cleaned.len() <= 300);
    assert!(cleaned.chars().all(|c| c == char::REPLACEMENT_CHARACTER));
    // A short value is never emptied.
    assert_eq!(super::clean("\u{1}"), "\u{fffd}");
    assert_eq!(super::clean("a/\u{202e}b"), "a/\u{fffd}b");
}

#[test]
fn aliases_and_properties_are_charged_to_the_state_budget() {
    use netsift_fixtures::mqtt::wire::{Props, prop};
    // Aliases set with one-byte topics, then republished with long topics: a flat cost per
    // alias, so the budget is never exceeded; beyond it, aliases are not kept and counted.
    let mut config = MessagingConfig::default();
    config.mqtt.max_state_bytes = super::conn::BASE_COST + 3 * super::conn::ALIAS_COST;
    let m = Mqtt::V5;
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        mqtt_hosts::plc(),
        mqtt_hosts::broker(),
        &TcpOptions::new(1883),
    );
    s.client_send(&ConnectSpec::v5("alias").encode());
    s.server_send(&m.connack(
        false,
        0,
        Some(&Props::new().u16(prop::TOPIC_ALIAS_MAXIMUM, 16)),
    ));
    let long = "x".repeat(1000);
    for round in 0..2 {
        for a in 1..=8u16 {
            let topic = if round == 0 {
                format!("{a}")
            } else {
                format!("{long}{a}")
            };
            let alias = Props::new().u16(prop::TOPIC_ALIAS, a);
            s.client_send(&m.publish_with(&topic, None, 0, false, false, Some(&alias), b"v"));
        }
    }
    s.close();
    let (out, analyzer) = records_with(&sc, &config);
    let [c] = out.conns.as_slice() else { panic!() };
    assert!(c.state_dropped > 0, "{c:?}");
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));

    // Properties of CONNECT and CONNACK beyond the budget: not kept, counted.
    let mut config = MessagingConfig::default();
    config.mqtt.max_state_bytes = super::conn::BASE_COST + 16;
    let mut sc = Scenario::new();
    fx::plc_session(
        &mut sc,
        mqtt_hosts::plc(),
        mqtt_hosts::broker(),
        "q-fixture",
    );
    let (out, analyzer) = records_with(&sc, &config);
    let [c] = out.conns.as_slice() else { panic!() };
    assert_eq!(c.connect_props, Vec::new());
    assert_eq!(c.connack_props, Vec::new());
    assert!(c.state_dropped >= 2, "{c:?}");
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));

    // No room for a connection at all: it is not followed, counted, and holds nothing.
    let mut config = MessagingConfig::default();
    config.mqtt.max_state_bytes = 16;
    let (out, analyzer) = records_with(&sc, &config);
    assert_eq!(out.conns.len(), 0);
    assert_eq!(out.creds.len(), 0);
    assert_eq!(out.unfollowed, 1);
    assert_eq!(analyzer.probe_bytes, 0);
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));
}

#[test]
fn connections_beyond_the_maximum_are_counted_as_not_followed() {
    let mut sc = Scenario::new();
    let m = Mqtt::V311;
    // Three connections open at the same time.
    let parked: Vec<_> = (0..3u16)
        .map(|i| {
            let mut opts = TcpOptions::new(1883);
            opts.client_port = Some(40_000 + i);
            let mut s = sc.tcp_open(mqtt_hosts::sensor(), mqtt_hosts::broker(), &opts);
            s.client_send(&ConnectSpec::v311(&format!("c{i}")).encode());
            s.park()
        })
        .collect();
    for p in &parked {
        let mut s = sc.resume(p);
        s.server_send(&m.connack(false, 0, None));
        s.client_send(&m.publish("t", b"x"));
        s.close();
    }
    let mut config = MessagingConfig::default();
    config.mqtt.max_connections = 2;
    let (out, analyzer) = records_with(&sc, &config);
    let mut ids: Vec<_> = out
        .conns
        .iter()
        .filter_map(|c| c.client_id.clone())
        .collect();
    ids.sort();
    assert_eq!(ids, ["c0", "c1"]);
    assert_eq!(out.unfollowed, 1);
    assert_eq!(analyzer.probe_bytes, 0);
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));

    // Same with a state budget for two connections only.
    let mut config = MessagingConfig::default();
    config.mqtt.max_state_bytes = 2 * super::conn::BASE_COST + 64;
    let (out, analyzer) = records_with(&sc, &config);
    assert_eq!(out.conns.len(), 2);
    assert_eq!(out.unfollowed, 1);
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));
}

#[test]
fn the_default_state_budget_holds_the_default_connection_maximum() {
    let config = super::MqttConfig::default();
    // About 1.4 KiB of fixed state per connection, leaving room for aggregates.
    const { assert!(super::conn::BASE_COST <= 1536) };
    let fixed = config.max_connections * super::conn::BASE_COST;
    assert!(fixed <= config.max_state_bytes * 3 / 4, "{fixed}");
}

#[test]
fn nothing_is_decoded_after_a_malformed_packet() {
    let m = Mqtt::V311;
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        &TcpOptions::new(1883),
    );
    s.client_send(&ConnectSpec::v311("bad").encode());
    s.server_send(&m.connack(false, 0, None));
    // A wildcard in a PUBLISH topic is malformed; a valid PUBLISH follows in the same segment.
    let mut segment = m.publish("a/#", b"x");
    segment.extend(m.publish("after", b"y"));
    s.client_send(&segment);
    s.client_send(&m.publish("later", b"z"));
    s.close();
    let (out, _) = records_with(&sc, &MessagingConfig::default());
    let [c] = out.conns.as_slice() else { panic!() };
    assert_eq!(c.malformed, 1);
    assert_eq!(c.publish_c2s, 0);
    assert!(
        out.packets.iter().all(|p| p.topic.is_none()),
        "{:?}",
        out.packets
    );
}

// ---- MQTT over WebSocket (P5.15b, ADR-044) ---------------------------------------------------

use netsift_fixtures::mqtt_ws::{self as wsfx, WS_SHOWCASE, ws, ws_hosts};

fn ws_showcase() -> Scenario {
    let mut sc = Scenario::new();
    wsfx::mqtt_ws_showcase(&mut sc);
    sc
}

/// [`render`] plus the WebSocket columns of each connection.
fn render_ws(out: &Out) -> String {
    let mut s = render(out);
    for c in &out.conns {
        let _ = writeln!(
            s,
            "ws {} transport={} path={:?} host={:?} subprotocol={:?} close={:?} compressed={}",
            c.flow_id.0,
            c.transport.as_str(),
            c.ws_path,
            c.ws_host,
            c.ws_subprotocol,
            c.ws_close_code,
            c.ws_compressed,
        );
    }
    s
}

#[test]
fn ws_showcase_snapshot() {
    let out = records(&ws_showcase());
    insta::assert_snapshot!(render_ws(&out));
}

#[test]
fn ws_connections_are_decoded_through_the_frames() {
    let (out, analyzer) = records_with(&ws_showcase(), &MessagingConfig::default());
    assert_eq!(out.conns.len() as u64, WS_SHOWCASE.ws_connections);
    assert!(
        out.conns
            .iter()
            .all(|c| c.transport == super::Transport::Ws)
    );
    let by_id = |id: &str| {
        out.conns
            .iter()
            .find(|c| c.client_id.as_deref() == Some(id))
            .unwrap_or_else(|| panic!("{id} missing"))
    };
    // Subprotocol `mqtt`: masked frames, packets cut between frames and messages, two packets
    // in one frame, ping and pong inside a fragmented message, a text frame, close 1000.
    let web = by_id("web-dashboard");
    assert_eq!(web.server.port, wsfx::WS_PORT);
    assert_eq!(web.ws_path.as_deref(), Some("/mqtt"));
    assert_eq!(web.ws_host.as_deref(), Some("192.168.1.40:9001"));
    assert_eq!(web.ws_subprotocol.as_deref(), Some("mqtt"));
    assert_eq!(web.ws_close_code, Some(1000));
    assert!(!web.ws_compressed);
    assert_eq!(web.login, Some(Login::Accepted));
    assert_eq!((web.publish_c2s, web.publish_s2c), (3, 2));
    assert_eq!(web.pings, 1);
    assert_eq!(web.protocol_errors, 1, "the text frame");
    assert_eq!((web.malformed, web.gaps), (0, 0));
    assert_eq!(web.end_kind, EndKind::Disconnect);
    let topics: Vec<_> = packets_of(&out, web)
        .iter()
        .filter(|p| p.ptype == PacketType::Publish)
        .map(|p| (p.topic.clone().unwrap(), p.ack_state))
        .collect();
    assert_eq!(
        topics[..3],
        [
            ("plant/line1/setpoint".to_owned(), Some(AckState::Acked)),
            ("plant/line1/note".to_owned(), Some(AckState::None)),
            ("plant/line1/mode".to_owned(), Some(AckState::None)),
        ]
    );
    // permessage-deflate: metadata, the uncompressed CONNECT and CONNACK, nothing after.
    let mobile = by_id("mobile-app");
    assert!(mobile.ws_compressed);
    assert_eq!(mobile.version, Some(Version::V5));
    assert_eq!(mobile.login, Some(Login::Accepted));
    assert_eq!((mobile.publish_c2s, mobile.publish_s2c), (0, 0));
    assert_eq!(
        mobile.ws_close_code,
        Some(1001),
        "read after the compressed messages"
    );
    // Without subprotocol: recognized by its CONNECT.
    let kiosk = by_id("kiosk-3");
    assert_eq!(kiosk.ws_subprotocol, None);
    assert_eq!(kiosk.ws_path.as_deref(), Some("/ws"));
    assert_eq!(kiosk.server.port, wsfx::WS_PLAIN_PORT);
    assert_eq!(kiosk.publish_c2s, 1);
    // Credentials say the transport; the password is not in Debug.
    let web_cred = out
        .creds
        .iter()
        .find(|c| c.username.as_deref() == Some("dashboard"))
        .unwrap();
    assert!(
        web_cred
            .details
            .contains(&("transport".to_owned(), "ws".to_owned()))
    );
    assert!(!format!("{web:?}").contains("web-fixture"));
    // Everything given back.
    assert_eq!(analyzer.probe_bytes, 0);
    assert_eq!(
        analyzer.shared.budgets(),
        initial_budgets(&MessagingConfig::default())
    );
}

#[test]
fn ws_not_mqtt_is_ignored() {
    let mut sc = Scenario::new();
    wsfx::not_mqtt_ws(&mut sc, ws_hosts::browser(), mqtt_hosts::broker());
    let (out, analyzer) = records_with(&sc, &MessagingConfig::default());
    assert_eq!(out.conns.len(), 0);
    assert_eq!(analyzer.probe_bytes, 0);
}

/// A WebSocket connection whose segments carry a few bytes each (the first one must hold `GET `):
/// same records as in one piece.
#[test]
fn ws_segments_of_any_size_give_the_same_records() {
    let build = |mss: u16| {
        let mut sc = Scenario::new();
        let m = Mqtt::V311;
        let mut opts = TcpOptions::new(80);
        opts.mss = mss;
        let mut s = sc.tcp_open(ws_hosts::browser(), mqtt_hosts::broker(), &opts);
        s.client_send(&ws::request("/", "b", &["mqttv3.1"], None));
        s.server_send(&ws::response(None, None));
        let connect = ConnectSpec::v31("tiny").encode();
        s.client_send(&ws::binary(Some([1, 2, 3, 4]), &connect));
        s.server_send(&ws::binary(None, &m.connack(false, 0, None)));
        let body = vec![b'x'; 300];
        s.client_send(&ws::binary(Some([5, 6, 7, 8]), &m.publish("a/b", &body)));
        s.close();
        sc
    };
    let whole = render_ws(&records(&build(1460)));
    let tiny = render_ws(&records(&build(5)));
    assert_eq!(whole, tiny);
    assert!(whole.contains("v=3.1 "), "{whole}");
    assert!(whole.contains("subprotocol=None"), "{whole}");
}

#[test]
fn ws_beyond_the_maximum_is_counted_and_budgets_are_given_back() {
    let mut sc = Scenario::new();
    wsfx::dashboard_ws(
        &mut sc,
        ws_hosts::browser(),
        mqtt_hosts::broker(),
        "x-fixture",
    );
    let mut config = MessagingConfig::default();
    config.mqtt.max_state_bytes = super::conn::BASE_COST + 16;
    let (out, analyzer) = records_with(&sc, &config);
    assert_eq!(out.conns.len(), 0);
    assert_eq!(out.unfollowed, 1);
    assert_eq!(analyzer.probe_bytes, 0);
    assert_eq!(analyzer.shared.budgets(), initial_budgets(&config));
}

#[test]
fn ws_hostile_frames_never_panic() {
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        ws_hosts::browser(),
        mqtt_hosts::broker(),
        &TcpOptions::new(80),
    );
    s.client_send(&ws::request("/", "b", &["mqtt"], None));
    s.server_send(&ws::response(Some("mqtt"), None));
    // Reserved opcode: both directions stop, the connection stays with what it had.
    s.client_send(&ws::binary(
        Some([9, 9, 9, 9]),
        &ConnectSpec::v311("h").encode(),
    ));
    s.client_send(&[0x83, 0x80, 1, 2, 3, 4]);
    s.client_send(&ws::binary(
        Some([9, 9, 9, 9]),
        &Mqtt::V311.publish("t", b"x"),
    ));
    s.close();
    let out = records(&sc);
    let [c] = out.conns.as_slice() else { panic!() };
    assert_eq!(c.client_id.as_deref(), Some("h"));
    assert_eq!(c.publish_c2s, 0);
    assert_eq!(c.protocol_errors, 1);
}

/// Cost of the WebSocket path (`docs/perf/mqtt.md`): the same 50 000 PUBLISH over TCP and over
/// WebSocket (one masked frame each), and 20 000 ordinary HTTP connections that the analyzer
/// reads up to the end of their request head. Run with `./x.sh cargo test --release -p
/// netsift-analyze-messaging mqtt::tests::ws_timings -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, run on demand in release mode"]
fn ws_timings() {
    let m = Mqtt::V311;
    let publishes: Vec<Vec<u8>> = (0..50_000)
        .map(|i| m.publish(&format!("site/{}/sensor{}", i % 50, i % 997), &[b'x'; 80]))
        .collect();
    let mut tcp = Scenario::new();
    let mut s = tcp.tcp_open(
        ws_hosts::browser(),
        mqtt_hosts::broker(),
        &TcpOptions::new(1883),
    );
    s.client_send(&ConnectSpec::v311("bench").encode());
    s.server_send(&m.connack(false, 0, None));
    for p in &publishes {
        s.client_send(p);
    }
    s.close();
    let mut wsc = Scenario::new();
    let mut s = wsc.tcp_open(
        ws_hosts::browser(),
        mqtt_hosts::broker(),
        &TcpOptions::new(9001),
    );
    s.client_send(&ws::request("/mqtt", "b", &["mqtt"], None));
    s.server_send(&ws::response(Some("mqtt"), None));
    s.client_send(&ws::binary(
        Some([1, 2, 3, 4]),
        &ConnectSpec::v311("bench").encode(),
    ));
    s.server_send(&ws::binary(None, &m.connack(false, 0, None)));
    for (i, p) in publishes.iter().enumerate() {
        let key = u32::try_from(i).unwrap().to_be_bytes();
        s.client_send(&ws::binary(Some(key), p));
    }
    s.close();
    let mut http = Scenario::new();
    for _ in 0..20_000 {
        let mut s = http.tcp_open(
            ws_hosts::browser(),
            mqtt_hosts::broker(),
            &TcpOptions::new(80),
        );
        s.client_send(b"GET /index.html HTTP/1.1\r\nHost: www.example\r\nUser-Agent: bench\r\nAccept: */*\r\n\r\n");
        s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        s.close();
    }
    for (name, sc) in [("tcp", &tcp), ("ws", &wsc), ("http", &http)] {
        let bytes: usize = sc.packets().iter().map(|p| p.data.len()).sum();
        let mut analyzer = MqttAnalyzer::new(&MessagingConfig::default());
        let t = std::time::Instant::now();
        let records = run(&mut analyzer, sc.packets()).len();
        let elapsed = t.elapsed();
        println!(
            "{name}: {} packets, {bytes} bytes, {records} records, {elapsed:?} ({:.0} MB/s)",
            sc.packets().len(),
            f64::from(u32::try_from(bytes).unwrap()) / elapsed.as_secs_f64() / 1e6
        );
    }
}

/// A reassembly hole inside the client frames of a followed WebSocket connection (counted once in
/// `gaps`): the client direction resynchronizes on the next segment of whole frames, the broker
/// direction goes on.
#[test]
fn ws_hole_resynchronizes_on_the_next_frame() {
    let m = Mqtt::V311;
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        ws_hosts::browser(),
        mqtt_hosts::broker(),
        &TcpOptions::new(9001),
    );
    s.client_send(&ws::request("/mqtt", "b", &["mqtt"], None));
    s.server_send(&ws::response(Some("mqtt"), None));
    s.client_send(&ws::binary(
        Some([1, 1, 1, 1]),
        &ConnectSpec::v311("holey").encode(),
    ));
    s.server_send(&ws::binary(None, &m.connack(false, 0, None)));
    s.client_send(&ws::binary(
        Some([2, 2, 2, 2]),
        &m.publish("a/before", b"1"),
    ));
    let lost = s.client_send(&ws::binary(Some([3, 3, 3, 3]), &m.publish("a/lost", b"2")));
    s.client_send(&ws::binary(Some([4, 4, 4, 4]), &m.publish("a/after", b"3")));
    s.client_send(&ws::binary(
        Some([5, 5, 5, 5]),
        &m.publish("a/after2", b"4"),
    ));
    s.server_send(&ws::binary(None, &m.publish("b/delivered", b"5")));
    s.server_send(&ws::binary(None, &m.publish("b/delivered", b"6")));
    s.close();
    sc.remove_packets(lost);
    let (out, analyzer) = records_with(&sc, &MessagingConfig::default());
    let [c] = out.conns.as_slice() else {
        panic!("{:?}", out.conns)
    };
    assert_eq!(c.gaps, 1);
    assert_eq!(c.publish_c2s, 3, "every PUBLISH but the lost one");
    assert_eq!(c.publish_s2c, 2, "the broker direction goes on");
    let topics: Vec<_> = out.topics.iter().filter_map(|t| t.topic.clone()).collect();
    for t in ["a/before", "a/after", "a/after2"] {
        assert!(topics.contains(&t.to_owned()), "{topics:?}");
    }
    assert!(!topics.contains(&"a/lost".to_owned()), "{topics:?}");
    assert_eq!(analyzer.probe_bytes, 0);
    assert_eq!(analyzer.ws_head_bytes, 0);
}

/// A hole inside a large frame: the bytes that end it are skipped, the direction resumes at the
/// next whole frame; bytes without a frame boundary give nothing.
#[test]
fn ws_hole_inside_a_frame_waits_for_a_boundary() {
    let m = Mqtt::V311;
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        ws_hosts::browser(),
        mqtt_hosts::broker(),
        &TcpOptions::new(9001),
    );
    s.client_send(&ws::request("/mqtt", "b", &["mqtt"], None));
    s.server_send(&ws::response(Some("mqtt"), None));
    s.client_send(&ws::binary(
        Some([1, 1, 1, 1]),
        &ConnectSpec::v311("big").encode(),
    ));
    s.server_send(&ws::binary(None, &m.connack(false, 0, None)));
    // One frame of about 4 KiB, three segments of 1460 bytes: the first one is lost.
    let big = s.client_send(&ws::binary(
        Some([2, 2, 2, 2]),
        &m.publish("a/big", &[0x5a; 4000]),
    ));
    s.client_send(&ws::binary(Some([3, 3, 3, 3]), &m.publish("a/next", b"3")));
    s.close();
    sc.remove_packets(big.start..big.start + 1);
    let (out, _) = records_with(&sc, &MessagingConfig::default());
    let [c] = out.conns.as_slice() else {
        panic!("{:?}", out.conns)
    };
    assert_eq!(c.gaps, 1);
    assert_eq!(c.malformed, 0);
    let topics: Vec<_> = out.topics.iter().filter_map(|t| t.topic.clone()).collect();
    assert_eq!(topics, ["a/next"], "{topics:?}");

    // No boundary in what follows the hole: nothing is decoded from noise.
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        ws_hosts::browser(),
        mqtt_hosts::broker(),
        &TcpOptions::new(9001),
    );
    s.client_send(&ws::request("/mqtt", "b", &["mqtt"], None));
    s.server_send(&ws::response(Some("mqtt"), None));
    s.client_send(&ws::binary(
        Some([1, 1, 1, 1]),
        &ConnectSpec::v311("noise").encode(),
    ));
    s.server_send(&ws::binary(None, &m.connack(false, 0, None)));
    let lost = s.client_send(&[0x82, 0x00]);
    for _ in 0..80 {
        s.client_send(&[0x30, 0x03, 0x00, 0x01, b'x']);
    }
    s.close();
    sc.remove_packets(lost);
    let (out, _) = records_with(&sc, &MessagingConfig::default());
    let [c] = out.conns.as_slice() else {
        panic!("{:?}", out.conns)
    };
    assert_eq!((c.gaps, c.publish_c2s), (1, 0), "{c:?}");
}

/// Detection of a WebSocket without MQTT subprotocol gives up after 16 server frames without
/// a client CONNECT; heads cut between segments take at most a quarter of the probe budget.
#[test]
fn ws_detection_and_heads_are_bounded() {
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        ws_hosts::browser(),
        mqtt_hosts::broker(),
        &TcpOptions::new(8080),
    );
    s.client_send(&ws::request("/ws", "b", &[], None));
    s.server_send(&ws::response(None, None));
    for _ in 0..20 {
        s.server_send(&ws::frame(true, false, ws::TEXT, None, b"tick"));
    }
    s.client_send(&ws::binary(
        Some([1, 2, 3, 4]),
        &ConnectSpec::v311("late").encode(),
    ));
    s.close();
    let (out, analyzer) = records_with(&sc, &MessagingConfig::default());
    assert_eq!(out.conns.len(), 0);
    assert_eq!(analyzer.probe_bytes, 0);

    // A request head cut in two: refused when the head share of the budget cannot hold it.
    let mut sc = Scenario::new();
    let mut opts = TcpOptions::new(9001);
    opts.mss = 40;
    let mut s = sc.tcp_open(ws_hosts::browser(), mqtt_hosts::broker(), &opts);
    s.client_send(&ws::request("/mqtt", "b", &["mqtt"], None));
    s.server_send(&ws::response(Some("mqtt"), None));
    s.client_send(&ws::binary(
        Some([1, 2, 3, 4]),
        &ConnectSpec::v311("cut").encode(),
    ));
    s.close();
    let mut config = MessagingConfig::default();
    config.mqtt.max_probe_bytes = 4 * 64;
    let (out, analyzer) = records_with(&sc, &config);
    assert_eq!(out.conns.len(), 0);
    assert_eq!((analyzer.probe_bytes, analyzer.ws_head_bytes), (0, 0));
    let (out, _) = records_with(&sc, &MessagingConfig::default());
    assert_eq!(out.conns.len(), 1);
}

#[test]
fn a_token_sent_as_the_user_name_is_a_secret() {
    let mut sc = Scenario::new();
    fx::token_sessions(
        &mut sc,
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        "tk-pass-fixture",
    );
    let out = records(&sc);
    assert_eq!(out.conns.len(), 3);
    let by_id = |id: &str| {
        out.conns
            .iter()
            .find(|c| c.client_id.as_deref() == Some(id))
            .unwrap()
    };
    let jwt = by_id("thermo-7");
    assert_eq!(jwt.username, None);
    assert_eq!(jwt.username_token.as_deref(), Some(fx::USERNAME_JWT));
    assert_eq!(jwt.auth, Some(AuthKind::Username));
    let both = by_id("thermo-9");
    assert_eq!(both.username, None);
    assert_eq!(both.username_token.as_deref(), Some(fx::USERNAME_TOKEN));
    // An ordinary user name stays one.
    let plain = by_id("thermo-8");
    assert_eq!(plain.username.as_deref(), Some("thermo-8"));
    assert_eq!(plain.username_token, None);
    // Debug never prints a token.
    let shown = format!("{:?}", out.conns);
    assert!(!shown.contains(fx::USERNAME_JWT) && !shown.contains(fx::USERNAME_TOKEN));
    // Credentials: the token alone is the secret; with a password, the password is.
    let cred = |flow| out.creds.iter().find(|c| c.flow_id == Some(flow)).unwrap();
    let c = cred(jwt.flow_id);
    assert_eq!(c.username, None);
    assert_eq!(c.secret_state, SecretState::Plaintext);
    assert_eq!(c.secret.as_deref(), Some(fx::USERNAME_JWT));
    assert!(
        c.details
            .contains(&("secret_field".to_owned(), "username".to_owned()))
    );
    let c = cred(both.flow_id);
    assert_eq!(c.username, None);
    assert_eq!(c.secret.as_deref(), Some("tk-pass-fixture"));
    assert!(
        c.details
            .contains(&("username".to_owned(), "token".to_owned()))
    );
    for c in &out.creds {
        let details = format!("{:?}", c.details);
        assert!(!details.contains(fx::USERNAME_JWT) && !details.contains(fx::USERNAME_TOKEN));
    }
    assert_eq!(cred(plain.flow_id).username.as_deref(), Some("thermo-8"));
}

#[test]
fn queries_of_the_websocket_path_and_of_the_user_name_are_masked() {
    use netsift_fixtures::mqtt_ws::{AUTHORIZER_SECRETS, authorizer_ws};
    let mut sc = Scenario::new();
    authorizer_ws(&mut sc, ws_hosts::device(), mqtt_hosts::broker());
    let out = records(&sc);
    assert_eq!(out.conns.len(), 1);
    let c = &out.conns[0];
    assert_eq!(
        c.ws_path.as_deref(),
        Some("/mqtt?x-amz-customauthorizer-name=plant&X-Amz-Signature=<masked>&token=<masked>")
    );
    assert_eq!(
        c.username.as_deref(),
        Some(
            "thermo-ws?x-amz-customauthorizer-name=plant\
             &x-amz-customauthorizer-signature=<masked>&token=<masked>"
        )
    );
    let shown = format!("{:?} {:?}", out.conns, out.packets);
    for secret in AUTHORIZER_SECRETS {
        assert!(!shown.contains(secret), "{secret}");
    }
    // The query of the user name, read before masking, is the secret of the credential.
    assert_eq!(out.creds.len(), 1);
    let cred = &out.creds[0];
    assert_eq!(cred.username, c.username);
    assert_eq!(cred.secret_state, SecretState::Plaintext);
    assert_eq!(
        cred.secret.as_deref(),
        Some(
            "x-amz-customauthorizer-name=plant\
             &x-amz-customauthorizer-signature=user-sig-7f3b&token=user-token-1a9c"
        )
    );
    assert!(
        cred.details
            .contains(&("secret_field".to_owned(), "username_query".to_owned()))
    );
    let details = format!("{:?}", cred.details);
    for secret in AUTHORIZER_SECRETS {
        assert!(!details.contains(secret), "{secret}");
    }
}
