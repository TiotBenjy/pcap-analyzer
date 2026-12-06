//! MQTT-SN: sessions outlive their UDP flows on the shard of their address pair (ADR-038); every
//! table, and the ends resolved by the step `mqttsn`, are the same on any shard count and
//! chunking.

use netsift_engine::IngestReport;
use netsift_fixtures::mqtt_sn::{self as fx, mqtt_sn_hosts as hosts, wire};
use netsift_fixtures::time::NS_PER_SEC;
use netsift_fixtures::{
    Encoding, Host, Naming, Scenario, SplitBy, SplitOptions, split_to_dir, write_file,
};
use netsift_store::{Catalog, OpenMode};
use tempfile::TempDir;

use crate::support::{options, rows, run, scalar, traffic};

fn send(sc: &mut Scenario, from: (Host, u16), to: (Host, u16), msg: &[u8]) {
    sc.udp(from.0, to.0, from.1, to.1, msg);
    sc.advance(20_000_000);
}

/// A session that reaches its deadline while another address pair keeps sending (its shard, or
/// another one, sweeps at its own pace), a sensor that sleeps for good, and a beacon that stops.
fn deadlines(sc: &mut Scenario) {
    let gw = (hosts::gateway(), fx::GATEWAY_PORT);
    let quiet = (
        Host::v4([0x02, 0, 0x5e, 0x10, 0, 0x80], [192, 168, 1, 80]),
        41_000,
    );
    let busy = (
        Host::v4([0x02, 0, 0x5e, 0x10, 0, 0x81], [192, 168, 1, 81]),
        41_001,
    );
    let sleeper = (
        Host::v4([0x02, 0, 0x5e, 0x10, 0, 0x82], [192, 168, 1, 82]),
        41_002,
    );
    send(
        sc,
        quiet,
        gw,
        &wire::connect(wire::flags::CLEAN, 30, "quiet-1"),
    );
    send(sc, gw, quiet, &wire::connack(wire::rc::ACCEPTED));
    send(
        sc,
        sleeper,
        gw,
        &wire::connect(wire::flags::CLEAN, 30, "sleeper-1"),
    );
    send(sc, gw, sleeper, &wire::connack(wire::rc::ACCEPTED));
    send(sc, sleeper, gw, &wire::disconnect(Some(20)));
    send(sc, gw, sleeper, &wire::disconnect(None));
    send(
        sc,
        busy,
        gw,
        &wire::connect(wire::flags::CLEAN, 600, "busy-1"),
    );
    for i in 0..400u16 {
        send(
            sc,
            busy,
            gw,
            &wire::publish(wire::flags::qos(0), 1, 0, &i.to_be_bytes()),
        );
        sc.advance(500_000_000);
    }
    // After the deadline of `quiet-1` (60 s): a new session, picked up.
    send(
        sc,
        quiet,
        gw,
        &wire::publish(wire::flags::qos(0), 1, 0, b"late"),
    );
}

fn host(last: u8) -> Host {
    Host::v4([0x02, 0, 0x5e, 0x10, 0, last], [192, 168, 1, last])
}

/// A session of `client_id` from `(host, port)` that registers `name` as `topic_id` and
/// disconnects; returns the time of its last message (the answer of the gateway).
fn registered(
    sc: &mut Scenario,
    client: (Host, u16),
    client_id: &str,
    topic_id: u16,
    name: &str,
) -> i64 {
    let gw = (hosts::gateway(), fx::GATEWAY_PORT);
    send(
        sc,
        client,
        gw,
        &wire::connect(wire::flags::CLEAN, 60, client_id),
    );
    send(sc, gw, client, &wire::connack(wire::rc::ACCEPTED));
    send(sc, client, gw, &wire::register(0, 1, name));
    send(
        sc,
        gw,
        client,
        &wire::regack(topic_id, 1, wire::rc::ACCEPTED),
    );
    send(sc, client, gw, &wire::disconnect(None));
    let last = sc.now();
    send(sc, gw, client, &wire::disconnect(None));
    last
}

/// A CONNECT without clean session and a PUBLISH on `topic_id`.
fn resumed(sc: &mut Scenario, client: (Host, u16), client_id: &str, topic_id: u16) {
    let gw = (hosts::gateway(), fx::GATEWAY_PORT);
    send(sc, client, gw, &wire::connect(0, 60, client_id));
    send(
        sc,
        client,
        gw,
        &wire::publish(wire::flags::qos(0), topic_id, 0, b"v"),
    );
}

/// The cases of ADR-038 that cross flows: a wake-up from another client port, the bound of the
/// inheritance window (a CONNECT exactly one hour after the last message of the previous session,
/// another one microsecond later) and two candidates of the inheritance (the latest wins).
fn inheritance(sc: &mut Scenario) {
    let gw = (hosts::gateway(), fx::GATEWAY_PORT);
    // Wake-up from another port, 150 s later (a new UDP flow).
    let waker = host(0x83);
    send(
        sc,
        (waker, 42_000),
        gw,
        &wire::connect(wire::flags::CLEAN, 60, "wake-1"),
    );
    send(sc, gw, (waker, 42_000), &wire::connack(wire::rc::ACCEPTED));
    send(sc, (waker, 42_000), gw, &wire::disconnect(Some(200)));
    send(sc, gw, (waker, 42_000), &wire::disconnect(None));
    sc.advance(150 * NS_PER_SEC);
    send(sc, (waker, 42_001), gw, &wire::pingreq(Some("wake-1")));
    send(sc, gw, (waker, 42_001), &wire::pingresp());
    // Two candidates: the later session of `dual` gives its name to id 5.
    let dual = host(0x86);
    registered(sc, (dual, 43_000), "dual", 5, "x/one");
    sc.advance(10 * NS_PER_SEC);
    registered(sc, (dual, 43_001), "dual", 5, "x/two");
    sc.advance(10 * NS_PER_SEC);
    resumed(sc, (dual, 43_002), "dual", 5);
    // The window: one hour exactly (inherited), one hour and a microsecond (not inherited).
    let (at, after) = (host(0x84), host(0x85));
    let t_at = registered(sc, (at, 44_000), "edge-at", 7, "y/at");
    let t_after = registered(sc, (after, 44_000), "edge-after", 7, "y/after");
    let hour = 3_600 * NS_PER_SEC;
    sc.advance(t_at + hour - sc.now());
    resumed(sc, (at, 44_001), "edge-at", 7);
    sc.advance(t_after + hour + 1_000 - sc.now());
    resumed(sc, (after, 44_001), "edge-after", 7);
}

#[test]
#[allow(clippy::too_many_lines)] // One capture, every table.
fn mqtt_sn_tables_are_the_same_on_any_shard_count_and_chunking() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut sc = Scenario::new();
    fx::mqtt_sn_showcase(&mut sc);
    for round in 0..3 {
        sc.advance(30 * NS_PER_SEC);
        fx::mqtt_sn_round(&mut sc, round);
    }
    sc.advance(5 * NS_PER_SEC);
    deadlines(&mut sc);
    sc.advance(5 * NS_PER_SEC);
    inheritance(&mut sc);
    let mut packets = traffic();
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);

    let single = tmp.path().join("mqtt-sn.pcapng");
    write_file(&single, &packets, &Encoding::pcapng()).unwrap();
    let reference = run(&catalog, &single, &options(1));
    // Chunks of one minute: the sleeps of five minutes span several of them.
    let dir = tmp.path().join("chunks");
    let opts = SplitOptions::new(SplitBy::Duration(60 * NS_PER_SEC), Naming::Dumpcap);
    let files = split_to_dir(&dir, &packets, &opts).unwrap().1;
    assert!(files.len() > 5, "{} chunks", files.len());

    let dump = |report: &IngestReport| {
        let session = catalog
            .open_session(&report.session, OpenMode::ReadOnly)
            .unwrap();
        let mut out = rows(
            &session,
            "SELECT id || ' ' || client_ip || ':' || client_port || ' -> ' || gateway_ip || ':' \
             || gateway_port || ' ' || coalesce(node_id, '-') || ' ' || kind || ' ' || \
             coalesce(client_id, '-') || ' ' || coalesce(result, '-') || ' ' || last_state || ' ' \
             || expires_ts || ' ' || coalesce(end_kind, '-') || ' ' || coalesce(end_ts, '-') || \
             ' ' || sleeps || '/' || wakeups || '/' || port_changes || ' ' || flows || ' ' || \
             publish_c2g || '/' || publish_g2c || ' ' || stored_messages || ' ' || registered \
             FROM mqttsn_sessions ORDER BY id",
        );
        out.extend(rows(
            &session,
            "SELECT session_id || ' ' || seq || ' ' || ts || ' ' || frame || ' ' || dir || ' ' || \
             mtype || ' ' || coalesce(topic, '-') || ' ' || coalesce(topic_source, '-') || ' ' || \
             coalesce(ack_state, '-') || ' ' || buffered FROM mqttsn_messages \
             ORDER BY session_id, seq",
        ));
        out.extend(rows(
            &session,
            "SELECT session_id || ' ' || topic_id || ' ' || topic || ' ' || source || ' ' || ts \
             FROM mqttsn_registry ORDER BY session_id, ts, topic_id, source",
        ));
        out.extend(rows(
            &session,
            "SELECT session_id || ' ' || seq || ' ' || coalesce(filter, '-') || ' ' || \
             coalesce(granted_qos, '-') || ' ' || coalesce(unsubscribed_ts, '-') \
             FROM mqttsn_subscriptions ORDER BY session_id, seq",
        ));
        out.extend(rows(
            &session,
            "SELECT session_id || ' ' || dir || ' ' || coalesce(topic_type, '-') || ' ' || \
             coalesce(topic_id, '-') || ' ' || coalesce(topic, '-') || ' ' || messages \
             FROM mqttsn_topic_sessions ORDER BY session_id, dir, topic_type, topic_id, topic",
        ));
        out.extend(rows(
            &session,
            "SELECT flow_id || ' ' || mtype || ' ' || src_ip || ' ' || coalesce(gw_id, '-') || \
             ' ' || messages FROM mqttsn_discovery ORDER BY flow_id, mtype, gw_id",
        ));
        out.extend(rows(
            &session,
            "SELECT key || ' ' || value FROM meta WHERE key LIKE 'mqtt_sn.%' ORDER BY key",
        ));
        out
    };
    let want = dump(&reference);
    let ends = |kind: &str| {
        scalar(
            &catalog,
            &reference,
            &format!("SELECT count(*) FROM mqttsn_sessions WHERE end_kind = '{kind}'"),
        )
    };
    // Every end appears: written by the analyzer, or resolved by the step.
    for kind in ["disconnect", "reconnect", "capture", "asleep", "timeout"] {
        assert!(ends(kind) > 0, "{kind}: {want:#?}");
    }
    assert_eq!(
        scalar(
            &catalog,
            &reference,
            "SELECT count(*) FROM mqttsn_sessions WHERE end_kind IS NULL"
        ),
        0
    );
    assert_eq!(
        scalar(
            &catalog,
            &reference,
            "SELECT count(*) FROM mqttsn_sessions WHERE client_id = 'quiet-1' OR \
             (client_ip = '192.168.1.80' AND kind = 'partial')"
        ),
        2
    );
    assert!(
        want.iter()
            .any(|l| l.contains("meter-12") && l.contains(" 2 ")),
        "{want:#?}"
    );
    let one = |sql: &str| scalar(&catalog, &reference, sql);
    // Wake-up from another port: one session, its port changed.
    assert_eq!(
        one(
            "SELECT count(*) FROM mqttsn_sessions WHERE client_id = 'wake-1' AND port_changes = 1 \
             AND wakeups = 1 AND client_port = 42001"
        ),
        1
    );
    // The latest of two candidates, and the bound of the window.
    let topic_of = |client: &str| {
        one(&format!(
            "SELECT count(*) FROM mqttsn_messages m JOIN mqttsn_sessions s ON s.id = m.session_id \
             WHERE s.client_id = '{client}' AND s.clean_session = 0 AND m.mtype = 12 \
             AND m.topic_source = 'inherited' AND m.topic IS NOT NULL"
        ))
    };
    assert_eq!(topic_of("dual"), 1);
    assert_eq!(
        one(
            "SELECT count(*) FROM mqttsn_messages m JOIN mqttsn_sessions s ON s.id = m.session_id \
             WHERE s.client_id = 'dual' AND m.mtype = 12 AND m.topic = 'x/two'"
        ),
        1
    );
    assert_eq!(topic_of("edge-at"), 1);
    assert_eq!(topic_of("edge-after"), 0);
    for shards in [1, 4, 7] {
        let chunked = run(&catalog, &dir, &options(shards));
        assert_eq!(dump(&chunked), want, "{shards} shards");
    }
    let again = run(&catalog, &single, &options(7));
    assert_eq!(dump(&again), want, "single file, 7 shards");
}
