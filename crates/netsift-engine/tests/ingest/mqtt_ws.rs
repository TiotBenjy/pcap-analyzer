//! MQTT over WebSocket and TLS sessions of MQTT: the same on any shard count and chunking.

use netsift_engine::IngestReport;
use netsift_fixtures::mqtt_ws::{WS_SHOWCASE, mqtt_ws_showcase};
use netsift_fixtures::{Encoding, Naming, Scenario, write_file};
use netsift_store::{Catalog, OpenMode};
use tempfile::TempDir;

use crate::support::{options, rows, run, scalar, split, traffic};

/// A WebSocket connection is followed by the shard of its TCP connection, from its Upgrade
/// request to its frames (masked, fragmented, cut between chunks): connections with their
/// WebSocket columns, stored packets and topic aggregates are the same with one file or chunks,
/// and with 1, 4 or 7 shards; the TLS sessions of MQTT (port 8883, ALPN) too.
#[test]
fn mqtt_ws_and_tls_are_the_same_on_any_shard_count_and_chunking() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut sc = Scenario::new();
    mqtt_ws_showcase(&mut sc);
    let mut packets = traffic();
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);

    let single = tmp.path().join("mqtt-ws.pcapng");
    write_file(&single, &packets, &Encoding::pcapng()).unwrap();
    let reference = run(&catalog, &single, &options(1));
    let dir = tmp.path().join("chunks");
    split(&dir, &packets, Naming::Dumpcap, vec![Encoding::pcap()]);

    let dump = |report: &IngestReport| {
        let session = catalog
            .open_session(&report.session, OpenMode::ReadOnly)
            .unwrap();
        let mut out = rows(
            &session,
            "SELECT flow_id || ' ' || transport || ' ' || coalesce(ws_path, '-') || ' ' || \
             coalesce(ws_host, '-') || ' ' || coalesce(ws_subprotocol, '-') || ' ' || \
             coalesce(ws_close_code, '-') || ' ' || ws_compressed || ' ' || \
             coalesce(client_id, '-') || ' ' || coalesce(login, '-') || ' ' || publish_c2s || \
             '/' || publish_s2c || ' ' || protocol_errors || ' ' || bytes_c2s || '/' || bytes_s2c \
             FROM mqtt_connections ORDER BY flow_id",
        );
        out.extend(rows(
            &session,
            "SELECT flow_id || ' ' || seq || ' ' || ts || ' ' || dir || ' ' || ptype || ' ' || \
             coalesce(topic, '-') || ' ' || coalesce(ack_state, '-') || ' ' || size \
             FROM mqtt_packets ORDER BY flow_id, seq",
        ));
        out.extend(rows(
            &session,
            "SELECT flow_id || ' ' || dir || ' ' || topic || ' ' || messages \
             FROM mqtt_topic_flows ORDER BY flow_id, dir, topic",
        ));
        out.extend(rows(
            &session,
            "SELECT flow_id || ' ' || password FROM mqtt_connect_secrets ORDER BY flow_id",
        ));
        out.extend(rows(
            &session,
            "SELECT id || ' ' || server_port || ' ' || coalesce(sni, '-') || ' ' || \
             coalesce(alpn, '-') FROM tls_sessions WHERE server_port = 8883 \
             OR alpn IN ('mqtt', 'x-amzn-mqtt-ca') OR instr(alpn_offered, '\"mqtt\"') > 0 \
             OR instr(alpn_offered, '\"x-amzn-mqtt-ca\"') > 0 ORDER BY id",
        ));
        out
    };
    let want = dump(&reference);
    assert_eq!(
        scalar(
            &catalog,
            &reference,
            "SELECT count(*) FROM mqtt_connections WHERE transport = 'ws'"
        ),
        i64::try_from(WS_SHOWCASE.ws_connections).unwrap()
    );
    assert!(want.iter().any(|l| l.contains(" ws /mqtt ")), "{want:?}");
    assert!(
        want.iter().any(|l| l.contains("plant/line1/setpoint")),
        "{want:?}"
    );
    assert_eq!(
        want.iter()
            .filter(|l| l.contains(" 8883 ") || l.ends_with(" mqtt"))
            .count(),
        2,
        "{want:?}"
    );
    for shards in [1, 4, 7] {
        let chunked = run(&catalog, &dir, &options(shards));
        assert_eq!(dump(&chunked), want, "{shards} shards");
    }
}
