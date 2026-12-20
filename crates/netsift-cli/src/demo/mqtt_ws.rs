//! MQTT view, WebSocket and encrypted sub-tab: MQTT over WebSocket (subprotocol, detected by its
//! CONNECT, `permessage-deflate`) and TLS sessions of MQTT (port 8883, ALPN).

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 145,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// The WebSocket and TLS showcase of `netsift_fixtures::mqtt_ws`, once, a few seconds after
/// `start`, merged into `packets`.
fn add(packets: &mut Vec<Packet>, start: i64, _seconds: i64) {
    let mut sc = Scenario::starting_at(start + 6 * NS_PER_SEC).with_seed(0x5753_4d51);
    netsift_fixtures::mqtt_ws::mqtt_ws_showcase(&mut sc);
    // Signature and token in the WebSocket query and the user name (P7.1), masked.
    sc.advance(NS_PER_SEC);
    netsift_fixtures::mqtt_ws::authorizer_ws(
        &mut sc,
        netsift_fixtures::mqtt_ws::ws_hosts::device(),
        netsift_fixtures::mqtt::mqtt_hosts::broker(),
    );
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// WebSocket connections and TLS sessions of MQTT.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (ws, tls): (i64, i64) = session
        .conn()
        .query_row(
            "SELECT (SELECT count(*) FROM mqtt_connections WHERE transport = 'ws'), \
             (SELECT count(*) FROM tls_sessions WHERE server_port = 8883 \
              OR alpn IN ('mqtt', 'x-amzn-mqtt-ca') OR instr(alpn_offered, '\"mqtt\"') > 0 \
              OR instr(alpn_offered, '\"x-amzn-mqtt-ca\"') > 0)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let want = netsift_fixtures::mqtt_ws::WS_SHOWCASE;
    // Plus the custom authorizer session.
    assert_eq!(u64::try_from(ws).unwrap(), want.ws_connections + 1);
    assert_eq!(u64::try_from(tls).unwrap(), want.tls_sessions);
}
