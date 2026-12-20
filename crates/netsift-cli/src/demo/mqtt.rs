//! MQTT view: every `QoS`, 5.0 aliases, public broker, rejected logins, tokens sent as the user
//! name, then periodic rounds.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Gap between two periodic MQTT rounds (sensor report, PLC by topic alias every other round).
const MQTT_EVERY_SECONDS: i64 = 20;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 90,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// MQTT connections of the MQTT view (`netsift_fixtures::mqtt`): the showcase once (every `QoS`,
/// 5.0 aliases, anonymous public broker, `#` subscription, rejected logins, large message,
/// connection picked up in the middle), the token sessions, then a round every `MQTT_EVERY_SECONDS` over the
/// `seconds` following `start`, merged into `packets`.
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let mut sc = Scenario::starting_at(start + 4 * NS_PER_SEC).with_seed(0x4d51_5454);
    netsift_fixtures::mqtt::mqtt_showcase(&mut sc);
    // Access tokens sent as the user name (P7.1): badge and masked field of the detail.
    sc.advance(NS_PER_SEC);
    netsift_fixtures::mqtt::token_sessions(
        &mut sc,
        netsift_fixtures::mqtt::mqtt_hosts::sensor(),
        netsift_fixtures::mqtt::mqtt_hosts::broker(),
        "thermo-demo-pass",
    );
    let mut round = 0;
    loop {
        sc.advance(MQTT_EVERY_SECONDS * NS_PER_SEC);
        if sc.now() >= start + seconds * NS_PER_SEC {
            break;
        }
        netsift_fixtures::mqtt::mqtt_round(&mut sc, round);
        round += 1;
    }
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// The showcase, periodic rounds, signals and credentials.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    // Credentials over TCP (the WebSocket showcase, `mqtt_ws`, adds its own).
    let (connections, rejected, creds, topics): (i64, i64, i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(*), sum(login = 'rejected'), (SELECT count(*) FROM credentials \
             WHERE protocol = 'mqtt' AND server_port IN (1883, 11883)), (SELECT count(*) FROM mqtt_topics WHERE is_topic = 1) \
             FROM mqtt_connections",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert!(connections > 20, "{connections}");
    assert_eq!(rejected, 6);
    // 11 of the showcase and rounds, 3 of the token sessions.
    assert_eq!(creds, 14);
    assert!(topics > 15, "{topics}");
}
