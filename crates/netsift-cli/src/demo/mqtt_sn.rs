//! MQTT-SN sub-tab of the MQTT view: discovery, an actuator, forwarded nodes, a connectionless
//! beacon to a public gateway, refusals, a session picked up, a rogue gateway id, a sensor that
//! sleeps across the pause of the demo capture, then the sensor's periodic rounds.
//!
//! The showcase of `netsift_fixtures::mqtt_sn` spans twelve minutes (sleeps of five minutes);
//! the demo keeps its short exchanges and puts the sleep across the ten-minute pause of the
//! chunked capture, so that the capture keeps its length and its chunks.

use netsift_fixtures::Packet;
use netsift_fixtures::mqtt_sn::wire::{self, flags, rc};
use netsift_fixtures::mqtt_sn::{self as fx, mqtt_sn_hosts as hosts};
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Gap between two periodic MQTT-SN rounds (the sensor wakes up, publishes and sleeps again).
const MQTT_SN_EVERY_SECONDS: i64 = 30;
/// The sleeping sensor goes to sleep at this second of the capture (before its pause)...
const SLEEP_AT_SECONDS: i64 = 100;
/// ...and wakes up at this one (after the pause; ten minutes later on the wire).
const WAKE_AT_SECONDS: i64 = 126;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 110,
    add,
    single: false,
    #[cfg(test)]
    check,
};

/// MQTT-SN sessions of the MQTT view (`netsift_fixtures::mqtt_sn`), then a round every
/// `MQTT_SN_EVERY_SECONDS` over the `seconds` following `start`, merged into `packets`.
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let step = 2 * NS_PER_SEC;
    let mut sc = Scenario::starting_at(start + 6 * NS_PER_SEC).with_seed(0x4d51_534e);
    fx::discovery(&mut sc, hosts::gateway(), fx::GATEWAY_PORT, fx::GW_ID);
    sc.advance(step);
    fx::actuator_session(&mut sc, hosts::actuator(), hosts::gateway(), fx::GATEWAY_PORT);
    sc.advance(step);
    fx::forwarded_nodes(&mut sc, hosts::forwarder(), hosts::gateway(), fx::GATEWAY_PORT);
    sc.advance(step);
    fx::connectionless(&mut sc, hosts::beacon(), hosts::cloud_gateway(), fx::PORT);
    sc.advance(step);
    fx::rejections(&mut sc, hosts::actuator(), hosts::gateway(), fx::GATEWAY_PORT);
    sc.advance(step);
    fx::midstream(&mut sc, hosts::forwarder(), hosts::gateway(), fx::GATEWAY_PORT);
    sc.advance(step);
    fx::rogue_advertise(&mut sc, hosts::rogue_gateway(), fx::GATEWAY_PORT);
    sc.advance(step);
    long_names(&mut sc);
    sleeping_sensor(&mut sc, start);
    packets.extend(sc.into_packets());
    // The same sensor (address, port, client id), after its wake-up.
    let mut rounds =
        Scenario::starting_at(start + (WAKE_AT_SECONDS + 4) * NS_PER_SEC).with_seed(0x4d51_534f);
    let mut round = 0;
    loop {
        rounds.advance(MQTT_SN_EVERY_SECONDS * NS_PER_SEC);
        if rounds.now() >= start + seconds * NS_PER_SEC {
            break;
        }
        fx::mqtt_sn_round(&mut rounds, round);
        round += 1;
    }
    packets.extend(rounds.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// A client of the longest identifier MQTT-SN allows (23 bytes) publishing on a long topic: the
/// lists and the transcript keep them on one line, truncated in the middle.
fn long_names(sc: &mut Scenario) {
    let c = netsift_fixtures::Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x74], [192, 168, 1, 74]);
    let g = hosts::gateway();
    let (cp, gp) = (47_074, fx::GATEWAY_PORT);
    let id = "greenhouse-humidity-042";
    let topic = "plant/building-7/floor-3/zone-north/line-12/humidity/sensor-042";
    for (up, msg) in [
        (true, wire::connect(flags::CLEAN, 60, id)),
        (false, wire::connack(rc::ACCEPTED)),
        (true, wire::register(0, 1, topic)),
        (false, wire::regack(3, 1, rc::ACCEPTED)),
        (true, wire::publish(flags::qos(0), 3, 0, b"{\"rh\":61.2}")),
        (true, wire::publish(flags::qos(1), 3, 2, b"{\"rh\":61.4}")),
        (false, wire::puback(3, 2, rc::ACCEPTED)),
        (true, wire::disconnect(None)),
        (false, wire::disconnect(None)),
    ] {
        if up {
            sc.udp(c, g, cp, gp, &msg);
        } else {
            sc.udp(g, c, gp, cp, &msg);
        }
        sc.advance(30_000_000);
    }
}

/// The sleeping sensor: CONNECT with a will, REGISTER, PUBLISH at every `QoS`, a SUBSCRIBE, then
/// a sleep of fifteen minutes announced across the pause of the capture, a wake-up with the
/// messages the gateway kept, and a CONNECT without clean session that keeps its topics.
fn sleeping_sensor(sc: &mut Scenario, start: i64) {
    let (c, g) = (hosts::sensor(), hosts::gateway());
    // The port of the sensor in `mqtt_sn_round`.
    let (cp, gp) = (47_017, fx::GATEWAY_PORT);
    let id = "sensor-node-17";
    let gap = 30_000_000;
    let up = |sc: &mut Scenario, msg: &[u8]| {
        sc.udp(c, g, cp, gp, msg);
        sc.advance(gap);
    };
    let down = |sc: &mut Scenario, msg: &[u8]| {
        sc.udp(g, c, gp, cp, msg);
        sc.advance(gap);
    };
    sc.advance((start + (SLEEP_AT_SECONDS - 4) * NS_PER_SEC - sc.now()).max(0));
    up(sc, &wire::connect(flags::WILL | flags::CLEAN, 60, id));
    down(sc, &wire::willtopicreq());
    up(sc, &wire::willtopic(Some((flags::qos(1) | flags::RETAIN, "plant/sensors/17/status"))));
    down(sc, &wire::willmsgreq());
    up(sc, &wire::willmsg(b"offline"));
    down(sc, &wire::connack(rc::ACCEPTED));
    up(sc, &wire::register(0, 1, "plant/line1/temperature"));
    down(sc, &wire::regack(1, 1, rc::ACCEPTED));
    up(sc, &wire::publish(flags::qos(0), 1, 0, b"{\"t\":21.5}"));
    up(sc, &wire::publish(flags::qos(1), 1, 2, b"{\"t\":21.7}"));
    down(sc, &wire::puback(1, 2, rc::ACCEPTED));
    up(sc, &wire::publish(flags::qos(2), 1, 3, b"{\"t\":21.9}"));
    down(sc, &wire::pubrec(3));
    up(sc, &wire::pubrel(3));
    down(sc, &wire::pubcomp(3));
    up(sc, &wire::subscribe_name(flags::qos(1), 4, "plant/cmd/17/#"));
    down(sc, &wire::suback(flags::qos(1), 0, 4, rc::ACCEPTED));
    sc.advance((start + SLEEP_AT_SECONDS * NS_PER_SEC - sc.now()).max(0));
    up(sc, &wire::disconnect(Some(900)));
    down(sc, &wire::disconnect(None));
    sc.advance((start + WAKE_AT_SECONDS * NS_PER_SEC - sc.now()).max(0));
    up(sc, &wire::pingreq(Some(id)));
    down(sc, &wire::register(11, 100, "plant/cmd/17/setpoint"));
    up(sc, &wire::regack(11, 100, rc::ACCEPTED));
    down(sc, &wire::publish(flags::qos(1), 11, 101, b"22.0"));
    up(sc, &wire::puback(11, 101, rc::ACCEPTED));
    down(sc, &wire::pingresp());
    up(sc, &wire::connect(0, 60, id));
    down(sc, &wire::connack(rc::ACCEPTED));
    up(sc, &wire::publish(flags::qos(0), 1, 0, b"{\"t\":20.4}"));
    up(sc, &wire::disconnect(Some(900)));
    down(sc, &wire::disconnect(None));
}

/// Sessions of every kind, a sleep across the pause, the gateway id conflict, ends resolved.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (sessions, kinds, open, discovery, sleeper): (i64, i64, i64, i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(*), count(DISTINCT kind), sum(end_kind IS NULL), \
             (SELECT count(*) FROM mqttsn_discovery), \
             (SELECT count(*) FROM mqttsn_sessions WHERE client_id = 'sensor-node-17' \
              AND will_topic IS NOT NULL AND sleeps = 1 AND wakeups = 1 \
              AND end_kind = 'reconnect') FROM mqttsn_sessions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert!(sessions >= 10, "{sessions}");
    assert_eq!(kinds, 3);
    assert_eq!(open, 0);
    assert!(discovery >= 5, "{discovery}");
    assert_eq!(sleeper, 1);
}
