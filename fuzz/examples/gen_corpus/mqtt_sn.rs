//! `mqtt_sn`: MQTT-SN datagrams of the showcase, behind a selector byte, and one input per message
//! type of the encoder.

use netsift_fixtures::mqtt_sn::{self, NODE_A, wire, wire::flags, wire::rc};
use netsift_fuzz::push_segment;

use super::{Flow, Out, Result, Seeds, scenario, segments_of};

pub const SEEDS: Seeds = Seeds {
    sources: || vec![scenario("mqtt_sn", &mqtt_sn::mqtt_sn_showcase)],
    flow,
    handmade,
};

/// Ports of the MQTT-SN flows of the showcase.
const PORTS: [u16; 3] = [mqtt_sn::PORT, mqtt_sn::GATEWAY_PORT, mqtt_sn::CUSTOM_PORT];

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    let (sport, cport) = (flow.key.server.port, flow.key.client.port);
    if !flow.udp || !(PORTS.contains(&sport) || PORTS.contains(&cport)) {
        return Ok(());
    }
    let segs = segments_of(flow);
    let custom = sport == mqtt_sn::CUSTOM_PORT || cport == mqtt_sn::CUSTOM_PORT;
    for sel in [u8::from(custom), 0x80] {
        let mut d = vec![sel];
        d.extend_from_slice(&segs);
        out.put("mqtt_sn", name, &d)?;
    }
    Ok(())
}

fn handmade(out: &mut Out) -> Result {
    let connect = wire::connect(flags::WILL | flags::CLEAN, 60, "seed-client");
    let messages = [
        wire::advertise(1, 900),
        wire::searchgw(1),
        wire::gwinfo(1, Some(&[10, 0, 0, 1, 0x07, 0x5c])),
        connect.clone(),
        wire::willtopic(Some((flags::qos(1) | flags::RETAIN, "w/t"))),
        wire::willmsg(b"bye"),
        wire::register(0, 1, "a/b"),
        wire::regack(1, 1, rc::ACCEPTED),
        wire::publish(flags::qos(-1) | flags::PREDEFINED, 1, 0, b"x"),
        wire::publish(flags::qos(2) | flags::SHORT, wire::short("ab"), 2, b"y"),
        wire::publish(flags::qos(1), 1, 3, &[7; 300]),
        wire::subscribe_name(flags::qos(1), 4, "a/#"),
        wire::subscribe_id(flags::PREDEFINED, 5, 9),
        wire::suback(flags::qos(1), 2, 4, rc::CONGESTION),
        wire::unsubscribe_name(6, "a/#"),
        wire::pingreq(Some("seed-client")),
        wire::disconnect(Some(600)),
        wire::willtopicupd(None),
        wire::willmsgupd(b"gone"),
        wire::long_message(wire::ty::PINGRESP, &[]),
        wire::encapsulate(0x01, &NODE_A, &connect),
    ];
    for msg in &messages {
        let mut d = vec![0x80];
        push_segment(&mut d, true, 0, msg);
        out.put("mqtt_sn", "handmade", &d)?;
    }
    Ok(())
}
