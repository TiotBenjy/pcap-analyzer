//! MQTT-SN 1.2 over UDP for the MQTT-SN sub-tab of the MQTT view: an encoder of every message
//! type, forwarder encapsulation included ([`wire`]), and scenarios: gateway discovery
//! (ADVERTISE, SEARCHGW, GWINFO from the gateway and from a client), a sleeping sensor (will
//! negotiation, REGISTER, PUBLISH at every `QoS`, wildcard and short-name subscriptions, sleep
//! and wake-up with buffered messages, will updates), an actuator (topic id from a SUBACK,
//! predefined topic, UNSUBSCRIBE), two wireless nodes behind a forwarder, connectionless `QoS` -1
//! publishing to a public gateway, rejections, a client of a gateway on a non-standard port, a
//! session picked up in the middle, a second gateway announcing the same gateway id, and UDP
//! traffic that must not be taken for MQTT-SN.
//!
//! Hosts are invented: RFC 1918 addresses, and one arbitrary address of public space for the
//! remote gateway (no meaning attached). MQTT-SN 1.2 carries no credentials.

use crate::packet::Host;
use crate::scenario::Scenario;
use crate::time::{NS_PER_MS, NS_PER_SEC};

/// MQTT-SN port shared with MQTT (IANA `mqtt`, TCP and UDP).
pub const PORT: u16 = 1883;
/// Port of the LAN gateway, the other usual MQTT-SN port.
pub const GATEWAY_PORT: u16 = 1884;
/// Port of the gateway reached on a non-standard port (detected by its first CONNECT).
pub const CUSTOM_PORT: u16 = 10_000;
/// Gateway id of the LAN gateway (also announced by the rogue gateway).
pub const GW_ID: u8 = 7;
/// Gateway id of the gateway on the non-standard port.
pub const CUSTOM_GW_ID: u8 = 9;

/// Encoder of MQTT-SN 1.2 messages.
pub mod wire {
    /// Message type codes.
    pub mod ty {
        pub const ADVERTISE: u8 = 0x00;
        pub const SEARCHGW: u8 = 0x01;
        pub const GWINFO: u8 = 0x02;
        pub const CONNECT: u8 = 0x04;
        pub const CONNACK: u8 = 0x05;
        pub const WILLTOPICREQ: u8 = 0x06;
        pub const WILLTOPIC: u8 = 0x07;
        pub const WILLMSGREQ: u8 = 0x08;
        pub const WILLMSG: u8 = 0x09;
        pub const REGISTER: u8 = 0x0A;
        pub const REGACK: u8 = 0x0B;
        pub const PUBLISH: u8 = 0x0C;
        pub const PUBACK: u8 = 0x0D;
        pub const PUBCOMP: u8 = 0x0E;
        pub const PUBREC: u8 = 0x0F;
        pub const PUBREL: u8 = 0x10;
        pub const SUBSCRIBE: u8 = 0x12;
        pub const SUBACK: u8 = 0x13;
        pub const UNSUBSCRIBE: u8 = 0x14;
        pub const UNSUBACK: u8 = 0x15;
        pub const PINGREQ: u8 = 0x16;
        pub const PINGRESP: u8 = 0x17;
        pub const DISCONNECT: u8 = 0x18;
        pub const WILLTOPICUPD: u8 = 0x1A;
        pub const WILLTOPICRESP: u8 = 0x1B;
        pub const WILLMSGUPD: u8 = 0x1C;
        pub const WILLMSGRESP: u8 = 0x1D;
        pub const ENCAPSULATED: u8 = 0xFE;
    }

    /// Flags octet.
    pub mod flags {
        pub const DUP: u8 = 0x80;
        pub const RETAIN: u8 = 0x10;
        pub const WILL: u8 = 0x08;
        pub const CLEAN: u8 = 0x04;
        /// Topic id types (bits 1-0).
        pub const NORMAL: u8 = 0x00;
        pub const PREDEFINED: u8 = 0x01;
        pub const SHORT: u8 = 0x02;

        /// `QoS` bits for a level of -1 to 2.
        pub fn qos(level: i8) -> u8 {
            match level {
                -1 => 0x60,
                0 => 0x00,
                1 => 0x20,
                2 => 0x40,
                _ => panic!("QoS level {level}"),
            }
        }
    }

    /// Return codes.
    pub mod rc {
        pub const ACCEPTED: u8 = 0x00;
        pub const CONGESTION: u8 = 0x01;
        pub const INVALID_TOPIC_ID: u8 = 0x02;
        pub const NOT_SUPPORTED: u8 = 0x03;
    }

    /// A message: length (one octet, or `0x01` and two octets past 255), type, variable part.
    pub fn message(msg_type: u8, body: &[u8]) -> Vec<u8> {
        if body.len() + 2 <= 255 {
            let mut out = vec![u8::try_from(body.len() + 2).expect("short form"), msg_type];
            out.extend_from_slice(body);
            out
        } else {
            long_message(msg_type, body)
        }
    }

    /// A message with the three-octet length, whatever its size.
    pub fn long_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(body.len() + 4).expect("message fits in 65535 bytes");
        let mut out = vec![0x01];
        out.extend(len.to_be_bytes());
        out.push(msg_type);
        out.extend_from_slice(body);
        out
    }

    /// Forwarder encapsulation of `msg` for the wireless node `node_id`.
    pub fn encapsulate(ctrl: u8, node_id: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut out = message(ty::ENCAPSULATED, &[&[ctrl], node_id].concat());
        out.extend_from_slice(msg);
        out
    }

    /// Topic id field of a two-character short topic name.
    pub fn short(name: &str) -> u16 {
        let b = name.as_bytes();
        assert_eq!(b.len(), 2, "a short topic name has two characters");
        u16::from_be_bytes([b[0], b[1]])
    }

    fn ids(a: u16, b: u16) -> Vec<u8> {
        let mut out = a.to_be_bytes().to_vec();
        out.extend(b.to_be_bytes());
        out
    }

    pub fn advertise(gw_id: u8, duration: u16) -> Vec<u8> {
        let mut body = vec![gw_id];
        body.extend(duration.to_be_bytes());
        message(ty::ADVERTISE, &body)
    }

    pub fn searchgw(radius: u8) -> Vec<u8> {
        message(ty::SEARCHGW, &[radius])
    }

    /// GWINFO; `gw_add` when a client answers on behalf of the gateway.
    pub fn gwinfo(gw_id: u8, gw_add: Option<&[u8]>) -> Vec<u8> {
        let mut body = vec![gw_id];
        body.extend_from_slice(gw_add.unwrap_or_default());
        message(ty::GWINFO, &body)
    }

    /// CONNECT of MQTT-SN 1.2 (protocol id 1).
    pub fn connect(flags: u8, duration: u16, client_id: &str) -> Vec<u8> {
        connect_with(flags, 0x01, duration, client_id.as_bytes())
    }

    /// CONNECT with any protocol id and client id bytes.
    pub fn connect_with(flags: u8, protocol_id: u8, duration: u16, client_id: &[u8]) -> Vec<u8> {
        let mut body = vec![flags, protocol_id];
        body.extend(duration.to_be_bytes());
        body.extend_from_slice(client_id);
        message(ty::CONNECT, &body)
    }

    pub fn connack(code: u8) -> Vec<u8> {
        message(ty::CONNACK, &[code])
    }

    pub fn willtopicreq() -> Vec<u8> {
        message(ty::WILLTOPICREQ, &[])
    }

    /// WILLTOPIC; `None`: empty message (delete the will).
    pub fn willtopic(will: Option<(u8, &str)>) -> Vec<u8> {
        message(ty::WILLTOPIC, &will_body(will))
    }

    pub fn willmsgreq() -> Vec<u8> {
        message(ty::WILLMSGREQ, &[])
    }

    pub fn willmsg(data: &[u8]) -> Vec<u8> {
        message(ty::WILLMSG, data)
    }

    fn will_body(will: Option<(u8, &str)>) -> Vec<u8> {
        match will {
            Some((f, topic)) => [&[f], topic.as_bytes()].concat(),
            None => Vec::new(),
        }
    }

    pub fn register(topic_id: u16, msg_id: u16, name: &str) -> Vec<u8> {
        let mut body = ids(topic_id, msg_id);
        body.extend_from_slice(name.as_bytes());
        message(ty::REGISTER, &body)
    }

    pub fn regack(topic_id: u16, msg_id: u16, code: u8) -> Vec<u8> {
        let mut body = ids(topic_id, msg_id);
        body.push(code);
        message(ty::REGACK, &body)
    }

    /// PUBLISH; `flags` carry `QoS`, retain, DUP and the topic id type of `topic_id`.
    pub fn publish(flags: u8, topic_id: u16, msg_id: u16, data: &[u8]) -> Vec<u8> {
        let mut body = vec![flags];
        body.extend(ids(topic_id, msg_id));
        body.extend_from_slice(data);
        message(ty::PUBLISH, &body)
    }

    pub fn puback(topic_id: u16, msg_id: u16, code: u8) -> Vec<u8> {
        let mut body = ids(topic_id, msg_id);
        body.push(code);
        message(ty::PUBACK, &body)
    }

    pub fn pubrec(msg_id: u16) -> Vec<u8> {
        message(ty::PUBREC, &msg_id.to_be_bytes())
    }

    pub fn pubrel(msg_id: u16) -> Vec<u8> {
        message(ty::PUBREL, &msg_id.to_be_bytes())
    }

    pub fn pubcomp(msg_id: u16) -> Vec<u8> {
        message(ty::PUBCOMP, &msg_id.to_be_bytes())
    }

    /// SUBSCRIBE to a topic name or filter (topic id type 0).
    pub fn subscribe_name(flags: u8, msg_id: u16, name: &str) -> Vec<u8> {
        let mut body = vec![flags & !0x03];
        body.extend(msg_id.to_be_bytes());
        body.extend_from_slice(name.as_bytes());
        message(ty::SUBSCRIBE, &body)
    }

    /// SUBSCRIBE to a predefined topic id or a short topic name (by `flags`).
    pub fn subscribe_id(flags: u8, msg_id: u16, topic_id: u16) -> Vec<u8> {
        let mut body = vec![flags];
        body.extend(ids(msg_id, topic_id));
        message(ty::SUBSCRIBE, &body)
    }

    pub fn suback(flags: u8, topic_id: u16, msg_id: u16, code: u8) -> Vec<u8> {
        let mut body = vec![flags];
        body.extend(ids(topic_id, msg_id));
        body.push(code);
        message(ty::SUBACK, &body)
    }

    pub fn unsubscribe_name(msg_id: u16, name: &str) -> Vec<u8> {
        let mut body = vec![0];
        body.extend(msg_id.to_be_bytes());
        body.extend_from_slice(name.as_bytes());
        message(ty::UNSUBSCRIBE, &body)
    }

    pub fn unsubscribe_id(flags: u8, msg_id: u16, topic_id: u16) -> Vec<u8> {
        let mut body = vec![flags];
        body.extend(ids(msg_id, topic_id));
        message(ty::UNSUBSCRIBE, &body)
    }

    pub fn unsuback(msg_id: u16) -> Vec<u8> {
        message(ty::UNSUBACK, &msg_id.to_be_bytes())
    }

    /// PINGREQ; with the client id when a sleeping client wakes up.
    pub fn pingreq(client_id: Option<&str>) -> Vec<u8> {
        message(ty::PINGREQ, client_id.unwrap_or_default().as_bytes())
    }

    pub fn pingresp() -> Vec<u8> {
        message(ty::PINGRESP, &[])
    }

    /// DISCONNECT; with a duration when the client goes to sleep.
    pub fn disconnect(duration: Option<u16>) -> Vec<u8> {
        message(
            ty::DISCONNECT,
            &duration
                .map(|d| d.to_be_bytes().to_vec())
                .unwrap_or_default(),
        )
    }

    pub fn willtopicupd(will: Option<(u8, &str)>) -> Vec<u8> {
        message(ty::WILLTOPICUPD, &will_body(will))
    }

    pub fn willtopicresp(code: u8) -> Vec<u8> {
        message(ty::WILLTOPICRESP, &[code])
    }

    pub fn willmsgupd(data: &[u8]) -> Vec<u8> {
        message(ty::WILLMSGUPD, data)
    }

    pub fn willmsgresp(code: u8) -> Vec<u8> {
        message(ty::WILLMSGRESP, &[code])
    }
}

use wire::{flags, rc};

/// Hosts of the MQTT-SN exchanges.
pub mod mqtt_sn_hosts {
    use super::Host;
    use crate::scenarios::hosts;

    /// LAN gateway (port 1884), 192.168.1.50.
    pub fn gateway() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x50], [192, 168, 1, 50])
    }

    /// Gateway on the non-standard port 10000, 192.168.1.51.
    pub fn custom_gateway() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x51], [192, 168, 1, 51])
    }

    /// Remote gateway in public address space (arbitrary address, port 1883), through the router.
    pub fn cloud_gateway() -> Host {
        Host::v4(hosts::router().mac, [82, 165, 30, 13])
    }

    /// Host announcing the LAN gateway's id from another address, 192.168.1.99.
    pub fn rogue_gateway() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x99], [192, 168, 1, 99])
    }

    /// Sleeping temperature sensor, 192.168.1.70.
    pub fn sensor() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x70], [192, 168, 1, 70])
    }

    /// Valve actuator, 192.168.1.71.
    pub fn actuator() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x71], [192, 168, 1, 71])
    }

    /// Forwarder of a wireless sensor network, 192.168.1.72.
    pub fn forwarder() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x72], [192, 168, 1, 72])
    }

    /// Beacon publishing at `QoS` -1, 192.168.1.73.
    pub fn beacon() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x73], [192, 168, 1, 73])
    }

    /// Subnet broadcast, 192.168.1.255.
    pub fn broadcast() -> Host {
        Host::broadcast_v4([192, 168, 1, 255])
    }
}

/// Wireless node id of the first node behind the forwarder (an EUI-64).
pub const NODE_A: [u8; 8] = [0x00, 0x13, 0xa2, 0x00, 0x41, 0x5b, 0x2c, 0x01];
/// Wireless node id of the second node behind the forwarder (a 16-bit short address).
pub const NODE_B: [u8; 2] = [0x7a, 0x31];

/// Predefined topic id published by the beacon (its name is configured, never sent).
pub const PREDEFINED_BEACON: u16 = 1;
/// Predefined topic id subscribed by the actuator.
pub const PREDEFINED_ALARM: u16 = 20;

const GAP_NS: i64 = 30 * NS_PER_MS;

/// One datagram, then a pause.
fn send(sc: &mut Scenario, from: (Host, u16), to: (Host, u16), msg: &[u8]) -> usize {
    let i = sc.udp(from.0, to.0, from.1, to.1, msg);
    sc.advance(GAP_NS);
    i
}

/// A client and its gateway.
struct Link {
    client: (Host, u16),
    gateway: (Host, u16),
}

impl Link {
    fn up(&self, sc: &mut Scenario, msg: &[u8]) -> usize {
        send(sc, self.client, self.gateway, msg)
    }

    fn down(&self, sc: &mut Scenario, msg: &[u8]) -> usize {
        send(sc, self.gateway, self.client, msg)
    }
}

/// Gateway discovery: the gateway advertises itself (broadcast), a client searches (broadcast),
/// the gateway answers, and a client that knows the gateway answers on its behalf with the
/// gateway address (4 octets of IPv4 and the port).
pub fn discovery(sc: &mut Scenario, gateway: Host, port: u16, gw_id: u8) {
    use mqtt_sn_hosts::{actuator, broadcast, sensor};
    send(
        sc,
        (gateway, port),
        (broadcast(), port),
        &wire::advertise(gw_id, 900),
    );
    send(
        sc,
        (sensor(), port),
        (broadcast(), port),
        &wire::searchgw(1),
    );
    send(
        sc,
        (gateway, port),
        (sensor(), port),
        &wire::gwinfo(gw_id, None),
    );
    let mut gw_add = gateway.ipv4().expect("IPv4 gateway").octets().to_vec();
    gw_add.extend(port.to_be_bytes());
    send(
        sc,
        (actuator(), port),
        (sensor(), port),
        &wire::gwinfo(gw_id, Some(&gw_add)),
    );
}

/// Sleeping sensor: CONNECT with a will (WILLTOPICREQ, WILLTOPIC, WILLMSGREQ, WILLMSG,
/// CONNACK), REGISTER of two topics, PUBLISH at `QoS` 0, 1 (PUBACK) and 2 (PUBREC, PUBREL,
/// PUBCOMP), a retained status, a wildcard SUBSCRIBE (the gateway REGISTERs the topic it then
/// delivers), a short-name SUBSCRIBE, PINGREQ, then two sleep cycles: DISCONNECT with a
/// duration, wake-up by PINGREQ with the client id, buffered REGISTER and PUBLISH from the
/// gateway, PINGRESP. Then a CONNECT without clean session (active again, registered topics
/// kept), a PUBLISH on a topic id registered before, will updates and a final DISCONNECT. Each
/// sleep outlasts the UDP flow timeout.
pub fn sleepy_sensor(sc: &mut Scenario, client: Host, gateway: Host, port: u16) {
    let l = Link {
        client: (client, sc.ephemeral_port()),
        gateway: (gateway, port),
    };
    let id = "sensor-node-17";
    l.up(sc, &wire::connect(flags::WILL | flags::CLEAN, 60, id));
    l.down(sc, &wire::willtopicreq());
    l.up(
        sc,
        &wire::willtopic(Some((
            flags::qos(1) | flags::RETAIN,
            "plant/sensors/17/status",
        ))),
    );
    l.down(sc, &wire::willmsgreq());
    l.up(sc, &wire::willmsg(b"offline"));
    l.down(sc, &wire::connack(rc::ACCEPTED));

    l.up(sc, &wire::register(0, 1, "plant/line1/temperature"));
    l.down(sc, &wire::regack(1, 1, rc::ACCEPTED));
    l.up(sc, &wire::register(0, 2, "plant/sensors/17/status"));
    l.down(sc, &wire::regack(2, 2, rc::ACCEPTED));

    l.up(sc, &wire::publish(flags::qos(0), 1, 0, b"{\"t\":21.5}"));
    l.up(sc, &wire::publish(flags::qos(1), 1, 3, b"{\"t\":21.7}"));
    l.down(sc, &wire::puback(1, 3, rc::ACCEPTED));
    l.up(sc, &wire::publish(flags::qos(2), 1, 4, b"{\"t\":21.9}"));
    l.down(sc, &wire::pubrec(4));
    l.up(sc, &wire::pubrel(4));
    l.down(sc, &wire::pubcomp(4));
    l.up(
        sc,
        &wire::publish(flags::qos(1) | flags::RETAIN, 2, 5, b"online"),
    );
    l.down(sc, &wire::puback(2, 5, rc::ACCEPTED));

    // Wildcard: SUBACK carries topic id 0, the gateway registers the topic before delivering.
    l.up(
        sc,
        &wire::subscribe_name(flags::qos(1), 6, "plant/cmd/17/#"),
    );
    l.down(sc, &wire::suback(flags::qos(1), 0, 6, rc::ACCEPTED));
    l.up(
        sc,
        &wire::subscribe_id(flags::qos(0) | flags::SHORT, 7, wire::short("t1")),
    );
    l.down(sc, &wire::suback(flags::qos(0), 0, 7, rc::ACCEPTED));
    l.down(sc, &wire::register(10, 100, "plant/cmd/17/interval"));
    l.up(sc, &wire::regack(10, 100, rc::ACCEPTED));
    l.down(sc, &wire::publish(flags::qos(1), 10, 101, b"300"));
    l.up(sc, &wire::puback(10, 101, rc::ACCEPTED));
    l.down(
        sc,
        &wire::publish(flags::qos(0) | flags::SHORT, wire::short("t1"), 0, b"tick"),
    );
    l.up(sc, &wire::pingreq(None));
    l.down(sc, &wire::pingresp());

    for cycle in 0u16..2 {
        l.up(sc, &wire::disconnect(Some(300)));
        l.down(sc, &wire::disconnect(None));
        sc.advance(300 * NS_PER_SEC);
        l.up(sc, &wire::pingreq(Some(id)));
        l.down(
            sc,
            &wire::register(11, 102 + cycle * 3, "plant/cmd/17/setpoint"),
        );
        l.up(sc, &wire::regack(11, 102 + cycle * 3, rc::ACCEPTED));
        l.down(
            sc,
            &wire::publish(flags::qos(1), 11, 103 + cycle * 3, b"22.0"),
        );
        l.up(sc, &wire::puback(11, 103 + cycle * 3, rc::ACCEPTED));
        l.down(sc, &wire::pingresp());
    }

    // Back to the active state (section 6.14) before sending anything else: CONNECT without
    // will and without clean session keeps the will and the registered topics.
    l.up(sc, &wire::connect(0, 60, id));
    l.down(sc, &wire::connack(rc::ACCEPTED));
    l.up(sc, &wire::publish(flags::qos(0), 1, 0, b"{\"t\":20.4}"));
    l.up(
        sc,
        &wire::willtopicupd(Some((flags::qos(0), "plant/sensors/17/lwt"))),
    );
    l.down(sc, &wire::willtopicresp(rc::ACCEPTED));
    l.up(sc, &wire::willmsgupd(b"gone"));
    l.down(sc, &wire::willmsgresp(rc::ACCEPTED));
    l.up(sc, &wire::disconnect(None));
    l.down(sc, &wire::disconnect(None));
}

/// Actuator: CONNECT without will, SUBSCRIBE to a topic name without wildcard (the SUBACK gives
/// its topic id, which the gateway then publishes on), SUBSCRIBE to a predefined topic id, a
/// delivery on it, UNSUBSCRIBE of both, DISCONNECT.
pub fn actuator_session(sc: &mut Scenario, client: Host, gateway: Host, port: u16) {
    let l = Link {
        client: (client, sc.ephemeral_port()),
        gateway: (gateway, port),
    };
    l.up(sc, &wire::connect(flags::CLEAN, 30, "valve-03"));
    l.down(sc, &wire::connack(rc::ACCEPTED));
    l.up(
        sc,
        &wire::subscribe_name(flags::qos(1), 1, "plant/valves/03/set"),
    );
    l.down(sc, &wire::suback(flags::qos(1), 21, 1, rc::ACCEPTED));
    l.down(sc, &wire::publish(flags::qos(1), 21, 200, b"open"));
    l.up(sc, &wire::puback(21, 200, rc::ACCEPTED));
    l.up(
        sc,
        &wire::subscribe_id(flags::qos(0) | flags::PREDEFINED, 2, PREDEFINED_ALARM),
    );
    l.down(
        sc,
        &wire::suback(flags::qos(0), PREDEFINED_ALARM, 2, rc::ACCEPTED),
    );
    l.down(
        sc,
        &wire::publish(
            flags::qos(0) | flags::PREDEFINED,
            PREDEFINED_ALARM,
            0,
            b"high",
        ),
    );
    l.up(sc, &wire::unsubscribe_name(3, "plant/valves/03/set"));
    l.down(sc, &wire::unsuback(3));
    l.up(
        sc,
        &wire::unsubscribe_id(flags::PREDEFINED, 4, PREDEFINED_ALARM),
    );
    l.down(sc, &wire::unsuback(4));
    l.up(sc, &wire::disconnect(None));
    l.down(sc, &wire::disconnect(None));
}

/// Two wireless nodes behind a forwarder, every message encapsulated: node A connects,
/// registers and publishes; node B is refused (congestion).
pub fn forwarded_nodes(sc: &mut Scenario, forwarder: Host, gateway: Host, port: u16) {
    let fwd = (forwarder, port);
    let gw = (gateway, port);
    let up = |sc: &mut Scenario, node: &[u8], msg: &[u8]| {
        send(sc, fwd, gw, &wire::encapsulate(0x01, node, msg));
    };
    let down = |sc: &mut Scenario, node: &[u8], msg: &[u8]| {
        send(sc, gw, fwd, &wire::encapsulate(0x00, node, msg));
    };
    up(sc, &NODE_A, &wire::connect(flags::CLEAN, 120, "zb-node-a"));
    down(sc, &NODE_A, &wire::connack(rc::ACCEPTED));
    up(sc, &NODE_A, &wire::register(0, 1, "field/soil/moisture"));
    down(sc, &NODE_A, &wire::regack(5, 1, rc::ACCEPTED));
    up(sc, &NODE_A, &wire::publish(flags::qos(0), 5, 0, b"38"));
    up(sc, &NODE_B, &wire::connect(flags::CLEAN, 120, "zb-node-b"));
    down(sc, &NODE_B, &wire::connack(rc::CONGESTION));
    up(sc, &NODE_A, &wire::disconnect(Some(3600)));
    down(sc, &NODE_A, &wire::disconnect(None));
}

/// A beacon publishing at `QoS` -1 without any connection: a predefined topic id and a short
/// topic name, to a gateway of public address.
pub fn connectionless(sc: &mut Scenario, client: Host, gateway: Host, port: u16) {
    let l = Link {
        client: (client, sc.ephemeral_port()),
        gateway: (gateway, port),
    };
    for n in 0..3u8 {
        l.up(
            sc,
            &wire::publish(
                flags::qos(-1) | flags::PREDEFINED,
                PREDEFINED_BEACON,
                0,
                &[b'b', b'0' + n],
            ),
        );
    }
    l.up(
        sc,
        &wire::publish(flags::qos(-1) | flags::SHORT, wire::short("bt"), 0, b"low"),
    );
}

/// Rejections: a REGISTER refused (not supported), a PUBLISH to an unknown topic id refused
/// (invalid topic id), a SUBSCRIBE refused (congestion).
pub fn rejections(sc: &mut Scenario, client: Host, gateway: Host, port: u16) {
    let l = Link {
        client: (client, sc.ephemeral_port()),
        gateway: (gateway, port),
    };
    l.up(sc, &wire::connect(flags::CLEAN, 60, "valve-04"));
    l.down(sc, &wire::connack(rc::ACCEPTED));
    l.up(sc, &wire::register(0, 1, "plant/valves/04/state"));
    l.down(sc, &wire::regack(0, 1, rc::NOT_SUPPORTED));
    l.up(sc, &wire::publish(flags::qos(1), 42, 2, b"closed"));
    l.down(sc, &wire::puback(42, 2, rc::INVALID_TOPIC_ID));
    l.up(sc, &wire::subscribe_name(flags::qos(0), 3, "plant/#"));
    l.down(sc, &wire::suback(flags::qos(0), 0, 3, rc::CONGESTION));
    l.up(sc, &wire::disconnect(None));
}

/// A client of a gateway on a non-standard port (detected by its first CONNECT), which then
/// sleeps for two minutes (longer than the UDP flow timeout) and wakes up from the same port:
/// the new UDP flow continues the session.
pub fn custom_port(sc: &mut Scenario, client: Host, gateway: Host, port: u16) {
    let l = Link {
        client: (client, sc.ephemeral_port()),
        gateway: (gateway, port),
    };
    l.up(sc, &wire::connect(flags::CLEAN, 45, "meter-12"));
    l.down(sc, &wire::connack(rc::ACCEPTED));
    l.up(sc, &wire::register(0, 1, "energy/meter/12/kwh"));
    l.down(sc, &wire::regack(1, 1, rc::ACCEPTED));
    l.up(sc, &wire::publish(flags::qos(1), 1, 2, b"1532.7"));
    l.down(sc, &wire::puback(1, 2, rc::ACCEPTED));
    l.up(sc, &wire::disconnect(Some(120)));
    l.down(sc, &wire::disconnect(None));
    sc.advance(120 * NS_PER_SEC);
    l.up(sc, &wire::pingreq(Some("meter-12")));
    l.down(sc, &wire::pingresp());
    l.up(sc, &wire::disconnect(None));
    l.down(sc, &wire::disconnect(None));
}

/// A session whose CONNECT and REGISTER were not captured: a PUBLISH on an unknown topic id,
/// a PINGREQ, a DISCONNECT.
pub fn midstream(sc: &mut Scenario, client: Host, gateway: Host, port: u16) {
    let l = Link {
        client: (client, sc.ephemeral_port()),
        gateway: (gateway, port),
    };
    l.up(sc, &wire::publish(flags::qos(1), 3, 9, b"{\"t\":19.0}"));
    l.down(sc, &wire::puback(3, 9, rc::ACCEPTED));
    l.up(sc, &wire::pingreq(None));
    l.down(sc, &wire::pingresp());
    l.up(sc, &wire::disconnect(None));
}

/// Another host advertising the LAN gateway's id.
pub fn rogue_advertise(sc: &mut Scenario, rogue: Host, port: u16) {
    send(
        sc,
        (rogue, port),
        (mqtt_sn_hosts::broadcast(), port),
        &wire::advertise(GW_ID, 60),
    );
}

/// UDP that must not be taken for MQTT-SN: random bytes on 1884, a datagram shaped like a
/// SEARCHGW on another port, a CONNECT of MQTT-SN 2.0 (protocol id 2) and a CONNECT with a
/// trailing byte on another port.
pub fn not_mqtt_sn(sc: &mut Scenario, client: Host, server: Host) {
    let sport = sc.ephemeral_port();
    send(
        sc,
        (client, sport),
        (server, GATEWAY_PORT),
        &[0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
    );
    send(sc, (client, sport), (server, 5000), &wire::searchgw(1));
    send(
        sc,
        (client, sport),
        (server, 5001),
        &wire::connect_with(flags::CLEAN, 0x02, 60, b"v2-client"),
    );
    let mut trailing = wire::connect(flags::CLEAN, 60, "padded");
    trailing.push(0);
    send(sc, (client, sport), (server, 5002), &trailing);
}

/// Every exchange of the sub-tab, a few seconds apart.
pub fn mqtt_sn_showcase(sc: &mut Scenario) {
    use mqtt_sn_hosts::{
        actuator, beacon, cloud_gateway, custom_gateway, forwarder, gateway, rogue_gateway, sensor,
    };
    let step = 2 * NS_PER_SEC;
    discovery(sc, gateway(), GATEWAY_PORT, GW_ID);
    sc.advance(step);
    actuator_session(sc, actuator(), gateway(), GATEWAY_PORT);
    sc.advance(step);
    forwarded_nodes(sc, forwarder(), gateway(), GATEWAY_PORT);
    sc.advance(step);
    connectionless(sc, beacon(), cloud_gateway(), PORT);
    sc.advance(step);
    rejections(sc, actuator(), gateway(), GATEWAY_PORT);
    sc.advance(step);
    custom_port(sc, beacon(), custom_gateway(), CUSTOM_PORT);
    sc.advance(step);
    midstream(sc, forwarder(), gateway(), GATEWAY_PORT);
    sc.advance(step);
    rogue_advertise(sc, rogue_gateway(), GATEWAY_PORT);
    sc.advance(step);
    not_mqtt_sn(sc, beacon(), gateway());
    sc.advance(step);
    // Last: its sleep cycles move the clock by ten minutes.
    sleepy_sensor(sc, sensor(), gateway(), GATEWAY_PORT);
}

/// One periodic exchange for long demo captures: the sensor wakes up, fetches what the gateway
/// buffered (every other round), connects again without clean session to publish one value and
/// goes back to sleep; every fifth round the gateway advertises itself.
pub fn mqtt_sn_round(sc: &mut Scenario, round: usize) {
    use mqtt_sn_hosts::{broadcast, gateway, sensor};
    let l = Link {
        client: (sensor(), 47_017),
        gateway: (gateway(), GATEWAY_PORT),
    };
    if round.is_multiple_of(5) {
        send(
            sc,
            l.gateway,
            (broadcast(), GATEWAY_PORT),
            &wire::advertise(GW_ID, 900),
        );
    }
    let msg_id = u16::try_from(round % 60_000).unwrap_or_default();
    l.up(sc, &wire::pingreq(Some("sensor-node-17")));
    if round.is_multiple_of(2) {
        l.down(sc, &wire::publish(flags::qos(0), 11, 0, b"22.0"));
    }
    l.down(sc, &wire::pingresp());
    // Active again to publish (section 6.14), registered topics kept.
    l.up(sc, &wire::connect(0, 60, "sensor-node-17"));
    l.down(sc, &wire::connack(rc::ACCEPTED));
    let t = 20 + round % 5;
    l.up(
        sc,
        &wire::publish(
            flags::qos(1),
            1,
            msg_id.saturating_add(1),
            format!("{{\"t\":{t}.0}}").as_bytes(),
        ),
    );
    l.down(sc, &wire::puback(1, msg_id.saturating_add(1), rc::ACCEPTED));
    l.up(sc, &wire::disconnect(Some(300)));
    l.down(sc, &wire::disconnect(None));
}
