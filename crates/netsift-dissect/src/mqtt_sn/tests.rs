use std::fmt::Write as _;

use netsift_fixtures::Scenario;
use netsift_fixtures::mqtt_sn::wire::{self, flags, rc, ty};
use netsift_fixtures::mqtt_sn::{self as fx, NODE_A};

use super::*;

/// [`parse_datagram`] without the forwarder of an error.
fn pd(bytes: &[u8]) -> Result<Datagram, ParseError> {
    parse_datagram(bytes).map_err(|e| e.error)
}

fn one(bytes: &[u8]) -> Datagram {
    match pd(bytes) {
        Ok(d) => d,
        Err(e) => panic!("{e:?}: {bytes:02x?}"),
    }
}

fn body(bytes: &[u8]) -> Body {
    let d = one(bytes);
    assert!(d.exact(), "{bytes:02x?}");
    d.message.body
}

#[test]
fn header_length_forms() {
    assert_eq!(header(&[]), Err(ParseError::Truncated));
    assert_eq!(header(&[0x02]), Err(ParseError::Truncated));
    assert_eq!(header(&[0x01, 0x00]), Err(ParseError::Truncated));
    assert_eq!(header(&[0x01, 0x00, 0x05]), Err(ParseError::Truncated));
    // Length 0, and lengths shorter than the length and type fields.
    assert_eq!(header(&[0x00, 0x17]), Err(ParseError::Malformed));
    assert_eq!(
        header(&[0x01, 0x00, 0x03, 0x17]),
        Err(ParseError::Malformed)
    );
    assert_eq!(
        header(&[0x01, 0x00, 0x00, 0x17]),
        Err(ParseError::Malformed)
    );

    let h = header(&wire::pingresp()).unwrap();
    assert_eq!((h.length, h.header_len, h.code), (2, 2, ty::PINGRESP));
    assert_eq!(h.msg_type, Some(MsgType::Pingresp));
    assert!(!h.non_minimal());

    let long = wire::long_message(ty::PINGRESP, &[]);
    let h = header(&long).unwrap();
    assert_eq!((h.length, h.header_len, h.body_len()), (4, 4, 0));
    assert!(h.non_minimal());
    assert_eq!(one(&long).message.body, Body::Pingresp);

    // Lengths around the switch to three octets.
    for n in [0usize, 252, 253, 254, 300, 65_000, 65_531] {
        let msg = wire::willmsg(&vec![b'w'; n]);
        let h = header(&msg).unwrap();
        assert_eq!(usize::from(h.length), msg.len(), "{n}");
        assert_eq!(h.header_len, if n + 2 <= 255 { 2 } else { 4 });
        let Body::Willmsg(e) = body(&msg) else {
            panic!()
        };
        assert_eq!(e.len, n as u64);
        assert_eq!(e.bytes.len(), n.min(MAX_EXCERPT));
    }
}

#[test]
fn message_types_and_senders() {
    for code in 0..=u8::MAX {
        match MsgType::from_code(code) {
            Some(t) => {
                assert_eq!(t.code(), code);
                assert_ne!(t.name(), "");
            }
            None => assert!(
                matches!(code, 0x03 | 0x11 | 0x19 | 0x1E..=0xFD | 0xFF),
                "{code:#x}"
            ),
        }
    }
    assert_eq!(MsgType::Connect.sender(), Sender::Client);
    assert_eq!(MsgType::Advertise.sender(), Sender::Gateway);
    assert_eq!(MsgType::Gwinfo.sender(), Sender::Either);
    assert_eq!(MsgType::Publish.to_string(), "PUBLISH");
    // Reserved types keep their code.
    for code in [0x03u8, 0x11, 0x19, 0x1E, 0x80, 0xFD, 0xFF] {
        assert_eq!(pd(&[2, code]), Err(ParseError::ReservedType(code)));
    }
}

/// One message of each type (and of each form), named.
fn every_message() -> Vec<(&'static str, Vec<u8>)> {
    let short = wire::short("t1");
    let mut gw_add = vec![192, 168, 1, 50];
    gw_add.extend(1884u16.to_be_bytes());
    vec![
        ("advertise", wire::advertise(7, 900)),
        ("searchgw", wire::searchgw(2)),
        ("gwinfo from gateway", wire::gwinfo(7, None)),
        ("gwinfo from client", wire::gwinfo(7, Some(&gw_add))),
        (
            "connect",
            wire::connect(flags::WILL | flags::CLEAN, 60, "sensor-node-17"),
        ),
        ("connack", wire::connack(rc::CONGESTION)),
        ("willtopicreq", wire::willtopicreq()),
        (
            "willtopic",
            wire::willtopic(Some((flags::qos(1) | flags::RETAIN, "a/status"))),
        ),
        ("willtopic delete", wire::willtopic(None)),
        ("willmsgreq", wire::willmsgreq()),
        ("willmsg", wire::willmsg(b"offline")),
        ("register", wire::register(0, 1, "plant/line1/temperature")),
        ("regack", wire::regack(1, 1, rc::ACCEPTED)),
        (
            "publish qos 2 retain dup",
            wire::publish(flags::qos(2) | flags::RETAIN | flags::DUP, 1, 4, b"21.9"),
        ),
        (
            "publish qos -1 predefined",
            wire::publish(flags::qos(-1) | flags::PREDEFINED, 1, 0, b"b0"),
        ),
        (
            "publish short",
            wire::publish(flags::qos(0) | flags::SHORT, short, 0, b"tick"),
        ),
        ("puback", wire::puback(1, 3, rc::INVALID_TOPIC_ID)),
        ("pubrec", wire::pubrec(4)),
        ("pubrel", wire::pubrel(4)),
        ("pubcomp", wire::pubcomp(4)),
        (
            "subscribe name",
            wire::subscribe_name(flags::qos(1), 6, "plant/cmd/+/#"),
        ),
        (
            "subscribe predefined",
            wire::subscribe_id(flags::qos(0) | flags::PREDEFINED, 7, 20),
        ),
        (
            "subscribe short",
            wire::subscribe_id(flags::qos(2) | flags::SHORT, 8, short),
        ),
        ("suback", wire::suback(flags::qos(1), 21, 6, rc::ACCEPTED)),
        ("unsubscribe name", wire::unsubscribe_name(9, "plant/#")),
        (
            "unsubscribe predefined",
            wire::unsubscribe_id(flags::PREDEFINED, 10, 20),
        ),
        ("unsuback", wire::unsuback(9)),
        ("pingreq", wire::pingreq(None)),
        ("pingreq wake-up", wire::pingreq(Some("sensor-node-17"))),
        ("pingresp", wire::pingresp()),
        ("disconnect", wire::disconnect(None)),
        ("disconnect sleep", wire::disconnect(Some(300))),
        (
            "willtopicupd",
            wire::willtopicupd(Some((flags::qos(0), "a/lwt"))),
        ),
        ("willtopicupd delete", wire::willtopicupd(None)),
        ("willtopicresp", wire::willtopicresp(rc::ACCEPTED)),
        ("willmsgupd", wire::willmsgupd(b"gone")),
        ("willmsgresp", wire::willmsgresp(rc::NOT_SUPPORTED)),
        (
            "encapsulated connect",
            wire::encapsulate(
                0x01,
                &NODE_A,
                &wire::connect(flags::CLEAN, 120, "zb-node-a"),
            ),
        ),
    ]
}

/// Every message type of the encoder, decoded.
#[test]
fn every_message_type() {
    let messages = every_message();
    let mut out = String::new();
    for (name, bytes) in &messages {
        let d = one(bytes);
        assert!(d.exact(), "{name}");
        assert_eq!(
            d.message.size(),
            bytes.len() - d.forwarder.as_ref().map_or(0, |_| 11)
        );
        let h = d.message.header;
        write!(
            out,
            "{name}: length {} ({}), {:?}",
            h.length, h.header_len, d.message.body
        )
        .unwrap();
        if let Some(f) = &d.forwarder {
            write!(out, ", {f:?}").unwrap();
        }
        out.push('\n');
    }
    insta::assert_snapshot!(out);
}

#[test]
fn flags_and_return_codes() {
    let f = Flags(0xFF);
    assert!(f.dup() && f.retain() && f.will() && f.clean_session());
    assert_eq!(f.qos(), Qos::MinusOne);
    assert_eq!(f.topic_id_type(), None);
    for (bits, qos, level) in [
        (0x00, Qos::Zero, 0),
        (0x20, Qos::One, 1),
        (0x40, Qos::Two, 2),
        (0x60, Qos::MinusOne, -1),
    ] {
        assert_eq!(Flags(bits).qos(), qos);
        assert_eq!(qos.level(), level);
    }
    assert_eq!(Flags(1).topic_id_type(), Some(TopicIdType::Predefined));
    assert_eq!(Flags(2).topic_id_type(), Some(TopicIdType::Short));
    assert_eq!(return_code_name(0), "accepted");
    assert_eq!(return_code_name(1), "congestion");
    assert_eq!(return_code_name(2), "invalid-topic-id");
    assert_eq!(return_code_name(3), "not-supported");
    assert_eq!(return_code_name(4), "reserved");
}

#[test]
fn fixed_size_messages_must_have_their_size() {
    let cases: Vec<(u8, usize)> = vec![
        (ty::ADVERTISE, 3),
        (ty::SEARCHGW, 1),
        (ty::CONNACK, 1),
        (ty::WILLTOPICREQ, 0),
        (ty::WILLMSGREQ, 0),
        (ty::REGACK, 5),
        (ty::PUBACK, 5),
        (ty::PUBCOMP, 2),
        (ty::PUBREC, 2),
        (ty::PUBREL, 2),
        (ty::SUBACK, 6),
        (ty::UNSUBACK, 2),
        (ty::PINGRESP, 0),
        (ty::WILLTOPICRESP, 1),
        (ty::WILLMSGRESP, 1),
    ];
    for (t, size) in cases {
        assert!(pd(&wire::message(t, &vec![0; size])).is_ok(), "{t:#x}");
        for wrong in [size.wrapping_sub(1), size + 1] {
            if wrong > 64 {
                continue;
            }
            assert_eq!(
                pd(&wire::message(t, &vec![0; wrong])),
                Err(ParseError::Malformed),
                "{t:#x} {wrong}"
            );
        }
    }
    // Shorter than their fixed part.
    for (t, min) in [
        (ty::GWINFO, 1),
        (ty::CONNECT, 4),
        (ty::REGISTER, 4),
        (ty::PUBLISH, 5),
        (ty::SUBSCRIBE, 3),
        (ty::UNSUBSCRIBE, 3),
    ] {
        assert_eq!(
            pd(&wire::message(t, &vec![0; min - 1])),
            Err(ParseError::Malformed),
            "{t:#x}"
        );
    }
    // DISCONNECT: nothing or a duration.
    assert_eq!(
        pd(&wire::message(ty::DISCONNECT, &[0])),
        Err(ParseError::Malformed)
    );
    assert_eq!(
        pd(&wire::message(ty::DISCONNECT, &[0, 0, 0])),
        Err(ParseError::Malformed)
    );
}

#[test]
fn connect_rules() {
    let Body::Connect(c) = body(&wire::connect(flags::WILL | flags::CLEAN, 60, "c1")) else {
        panic!()
    };
    assert!(c.flags.will() && c.flags.clean_session());
    assert_eq!((c.duration, c.client_id.value.as_str()), (60, "c1"));

    // Another protocol id (MQTT-SN 2.0 uses 2).
    assert_eq!(
        pd(&wire::connect_with(flags::CLEAN, 0x02, 60, b"v2")),
        Err(ParseError::UnsupportedProtocol(2))
    );
    // Protocol errors: empty or long client id, unused flags.
    for bytes in [
        wire::connect(flags::CLEAN, 60, ""),
        wire::connect(flags::CLEAN, 60, &"x".repeat(24)),
        wire::connect(flags::CLEAN | flags::RETAIN, 60, "c"),
        wire::connect(flags::CLEAN | flags::SHORT, 60, "c"),
    ] {
        let d = one(&bytes);
        assert!(d.message.protocol_error, "{bytes:02x?}");
        assert!(!is_strict_connect(&bytes));
    }
    let d = one(&wire::connect(flags::CLEAN, 60, &"x".repeat(23)));
    assert!(!d.message.protocol_error);
    // Invalid UTF-8, U+0000.
    for id in [&b"ab\xff"[..], b"a\0b"] {
        assert_eq!(
            pd(&wire::connect_with(flags::CLEAN, 1, 60, id)),
            Err(ParseError::Malformed)
        );
    }
    // Client id kept on MAX_CLIENT_ID bytes, cut on a character boundary.
    let long = "é".repeat(200);
    let Body::Connect(c) = body(&wire::connect(flags::CLEAN, 60, &long)) else {
        panic!()
    };
    assert_eq!(c.client_id.value.len(), MAX_CLIENT_ID);
    assert!(c.client_id.truncated);
}

#[test]
fn strict_connect_detection() {
    let connect = wire::connect(flags::WILL | flags::CLEAN, 60, "meter-12");
    assert!(is_strict_connect(&connect));
    assert!(is_strict_connect(&wire::encapsulate(
        0x01, &NODE_A, &connect
    )));
    // Cut at any length, or with a trailing byte.
    for n in 0..connect.len() {
        assert!(!is_strict_connect(&connect[..n]), "{n}");
    }
    let mut trailing = connect.clone();
    trailing.push(0);
    assert!(!is_strict_connect(&trailing));
    // Another message, control characters, reserved bits of the forwarder.
    assert!(!is_strict_connect(&wire::searchgw(1)));
    assert!(!is_strict_connect(&wire::connect(flags::CLEAN, 60, "a\tb")));
    assert!(!is_strict_connect(&wire::encapsulate(
        0x04, &NODE_A, &connect
    )));
    assert!(!is_strict_connect(b"GET / HTTP/1.1\r\n\r\n"));
    assert!(!is_strict_connect(&[0x16, 0x03, 0x01, 0x00, 0x05]));
}

#[test]
fn publish_rules() {
    let Body::Publish(p) = body(&wire::publish(flags::qos(1), 12, 34, b"x")) else {
        panic!()
    };
    assert_eq!((p.topic.clone(), p.msg_id), (Topic::Id(12), 34));
    assert_eq!(p.flags.qos(), Qos::One);
    let Body::Publish(p) = body(&wire::publish(flags::SHORT, wire::short("ab"), 0, b"")) else {
        panic!()
    };
    assert_eq!(p.topic, Topic::Short(*b"ab"));
    assert_eq!(p.data.len, 0);

    let errors = [
        // QoS -1 needs a predefined id or a short name.
        wire::publish(flags::qos(-1), 1, 0, b"x"),
        // Message id 0 at QoS 1 and 2, not 0 at QoS 0 and -1.
        wire::publish(flags::qos(1), 1, 0, b"x"),
        wire::publish(flags::qos(2), 1, 0, b"x"),
        wire::publish(flags::qos(0), 1, 9, b"x"),
        wire::publish(flags::qos(-1) | flags::PREDEFINED, 1, 9, b"x"),
        // DUP at QoS 0.
        wire::publish(flags::qos(0) | flags::DUP, 1, 0, b"x"),
        // Reserved topic ids.
        wire::publish(flags::qos(0), 0, 0, b"x"),
        wire::publish(flags::qos(0), 0xFFFF, 0, b"x"),
    ];
    for bytes in errors {
        assert!(one(&bytes).message.protocol_error, "{bytes:02x?}");
    }
    assert!(
        !one(&wire::publish(
            flags::qos(-1) | flags::SHORT,
            wire::short("bt"),
            0,
            b"x"
        ))
        .message
        .protocol_error
    );
    // Reserved topic id type.
    assert_eq!(
        pd(&wire::publish(0x03, 1, 0, b"x")),
        Err(ParseError::Malformed)
    );
}

#[test]
fn large_and_cut_payloads() {
    let data: Vec<u8> = (0..60_000u32).map(|i| (i % 251) as u8).collect();
    let full = wire::publish(flags::qos(1), 7, 1, &data);
    assert_eq!(full[0], 0x01);
    let Body::Publish(p) = body(&full) else {
        panic!()
    };
    assert_eq!(p.data.len, 60_000);
    assert_eq!(p.data.bytes, &data[..MAX_EXCERPT]);

    // A datagram cut by the snapshot length: the fields are kept, the excerpt is what remains.
    let cut = &full[..100];
    let d = one(cut);
    assert!(d.message.truncated && !d.exact());
    let Body::Publish(p) = d.message.body else {
        panic!()
    };
    assert_eq!(p.data.len, 60_000);
    assert_eq!(p.data.bytes, &data[..100 - 9]);
    // Cut before the fixed fields.
    assert_eq!(pd(&full[..8]), Err(ParseError::Truncated));

    // A topic name cut inside a character by the end of the datagram keeps what precedes it.
    let reg = wire::register(0, 1, "a/é");
    let d = one(&reg[..reg.len() - 1]);
    let Body::Register(r) = d.message.body else {
        panic!()
    };
    assert_eq!(r.topic_name.value, "a/");
    assert!(r.topic_name.truncated);
}

#[test]
fn register_and_subscribe_rules() {
    let Body::Register(r) = body(&wire::register(0, 1, "plant/a")) else {
        panic!()
    };
    assert_eq!(
        (r.topic_id, r.msg_id, r.topic_name.value.as_str()),
        (0, 1, "plant/a")
    );
    // Empty or wildcard topic name in a REGISTER.
    assert!(one(&wire::register(0, 1, "")).message.protocol_error);
    assert!(one(&wire::register(0, 1, "a/#")).message.protocol_error);
    assert_eq!(pd(&wire::register(0, 1, "a\0")), Err(ParseError::Malformed));
    let long = "x".repeat(2000);
    let Body::Register(r) = body(&wire::register(0, 1, &long)) else {
        panic!()
    };
    assert_eq!(r.topic_name.value.len(), MAX_TOPIC);
    assert!(r.topic_name.truncated);

    let Body::Subscribe(s) = body(&wire::subscribe_name(flags::qos(2), 3, "a/+/b")) else {
        panic!()
    };
    assert_eq!(s.flags.qos(), Qos::Two);
    assert!(matches!(&s.topic, Topic::Name(t) if t.value == "a/+/b"));
    let Body::Unsubscribe(s) = body(&wire::unsubscribe_id(flags::SHORT, 3, wire::short("t1")))
    else {
        panic!()
    };
    assert_eq!(s.topic, Topic::Short(*b"t1"));
    // Empty name, wrong size of a topic id, reserved type, QoS -1 requested.
    assert_eq!(
        pd(&wire::subscribe_name(0, 3, "")),
        Err(ParseError::Malformed)
    );
    assert_eq!(
        pd(&wire::message(
            ty::SUBSCRIBE,
            &[flags::PREDEFINED, 0, 1, 0, 2, 9]
        )),
        Err(ParseError::Malformed)
    );
    assert_eq!(
        pd(&wire::message(ty::SUBSCRIBE, &[flags::SHORT, 0, 1, b't'])),
        Err(ParseError::Malformed)
    );
    assert_eq!(
        pd(&wire::message(ty::UNSUBSCRIBE, &[0x03, 0, 1, b'a', b'b'])),
        Err(ParseError::Malformed)
    );
    assert!(
        one(&wire::subscribe_name(flags::qos(-1), 3, "a"))
            .message
            .protocol_error
    );
}

#[test]
fn encapsulation() {
    let inner = wire::publish(flags::qos(0), 5, 0, b"38");
    let d = one(&wire::encapsulate(0x02, &NODE_A, &inner));
    let fwd = d.forwarder.as_ref().unwrap();
    assert_eq!((fwd.radius(), fwd.node_id.as_slice()), (2, &NODE_A[..]));
    assert!(!fwd.reserved_bits());
    assert_eq!(d.message.msg_type, MsgType::Publish);
    assert!(format!("{fwd:?}").contains("0013a200415b2c01"));

    // A long node id is kept on MAX_NODE_ID bytes.
    let node = vec![0xAB; 200];
    let d = one(&wire::encapsulate(0x00, &node, &inner));
    let fwd = d.forwarder.unwrap();
    assert_eq!((fwd.node_id.len(), fwd.node_id_len), (MAX_NODE_ID, 200));
    // No control octet, encapsulation in an encapsulation, nothing encapsulated.
    assert_eq!(
        pd(&[&[2, ty::ENCAPSULATED][..], &inner].concat()),
        Err(ParseError::Malformed)
    );
    let nested = wire::encapsulate(0, &[1], &wire::encapsulate(0, &[2], &inner));
    assert_eq!(pd(&nested), Err(ParseError::Malformed));
    assert_eq!(
        pd(&wire::message(ty::ENCAPSULATED, &[0, 1, 2])),
        Err(ParseError::Truncated)
    );
    // Header announcing more than the datagram.
    assert_eq!(pd(&[9, ty::ENCAPSULATED, 0]), Err(ParseError::Truncated));
    // Trailing bytes after the message are counted.
    let mut padded = wire::encapsulate(0, &[1], &inner);
    padded.extend([0, 0, 0]);
    let d = one(&padded);
    assert_eq!(d.trailing, 3);
    assert!(!d.exact());
}

#[test]
fn unreadable_encapsulated_message_keeps_its_node() {
    let cases = [
        (
            wire::encapsulate(0x01, &NODE_A, &[2, 0x03]),
            ParseError::ReservedType(3),
        ),
        (
            wire::encapsulate(0x01, &NODE_A, &wire::message(ty::CONNACK, &[0, 0])),
            ParseError::Malformed,
        ),
        (wire::encapsulate(0x01, &NODE_A, &[]), ParseError::Truncated),
        (
            wire::encapsulate(
                0x01,
                &NODE_A,
                &wire::encapsulate(0, &[2], &wire::pingresp()),
            ),
            ParseError::Malformed,
        ),
    ];
    for (bytes, error) in cases {
        let e = parse_datagram(&bytes).unwrap_err();
        assert_eq!(e.error, error, "{bytes:02x?}");
        let fwd = e.forwarder.expect("forwarder kept");
        assert_eq!((fwd.radius(), fwd.node_id.as_slice()), (1, &NODE_A[..]));
    }
    // No forwarder when the encapsulation header itself is unreadable, or absent.
    let e = parse_datagram(&[2, ty::ENCAPSULATED]).unwrap_err();
    assert_eq!((e.error, e.forwarder), (ParseError::Malformed, None));
    let e = parse_datagram(&[2, 0x03]).unwrap_err();
    assert_eq!((e.error, e.forwarder), (ParseError::ReservedType(3), None));
}

#[test]
fn gateway_addresses() {
    let ip = |b: &[u8]| {
        let Body::Gwinfo { gw_add, .. } = body(&wire::gwinfo(1, Some(b))) else {
            panic!()
        };
        gw_add.unwrap().ip()
    };
    assert_eq!(
        ip(&[10, 0, 0, 1]),
        Some(("10.0.0.1".parse().unwrap(), None))
    );
    assert_eq!(
        ip(&[10, 0, 0, 1, 0x07, 0x5c]),
        Some(("10.0.0.1".parse().unwrap(), Some(1884)))
    );
    let v6: Vec<u8> = (1..=16).collect();
    assert!(matches!(ip(&v6), Some((IpAddr::V6(_), None))));
    let v6p: Vec<u8> = (1..=18).collect();
    assert!(matches!(ip(&v6p), Some((IpAddr::V6(_), Some(_)))));
    for len in [1usize, 5, 8, 17, 19, 100] {
        assert_eq!(ip(&vec![1; len]), None, "{len}");
    }
    let Body::Gwinfo { gw_add, .. } = body(&wire::gwinfo(1, Some(&[7; 100]))) else {
        panic!()
    };
    let a = gw_add.unwrap();
    assert_eq!((a.bytes.len(), a.len), (MAX_GW_ADD, 100));
}

#[test]
fn ping_disconnect_and_will() {
    assert_eq!(
        body(&wire::pingreq(None)),
        Body::Pingreq { client_id: None }
    );
    let Body::Pingreq {
        client_id: Some(id),
    } = body(&wire::pingreq(Some("s-17")))
    else {
        panic!()
    };
    assert_eq!(id.value, "s-17");
    assert!(
        one(&wire::pingreq(Some(&"x".repeat(30))))
            .message
            .protocol_error
    );
    assert_eq!(
        body(&wire::disconnect(Some(3600))),
        Body::Disconnect {
            duration: Some(3600)
        }
    );
    assert_eq!(body(&wire::willtopic(None)), Body::Willtopic(None));
    let Body::Willtopicupd(Some(w)) = body(&wire::willtopicupd(Some((
        flags::qos(2) | flags::RETAIN,
        "a/b",
    )))) else {
        panic!()
    };
    assert_eq!((w.flags.qos(), w.flags.retain()), (Qos::Two, true));
    assert_eq!(w.topic.value, "a/b");
    // Flags alone (no topic), QoS -1: protocol errors.
    assert!(
        one(&wire::message(ty::WILLTOPIC, &[0]))
            .message
            .protocol_error
    );
    assert!(
        one(&wire::willtopic(Some((flags::qos(-1), "a"))))
            .message
            .protocol_error
    );
    // The payload never reaches Debug.
    let d = one(&wire::willmsg(b"will-secret-ish"));
    assert!(!format!("{d:?}").contains("will-secret-ish"));
}

/// The MQTT-SN datagrams of the showcase, decoded as the analyzer will see them.
#[test]
fn showcase_transcript() {
    let mut sc = Scenario::new();
    fx::mqtt_sn_showcase(&mut sc);
    let ports = [fx::PORT, fx::GATEWAY_PORT, fx::CUSTOM_PORT];
    let mut out = String::new();
    let start = sc.packets()[0].ts_ns;
    for p in sc.packets() {
        let d = crate::decode(p.linktype, &p.data);
        let (Some(ip), Some(udp)) = (d.ip(), d.udp()) else {
            panic!("not UDP")
        };
        let gw_port = ports.contains(&udp.dst_port) || ports.contains(&udp.src_port);
        let line = match pd(d.payload) {
            Ok(dg) => {
                let fwd = dg
                    .forwarder
                    .as_ref()
                    .map(|f| format!(" via node {:02x?}", f.node_id))
                    .unwrap_or_default();
                format!(
                    "{}{fwd}{}{}",
                    dg.message.msg_type,
                    if dg.message.protocol_error {
                        " protocol-error"
                    } else {
                        ""
                    },
                    if dg.exact() { "" } else { " inexact" },
                )
            }
            Err(e) => format!("{e:?}"),
        };
        writeln!(
            out,
            "+{:>4}s {}:{} -> {}:{} {}{line}",
            (p.ts_ns - start) / 1_000_000_000,
            ip.src,
            udp.src_port,
            ip.dst,
            udp.dst_port,
            if gw_port || is_strict_connect(d.payload) {
                ""
            } else {
                "[other port] "
            },
        )
        .unwrap();
    }
    insta::assert_snapshot!(out);
}

mod props {
    use proptest::prelude::*;

    use super::super::*;
    use super::pd;

    proptest! {
        #[test]
        fn never_panics_and_stays_bounded(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
            if let Ok(d) = pd(&data) {
                prop_assert!(d.message.size() >= usize::from(d.message.header.header_len));
                prop_assert!(d.forwarder.as_ref().is_none_or(|f| f.node_id.len() <= MAX_NODE_ID));
                match &d.message.body {
                    Body::Publish(p) => prop_assert!(p.data.bytes.len() <= MAX_EXCERPT),
                    Body::Connect(c) => prop_assert!(c.client_id.value.len() <= MAX_CLIENT_ID),
                    Body::Register(r) => prop_assert!(r.topic_name.value.len() <= MAX_TOPIC),
                    _ => {}
                }
            }
            let _ = is_strict_connect(&data);
        }

        #[test]
        fn mqtt_sn_like_input_never_panics(
            t in 0u8..0x20,
            fl in any::<u8>(),
            body in proptest::collection::vec(any::<u8>(), 0..40),
            cut in 0usize..48,
        ) {
            let mut msg = vec![u8::try_from(body.len().saturating_add(3)).unwrap_or(0), t, fl];
            msg.extend(&body);
            let msg = &msg[..cut.min(msg.len())];
            let _ = pd(msg);
        }
    }
}
