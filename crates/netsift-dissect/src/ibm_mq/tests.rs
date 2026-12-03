// Test arithmetic on small, known sizes.
#![allow(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use netsift_fixtures::Scenario;
use netsift_fixtures::ibm_mq::wire::{
    self, Charset as WCharset, IdSpec, MdSpec, OdSpec, Order, Tsh, seg,
};
use netsift_fixtures::ibm_mq::{self as fx, MQAT_JAVA};
use proptest::prelude::*;

use super::*;
use crate::{decode, linktype};

fn header(bytes: &[u8]) -> SegmentHeader {
    match segment_header(bytes) {
        HeaderStatus::Valid(h) => h,
        other => panic!("{other:?}"),
    }
}

/// Header and decoded body of one encoded segment.
fn parse(bytes: &[u8]) -> (SegmentHeader, Body) {
    let h = header(bytes);
    let body = decode_body(&h, &bytes[h.header_len()..]);
    (h, body)
}

fn call(bytes: &[u8]) -> Call {
    match parse(bytes).1 {
        Body::Call(c) => c,
        other => panic!("{other:?}"),
    }
}

/// A request segment `ty` (`TSHM`, little endian) with an API header then `body`.
fn request(ty: u8, hobj: u32, body: &[u8]) -> Vec<u8> {
    let order = Order::Little;
    let len = u32::try_from(36 + 16 + body.len()).unwrap();
    let mut data = wire::api_header(order, len, 0, 0, hobj);
    data.extend_from_slice(body);
    Tsh::new(order, ty).conversation(1, 2).encode(&data)
}

#[test]
fn header_forms_and_byte_orders() {
    let tsh = Tsh::new(Order::Big, seg::INITIAL_DATA).encode(&[0; 4]);
    let h = header(&tsh);
    assert_eq!(h.form, HeaderForm::Tsh);
    assert_eq!(h.length, 32);
    assert_eq!(h.header_len(), TSH_LEN);
    assert_eq!(h.data_len(), 4);
    assert_eq!(h.byte_order, ByteOrder::Big);
    assert_eq!(h.segment_type, SegmentType::InitialData);
    assert_eq!(h.encoding, 0x111);
    assert_eq!(h.ccsid, 819);
    assert_eq!((h.conversation_id, h.request_id), (None, None));
    assert_eq!(h.data_order(), ByteOrder::Big);

    let tshm = Tsh::new(Order::Little, 0x86)
        .conversation(3, 9)
        .charset(WCharset::Ebcdic)
        .encode(&[]);
    let h = header(&tshm);
    assert_eq!(h.form, HeaderForm::Tshm);
    assert_eq!(h.length, 36);
    assert_eq!((h.conversation_id, h.request_id), (Some(3), Some(9)));
    assert_eq!(h.byte_order, ByteOrder::Little);
    assert_eq!(
        h.segment_type,
        SegmentType::Call(MqiCall::Put, CallDir::Request)
    );
    assert_eq!(h.encoding, 0x222);
    assert_eq!(h.ccsid, 500);
    assert_eq!(h.charset(), Charset::Ebcdic);

    // Every prefix is incomplete.
    for n in 0..tshm.len() {
        assert_eq!(segment_header(&tshm[..n]), HeaderStatus::Incomplete, "{n}");
    }
}

#[test]
fn invalid_headers() {
    let good = Tsh::new(Order::Little, 1).encode(&[0; 8]);
    let with = |at: usize, b: &[u8]| {
        let mut s = good.clone();
        s[at..at + b.len()].copy_from_slice(b);
        segment_header(&s)
    };
    assert_eq!(with(0, b"TSX "), HeaderStatus::Invalid);
    assert_eq!(with(0, b"tsh "), HeaderStatus::Invalid);
    assert_eq!(segment_header(b"GET / HTTP/1.1\r\n"), HeaderStatus::Invalid);
    assert_eq!(segment_header(&[0x16, 3, 1]), HeaderStatus::Invalid);
    // Length below the header, above the limit.
    assert_eq!(with(4, &27u32.to_be_bytes()), HeaderStatus::Invalid);
    assert_eq!(
        with(4, &(MAX_SEGMENT_LEN + 1).to_be_bytes()),
        HeaderStatus::Invalid
    );
    assert!(matches!(
        with(4, &28u32.to_be_bytes()),
        HeaderStatus::Valid(_)
    ));
    // The length rules a header out before it is complete.
    assert_eq!(
        segment_header(b"TSH \xff\xff\xff\xff"),
        HeaderStatus::Invalid
    );
    assert_eq!(segment_header(b"TSHM\0\0\0\x10\0"), HeaderStatus::Invalid);
    // Byte order other than 1 and 2.
    for b in [0u8, 3, 0x20, 0xff] {
        assert_eq!(with(8, &[b]), HeaderStatus::Invalid, "{b}");
    }
}

#[test]
fn segment_types_follow_the_ibm_table() {
    // "Identifying the API call in a send or receive exit program": request, reply.
    let table = [
        ("MQCONN", 0x81, 0x91),
        ("MQDISC", 0x82, 0x92),
        ("MQOPEN", 0x83, 0x93),
        ("MQCLOSE", 0x84, 0x94),
        ("MQGET", 0x85, 0x95),
        ("MQPUT", 0x86, 0x96),
        ("MQPUT1", 0x87, 0x97),
        ("MQSET", 0x88, 0x98),
        ("MQINQ", 0x89, 0x99),
        ("MQCMIT", 0x8a, 0x9a),
        ("MQBACK", 0x8b, 0x9b),
        ("MQSTAT", 0x8d, 0x9d),
        ("MQSUB", 0x8e, 0x9e),
        ("MQSUBRQ", 0x8f, 0x9f),
        ("xa_start", 0xa1, 0xb1),
        ("xa_end", 0xa2, 0xb2),
        ("xa_open", 0xa3, 0xb3),
        ("xa_close", 0xa4, 0xb4),
        ("xa_prepare", 0xa5, 0xb5),
        ("xa_commit", 0xa6, 0xb6),
        ("xa_rollback", 0xa7, 0xb7),
        ("xa_forget", 0xa8, 0xb8),
        ("xa_recover", 0xa9, 0xb9),
        ("xa_complete", 0xaa, 0xba),
    ];
    for (name, req, rep) in table {
        let SegmentType::Call(c, CallDir::Request) = SegmentType::from_code(req) else {
            panic!("{req:#x}")
        };
        assert_eq!(c.name(), name);
        assert_eq!(
            SegmentType::from_code(rep),
            SegmentType::Call(c, CallDir::Reply)
        );
        assert_eq!(c.code(CallDir::Request), req);
        assert_eq!(c.code(CallDir::Reply), rep);
    }
    for code in 0..=u8::MAX {
        assert_eq!(SegmentType::from_code(code).code(), code);
    }
    assert_eq!(SegmentType::from_code(1), SegmentType::InitialData);
    assert_eq!(SegmentType::from_code(8), SegmentType::UserId);
    for code in [0u8, 2, 4, 9, 0x8c, 0x90, 0xa0, 0xbb, 0xff] {
        assert_eq!(SegmentType::from_code(code), SegmentType::Other(code));
    }
}

#[test]
fn initial_data_in_both_byte_orders() {
    for (order, bo) in [
        (Order::Little, ByteOrder::Little),
        (Order::Big, ByteOrder::Big),
    ] {
        let spec = IdSpec::new("APP1.SVRCONN", "QM1");
        let bytes = spec.encode(order, WCharset::Ascii);
        assert_eq!(bytes.len(), 208);
        let id = initial_data(&bytes, bo, Charset::Ascii).unwrap();
        assert_eq!(id.fap_level, 13);
        assert_eq!(id.channel.as_deref(), Some("APP1.SVRCONN"));
        assert_eq!(id.queue_manager.as_deref(), Some("QM1"));
        assert_eq!(id.max_msg_batch, Some(50));
        assert_eq!(id.max_trans_size, Some(32_748));
        assert_eq!(id.max_msg_size, Some(4_194_304));
        assert_eq!(id.heartbeat, Some(300));
        assert_eq!(id.conversations_per_socket, Some(10));
        assert_eq!(id.ccsid, Some(819));
        assert_eq!(id.trace_id, Some(27));
        assert_eq!(id.product_id.as_deref(), Some("MQMM09040000"));
        assert_eq!(id.product_version().as_deref(), Some("9.4.0.0"));
        assert_eq!(id.mqm_id.as_deref(), Some(""));
    }
    // An older, shorter initial data: fields stop where the data stops.
    let bytes = IdSpec::new("OLD.CHL", "QMOLD").encode(Order::Big, WCharset::Ascii);
    let id = initial_data(&bytes[..96], ByteOrder::Big, Charset::Ascii).unwrap();
    assert_eq!(id.queue_manager.as_deref(), Some("QMOLD"));
    assert_eq!((id.heartbeat, id.product_id.clone()), (None, None));
    let id = initial_data(&bytes[..46], ByteOrder::Big, Charset::Ascii).unwrap();
    assert_eq!(id.channel.as_deref(), Some("OLD.CHL"));
    assert_eq!((id.ccsid, id.queue_manager), (None, None));
    assert!(initial_data(&bytes[..4], ByteOrder::Big, Charset::Ascii).is_none());
    assert!(initial_data(b"XD  \x0d", ByteOrder::Big, Charset::Ascii).is_none());
}

#[test]
fn product_versions() {
    let v = |p: &str| {
        InitialData {
            product_id: Some(p.into()),
            ..InitialData::default()
        }
        .product_version()
    };
    assert_eq!(v("MQMM09040000").as_deref(), Some("9.4.0.0"));
    assert_eq!(v("MQMM08000015").as_deref(), Some("8.0.0.15"));
    assert_eq!(v("MQMM0904000"), None);
    assert_eq!(v("MQMM0904000x"), None);
    assert_eq!(v(""), None);
}

#[test]
fn user_id_data_and_password_redaction() {
    let bytes = wire::uid("appuser", b"mq-fixture", WCharset::Ascii);
    let u = user_id(&bytes, Charset::Ascii).unwrap();
    assert_eq!(u.user_id, "appuser");
    assert_eq!(u.long_user_id.as_deref(), Some("appuser"));
    assert_eq!(u.user(), "appuser");
    assert_eq!(u.sid_len, Some(0));
    let pw = u.password.clone().unwrap();
    assert_eq!(pw.bytes, b"mq-fixture");
    assert_eq!(pw.text.as_deref(), Some("mq-fixture"));
    let debug = format!("{u:?}");
    assert!(!debug.contains("mq-fixture"), "{debug}");
    assert!(debug.contains("<redacted>"));

    // No password; EBCDIC.
    let bytes = wire::uid("PAYBATCH", b"", WCharset::Ebcdic);
    let u = user_id(&bytes, Charset::Ebcdic).unwrap();
    assert_eq!(u.user_id, "PAYBATCH");
    assert!(u.password.is_none());
    // A binary password field is kept without text.
    let bytes = wire::uid("x", &[0x01, 0xfe, 0x80], WCharset::Ascii);
    let pw = user_id(&bytes, Charset::Ascii).unwrap().password.unwrap();
    assert_eq!(pw.bytes, [0x01, 0xfe, 0x80]);
    assert_eq!(pw.text, None);
    // Short ID only.
    let u = user_id(&bytes[..28], Charset::Ascii).unwrap();
    assert_eq!((u.long_user_id, u.sid_len), (None, None));
    assert!(user_id(&bytes[..20], Charset::Ascii).is_none());
}

#[test]
fn api_header_byte_order_is_inferred() {
    let le = wire::api_header(Order::Little, 312, 2, 2035, 7);
    let be = wire::api_header(Order::Big, 312, 2, 2035, 7);
    for (bytes, hint) in [
        (&le, ByteOrder::Little),
        (&le, ByteOrder::Big),
        (&be, ByteOrder::Big),
        (&be, ByteOrder::Little),
    ] {
        let h = api_header(bytes, hint).unwrap();
        assert_eq!(
            (h.reply_length, h.comp_code, h.reason, h.hobj),
            (312, 2, 2035, 7)
        );
    }
    // All zero: the hint decides.
    let zero = wire::api_header(Order::Big, 0, 0, 0, 0);
    assert_eq!(
        api_header(&zero, ByteOrder::Little).unwrap().order,
        ByteOrder::Little
    );
    // Implausible in both orders.
    assert!(api_header(&[0x7f; 16], ByteOrder::Big).is_none());
    assert!(api_header(&le[..15], ByteOrder::Big).is_none());
    assert_eq!(reason_name(2035), Some("NOT_AUTHORIZED"));
    assert_eq!(reason_name(2594), Some("PASSWORD_PROTECTION_ERROR"));
    assert_eq!(reason_name(1), None);
}

#[test]
fn conn_request_with_security_parameters() {
    let mut body = wire::conn(
        Order::Little,
        "QM1",
        "orders-service",
        MQAT_JAVA,
        WCharset::Ascii,
    );
    body.extend([0u8; 12]);
    body.extend(wire::csp(Order::Little, 1));
    let c = call(&request(seg::CONN, 0, &body));
    assert_eq!((c.call, c.dir), (MqiCall::Conn, CallDir::Request));
    let CallDetail::Conn(conn) = c.detail else {
        panic!("{:?}", c.detail)
    };
    assert_eq!(conn.queue_manager, "QM1");
    assert_eq!(conn.appl_name, "orders-service");
    assert_eq!(conn.appl_type, 28);
    assert_eq!(appl_type_name(conn.appl_type), Some("JAVA"));
    assert_eq!(
        conn.csp,
        Some(SecurityParams {
            offset: CONN_LEN + 12,
            version: 1,
            auth_type: 1
        })
    );
    // The application type is read in the byte order of the API header, never guessed: written
    // big endian in a little-endian request, it is not a known type.
    let body = wire::conn(Order::Big, "QM1", "x", MQAT_JAVA, WCharset::Ascii);
    let CallDetail::Conn(conn) = call(&request(seg::CONN, 0, &body)).detail else {
        panic!()
    };
    assert_eq!(conn.appl_type, 0x1c00_0000);
    assert_eq!(appl_type_name(conn.appl_type), None);
    assert_eq!(conn.csp, None);
    // Too short: no detail, API header kept.
    let c = call(&request(seg::CONN, 0, &body[..100]));
    assert_eq!(c.detail, CallDetail::None);
    assert!(c.api.is_some());
}

#[test]
fn open_with_each_object_descriptor_version() {
    for version in 1..=4 {
        let mut od = OdSpec::queue("ORDERS.IN");
        od.version = version;
        od.alternate_user = "batchusr".into();
        let mut body = vec![0u8; 8]; // Unknown fields before the structure are tolerated.
        body.extend(od.encode(Order::Big, WCharset::Ascii));
        let c = call(&request(seg::OPEN, 0, &body));
        let CallDetail::Open(d) = c.detail else {
            panic!("{version}: {:?}", c.detail)
        };
        assert_eq!(d.version, version);
        assert_eq!(d.order, ByteOrder::Big);
        assert_eq!(d.object_type, 1);
        assert_eq!(object_type_name(d.object_type), Some("Q"));
        assert_eq!(d.object_name, "ORDERS.IN");
        assert_eq!(d.dynamic_q_name, "AMQ.*");
        assert_eq!(d.alternate_user_id, "batchusr");
    }
    // Version 5 does not exist; a structure beyond the window is not looked for.
    let mut od = OdSpec::queue("Q").encode(Order::Little, WCharset::Ascii);
    od[4] = 5;
    assert_eq!(call(&request(seg::OPEN, 0, &od)).detail, CallDetail::None);
    let mut body = vec![0u8; 68];
    body.extend(OdSpec::queue("Q").encode(Order::Little, WCharset::Ascii));
    assert_eq!(call(&request(seg::OPEN, 0, &body)).detail, CallDetail::None);
}

/// MQPUT body: MQMD, MQPMO, length, data.
fn put_body(
    md_version: u32,
    pmo_version: u32,
    pointer: usize,
    data: &[u8],
    declared: u32,
) -> Vec<u8> {
    let mut md = MdSpec::datagram("appuser", MQAT_JAVA, "orders-service", 1);
    md.version = md_version;
    let mut b = md.encode(Order::Little, WCharset::Ascii);
    b.extend(wire::pmo(
        Order::Little,
        pmo_version,
        pointer,
        0x44,
        WCharset::Ascii,
    ));
    b.extend(declared.to_le_bytes());
    b.extend_from_slice(data);
    b
}

#[test]
fn put_message_with_every_options_layout() {
    for md_version in 1..=2 {
        for pmo_version in 1..=3 {
            for pointer in [0, 4, 8] {
                let data = b"hello queue";
                let body = put_body(md_version, pmo_version, pointer, data, 11);
                let c = call(&request(seg::PUT, 1, &body));
                let CallDetail::Put {
                    od,
                    md,
                    pmo,
                    message,
                } = c.detail
                else {
                    panic!("{:?}", c.detail)
                };
                let ctx = (md_version, pmo_version, pointer);
                assert!(od.is_none());
                assert_eq!(md.version, md_version, "{ctx:?}");
                assert_eq!(md.format, "MQSTR");
                assert_eq!(md.user_identifier, "appuser");
                assert_eq!(md.put_appl_name, "orders-service");
                assert_eq!(md.v2.is_some(), md_version == 2);
                let pmo = pmo.unwrap();
                assert_eq!((pmo.version, pmo.options), (pmo_version, 0x44));
                let m = message.unwrap();
                assert_eq!(m.declared_len, 11, "{ctx:?}");
                assert_eq!(m.in_segment, 11);
                assert_eq!(m.excerpt, data);
            }
        }
    }
}

#[test]
fn put_message_continued_or_inconsistent() {
    // Longer than the segment: continued in later segments.
    let body = put_body(2, 2, 8, &[b'x'; 600], 70_000);
    let CallDetail::Put { message, .. } = call(&request(seg::PUT, 1, &body)).detail else {
        panic!()
    };
    let m = message.unwrap();
    assert_eq!(m.declared_len, 70_000);
    assert_eq!(m.in_segment, 600);
    assert_eq!(m.excerpt.len(), MAX_EXCERPT);
    // Shorter than the data, or beyond the maximum message length: no message.
    for declared in [3, MAX_MESSAGE_LEN + 1] {
        let body = put_body(2, 1, 0, b"0123456789", declared);
        let CallDetail::Put { message, pmo, .. } = call(&request(seg::PUT, 1, &body)).detail else {
            panic!()
        };
        assert!(pmo.is_some());
        assert_eq!(message, None, "{declared}");
    }
    // The segment cut by the prefix: the size comes from the header.
    let seg = request(seg::PUT, 1, &put_body(2, 1, 0, &[b'y'; 2000], 2000));
    let h = header(&seg);
    let Body::Call(c) = decode_body(&h, &seg[h.header_len()..h.header_len() + 600]) else {
        panic!()
    };
    let CallDetail::Put { message, .. } = c.detail else {
        panic!()
    };
    let m = message.unwrap();
    assert_eq!((m.declared_len, m.in_segment), (2000, 2000));
    assert_eq!(m.excerpt.len(), 600 - 16 - MQMD_V2_LEN - MQPMO_V1_LEN - 4);
    // No MQPMO after the MQMD.
    let md = MdSpec::datagram("u", 6, "a", 0).encode(Order::Little, WCharset::Ascii);
    let CallDetail::Put { pmo, message, .. } = call(&request(seg::PUT, 1, &md)).detail else {
        panic!()
    };
    assert_eq!((pmo, message), (None, None));
}

#[test]
fn put1_finds_the_descriptor_after_each_object_descriptor_size() {
    for version in 1..=4 {
        for pointer in [0, 4, 8] {
            let od = OdSpec {
                version,
                pointer,
                ..OdSpec::queue("PAYROLL.REQUEST")
            };
            let mut body = od.encode(Order::Big, WCharset::Ebcdic);
            let mut md = MdSpec::datagram("PAYBATCH", 32, "PAYROLL", 1);
            md.version = 1;
            body.extend(md.encode(Order::Big, WCharset::Ebcdic));
            body.extend(wire::pmo(Order::Big, 1, pointer, 0, WCharset::Ebcdic));
            body.extend(4u32.to_be_bytes());
            body.extend(wire::name("PAY", 4, WCharset::Ebcdic));
            let mut data = wire::api_header(Order::Big, 0, 0, 0, 0);
            data.extend(body);
            let seg = Tsh::new(Order::Big, seg::PUT1)
                .charset(WCharset::Ebcdic)
                .encode(&data);
            let CallDetail::Put {
                od, md, message, ..
            } = call(&seg).detail
            else {
                panic!("{version} {pointer}")
            };
            assert_eq!(od.unwrap().object_name, "PAYROLL.REQUEST");
            assert_eq!(md.user_identifier, "PAYBATCH");
            assert_eq!(md.put_appl_type, 32);
            assert_eq!(message.unwrap().declared_len, 4);
        }
    }
}

#[test]
fn get_request_and_reply() {
    let md = MdSpec::datagram("", 0, "", 0);
    let mut body = md.encode(Order::Little, WCharset::Ascii);
    body.extend(wire::gmo(Order::Little, 4, 0x4001, 5000, WCharset::Ascii));
    body.extend(4096u32.to_le_bytes());
    let CallDetail::Get {
        md,
        gmo,
        buffer_len,
        message,
    } = call(&request(seg::GET, 2, &body)).detail
    else {
        panic!()
    };
    assert_eq!(md.version, 2);
    let gmo = gmo.unwrap();
    assert_eq!(
        (gmo.version, gmo.options, gmo.wait_interval),
        (4, 0x4001, 5000)
    );
    assert_eq!(gmo.match_options, Some(3));
    assert_eq!(gmo.returned_length, Some(-1));
    assert_eq!((buffer_len, message), (Some(4096), None));

    for version in 1..=4 {
        let mut body = MdSpec::datagram("svcuser", 6, "order-processor", 9)
            .encode(Order::Little, WCharset::Ascii);
        body.extend(wire::gmo(Order::Little, version, 0, -1, WCharset::Ascii));
        body.extend(7u32.to_le_bytes());
        body.extend(b"payload");
        let c = call(&request(seg::reply(seg::GET), 2, &body));
        assert_eq!(c.dir, CallDir::Reply);
        let CallDetail::Get {
            gmo,
            buffer_len,
            message,
            ..
        } = c.detail
        else {
            panic!()
        };
        assert_eq!(gmo.unwrap().version, version);
        assert_eq!(buffer_len, None);
        let m = message.unwrap();
        assert_eq!((m.declared_len, m.excerpt.as_slice()), (7, &b"payload"[..]));
    }
    // A reply whose data has no consistent length field: no message (never guessed).
    let mut body = MdSpec::datagram("u", 6, "a", 0).encode(Order::Little, WCharset::Ascii);
    body.extend(wire::gmo(Order::Little, 1, 0, 0, WCharset::Ascii));
    body.extend(b"raw message data");
    let CallDetail::Get { message, .. } = call(&request(seg::reply(seg::GET), 2, &body)).detail
    else {
        panic!()
    };
    assert_eq!(message, None);
}

#[test]
fn transmission_header_in_undocumented_segments() {
    let md = MdSpec::datagram("billing", 6, "billing-batch", 0);
    for lead in [0usize, 3, 64] {
        let mut data = vec![0u8; lead];
        data.extend(wire::xqh(
            Order::Little,
            "INVOICES",
            "QM2",
            &md,
            WCharset::Ascii,
        ));
        data.extend(b"invoice 1001");
        let seg = Tsh::new(Order::Little, seg::MESSAGE_DATA).encode(&data);
        let (_, body) = parse(&seg);
        let Body::Transmission(x) = body else {
            panic!("{lead}: {body:?}")
        };
        assert_eq!(x.offset, lead);
        assert_eq!(x.remote_q_name, "INVOICES");
        assert_eq!(x.remote_qmgr_name, "QM2");
        let md = x.md.unwrap();
        assert_eq!(md.version, 1);
        assert_eq!(md.user_identifier, "billing");
        assert!(md.v2.is_none());
    }
    let mut data = vec![0u8; 65];
    data.extend(wire::xqh(Order::Little, "I", "Q", &md, WCharset::Ascii));
    let seg = Tsh::new(Order::Little, seg::MESSAGE_DATA).encode(&data);
    assert_eq!(parse(&seg).1, Body::Opaque);
    let seg = Tsh::new(Order::Little, 0x09).encode(b"heartbeat?");
    assert_eq!(parse(&seg).1, Body::Opaque);
}

#[test]
fn detection_is_strict() {
    let id = IdSpec::new("APP1.SVRCONN", "QM1");
    for (order, cs) in [
        (Order::Little, WCharset::Ascii),
        (Order::Big, WCharset::Ebcdic),
    ] {
        let seg = Tsh::new(order, seg::INITIAL_DATA)
            .charset(cs)
            .encode(&id.encode(order, cs));
        assert_eq!(starts_initial_data(&seg), Detect::Yes);
        // TSHM form too.
        let seg = Tsh::new(order, seg::INITIAL_DATA)
            .conversation(1, 0)
            .charset(cs)
            .encode(&id.encode(order, cs));
        assert_eq!(starts_initial_data(&seg), Detect::Yes);
        for n in 0..TSHM_LEN + 96 {
            assert_eq!(starts_initial_data(&seg[..n]), Detect::Incomplete, "{n}");
        }
    }
    let good = Tsh::new(Order::Little, seg::INITIAL_DATA)
        .encode(&id.encode(Order::Little, WCharset::Ascii));
    let no = |s: &[u8]| assert_eq!(starts_initial_data(s), Detect::No, "{s:?}");
    no(b"GET / HTTP/1.1\r\n");
    no(&[0x16, 3, 1, 0, 0x50]);
    no(&request(seg::CONN, 0, &[0; 112]));
    // Not `ID  `, FAP level 0, invalid names.
    let mut bad = good.clone();
    bad[28] = b'X';
    no(&bad);
    let mut bad = good.clone();
    bad[32] = 0;
    no(&bad);
    let mut bad = good.clone();
    bad[28 + 24] = b'*';
    no(&bad);
    let mut bad = good.clone();
    bad[28 + 50] = b' ';
    bad[28 + 48] = b'Q';
    bad[28 + 51] = b'Z';
    no(&bad);
    // Longer than an initial data segment can be.
    let mut long = id.encode(Order::Little, WCharset::Ascii);
    long.resize(5000, 0);
    no(&Tsh::new(Order::Little, seg::INITIAL_DATA).encode(&long));
    // A short initial data (old FAP level) is enough.
    let short = Tsh::new(Order::Little, seg::INITIAL_DATA)
        .encode(&id.encode(Order::Little, WCharset::Ascii)[..40]);
    assert_eq!(starts_initial_data(&short), Detect::Yes);
    // ... but the part of a name it holds is checked.
    let mut cut = id.encode(Order::Little, WCharset::Ascii)[..40].to_vec();
    cut[26] = b'*';
    let short = Tsh::new(Order::Little, seg::INITIAL_DATA).encode(&cut);
    assert_eq!(starts_initial_data(&short), Detect::No);
    let mut cut = id.encode(Order::Little, WCharset::Ascii)[..60].to_vec();
    cut[50] = b'<';
    let short = Tsh::new(Order::Little, seg::INITIAL_DATA).encode(&cut);
    assert_eq!(starts_initial_data(&short), Detect::No);
}

#[test]
fn channel_names_from_tls_server_names() {
    // Examples of the IBM MQ documentation.
    assert_eq!(
        channel_from_sni("to2e-qmgr1.chl.mq.ibm.com").as_deref(),
        Some("TO.QMGR1")
    );
    assert_eq!(
        channel_from_sni("74-6f-2e-71-6d-67-72-1.chl.mq.ibm.com").as_deref(),
        Some("to.qmgr1")
    );
    assert_eq!(
        channel_from_sni("app12e-svrconn.CHL.MQ.IBM.COM").as_deref(),
        Some("APP1.SVRCONN")
    );
    assert_eq!(
        channel_from_sni("a2f-b5f-c25-d.chl.mq.ibm.com").as_deref(),
        Some("A/B_C%D")
    );
    // A digit then a letter without hyphen stays two characters.
    assert_eq!(
        channel_from_sni("a2e.chl.mq.ibm.com").as_deref(),
        Some("A2E")
    );
    assert_eq!(
        channel_from_sni("12e-.chl.mq.ibm.com").as_deref(),
        Some("1.")
    );
    for bad in [
        "example.com",
        ".chl.mq.ibm.com",
        "chl.mq.ibm.com",
        "a_b.chl.mq.ibm.com",
        "a-b.chl.mq.ibm.com",
        "A.chl.mq.ibm.com",
        "00-.chl.mq.ibm.com",
        "aaaaaaaaaaaaaaaaaaaaa.chl.mq.ibm.com",
        "été.chl.mq.ibm.com",
    ] {
        assert_eq!(channel_from_sni(bad), None, "{bad}");
    }
    assert_eq!(
        channel_from_sni("aaaaaaaaaaaaaaaaaaaa.chl.mq.ibm.com").as_deref(),
        Some("AAAAAAAAAAAAAAAAAAAA")
    );
}

/// Client and server ports of a connection.
type Ports = (u16, u16);

/// Client-to-server and server-to-client byte streams of every TCP connection of `packets`,
/// keyed by (client port, server port), in order of appearance.
fn streams(sc: Scenario) -> Vec<(Ports, [Vec<u8>; 2])> {
    let servers = [fx::PORT, fx::CUSTOM_PORT, 1416, fx::TLS_SNI_PORT];
    let mut order = Vec::new();
    let mut map: BTreeMap<Ports, [Vec<u8>; 2]> = BTreeMap::new();
    for p in sc.into_packets() {
        let d = decode(linktype::ETHERNET, &p.data);
        let (Some((src, dst)), Some(_)) = (d.ports(), d.tcp()) else {
            continue;
        };
        let (key, dir) = if servers.contains(&dst) {
            ((src, dst), 0)
        } else {
            ((dst, src), 1)
        };
        if !map.contains_key(&key) {
            order.push(key);
        }
        map.entry(key).or_default()[dir].extend_from_slice(d.payload);
    }
    order
        .into_iter()
        .map(|k| (k, map.remove(&k).unwrap()))
        .collect()
}

/// Summary of the decoded fields of a call.
fn call_detail(out: &mut String, detail: CallDetail) -> std::fmt::Result {
    match detail {
        CallDetail::None => Ok(()),
        CallDetail::Conn(c) => write!(
            out,
            " qmgr {:?} appl {:?} type {:?} csp {:?}",
            c.queue_manager,
            c.appl_name,
            appl_type_name(c.appl_type),
            c.csp.map(|s| s.auth_type)
        ),
        CallDetail::Open(od) => {
            write!(out, " object {:?} type {}", od.object_name, od.object_type)
        }
        CallDetail::Put {
            od,
            md,
            pmo,
            message,
        } => write!(
            out,
            " object {:?} md v{} {:?} user {:?} appl {:?} pmo {:?} message {:?}",
            od.map(|o| o.object_name),
            md.version,
            md.format,
            md.user_identifier,
            md.put_appl_name,
            pmo.map(|p| p.version),
            message.map(|m| (m.declared_len, excerpt_debug(&m.excerpt)))
        ),
        CallDetail::Get {
            md,
            gmo,
            buffer_len,
            message,
        } => write!(
            out,
            " md v{} user {:?} type {} gmo {:?} buffer {:?} message {:?}",
            md.version,
            md.user_identifier,
            md.msg_type,
            gmo.map(|g| g.version),
            buffer_len,
            message.map(|m| (m.declared_len, excerpt_debug(&m.excerpt)))
        ),
    }
}

/// One line per segment of a stream.
fn summarize(out: &mut String, dir: &str, mut stream: &[u8]) {
    while !stream.is_empty() {
        let HeaderStatus::Valid(h) = segment_header(stream) else {
            writeln!(out, "  {dir} not a segment: {} bytes", stream.len()).unwrap();
            return;
        };
        let end = usize::try_from(h.length).unwrap().min(stream.len());
        let body = decode_body(&h, &stream[h.header_len()..end]);
        let ty = match h.segment_type {
            SegmentType::Call(c, CallDir::Request) => c.name().to_owned(),
            SegmentType::Call(c, CallDir::Reply) => format!("{} reply", c.name()),
            other => format!("{other:?}"),
        };
        let conv = h.conversation_id.map_or(String::new(), |c| {
            format!(" conv {c} req {}", h.request_id.unwrap())
        });
        write!(
            out,
            "  {dir} {:?} {:?} {} bytes{conv} {ty}:",
            h.form, h.byte_order, h.length
        )
        .unwrap();
        match body {
            Body::InitialData(id) => write!(
                out,
                " fap {} channel {:?} qmgr {:?} product {:?} version {:?} hb {:?} sharecnv {:?}",
                id.fap_level,
                id.channel.clone().unwrap_or_default(),
                id.queue_manager.clone().unwrap_or_default(),
                id.product_id.clone().unwrap_or_default(),
                id.product_version(),
                id.heartbeat,
                id.conversations_per_socket,
            ),
            Body::UserId(u) => write!(
                out,
                " user {:?} password {:?}",
                u.user(),
                u.password.as_ref().map(|p| p.bytes.len())
            ),
            Body::Call(c) => {
                if let Some(a) = c.api {
                    write!(out, " cc {} rc {} hobj {}", a.comp_code, a.reason, a.hobj).unwrap();
                }
                call_detail(out, c.detail)
            }
            Body::Transmission(x) => write!(
                out,
                " xqh {:?}@{:?} user {:?} appl {:?}",
                x.remote_q_name,
                x.remote_qmgr_name,
                x.md.as_ref().map(|m| m.user_identifier.clone()),
                x.md.as_ref().map(|m| m.put_appl_name.clone())
            ),
            Body::Opaque => write!(out, " opaque"),
        }
        .unwrap();
        out.push('\n');
        stream = &stream[end..];
    }
}

#[test]
fn showcase_decodes() {
    let mut sc = Scenario::new();
    fx::ibm_mq_showcase(&mut sc);
    let mut out = String::new();
    for ((cport, sport), [c2s, s2c]) in streams(sc) {
        writeln!(
            out,
            "{cport} -> {sport}: client {:?}, server {:?}",
            starts_initial_data(&c2s),
            starts_initial_data(&s2c)
        )
        .unwrap();
        // Each side in order: the client's segments, then the server's.
        summarize(&mut out, "c", &c2s);
        summarize(&mut out, "s", &s2c);
    }
    insta::assert_snapshot!(out);
}

#[test]
fn detailed_bodies() {
    let mut sc = Scenario::new();
    fx::app_session(
        &mut sc,
        fx::mq_hosts::app(),
        fx::mq_hosts::qm1(),
        fx::PORT,
        "mq-fixture",
    );
    fx::mainframe_session(&mut sc, fx::mq_hosts::mainframe(), fx::mq_hosts::qm2());
    let all: Vec<_> = streams(sc).into_iter().collect();
    let segments = |s: &[u8]| {
        let mut v = Vec::new();
        let mut rest = s;
        while let HeaderStatus::Valid(h) = segment_header(rest) {
            let end = usize::try_from(h.length).unwrap();
            v.push((h, decode_body(&h, &rest[h.header_len()..end])));
            rest = &rest[end..];
        }
        v
    };
    let app_c = segments(&all[0].1[0]);
    let app_s = segments(&all[0].1[1]);
    let main_c = segments(&all[1].1[0]);
    insta::assert_debug_snapshot!("client_initial_data", &app_c[0]);
    insta::assert_debug_snapshot!("user_id", &app_c[1]);
    insta::assert_debug_snapshot!("conn", &app_c[2]);
    insta::assert_debug_snapshot!("put", &app_c[4]);
    insta::assert_debug_snapshot!("get_reply", &app_s[6]);
    insta::assert_debug_snapshot!("put1_ebcdic", &main_c[3]);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let _ = starts_initial_data(&data);
        if let HeaderStatus::Valid(h) = segment_header(&data) {
            let body = decode_body(&h, data.get(h.header_len()..).unwrap_or_default());
            let _ = format!("{body:?}");
        }
        // Every decoder on raw data, with any header.
        for ty in [1u8, 8, 0x81, 0x83, 0x85, 0x86, 0x87, 0x95, 0x96, 0x04] {
            for order in [Order::Big, Order::Little] {
                let seg = Tsh::new(order, ty).encode(&data);
                let h = header(&seg);
                let body = decode_body(&h, &data);
                let _ = format!("{body:?}");
            }
        }
    }

    #[test]
    fn mutated_segments_never_panic(
        which in 0usize..6,
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..8),
        cut in any::<usize>(),
    ) {
        let md = MdSpec::datagram("u", 6, "a", 0);
        let mut put = md.encode(Order::Little, WCharset::Ascii);
        put.extend(wire::pmo(Order::Little, 3, 8, 0, WCharset::Ascii));
        put.extend(4u32.to_le_bytes());
        put.extend(b"data");
        let mut put1 = OdSpec { version: 4, ..OdSpec::queue("Q") }.encode(Order::Big, WCharset::Ascii);
        put1.extend(md.encode(Order::Big, WCharset::Ascii));
        let mut get = md.encode(Order::Little, WCharset::Ascii);
        get.extend(wire::gmo(Order::Little, 4, 0, 0, WCharset::Ascii));
        let mut conn = wire::conn(Order::Little, "QM1", "a", 6, WCharset::Ascii);
        conn.extend(wire::csp(Order::Little, 1));
        let mut xqh = wire::xqh(Order::Little, "Q", "QM", &md, WCharset::Ascii);
        xqh.extend(b"x");
        let mut seg = match which {
            0 => request(seg::PUT, 1, &put),
            1 => request(seg::PUT1, 0, &put1),
            2 => request(seg::reply(seg::GET), 1, &get),
            3 => request(seg::CONN, 0, &conn),
            4 => Tsh::new(Order::Little, seg::MESSAGE_DATA).encode(&xqh),
            _ => Tsh::new(Order::Big, seg::INITIAL_DATA).encode(&IdSpec::new("C", "Q").encode(Order::Big, WCharset::Ascii)),
        };
        for (at, b) in flips {
            let n = seg.len();
            seg[at % n] ^= b;
        }
        seg.truncate(cut % (seg.len() + 1));
        let _ = starts_initial_data(&seg);
        if let HeaderStatus::Valid(h) = segment_header(&seg) {
            let body = decode_body(&h, seg.get(h.header_len()..).unwrap_or_default());
            let _ = format!("{body:?}");
        }
    }
}
