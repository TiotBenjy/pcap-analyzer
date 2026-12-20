//! Tests of the `ibm_mq` analyzer over synthetic captures (real flow layer).

use std::fmt::Write as _;

use netsift_fixtures::Scenario;
use netsift_fixtures::ibm_mq::wire::{Charset, IdSpec, MdSpec, OdSpec, Order, Tsh, seg};
use netsift_fixtures::ibm_mq::{self as fx, mq_hosts};
use netsift_fixtures::scenario::TcpOptions;

use super::conn::{excerpt_text, put_datetime};
use super::{
    ConnKind, EndKind, IbmMqAnalyzer, IbmMqConfig, IbmMqRecord, Login, MqConnection, MqObjectStat,
    MqOperation, MsgDir, ObjectSource, Platform,
};
use crate::MessagingConfig;
use crate::record::{Credential, MessagingRecord, SecretState};
use crate::testutil::run;

#[derive(Default)]
struct Out {
    conns: Vec<MqConnection>,
    ops: Vec<MqOperation>,
    objects: Vec<MqObjectStat>,
    creds: Vec<Credential>,
    unfollowed: u64,
}

fn records_with(sc: &Scenario, config: &MessagingConfig) -> Out {
    let mut analyzer = IbmMqAnalyzer::new(config);
    let mut out = Out::default();
    for r in run(&mut analyzer, sc.packets()) {
        match r {
            MessagingRecord::IbmMq(IbmMqRecord::Connection(c)) => out.conns.push(*c),
            MessagingRecord::IbmMq(IbmMqRecord::Operation(o)) => out.ops.push(*o),
            MessagingRecord::IbmMq(IbmMqRecord::Object(o)) => out.objects.push(o),
            MessagingRecord::IbmMq(IbmMqRecord::Unfollowed(n)) => out.unfollowed += n,
            MessagingRecord::Credential(c) => out.creds.push(c),
            other => panic!("unexpected record {other:?}"),
        }
    }
    let budgets = analyzer.shared.budgets();
    let fresh = super::conn::Shared::new(&config.ibm_mq).budgets();
    assert_eq!(budgets, fresh, "every budget is given back at the end");
    assert_eq!(
        analyzer.probe_bytes, 0,
        "every probe is given back at the end"
    );
    out.conns.sort_by_key(|c| c.flow_id);
    out.ops.sort_by_key(|o| (o.flow_id, o.seq));
    out.objects.sort_by(|a, b| {
        (a.flow_id, &a.object_qmgr, &a.object_name).cmp(&(
            b.flow_id,
            &b.object_qmgr,
            &b.object_name,
        ))
    });
    out.creds.sort_by_key(|c| (c.flow_id, c.ts, c.kind));
    out
}

fn records(sc: &Scenario) -> Out {
    let out = records_with(sc, &MessagingConfig::default());
    assert_eq!(out.unfollowed, 0);
    out
}

fn showcase() -> Scenario {
    let mut sc = Scenario::new();
    fx::ibm_mq_showcase(&mut sc);
    sc
}

/// One line per connection, operation and object (no secret).
#[allow(clippy::too_many_lines)] // One line format per record type.
fn render(out: &Out) -> String {
    let opt = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".to_owned());
    let mut s = String::new();
    for c in &out.conns {
        let _ = writeln!(
            s,
            "== {}:{} -> {}:{} kind={} by={} partial={} channel={} qmgr={}/{} fap={:?} \
             versions={}/{} trans={:?} sharecnv={:?} order={:?} ccsid={:?} user={}/{} pw={}/{:?} \
             appl={} type={:?} platform={:?} csp={:?} conn={:?}/{:?}/{:?} login={:?} convs={} \
             calls={} puts={}/{} gets={}/{} failed={} other={:?} stored={} truncated={} \
             malformed={} gaps={} end={}",
            c.client.ip,
            c.client.port,
            c.server.ip,
            c.server.port,
            c.kind.as_str(),
            c.detected_by.as_str(),
            c.partial,
            opt(&c.channel),
            opt(&c.qmgr_requested),
            opt(&c.qmgr),
            c.fap_level,
            opt(&c.client_version),
            opt(&c.server_version),
            c.max_trans_size,
            c.sharecnv,
            c.byte_order,
            c.ccsid,
            opt(&c.user_id),
            opt(&c.long_user_id),
            c.has_password,
            c.password_len,
            opt(&c.appl_name),
            c.appl_type_name,
            c.platform.map(Platform::as_str),
            c.csp_auth_type,
            c.conn_cc,
            c.conn_rc,
            c.conn_rc_name,
            c.login.map(Login::as_str),
            c.conversations,
            c.calls,
            c.puts,
            c.put_bytes,
            c.gets,
            c.get_bytes,
            c.failed_calls,
            c.other_segments,
            c.stored_operations,
            c.operations_truncated,
            c.malformed,
            c.gaps,
            c.end_kind.as_str(),
        );
        for o in out.ops.iter().filter(|o| o.flow_id == c.flow_id) {
            let delay = o.reply_ts.map(|r| (r - o.ts) / 1_000_000);
            let _ = writeln!(
                s,
                "  {} conv={} req={:?} {} hobj={:?} obj={}@{} {:?} src={:?} alt={} cc={:?} rc={:?} \
                 {:?} delay_ms={:?} msg={:?} len={:?}/{} seen={:?} fmt={} md_user={} appl={} \
                 date={} remote={}@{} text={:?} opts={:?}",
                o.seq,
                o.conversation,
                o.request_id,
                o.call_name.unwrap_or("message"),
                o.hobj,
                opt(&o.object_name),
                opt(&o.object_qmgr),
                o.object_type_name,
                o.object_source.map(ObjectSource::as_str),
                opt(&o.alt_user),
                o.cc,
                o.rc,
                o.rc_name,
                delay,
                o.msg_dir.map(MsgDir::as_str),
                o.msg_len,
                o.msg_len_known,
                o.msg_seen,
                opt(&o.msg_format),
                opt(&o.md_user),
                opt(&o.put_appl_name),
                opt(&o.put_datetime),
                opt(&o.remote_q),
                opt(&o.remote_qmgr),
                o.excerpt_text
                    .as_ref()
                    .map(|t| t.chars().take(40).collect::<String>()),
                o.options,
            );
        }
        for b in out.objects.iter().filter(|b| b.flow_id == c.flow_id) {
            let _ = writeln!(
                s,
                "  object {}@{} type={:?} opens={} puts={}/{} gets={}/{} failures={} formats={:?}",
                b.object_name,
                b.object_qmgr,
                b.object_type,
                b.opens,
                b.puts,
                b.put_bytes,
                b.gets,
                b.get_bytes,
                b.failures,
                b.formats,
            );
        }
    }
    for c in &out.creds {
        let _ = writeln!(
            s,
            "credential {} {} user={:?} state={} secret={} details={:?}",
            c.flow_id.map_or(0, |f| f.0),
            c.kind,
            c.username,
            c.secret_state.as_str(),
            c.secret.is_some(),
            c.details,
        );
    }
    s
}

#[test]
fn showcase_snapshot() {
    insta::assert_snapshot!(render(&records(&showcase())));
}

#[test]
fn showcase_counts() {
    let out = records(&showcase());
    // 16 IBM MQ connections: the TLS sessions and the traffic that is not IBM MQ are left out.
    assert_eq!(out.conns.len(), 16);
    assert!(out.conns.iter().all(|c| c.server.port != 1416));
    assert!(out.conns.iter().all(|c| c.server.port != fx::TLS_SNI_PORT));
    let by = |l: Option<Login>| out.conns.iter().filter(|c| c.login == l).count();
    assert_eq!(by(Some(Login::Rejected)), 6);
    let custom = out
        .conns
        .iter()
        .find(|c| c.server.port == fx::CUSTOM_PORT)
        .unwrap();
    assert_eq!(custom.detected_by.as_str(), "initial-data");
    let message = out
        .conns
        .iter()
        .find(|c| c.kind == ConnKind::Message)
        .unwrap();
    assert_eq!(message.channel.as_deref(), Some("QM1.TO.QM2"));
    assert_eq!(message.puts, 2);
    assert!(out.conns.iter().all(|c| c.stored_operations as usize
        == out.ops.iter().filter(|o| o.flow_id == c.flow_id).count()));
}

#[test]
fn credentials_and_secrets() {
    let out = records(&showcase());
    let app = &out.conns[0];
    assert_eq!(app.password.as_deref(), Some("mq-fixture"));
    let debug = format!("{app:?}");
    assert!(!debug.contains("mq-fixture"), "{debug}");
    let creds: Vec<&Credential> = out
        .creds
        .iter()
        .filter(|c| c.flow_id == Some(app.flow_id))
        .collect();
    assert_eq!(creds.len(), 2, "user ID data and security parameters");
    let uid = creds.iter().find(|c| c.kind == "ibm-mq").unwrap();
    assert_eq!(uid.secret_state, SecretState::Plaintext);
    assert_eq!(uid.secret.as_deref(), Some("mq-fixture"));
    assert_eq!(uid.username.as_deref(), Some("appuser"));
    assert!(!format!("{uid:?}").contains("mq-fixture"));
    assert!(
        uid.details
            .contains(&("result".to_owned(), "accepted".to_owned()))
    );
    let csp = creds.iter().find(|c| c.kind == "ibm-mq-csp").unwrap();
    assert_eq!(csp.secret_state, SecretState::MetadataOnly);
    assert!(csp.secret.is_none());
    // Refused: result and reason.
    let refused = out
        .creds
        .iter()
        .find(|c| c.secret.as_deref() == Some("guess-fixt"))
        .unwrap();
    assert!(
        refused
            .details
            .contains(&("reason".to_owned(), "2035 NOT_AUTHORIZED".to_owned()))
    );
    // A user without password (mainframe) is metadata only.
    let batch = out
        .creds
        .iter()
        .find(|c| c.username.as_deref() == Some("PAYBATCH"))
        .unwrap();
    assert_eq!(batch.secret_state, SecretState::MetadataOnly);
}

#[test]
fn shared_conversations_pair_by_request() {
    let mut sc = Scenario::new();
    fx::shared_conversations_session(&mut sc, mq_hosts::app(), mq_hosts::qm1());
    let out = records(&sc);
    let c = &out.conns[0];
    assert_eq!(c.conversations, 2);
    let puts: Vec<&MqOperation> = out
        .ops
        .iter()
        .filter(|o| o.msg_dir == Some(MsgDir::Put))
        .collect();
    assert_eq!(puts.len(), 2);
    // The same handle in two conversations names two queues.
    let names: Vec<_> = puts
        .iter()
        .map(|o| (o.conversation, o.object_name.as_deref()))
        .collect();
    assert_eq!(names, [(1, Some("STOCK.EAST")), (2, Some("STOCK.WEST"))]);
    assert!(puts.iter().all(|o| o.reply_ts.is_some() && o.cc == Some(0)));
    // Replies crossed: the second put was answered first.
    assert!(puts[1].reply_ts < puts[0].reply_ts);
    assert_eq!(c.end_kind, EndKind::Disc);
}

#[test]
fn long_message_spans_segments() {
    let mut sc = Scenario::new();
    fx::long_message_session(&mut sc, mq_hosts::app(), mq_hosts::qm1());
    let out = records(&sc);
    let c = &out.conns[0];
    assert!(c.other_segments.is_empty(), "{:?}", c.other_segments);
    assert_eq!(c.malformed, 0);
    let put = out
        .ops
        .iter()
        .find(|o| o.msg_dir == Some(MsgDir::Put))
        .unwrap();
    let len = fx::LONG_MESSAGE_LEN as u64;
    assert_eq!(put.msg_len, Some(len));
    assert_eq!(put.msg_seen, Some(len));
    // The excerpt comes from the first segment only: 1024 bytes less the headers, MQMD v2,
    // MQPMO v2 and length (36 + 16 + 364 + 160 + 4).
    assert_eq!(put.excerpt.as_ref().map(Vec::len), Some(444));
    assert!(put.reply_ts.is_some());
    // CONN, OPEN, PUT, CLOSE, DISC: the continuation segments are not calls.
    assert_eq!(c.calls, 5);
}

#[test]
fn midstream_is_partial_and_unresolved() {
    let mut sc = Scenario::new();
    fx::midstream_session(&mut sc, mq_hosts::app(), mq_hosts::qm1());
    let out = records(&sc);
    let c = &out.conns[0];
    assert!(c.partial);
    assert_eq!(c.channel, None);
    let put = &out.ops[0];
    assert_eq!(put.call_name, Some("MQPUT"));
    assert_eq!(put.object_source, Some(ObjectSource::Unresolved));
    assert_eq!(put.object_name, None);
    assert_eq!(put.hobj, Some(1));
    let get = &out.ops[1];
    assert_eq!(get.rc_name, Some("NO_MSG_AVAILABLE"));
}

/// A connection that loses a TCP segment holding a whole MQ segment, then one that loses the
/// middle of a segment: the decoder stays in step (or resynchronizes) and decodes the rest.
#[test]
fn lost_segments_resynchronize() {
    let mut sc = Scenario::new();
    let order = Order::Little;
    let cs = Charset::Ascii;
    let mut s = sc.tcp_open(mq_hosts::app(), mq_hosts::qm1(), &TcpOptions::new(fx::PORT));
    let id = IdSpec::new("APP1.SVRCONN", "QM1").encode(order, cs);
    let t = Tsh::new(order, seg::INITIAL_DATA);
    s.client_send(&t.encode(&id));
    s.server_send(&t.encode(&id));
    let open = |name: &str| {
        let mut data = netsift_fixtures::ibm_mq::wire::api_header(order, 0, 0, 0, 0);
        data.extend(OdSpec::queue(name).encode(order, cs));
        Tsh::new(order, seg::OPEN).encode(&data)
    };
    s.client_send(&open("A.ONE"));
    let lost = s.client_send(&open("B.LOST"));
    s.client_send(&open("C.THREE"));
    let whole = s.close();
    let _ = whole;
    sc.remove_packets(lost);
    let out = records(&sc);
    let c = &out.conns[0];
    assert_eq!(c.gaps, 1);
    let names: Vec<_> = out
        .ops
        .iter()
        .filter_map(|o| o.object_name.clone())
        .collect();
    assert_eq!(names, ["A.ONE", "C.THREE"]);
}

#[test]
fn bounds_unfollowed() {
    let config = MessagingConfig {
        ibm_mq: IbmMqConfig {
            max_connections: 1,
            ..IbmMqConfig::default()
        },
        ..MessagingConfig::default()
    };
    let mut sc = Scenario::new();
    // Two connections at the same time: the second one is not followed.
    let a = sc
        .tcp_open(mq_hosts::app(), mq_hosts::qm1(), &TcpOptions::new(fx::PORT))
        .park();
    let b = sc
        .tcp_open(
            mq_hosts::intruder(),
            mq_hosts::qm1(),
            &TcpOptions::new(fx::PORT),
        )
        .park();
    let order = Order::Little;
    let cs = Charset::Ascii;
    let id = IdSpec::new("APP1.SVRCONN", "QM1").encode(order, cs);
    let t = Tsh::new(order, seg::INITIAL_DATA);
    let mut parked = Vec::new();
    for p in [a, b] {
        let mut s = sc.resume(&p);
        s.client_send(&t.encode(&id));
        s.server_send(&t.encode(&id));
        parked.push(s.park());
    }
    for p in parked {
        sc.resume(&p).close();
    }
    let out = records_with(&sc, &config);
    assert_eq!(out.conns.len(), 1);
    assert_eq!(out.unfollowed, 1);
}

#[test]
fn stored_operations_bound() {
    let mut sc = Scenario::new();
    let order = Order::Little;
    let cs = Charset::Ascii;
    let mut s = sc.tcp_open(mq_hosts::app(), mq_hosts::qm1(), &TcpOptions::new(fx::PORT));
    let id = IdSpec::new("APP1.SVRCONN", "QM1").encode(order, cs);
    let t = Tsh::new(order, seg::INITIAL_DATA);
    s.client_send(&t.encode(&id));
    s.server_send(&t.encode(&id));
    let mut burst = Vec::new();
    let mut data = netsift_fixtures::ibm_mq::wire::api_header(order, 0, 0, 0, 0);
    data.extend([0u8; 4]);
    let one = Tsh::new(order, 0x8a).encode(&data); // MQCMIT request.
    for _ in 0..(super::MAX_STORED as usize + 5) {
        burst.extend_from_slice(&one);
    }
    s.client_send(&burst);
    s.close();
    let out = records(&sc);
    let c = &out.conns[0];
    assert_eq!(c.calls, u64::from(super::MAX_STORED) + 5);
    assert_eq!(c.stored_operations, super::MAX_STORED);
    assert!(c.operations_truncated);
    assert_eq!(out.ops.len(), super::MAX_STORED as usize);
}

/// One application session (`app_session`): MQCONN, two MQOPEN, two MQPUT, two MQGET (the second
/// finds no message), two MQCLOSE, MQDISC.
fn app_only() -> Scenario {
    let mut sc = Scenario::new();
    fx::app_session(
        &mut sc,
        mq_hosts::app(),
        mq_hosts::qm1(),
        fx::PORT,
        "mq-fixture",
    );
    sc
}

fn with_bounds(f: impl FnOnce(&mut IbmMqConfig)) -> MessagingConfig {
    let mut ibm_mq = IbmMqConfig::default();
    f(&mut ibm_mq);
    MessagingConfig {
        ibm_mq,
        ..MessagingConfig::default()
    }
}

/// State budget below the fixed cost of a connection (2 048 bytes): not followed, counted.
#[test]
fn state_budget_exhausted_before_the_connection() {
    let out = records_with(&app_only(), &with_bounds(|c| c.max_state_bytes = 1024));
    assert_eq!(out.conns.len(), 0);
    assert!(out.ops.is_empty() && out.objects.is_empty() && out.creds.is_empty());
    assert_eq!(out.unfollowed, 1);
}

/// State budget of the connection alone: no request waits for its reply (each is stored on its
/// own, the reply apart), no object gets its own aggregate (one bucket without name), no handle
/// is remembered (a call on a handle stays unresolved). Every budget is given back.
#[test]
fn state_budget_exhausted_inside_the_connection() {
    let full = records(&app_only());
    let out = records_with(&app_only(), &with_bounds(|c| c.max_state_bytes = 2048));
    assert_eq!(out.conns.len(), 1);
    assert_eq!(out.unfollowed, 0);
    assert_eq!(out.ops.len(), 2 * full.ops.len());
    assert!(
        out.ops.iter().all(|o| o.reply_ts.is_none_or(|r| r == o.ts)),
        "a request paired with its reply"
    );
    assert!(
        out.ops
            .iter()
            .all(|o| o.object_source != Some(ObjectSource::Handle)),
        "a handle resolved"
    );
    assert!(full.objects.iter().all(|o| !o.object_name.is_empty()));
    assert_ne!(out.objects.len(), 0);
    assert!(out.objects.iter().all(|o| o.object_name.is_empty()));
    // The credentials do not depend on the state budget.
    assert_eq!(out.creds, full.creds);
    insta::assert_snapshot!(render(&out));
}

/// Buffer budget exhausted: a segment larger than the free buffer keeps only its first 4 KiB,
/// which still hold the headers of the call and the start of the message: nothing decoded is lost
/// (the length in the segment comes from its header).
#[test]
fn buffer_budget_exhausted() {
    let mut sc = Scenario::new();
    let order = Order::Little;
    let cs = Charset::Ascii;
    let mut s = sc.tcp_open(mq_hosts::app(), mq_hosts::qm1(), &TcpOptions::new(fx::PORT));
    let id = IdSpec::new("APP1.SVRCONN", "QM1").encode(order, cs);
    let t = Tsh::new(order, seg::INITIAL_DATA);
    s.client_send(&t.encode(&id));
    s.server_send(&t.encode(&id));
    let md = MdSpec::datagram("appuser", fx::MQAT_JAVA, "bulk", 1);
    let mut body = fx::wire::api_header(order, 0, 0, 0, 1);
    body.extend(md.encode(order, cs));
    body.extend(fx::wire::pmo(order, 2, 8, 0, cs));
    body.extend(order.u32(20_000));
    body.extend(fx::bulk_text(20_000));
    s.client_send(&Tsh::new(order, seg::PUT).conversation(1, 9).encode(&body));
    s.close();
    let full = records(&sc);
    let out = records_with(&sc, &with_bounds(|c| c.max_buffer_bytes = 0));
    for o in [&full, &out] {
        assert_eq!(o.conns.len(), 1);
        assert_eq!(o.ops.len(), 1);
        assert_eq!(o.ops[0].msg_len, Some(20_000));
        assert!(o.ops[0].excerpt_text.is_some());
    }
    assert_eq!(out.conns[0].malformed, 0);
    assert_eq!(render(&out), render(&full));
}

/// Probe budget exhausted: a new flow is not probed, hence never recognized (nor counted as
/// unfollowed, it was never known as IBM MQ).
#[test]
fn probe_budget_exhausted() {
    let out = records_with(&app_only(), &with_bounds(|c| c.max_probe_bytes = 0));
    assert_eq!(out.conns.len(), 0);
    assert_eq!(out.unfollowed, 0);
}

#[test]
fn not_ibm_mq() {
    let mut sc = Scenario::new();
    fx::not_mq(&mut sc, mq_hosts::intruder(), mq_hosts::qm1());
    fx::tls_sessions(&mut sc, mq_hosts::app(), mq_hosts::qm1());
    assert_eq!(records(&sc).conns, Vec::new());
}

#[test]
fn transmitted_messages() {
    let mut sc = Scenario::new();
    fx::message_channel(&mut sc, mq_hosts::qm1(), mq_hosts::qm2());
    let out = records(&sc);
    let c = &out.conns[0];
    assert_eq!(c.kind, ConnKind::Message);
    assert_eq!(out.ops.len(), 2);
    let m = &out.ops[0];
    assert_eq!(m.msg_dir, Some(MsgDir::Transmit));
    assert_eq!(m.remote_q.as_deref(), Some("INVOICES"));
    assert_eq!(m.excerpt_text.as_deref(), Some("invoice 1001"));
    assert_eq!(m.msg_len, Some(12));
    assert!(!m.msg_len_known);
    let _ = MdSpec::datagram("", 0, "", 0);
}

#[test]
fn excerpt_rendering() {
    // EBCDIC invariant characters, with a line feed (0x25).
    assert_eq!(
        excerpt_text(&[0xc1, 0xc2, 0x40, 0xf1, 0x25, 0x4b], Some(500), false).as_deref(),
        Some("AB 1\n.")
    );
    // A byte that is not invariant: not text.
    assert_eq!(excerpt_text(&[0xc1, 0x4a], Some(37), false), None);
    assert_eq!(
        excerpt_text(b"<script>", Some(1208), false).as_deref(),
        Some("<script>")
    );
    assert_eq!(excerpt_text(b"a\x01b", Some(819), false), None);
    // A UTF-8 character cut by the end of the excerpt.
    assert_eq!(
        excerpt_text("é".as_bytes().get(..1).unwrap(), Some(1208), true).as_deref(),
        Some("")
    );
    assert_eq!(
        put_datetime("20261201", "09300012").as_deref(),
        Some("2026-12-01 09:30:00.12")
    );
    assert_eq!(put_datetime("2026", "0930"), None);
}

#[test]
fn platform_deduction() {
    assert_eq!(Platform::deduce(Some(6), None, None), Some(Platform::Unix));
    assert_eq!(Platform::deduce(Some(32), None, None), Some(Platform::Zos));
    assert_eq!(
        Platform::deduce(Some(28), Some(785), Some(500)),
        Some(Platform::Zos)
    );
    assert_eq!(
        Platform::deduce(Some(28), Some(273), Some(37)),
        Some(Platform::Ebcdic)
    );
    assert_eq!(
        Platform::deduce(Some(28), Some(546), Some(819)),
        Some(Platform::Java)
    );
    assert_eq!(Platform::deduce(None, None, None), None);
}

/// Hostile streams never panic: the showcase streams cut and mutated at every 7th byte.
#[test]
fn mutated_streams_never_panic() {
    let sc = showcase();
    for step in [3usize, 7, 31] {
        let mut packets = sc.packets().to_vec();
        for p in &mut packets {
            // Leave the link, IP and TCP headers intact (54 bytes for IPv4 without options).
            for (i, b) in p.data.iter_mut().enumerate().skip(54) {
                if i % step == 0 {
                    *b = b.wrapping_add(0x5a);
                }
            }
        }
        let mut analyzer = IbmMqAnalyzer::new(&MessagingConfig::default());
        let _ = run(&mut analyzer, &packets);
    }
}

/// A connection of port 1414 picked up on a segment larger than the probe (an MQPUT of 6 000
/// bytes) is recognized by its valid header, without a second segment.
#[test]
fn large_first_segment_on_port() {
    let mut sc = Scenario::new();
    let order = Order::Little;
    let cs = Charset::Ascii;
    let mut s = sc.tcp_open(mq_hosts::app(), mq_hosts::qm1(), &TcpOptions::new(fx::PORT));
    let md = MdSpec::datagram("appuser", fx::MQAT_JAVA, "bulk", 1);
    let text = vec![b'x'; 6_000];
    let mut body = fx::wire::api_header(order, 0, 0, 0, 1);
    body.extend(md.encode(order, cs));
    body.extend(fx::wire::pmo(order, 2, 8, 0, cs));
    body.extend(order.u32(6_000));
    body.extend_from_slice(&text);
    s.client_send(&Tsh::new(order, seg::PUT).conversation(1, 9).encode(&body));
    s.close();
    let out = records(&sc);
    assert_eq!(out.conns.len(), 1);
    assert!(out.conns[0].partial);
    assert_eq!(out.ops[0].msg_len, Some(6_000));
    assert_eq!(out.ops[0].object_source, Some(ObjectSource::Unresolved));
}

#[test]
fn probe_debug_never_prints_its_data() {
    let probe = super::Probe {
        data: [b"mq-fixture".to_vec(), b"ok".to_vec()],
        ..super::Probe::default()
    };
    let shown = format!("{probe:?}");
    assert!(shown.contains("<10 + 2 bytes>"), "{shown}");
    assert!(!shown.contains("109, 113"), "{shown}");
    assert!(!shown.contains("mq-fixture"), "{shown}");
}

/// The segments that continue a long message are counted from their headers, never buffered: a
/// message of 64 000 bytes in segments of 20 000 holds at most its first segment in memory.
#[test]
fn continuation_segments_are_not_buffered() {
    let mut sc = Scenario::new();
    let order = Order::Little;
    let cs = Charset::Ascii;
    let mut s = sc.tcp_open(mq_hosts::app(), mq_hosts::qm1(), &TcpOptions::new(fx::PORT));
    let id = IdSpec::new("APP1.SVRCONN", "QM1").encode(order, cs);
    let t = Tsh::new(order, seg::INITIAL_DATA);
    s.client_send(&t.encode(&id));
    s.server_send(&t.encode(&id));
    let total = 64_000_usize;
    let text = fx::bulk_text(total);
    let md = MdSpec::datagram("appuser", fx::MQAT_JAVA, "bulk", 1);
    let mut body = fx::wire::api_header(order, 0, 0, 0, 1);
    body.extend(md.encode(order, cs));
    body.extend(fx::wire::pmo(order, 2, 8, 0, cs));
    body.extend(order.u32(u32::try_from(total).unwrap()));
    let (first, rest) = text.split_at(1_000);
    body.extend_from_slice(first);
    let put = Tsh::new(order, seg::PUT).conversation(1, 9);
    s.client_send(&put.encode(&body));
    let first_len = put.encode(&body).len();
    for part in rest.chunks(20_000) {
        s.client_send(&put.encode(part));
    }
    s.close();
    let mut analyzer = IbmMqAnalyzer::new(&MessagingConfig::default());
    let ops: Vec<MqOperation> = run(&mut analyzer, sc.packets())
        .into_iter()
        .filter_map(|r| match r {
            MessagingRecord::IbmMq(IbmMqRecord::Operation(o)) => Some(*o),
            _ => None,
        })
        .collect();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].msg_len, Some(total as u64));
    assert_eq!(ops[0].msg_seen, Some(total as u64));
    let peak = analyzer.shared.peak_buffer;
    assert!(peak <= first_len, "peak {peak}, first segment {first_len}");
}
