use std::net::{IpAddr, Ipv4Addr};

use rusqlite::Connection;

use super::*;
use crate::migrate::migrate;
use crate::schema::SESSION_SCHEMA;

const S: i64 = 1_000_000_000;

fn db() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn, &SESSION_SCHEMA).unwrap();
    conn
}

fn v4(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 20, 0, last))
}

fn request(ts: i64, src: u8, dst: u8, method: &str, call_id: &str) -> SipRow {
    SipRow {
        ts,
        src_ip: v4(src),
        src_port: 5060,
        dst_ip: v4(dst),
        dst_port: 5060,
        transport: "udp".to_owned(),
        flow_id: Some(1),
        kind: "request".to_owned(),
        method: Some(method.to_owned()),
        status: None,
        reason: None,
        request_uri: Some(format!("sip:{dst}@10.20.0.{dst}")),
        call_id: Some(call_id.to_owned()),
        from_name: Some(format!("User {src}")),
        from_uri: Some(format!("sip:{src}@10.20.0.{src}")),
        from_tag: Some("f".to_owned()),
        to_name: None,
        to_uri: Some(format!("sip:{dst}@10.20.0.{dst}")),
        to_tag: None,
        cseq: Some(1),
        user_agent: Some(format!("Phone {src}")),
        server: None,
        scanner: None,
        contact: None,
        via: None,
        expires: None,
        content_type: None,
        auth_user: None,
        auth_realm: None,
        challenge_realm: None,
        media: Vec::new(),
        size: 300,
        raw: format!("{method} sip:x SIP/2.0\n"),
        raw_truncated: false,
    }
}

fn response(ts: i64, src: u8, dst: u8, status: u16, method: &str, call_id: &str) -> SipRow {
    SipRow {
        kind: "response".to_owned(),
        status: Some(status),
        reason: Some(format!("Reason {status}")),
        request_uri: None,
        user_agent: None,
        server: Some(format!("Server {src}")),
        raw: format!("SIP/2.0 {status} R\n"),
        ..request(ts, src, dst, method, call_id)
    }
}

fn audio(last: u8, port: u16) -> Vec<SipMediaDesc> {
    vec![SipMediaDesc {
        media: "audio".to_owned(),
        ip: Some(v4(last)),
        port,
        proto: "RTP/AVP".to_owned(),
        codecs: vec!["PCMU".to_owned(), "PCMA".to_owned()],
        direction: Some("sendrecv".to_owned()),
    }]
}

/// Every case of the view, by Call-ID: a completed call with RTP, a rejected call, a cancelled
/// call, an authenticated registration, an unanswered scanner OPTIONS.
fn rows() -> Vec<SipRow> {
    let mut v = vec![
        // Completed: 21 calls 22, answered at 13 s, BYE at 20 s.
        SipRow {
            media: audio(21, 40_000),
            ..request(10 * S, 21, 22, "INVITE", "call-a")
        },
        response(10 * S + 1, 22, 21, 100, "INVITE", "call-a"),
        response(11 * S, 22, 21, 180, "INVITE", "call-a"),
        SipRow {
            media: audio(22, 42_000),
            ..response(13 * S, 22, 21, 200, "INVITE", "call-a")
        },
        request(13 * S + 1, 21, 22, "ACK", "call-a"),
        request(20 * S, 22, 21, "BYE", "call-a"),
        response(20 * S + 1, 21, 22, 200, "BYE", "call-a"),
        // Rejected.
        request(30 * S, 21, 2, "INVITE", "call-b"),
        response(30 * S + 5, 2, 21, 486, "INVITE", "call-b"),
        request(30 * S + 6, 21, 2, "ACK", "call-b"),
        // Cancelled.
        request(40 * S, 22, 21, "INVITE", "call-c"),
        response(40 * S + 1, 21, 22, 180, "INVITE", "call-c"),
        request(44 * S, 22, 21, "CANCEL", "call-c"),
        response(44 * S + 1, 21, 22, 200, "CANCEL", "call-c"),
        response(44 * S + 2, 21, 22, 487, "INVITE", "call-c"),
        // Registration: challenged, then accepted.
        request(5 * S, 21, 2, "REGISTER", "reg-a"),
        SipRow {
            challenge_realm: Some("pbx".to_owned()),
            ..response(5 * S + 1, 2, 21, 401, "REGISTER", "reg-a")
        },
        SipRow {
            auth_user: Some("201".to_owned()),
            auth_realm: Some("pbx".to_owned()),
            cseq: Some(2),
            ..request(5 * S + 2, 21, 2, "REGISTER", "reg-a")
        },
        response(5 * S + 3, 2, 21, 200, "REGISTER", "reg-a"),
        // Scanner, never answered.
        SipRow {
            src_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66)),
            src_port: 5070,
            user_agent: Some("friendly-scanner".to_owned()),
            scanner: Some("SIPVicious".to_owned()),
            ..request(50 * S, 66, 2, "OPTIONS", "scan-1")
        },
    ];
    // A response seen without its request (picked up mid-dialog) still makes a dialog.
    v.push(response(60 * S, 2, 22, 200, "OPTIONS", "orphan"));
    v
}

/// UDP flows: the two RTP directions of the completed call, and an unrelated one on the same
/// port much later (not joined).
fn flows(conn: &Connection) {
    conn.execute_batch(
        "INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts, \
                            bytes_fwd, bytes_rev, packets_fwd, packets_rev) VALUES \
         (100, 17, '10.20.0.21', 40000, '10.20.0.22', 42000, 13500000000, 19900000000, 17200, 17200, 100, 100), \
         (101, 17, '10.20.0.9', 5000, '10.20.0.22', 42000, 900000000000, 900000000001, 10, 0, 1, 0), \
         (102, 6, '10.20.0.21', 40000, '10.20.0.22', 42000, 13500000000, 19900000000, 1, 1, 1, 1);",
    )
    .unwrap();
}

fn build(rows: &[SipRow]) -> Connection {
    let conn = db();
    for r in rows {
        r.insert(&conn).unwrap();
    }
    flows(&conn);
    finalize(&conn).unwrap();
    conn
}

fn dump(conn: &Connection) -> String {
    let mut out = String::new();
    let mut stmt = conn
        .prepare(
            "SELECT id || ' ' || call_id || ' ' || method || ' ' || state || ' ' || \
             coalesce(final_status, '-') || ' ' || coalesce(duration_ns, '-') || ' ' || \
             client_ip || '>' || server_ip || ' r=' || requests || '/' || responses || ' ua=' || \
             coalesce(user_agent, '-') || ' sa=' || coalesce(server_agent, '-') || ' auth=' || \
             coalesce(auth_user, '-') || ' ch=' || challenged || ' sc=' || coalesce(scanner, '-') \
             || ' m=' || media_count FROM sip_dialogs ORDER BY id",
        )
        .unwrap();
    for r in stmt.query_map([], |r| r.get::<_, String>(0)).unwrap() {
        out.push_str(&r.unwrap());
        out.push('\n');
    }
    let mut stmt = conn
        .prepare(
            "SELECT dialog_id || ' ' || media || ' ' || ip || ':' || port || ' ' || codecs || \
             ' by=' || offered_by || ' flows=' || flow_count || ' p=' || packets || ' b=' || \
             bytes || ' first=' || coalesce(first_flow_id, '-') FROM sip_media ORDER BY id",
        )
        .unwrap();
    for r in stmt.query_map([], |r| r.get::<_, String>(0)).unwrap() {
        out.push_str(&r.unwrap());
        out.push('\n');
    }
    out
}

#[test]
fn dialogs_get_their_state_duration_and_media() {
    let conn = build(&rows());
    let d = dialogs_page(&conn, &SipDialogFilter::default(), &PageRequest::first(50)).unwrap();
    let by = |call: &str| d.items.iter().find(|x| x.call_id == call).unwrap();
    let a = by("call-a");
    assert_eq!(
        (a.method.as_str(), a.state.as_str()),
        ("INVITE", "completed")
    );
    assert_eq!(a.final_status, Some(200));
    assert_eq!(a.duration_ns, Some(7 * S));
    assert_eq!(a.ringing_ts, Some(11 * S));
    assert_eq!((a.requests, a.responses), (3, 4));
    assert_eq!(a.user_agent.as_deref(), Some("Phone 21"));
    assert_eq!(a.server_agent.as_deref(), Some("Server 22"));
    assert_eq!(a.media.len(), 2);
    let callee = a.media.iter().find(|m| m.port == 42_000).unwrap();
    // Joined to the UDP RTP flow only (not the late one, not the TCP one).
    assert_eq!((callee.flow_count, callee.packets), (1, 200));
    assert_eq!(callee.first_flow_id, Some(100));
    assert_eq!(callee.offered_by, v4(22));
    assert_eq!(by("call-b").state, "rejected");
    assert_eq!(by("call-b").final_status, Some(486));
    assert_eq!(by("call-c").state, "cancelled");
    assert_eq!(by("call-c").final_status, Some(487));
    let reg = by("reg-a");
    assert_eq!(
        (reg.method.as_str(), reg.state.as_str()),
        ("REGISTER", "ok")
    );
    assert!(reg.challenged);
    assert_eq!(reg.auth_user.as_deref(), Some("201"));
    let scan = by("scan-1");
    assert_eq!(
        (scan.state.as_str(), scan.scanner.as_deref()),
        ("no-answer", Some("SIPVicious"))
    );
    let orphan = by("orphan");
    assert_eq!(
        (orphan.method.as_str(), orphan.state.as_str()),
        ("UNKNOWN", "ok")
    );
    assert_eq!(orphan.client_ip, v4(2));
    insta::assert_snapshot!(dump(&conn));
}

#[test]
fn dialogs_do_not_depend_on_arrival_order_and_replay() {
    let mut forward = rows();
    let reference = dump(&build(&forward));
    forward.reverse();
    let conn = build(&forward);
    assert_eq!(dump(&conn), reference);
    // Running the step again gives the same tables.
    finalize(&conn).unwrap();
    assert_eq!(dump(&conn), reference);
}

#[test]
fn stats_and_filters() {
    let conn = build(&rows());
    let s = stats(&conn, 10, None).unwrap();
    assert_eq!(s.messages, 21);
    assert_eq!((s.requests, s.responses), (10, 11));
    assert_eq!(s.dialogs, 6);
    assert_eq!((s.calls, s.registrations), (3, 1));
    assert_eq!(s.call_duration_ns, 7 * S);
    assert_eq!(s.scanner_messages, 1);
    assert_eq!(s.methods[0], ("INVITE".to_owned(), 3));
    assert_eq!(
        s.call_states,
        [
            ("cancelled".to_owned(), 1),
            ("completed".to_owned(), 1),
            ("rejected".to_owned(), 1)
        ]
    );
    assert_eq!(s.statuses[0].0, 200);
    assert!(
        s.top_agents
            .iter()
            .any(|(a, t, _)| a == "friendly-scanner" && t.as_deref() == Some("SIPVicious"))
    );

    let calls = SipDialogFilter {
        kind: Some(DialogType::Call),
        ..SipDialogFilter::default()
    };
    assert_eq!(count_dialogs(&conn, &calls).unwrap(), 3);
    let other = SipDialogFilter {
        kind: Some(DialogType::Other),
        ..SipDialogFilter::default()
    };
    assert_eq!(count_dialogs(&conn, &other).unwrap(), 2);
    let q = SipDialogFilter {
        q: Some("call-%".to_owned()),
        ..SipDialogFilter::default()
    };
    assert_eq!(
        count_dialogs(&conn, &q).unwrap(),
        0,
        "wildcards are escaped"
    );

    let by_call = SipMessageFilter {
        call_id: Some("call-a".to_owned()),
        ..SipMessageFilter::default()
    };
    assert_eq!(count_messages(&conn, &by_call).unwrap(), 7);
    let scan = SipMessageFilter {
        scanner: true,
        ..SipMessageFilter::default()
    };
    let page = messages_page(&conn, &scan, &PageRequest::first(10)).unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].software.as_deref(), Some("friendly-scanner"));
    let found = scanners(&conn, 50, None).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].messages, found[0].targets), (1, 1));
    assert_eq!(found[0].methods, ["OPTIONS"]);
}

#[test]
fn ranges_are_points_for_messages_and_overlaps_for_dialogs() {
    let conn = build(&rows());
    // 15 s to 35 s: the end of call-a and all of call-b.
    let range = TimeRange::new(15 * S, 35 * S);
    let s = stats(&conn, 10, range).unwrap();
    assert_eq!(s.messages, 2 + 3);
    assert_eq!(s.calls, 2);
    let d = dialogs_page(
        &conn,
        &SipDialogFilter {
            range,
            ..SipDialogFilter::default()
        },
        &PageRequest::first(50),
    )
    .unwrap();
    let ids: Vec<&str> = d.items.iter().map(|x| x.call_id.as_str()).collect();
    assert_eq!(ids, ["call-a", "call-b"]);
    // Folded counters stay those of the session.
    assert_eq!(d.items[0].requests, 3);
    assert_eq!(scanners(&conn, 50, range).unwrap().len(), 0);
}

#[test]
fn pages_of_dialogs_and_messages_have_no_gap() {
    let conn = build(&rows());
    let mut seen = Vec::new();
    let mut request = PageRequest::first(2);
    loop {
        let page = dialogs_page(&conn, &SipDialogFilter::default(), &request).unwrap();
        seen.extend(page.items.iter().map(|d| (d.first_ts, d.id, d.media.len())));
        match page.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen.len(), 6);
    assert!(seen.windows(2).all(|w| w[0].0 <= w[1].0));
    // Media are attached across pages too.
    assert_eq!(seen.iter().map(|s| s.2).sum::<usize>(), 2);
}

/// A call seen from its middle (its first SDP is a refreshing re-INVITE, its RTP began half an hour
/// earlier) keeps its flow; two calls that reuse the same address and port each get their own.
#[test]
fn media_join_keeps_calls_seen_midway_and_separates_reused_ports() {
    let conn = db();
    let rows = [
        SipRow {
            media: audio(21, 40_000),
            ..request(2_000 * S, 21, 22, "INVITE", "midway")
        },
        response(2_000 * S + 1, 22, 21, 200, "INVITE", "midway"),
        // Two later calls from .23, both on port 50000, ten minutes apart.
        SipRow {
            media: audio(23, 50_000),
            ..request(3_000 * S, 23, 22, "INVITE", "reuse-1")
        },
        request(3_030 * S, 23, 22, "BYE", "reuse-1"),
        SipRow {
            media: audio(23, 50_000),
            ..request(3_600 * S, 23, 22, "INVITE", "reuse-2")
        },
        request(3_660 * S, 23, 22, "BYE", "reuse-2"),
    ];
    for r in &rows {
        r.insert(&conn).unwrap();
    }
    conn.execute_batch(
        "INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts, \
                            bytes_fwd, bytes_rev, packets_fwd, packets_rev) VALUES \
         (10, 17, '10.20.0.21', 40000, '10.20.0.22', 42000, 100000000000, 2100000000000, 1, 1, 500, 500), \
         (20, 17, '10.20.0.23', 50000, '10.20.0.22', 42000, 3001000000000, 3030000000000, 1, 1, 30, 30), \
         (30, 17, '10.20.0.22', 42000, '10.20.0.23', 50000, 3601000000000, 3660000000000, 1, 1, 60, 60);",
    )
    .unwrap();
    finalize(&conn).unwrap();
    let joined: Vec<(String, i64, i64, Option<i64>)> = conn
        .prepare(
            "SELECT d.call_id, m.flow_count, m.packets, m.first_flow_id FROM sip_media m \
             JOIN sip_dialogs d ON d.id = m.dialog_id ORDER BY d.call_id",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        joined,
        [
            ("midway".to_owned(), 1, 1000, Some(10)),
            ("reuse-1".to_owned(), 1, 60, Some(20)),
            ("reuse-2".to_owned(), 1, 120, Some(30)),
        ]
    );
}

/// A session of `calls` calls of 8 messages (1 M messages for 125 000 calls), one in 250 through
/// a media gateway, with their RTP flows and 200 000 flows of that gateway (measurement only).
fn volume(calls: i64) -> Connection {
    let conn = db();
    conn.execute_batch("BEGIN").unwrap();
    // 1 M messages: 125 000 calls of 8 messages, one call every 4 s, 500 phones.
    for c in 0..calls {
        let base = c * 4 * S;
        let a = u8::try_from(c % 250).unwrap();
        let b = u8::try_from((c + 7) % 250).unwrap();
        let id = format!("call-{c}");
        // One call in 250 goes through the media gateway (.2, a port per call).
        let offer = if c % 250 == 0 {
            audio(2, 10_000 + u16::try_from(c / 250 % 5_000).unwrap())
        } else {
            audio(a, 40_000)
        };
        let mut v = vec![
            SipRow {
                media: offer,
                ..request(base, a, b, "INVITE", &id)
            },
            response(base + 1, b, a, 100, "INVITE", &id),
            response(base + 2, b, a, 180, "INVITE", &id),
            SipRow {
                media: audio(b, 42_000),
                ..response(base + S, b, a, 200, "INVITE", &id)
            },
            request(base + S + 1, a, b, "ACK", &id),
            request(base + 3 * S, a, b, "BYE", &id),
            response(base + 3 * S + 1, b, a, 200, "BYE", &id),
        ];
        if c % 50 == 0 {
            v.push(SipRow {
                scanner: Some("SIPVicious".to_owned()),
                user_agent: Some("friendly-scanner".to_owned()),
                ..request(base + 2 * S, 66, b, "OPTIONS", &format!("scan-{c}"))
            });
        } else {
            v.push(request(
                base + 2 * S,
                a,
                2,
                "REGISTER",
                &format!("reg-{}", c % 500),
            ));
        }
        for r in v {
            r.insert(&conn).unwrap();
        }
    }
    // UDP flows: the RTP of every call, and 200 000 flows sent by the media gateway from its
    // ports (the case of a loaded SBC: one address in every media join).
    {
        let mut insert = conn
            .prepare(
                "INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, \
                 last_ts, bytes_fwd, bytes_rev, packets_fwd, packets_rev) \
                 VALUES (?1, 17, ?2, ?3, ?4, ?5, ?6, ?7, 17200, 17200, 100, 100)",
            )
            .unwrap();
        for c in 0..calls {
            let base = c * 4 * S;
            let a = u8::try_from(c % 250).unwrap();
            let b = u8::try_from((c + 7) % 250).unwrap();
            insert
                .execute(rusqlite::params![
                    c,
                    v4(a).to_string(),
                    40_000,
                    v4(b).to_string(),
                    42_000,
                    base + S,
                    base + 3 * S
                ])
                .unwrap();
        }
        for i in 0..200_000_i64 {
            let ts = i * calls * 4 * S / 200_000;
            insert
                .execute(rusqlite::params![
                    calls + i,
                    v4(2).to_string(),
                    10_000 + i % 50_000,
                    format!("10.30.{}.{}", i % 250, i / 250 % 250),
                    20_000 + i % 1_000,
                    ts,
                    ts + 2 * S
                ])
                .unwrap();
        }
    }
    conn.execute_batch("COMMIT; ANALYZE").unwrap();
    conn
}

// ---- counters by bucket of the step `sip` (P6.5) --------------------------------------------------

/// The step `sip` run and recorded, as at the end of an import (the statistics then read the
/// counters by bucket).
fn finalized(conn: &Connection) {
    crate::finalize::run_steps(
        conn,
        &[netsift_store_core::deferred::FINALIZER, FINALIZER],
        &mut |_| {},
    )
    .unwrap();
    assert!(FINALIZER.done(conn).unwrap());
}

/// Before the step `sip` is recorded, the statistics say that the dialogs are not built yet (the
/// view shows them as pending, not as none); once it is, they are counted.
#[test]
fn dialogs_are_pending_until_the_step_is_recorded() {
    let conn = db();
    for r in rows() {
        r.insert(&conn).unwrap();
    }
    flows(&conn);
    let before = stats(&conn, 10, None).unwrap();
    assert!(before.dialogs_pending);
    assert_eq!((before.messages, before.dialogs), (21, 0));
    finalized(&conn);
    let after = stats(&conn, 10, None).unwrap();
    assert!(!after.dialogs_pending);
    assert_eq!((after.messages, after.dialogs), (21, 6));
}

const M: i64 = 60 * S;
const H: i64 = 3_600 * S;
const D: i64 = 86_400 * S;

#[test]
fn parts_of_a_range_cover_it_exactly() {
    let parts = |from: i64, to: i64| buckets::parts(TimeRange::new(from, to));
    let p = |buckets: &[(i64, i64, i64)], edges: &[(i64, i64)]| buckets::Parts {
        buckets: buckets.to_vec(),
        edges: edges.to_vec(),
    };
    // Whole minutes, and the rest on each side.
    assert_eq!(
        parts(90 * S, 10 * M + 1),
        p(&[(60, 2, 10)], &[(90 * S, 2 * M), (10 * M, 10 * M + 1)])
    );
    // Aligned on minutes: nothing read from the messages.
    assert_eq!(parts(M, 3 * M), p(&[(60, 1, 3)], &[]));
    // Less than a whole minute: the messages only.
    assert_eq!(parts(M + 1, 2 * M + 5), p(&[], &[(M + 1, 2 * M + 5)]));
    // Days, then hours and minutes on each side.
    assert_eq!(
        parts(D - H - M - 1, 3 * D + 2 * H + 3 * M + 4),
        p(
            &[
                (86_400, 1, 3),
                (3_600, 23, 24),
                (60, 1_379, 1_380),
                (3_600, 72, 74),
                (60, 4_440, 4_443),
            ],
            &[
                (D - H - M - 1, D - H - M),
                (3 * D + 2 * H + 3 * M, 3 * D + 2 * H + 3 * M + 4)
            ]
        )
    );
    // Before 1970: never by bucket.
    assert_eq!(parts(-5 * M, 2 * M), p(&[(60, 0, 2)], &[(-5 * M, 0)]));
    assert_eq!(parts(-5 * M, -M), p(&[], &[(-5 * M, -M)]));
    // Whole session: every day, and the messages before 1970.
    assert_eq!(
        buckets::parts(None),
        p(&[(86_400, 0, i64::MAX)], &[(i64::MIN, 0)])
    );
    // The widest range.
    let widest = buckets::parts(TimeRange::new(i64::MIN, i64::MAX));
    assert_eq!(widest.buckets.first(), Some(&(86_400, 0, i64::MAX / D)));
    assert_eq!(widest.edges.first(), Some(&(i64::MIN, 0)));
}

/// Deterministic xorshift draws.
struct Draws(u64);

impl Draws {
    fn next(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// 3 900 messages around bucket boundaries (minutes, hours, days), before 1970, without method,
/// status, reason or user agent, of scanners.
fn bucket_messages(conn: &Connection, rng: &mut Draws) {
    let methods = ["INVITE", "ACK", "BYE", "REGISTER", "OPTIONS", ""];
    let agents = ["Phone A", "Phone B", "friendly-scanner", "x"];
    for i in 0..3_900_i64 {
        let ts = match (i >= 3_000, rng.next(5)) {
            // Both sides of the first two day boundaries, and three days.
            (true, 0 | 1) => D - 2 * H + i64::try_from(rng.next(4 * 3_600)).unwrap() * S,
            (true, 2) => {
                2 * D - 30 * M
                    + i64::try_from(rng.next(3_600)).unwrap() * S
                    + i64::try_from(rng.next(1_000)).unwrap()
            }
            (true, _) => i64::try_from(rng.next(3 * 86_400)).unwrap() * S,
            // On a minute boundary, or just around it.
            (false, 0) => {
                i64::try_from(rng.next(300)).unwrap() * M + i64::try_from(rng.next(3)).unwrap() - 1
            }
            (false, 1) => -i64::try_from(rng.next(5 * 60)).unwrap() * S,
            (false, _) => {
                i64::try_from(rng.next(300 * 60)).unwrap() * S
                    + i64::try_from(rng.next(1_000)).unwrap()
            }
        };
        let src = u8::try_from(rng.next(40)).unwrap();
        let method = methods[usize::try_from(rng.next(6)).unwrap()];
        let mut row = if rng.next(2) == 0 {
            request(ts, src, 2, method, &format!("c{i}"))
        } else {
            let mut r = response(
                ts,
                2,
                src,
                [100, 180, 200, 401, 486][usize::try_from(rng.next(5)).unwrap()],
                method,
                &format!("c{i}"),
            );
            if rng.next(4) == 0 {
                r.status = None;
            }
            r.reason = match rng.next(3) {
                0 => None,
                1 => Some(format!("R{}", rng.next(3))),
                _ => r.reason,
            };
            r
        };
        if rng.next(6) == 0 {
            row.method = None;
        }
        row.user_agent =
            (rng.next(5) != 0).then(|| agents[usize::try_from(rng.next(4)).unwrap()].to_owned());
        row.server = None;
        row.scanner = (rng.next(9) == 0).then(|| "SIPVicious".to_owned());
        row.insert(conn).unwrap();
    }
}

/// Messages around bucket boundaries (minutes, hours, days), before 1970, without method, status,
/// reason or user agent, of scanners: the statistics from the counters by bucket equal the count of
/// the messages under any range, empty ones included.
#[test]
fn counters_by_bucket_answer_like_the_messages() {
    let conn = db();
    let mut rng = Draws(0x2545_f491_4f6c_dd1d);
    bucket_messages(&conn, &mut rng);
    let mut next = |n: u64| rng.next(n);
    finalized(&conn);
    let n: i64 = conn
        .query_row(
            "SELECT count(*) FROM sip_bucket_methods WHERE width = 60",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(n > 100);
    // Days with messages on both sides of their boundaries.
    let days: Vec<(i64, i64)> = conn
        .prepare(
            "SELECT bucket, sum(messages) FROM sip_bucket_methods WHERE width = 86400 \
             GROUP BY bucket ORDER BY bucket",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(days.iter().map(|d| d.0).collect::<Vec<_>>(), [0, 1, 2]);
    assert!(days.iter().all(|d| d.1 > 100), "{days:?}");
    let compare = |range: Option<TimeRange>| {
        for limit in [1, 3, 100] {
            let mut by_bucket = SipStatsRows::default();
            buckets::message_stats(&conn, limit, range, &mut by_bucket).unwrap();
            let mut scanned = SipStatsRows::default();
            scanned_message_stats(&conn, limit, range, &mut scanned).unwrap();
            assert_eq!(by_bucket, scanned, "{range:?} limit {limit}");
        }
    };
    compare(None);
    for (from, to) in [
        (i64::MIN, i64::MAX),
        (0, M),
        (M, 3 * M),
        (M - 1, 3 * M + 1),
        (M + 1, M + 2),
        (-3 * M, 5 * M + 7),
        (-3 * M, -M),
        (299 * M, 400 * M),
        (17 * S, 250 * M + 3),
        // Across a day boundary, without and with whole days.
        (D - H - 7, D + H + 3),
        (D - 3 * H - 1, 2 * D + 31 * M + 5),
        (0, 3 * D),
        (D + 1, 3 * D - 1),
        (-M, 2 * D),
        // Empty ranges.
        (D, D),
        (M + 1, M + 1),
        (2 * D - 5, 2 * D - 5),
    ] {
        compare(TimeRange::new(from, to));
    }
    // A range over two day boundaries reads the day between them by bucket.
    let across = buckets::parts(TimeRange::new(D - 3 * H - 1, 2 * D + 31 * M + 5));
    assert!(
        across.buckets.contains(&(86_400, 1, 2)),
        "{:?}",
        across.buckets
    );
    assert_eq!(
        buckets::parts(TimeRange::new(D, D)),
        buckets::Parts::default()
    );
    for _ in 0..20 {
        let from =
            i64::try_from(next(3 * 86_400)).unwrap() * S - H + i64::try_from(next(1_000)).unwrap();
        let to = from + i64::try_from(next(2 * 86_400)).unwrap() * S;
        compare(TimeRange::new(from, to));
    }
    for _ in 0..40 {
        let from = i64::try_from(next(310 * 60)).unwrap() * S - 6 * M
            + i64::try_from(next(1_000)).unwrap();
        let to = from + i64::try_from(next(120 * 60)).unwrap() * S;
        compare(TimeRange::new(from, to));
    }
    // `stats` takes this path once the step is recorded, and still counts the senders and the
    // dialogs.
    let all = stats(&conn, 10, None).unwrap();
    assert_eq!(all.messages, 3_900);
    assert!(all.senders > 30);
    assert!(all.dialogs > 0);
    // Idempotent.
    buckets::build(&conn).unwrap();
    assert_eq!(stats(&conn, 10, None).unwrap(), all);
}

/// The edges of a range read the index of `ts` (a few messages), the buckets their index.
#[test]
fn counters_by_bucket_plans() {
    let conn = build(&rows());
    finalized(&conn);
    conn.execute_batch("ANALYZE").unwrap();
    let plan: Vec<String> = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT kind, method, sum(n) FROM (SELECT kind, method, messages AS n \
             FROM sip_bucket_methods WHERE width = ?1 AND bucket >= ?2 AND bucket < ?3 UNION ALL \
             SELECT kind, method, count(*) FROM sip_messages WHERE ts >= ?4 AND ts < ?5 \
             GROUP BY kind, method) GROUP BY kind, method",
        )
        .unwrap()
        .query_map([60, 0, 1, 2, 3], |r| r.get::<_, String>(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|p| p.contains("sip_bucket_methods_bucket (width=? AND bucket>? AND bucket<?)")),
        "{plan:?}"
    );
    assert!(
        plan.iter()
            .any(|p| p.contains("sip_messages_ts (ts>? AND ts<?)")),
        "{plan:?}"
    );
}

/// Time and query plan of each aggregate of `/sip/stats` without range (measurement only).
#[allow(clippy::print_stdout)]
fn print_plans(conn: &Connection) {
    for sql in [
        "SELECT kind, method, count(*) FROM sip_messages GROUP BY kind, method",
        "SELECT status, reason, count(*) FROM sip_messages WHERE status IS NOT NULL \
         GROUP BY status, reason",
        "SELECT status, min(reason), count(*) AS n FROM sip_messages WHERE status IS NOT NULL \
         GROUP BY status ORDER BY n DESC, status LIMIT 10",
        "SELECT software, scanner, n, count(*) OVER () FROM (SELECT software, scanner, \
         count(*) AS n FROM sip_messages WHERE software IS NOT NULL GROUP BY software, scanner) \
         ORDER BY n DESC, software, scanner LIMIT 10",
        "SELECT count(*) FROM sip_messages WHERE scanner IS NOT NULL",
        "SELECT count(DISTINCT src_ip) FROM sip_messages",
        "SELECT software, scanner, count(*) AS n FROM sip_messages WHERE software IS NOT NULL \
         GROUP BY software, scanner",
        "SELECT method, state, count(*), coalesce(sum(duration_ns), 0) FROM sip_dialogs \
         GROUP BY method, state",
    ] {
        let t = std::time::Instant::now();
        let mut stmt = conn.prepare(sql).unwrap();
        let n = stmt.query_map([], |_| Ok(())).unwrap().count();
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map([], |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        println!("{:?} {n} rows {sql}\n  {}", t.elapsed(), plan.join(" | "));
    }
}

/// Timings of the view on 1 000 000 messages (`docs/perf/sip.md`): `/sip/stats` as the median of
/// 5 calls after a first one, with the count of the messages used before P6.5 too. Run with
/// `./x.sh test --cargo-profile release -p netsift-store-messaging --run-ignored only
/// --no-capture sip::tests::timings`.
#[test]
#[ignore = "measurement"]
#[allow(clippy::print_stdout, clippy::too_many_lines)] // Data generation, then one timing per query.
fn timings() {
    let calls = 125_000_i64;
    let conn = volume(calls);
    let t = std::time::Instant::now();
    conn.execute_batch("BEGIN").unwrap();
    finalize(&conn).unwrap();
    conn.execute_batch("COMMIT; ANALYZE").unwrap();
    println!("finalize {:?}", t.elapsed());
    let t = std::time::Instant::now();
    conn.execute_batch("BEGIN").unwrap();
    buckets::build(&conn).unwrap();
    conn.execute_batch("COMMIT").unwrap();
    println!("counters by bucket alone {:?}", t.elapsed());
    finalized(&conn);
    conn.execute_batch("ANALYZE").unwrap();
    let t = std::time::Instant::now();
    conn.execute_batch("BEGIN").unwrap();
    join_media_flows(&conn).unwrap();
    conn.execute_batch("COMMIT").unwrap();
    println!("media join alone {:?}", t.elapsed());
    let joined: i64 = conn
        .query_row("SELECT sum(flow_count) FROM sip_media", [], |r| r.get(0))
        .unwrap();
    println!("media joined to {joined} flows");
    print_plans(&conn);
    let total = calls * 4 * S;
    for (name, range) in [
        ("whole", None),
        ("1 h", TimeRange::new(total / 2, total / 2 + 3_600 * S)),
        ("half", TimeRange::new(total / 4, total * 3 / 4)),
    ] {
        let median = |f: &mut dyn FnMut()| {
            f();
            let mut runs: Vec<std::time::Duration> = (0..5)
                .map(|_| {
                    let t = std::time::Instant::now();
                    f();
                    t.elapsed()
                })
                .collect();
            runs.sort();
            runs[2]
        };
        let stats_time = median(&mut || {
            stats(&conn, 10, range).unwrap();
        });
        let counters_time = median(&mut || {
            buckets::message_stats(&conn, 10, range, &mut SipStatsRows::default()).unwrap();
        });
        let before_time = median(&mut || {
            scanned_message_stats(&conn, 10, range, &mut SipStatsRows::default()).unwrap();
        });
        println!(
            "{name}: message counters by bucket {counters_time:?}, by the messages (before \
             P6.5) {before_time:?}"
        );
        let t = std::time::Instant::now();
        let filter = SipMessageFilter {
            range,
            ..SipMessageFilter::default()
        };
        messages_page(&conn, &filter, &PageRequest::first(200)).unwrap();
        count_messages(&conn, &filter).unwrap();
        let messages_time = t.elapsed();
        let t = std::time::Instant::now();
        let dialogs = SipDialogFilter {
            kind: Some(DialogType::Call),
            range,
            ..SipDialogFilter::default()
        };
        dialogs_page(&conn, &dialogs, &PageRequest::first(200)).unwrap();
        count_dialogs(&conn, &dialogs).unwrap();
        let dialogs_time = t.elapsed();
        let t = std::time::Instant::now();
        let registers = SipDialogFilter {
            kind: Some(DialogType::Register),
            q: Some("reg-4".to_owned()),
            range,
            ..SipDialogFilter::default()
        };
        dialogs_page(&conn, &registers, &PageRequest::first(200)).unwrap();
        count_dialogs(&conn, &registers).unwrap();
        let search_time = t.elapsed();
        let t = std::time::Instant::now();
        scanners(&conn, 50, range).unwrap();
        let scanners_time = t.elapsed();
        println!(
            "{name}: stats {stats_time:?}, messages {messages_time:?}, calls {dialogs_time:?}, \
             register search {search_time:?}, scanners {scanners_time:?}"
        );
    }
}

/// A status keeps the reason phrase of its latest response with one, whatever their counts, in
/// the counters by bucket (minute, hour, day) as in the messages.
#[test]
fn a_status_shows_the_reason_of_its_latest_response() {
    let conn = db();
    let at = |ts: i64, reason: Option<&str>| {
        let mut r = response(ts, 2, 3, 486, "INVITE", &format!("c{ts}"));
        r.reason = reason.map(str::to_owned);
        r.insert(&conn).unwrap();
    };
    // Many "Busy" on the first day, then one "Busy Here", then a response without phrase.
    for i in 0..5 {
        at(H + i * S, Some("Busy"));
    }
    at(D + 2 * H, Some("Busy Here"));
    at(D + 3 * H, None);
    // Same time: the greatest phrase.
    let mut r = response(2 * D, 2, 3, 404, "INVITE", "x1");
    r.reason = Some("Not Found".to_owned());
    r.insert(&conn).unwrap();
    r.call_id = Some("x2".to_owned());
    r.reason = Some("Nobody".to_owned());
    r.insert(&conn).unwrap();
    finalized(&conn);
    for range in [
        None,
        TimeRange::new(0, 3 * D),
        TimeRange::new(H + 1, 2 * D + 1),
    ] {
        let mut by_bucket = SipStatsRows::default();
        buckets::message_stats(&conn, 10, range, &mut by_bucket).unwrap();
        let mut scanned = SipStatsRows::default();
        scanned_message_stats(&conn, 10, range, &mut scanned).unwrap();
        assert_eq!(by_bucket, scanned, "{range:?}");
        let reason = |status: u16| {
            by_bucket
                .statuses
                .iter()
                .find(|s| s.0 == status)
                .map(|s| s.1.clone())
        };
        assert_eq!(reason(486).as_deref(), Some("Busy Here"), "{range:?}");
        assert_eq!(reason(404).as_deref(), Some("Not Found"), "{range:?}");
    }
    // Before the second day: the phrase of the first.
    let mut first = SipStatsRows::default();
    buckets::message_stats(&conn, 10, TimeRange::new(0, D), &mut first).unwrap();
    assert_eq!(first.statuses, vec![(486, "Busy".to_owned(), 5)]);
}
