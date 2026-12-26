use std::net::{IpAddr, Ipv4Addr};

use netsift_flow::{Direction, Endpoint, FlowId, FlowKey, StreamCtx};

use super::*;

fn key(client_port: u16, server_port: u16) -> FlowKey {
    FlowKey {
        proto: 6,
        client: Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            port: client_port,
        },
        server: Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            port: server_port,
        },
    }
}

fn ctx(gap: u64) -> StreamCtx {
    StreamCtx {
        ts_ns: 0,
        chunk_id: 0,
        frame: 0,
        id: FlowId(1),
        key: key(50_000, 2121),
        gap_before: gap,
    }
}

/// An exchange: `(direction, bytes)`.
type Exchange<'a> = [(Direction, &'a [u8])];

const S: Direction = Direction::ToClient;
const C: Direction = Direction::ToServer;

/// Runs an exchange through a replaying sniffer: final state, and number of segments kept.
fn sniff(exchange: &Exchange<'_>) -> (Sniff, usize) {
    let mut s = TcpSniffer::replaying();
    let mut state = Sniff::Pending;
    for (dir, data) in exchange {
        state = s.push(&ctx(0), *dir, data);
    }
    (state, s.take_replay(&ctx(0)).segments().count())
}

fn detected(proto: AppProto, server_dir: Direction) -> Sniff {
    Sniff::Detected(Verdict { proto, server_dir })
}

#[test]
fn greeting_protocols_need_greeting_command_and_reply() {
    let cases: [(&Exchange<'_>, AppProto); 6] = [
        (
            &[
                (S, b"220 Welcome\r\n"),
                (C, b"USER alice\r\n"),
                (S, b"331 Password\r\n"),
            ],
            AppProto::Ftp,
        ),
        (
            &[
                (S, b"220-Hello\r\n220-there\r\n220 ready\r\n"),
                (C, b"AUTH TLS\r\n"),
                (S, b"234 go\r\n"),
            ],
            AppProto::Ftp,
        ),
        (
            &[
                (S, b"220 mx.example ESMTP\r\n"),
                (C, b"EHLO ws\r\n"),
                (S, b"250-mx\r\n250 OK\r\n"),
            ],
            AppProto::Smtp,
        ),
        (
            &[
                (S, b"+OK POP3 ready\r\n"),
                (C, b"CAPA\r\n"),
                (S, b"+OK\r\nUSER\r\n.\r\n"),
            ],
            AppProto::Pop3,
        ),
        (
            &[
                (S, b"* OK [CAPABILITY IMAP4rev1] ready\r\n"),
                (C, b"a1 LOGIN u p\r\n"),
                (S, b"a1 OK done\r\n"),
            ],
            AppProto::Imap,
        ),
        (
            &[
                (S, b"* OK ready\r\n"),
                (C, b"x STARTTLS\r\n"),
                (S, b"x OK Begin TLS\r\n"),
            ],
            AppProto::Imap,
        ),
    ];
    for (exchange, proto) in cases {
        let (state, kept) = sniff(exchange);
        assert_eq!(state, detected(proto, S), "{exchange:?}");
        // Every segment before the deciding one is kept for the replay.
        assert_eq!(kept, exchange.len() - 1);
        // One step less: still pending.
        assert_eq!(sniff(&exchange[..exchange.len() - 1]).0, Sniff::Pending);
    }
}

#[test]
fn greeting_protocols_reject_mismatches() {
    let cases: [&Exchange<'_>; 9] = [
        // SMTP greeting, FTP command; FTP greeting, SMTP command.
        &[
            (S, b"220 mx ESMTP Postfix\r\n"),
            (C, b"USER a\r\n"),
            (S, b"331 x\r\n"),
        ],
        &[
            (S, b"220 FTP server\r\n"),
            (C, b"EHLO a\r\n"),
            (S, b"250 x\r\n"),
        ],
        // Unknown command, reply of another protocol, command before the greeting.
        &[(S, b"220 hi\r\n"), (C, b"HELLO\r\n"), (S, b"200 x\r\n")],
        &[(S, b"220 hi\r\n"), (C, b"USER a\r\n"), (S, b"+OK\r\n")],
        &[(C, b"USER a\r\n"), (S, b"220 hi\r\n"), (S, b"331 x\r\n")],
        // POP3 greeting answered like SMTP; IMAP command without a tag.
        &[
            (S, b"+OK ready\r\n"),
            (C, b"USER a\r\n"),
            (S, b"250 ok\r\n"),
        ],
        &[
            (S, b"* OK ready\r\n"),
            (C, b"LOGIN a b\r\n"),
            (S, b"* OK\r\n"),
        ],
        // Binary after a greeting-like start; control bytes in a line.
        &[(S, b"220 \x00\x01\x02\r\n")],
        &[(S, b"+OK\r\n"), (C, b"USER \x1b[31m\r\n")],
    ];
    for exchange in cases {
        assert_eq!(sniff(exchange).0, Sniff::Rejected, "{exchange:?}");
    }
}

#[test]
fn client_first_protocols() {
    let register =
        b"REGISTER sip:example.test SIP/2.0\r\nVia: SIP/2.0/TCP 10.0.0.1:5070;branch=z9hG4bK1\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@example.test>;tag=1\r\nTo: <sip:alice@example.test>\r\n\
Call-ID: abc@10.0.0.1\r\nCSeq: 1 REGISTER\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(sniff(&[(C, register)]).0, detected(AppProto::Sip, S));
    // Split anywhere: pending, then detected.
    let (a, b) = register.split_at(40);
    assert_eq!(sniff(&[(C, a), (C, b)]), (detected(AppProto::Sip, S), 1));
    // HTTP, Redis, TLS, random binary.
    for first in [
        &b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..],
        b"*1\r\n$4\r\nPING\r\n",
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03",
        b"\x00\x00\x00\x2c\xfeSMB",
        b"hello world\r\n",
    ] {
        assert_eq!(sniff(&[(C, first)]).0, Sniff::Rejected, "{first:?}");
    }
}

#[test]
fn ldap_needs_its_response() {
    let bind = b"\x30\x13\x02\x01\x01\x60\x0e\x02\x01\x03\x04\x05cn=me\x80\x02pw";
    let response = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00";
    assert_eq!(sniff(&[(C, bind)]).0, Sniff::Pending);
    assert_eq!(
        sniff(&[(C, bind), (S, response)]).0,
        detected(AppProto::Ldap, S)
    );
    // The server answering in the direction of the flow key's client: swapped verdict.
    let (state, _) = sniff(&[(S, bind), (C, response)]);
    assert_eq!(state, detected(AppProto::Ldap, C));
    assert!(matches!(state, Sniff::Detected(v) if v.swapped()));
}

/// HTTP/2 with prior knowledge: the client preface and `SETTINGS`, then the server's `SETTINGS`.
#[test]
fn h2c_needs_both_prefaces() {
    // Preface, SETTINGS with one setting (6 bytes), then the start of a HEADERS frame.
    let mut client = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    client.extend([0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100]);
    client.extend([0, 0, 5, 1, 4, 0, 0, 0, 1]);
    let server = [0u8, 0, 0, 4, 0, 0, 0, 0, 0];
    assert_eq!(sniff(&[(C, &client)]).0, Sniff::Pending);
    assert_eq!(
        sniff(&[(C, &client), (S, &server)]),
        (detected(AppProto::Http, S), 1)
    );
    // Cut anywhere in the preface: pending until whole.
    let (a, b) = client.split_at(10);
    assert_eq!(sniff(&[(C, a)]).0, Sniff::Pending);
    assert_eq!(
        sniff(&[(C, a), (C, b), (S, &server)]).0,
        detected(AppProto::Http, S)
    );
    // The server's SETTINGS cut in two.
    assert_eq!(
        sniff(&[(C, &client), (S, &server[..4]), (S, &server[4..])]).0,
        detected(AppProto::Http, S)
    );
    // A wrong preface, a client frame that is not SETTINGS, a server that answers otherwise
    // (an acknowledgement, a HTTP/1.1 reply).
    let mut bad = client.clone();
    bad[5] = b'X';
    assert_eq!(sniff(&[(C, &bad), (S, &server)]).0, Sniff::Rejected);
    let mut headers_first = client.clone();
    headers_first[27] = 1;
    assert_eq!(
        sniff(&[(C, &headers_first), (S, &server)]).0,
        Sniff::Rejected
    );
    let mut odd = client.clone();
    odd[26] = 5;
    assert_eq!(sniff(&[(C, &odd), (S, &server)]).0, Sniff::Rejected);
    let ack = [0u8, 0, 0, 4, 1, 0, 0, 0, 0];
    assert_eq!(sniff(&[(C, &client), (S, &ack)]).0, Sniff::Rejected);
    assert_eq!(
        sniff(&[(C, &client), (S, b"HTTP/1.1 400 Bad\r\n")]).0,
        Sniff::Rejected
    );
    // A SIP request whose method starts like the preface is still SIP.
    let prack =
        b"PRACK sip:b@example.test SIP/2.0\r\nVia: SIP/2.0/TCP 10.0.0.1:5070;branch=z9hG4bK2\r\n\
Max-Forwards: 70\r\nFrom: <sip:a@example.test>;tag=1\r\nTo: <sip:b@example.test>;tag=2\r\n\
Call-ID: abc@10.0.0.1\r\nCSeq: 2 PRACK\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(sniff(&[(C, prack)]).0, detected(AppProto::Sip, S));
}

#[test]
fn gaps_bounds_and_finality() {
    let mut s = TcpSniffer::new();
    assert_eq!(s.push(&ctx(5), S, b"220 x\r\n"), Sniff::Rejected);
    assert_eq!(s.push(&ctx(0), C, b"USER a\r\n"), Sniff::Rejected);
    // A greeting line that never ends.
    let mut s = TcpSniffer::replaying();
    assert_eq!(s.push(&ctx(0), S, b"220 "), Sniff::Pending);
    assert_eq!(s.push(&ctx(0), S, &[b'a'; 600]), Sniff::Rejected);
    assert_eq!(s.take_replay(&ctx(0)).segments().count(), 0);
    // Too much data while pending (a SIP head without its end).
    let mut s = TcpSniffer::new();
    let mut head = b"OPTIONS sip:x SIP/2.0\r\n".to_vec();
    while head.len() <= MAX_SNIFF {
        head.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    assert_eq!(s.push(&ctx(0), C, &head), Sniff::Rejected);
    // A verdict is final.
    let mut s = TcpSniffer::new();
    s.push(&ctx(0), S, b"220 x\r\n");
    s.push(&ctx(0), C, b"USER a\r\n");
    assert_eq!(s.push(&ctx(0), S, b"331 x\r\n"), detected(AppProto::Ftp, S));
    assert_eq!(s.push(&ctx(9), S, b"garbage"), detected(AppProto::Ftp, S));
}

#[test]
fn ports_and_sniffable_flows() {
    assert!(sniffable(&key(50_000, 2121)));
    assert!(!sniffable(&key(50_000, 21)));
    assert!(!sniffable(&key(50_000, 443)));
    let udp = FlowKey {
        proto: 17,
        ..key(50_000, 2121)
    };
    assert!(!sniffable(&udp));
    let v = text_proto_by_port(&key(50_000, 587)).unwrap();
    assert_eq!((v.proto, v.server_dir), (AppProto::Smtp, S));
    let v = text_proto_by_port(&key(143, 50_000)).unwrap();
    assert_eq!((v.proto, v.server_dir), (AppProto::Imap, C));
    assert_eq!(text_proto_by_port(&key(50_000, 20)), None);
    assert_eq!(text_proto_by_port(&key(50_000, 80)), None);
}

#[test]
fn hostile_bytes_never_panic() {
    let samples: [&[u8]; 6] = [
        b"220 a\r\nUSER\r\n",
        b"* OK\r\n",
        b"\x30\x84\xff\xff\xff\xff",
        b"INVITE sip:a SIP/2.0\r\nContent-Length: 99999999\r\n\r\n",
        b"+OK\n",
        b"\r\n\r\n\r\n",
    ];
    for a in samples {
        for b in samples {
            for split in 0..a.len() {
                let mut s = TcpSniffer::replaying();
                s.push(&ctx(0), S, &a[..split]);
                s.push(&ctx(0), C, b);
                s.push(&ctx(0), S, &a[split..]);
                let _ = s.take_replay(&ctx(0)).segments().count();
            }
        }
    }
}

#[test]
fn table_replays_and_remembers() {
    let mut t = SniffTable::replaying();
    assert!(matches!(t.push(&ctx(0), S, b"220 hi\r\n"), Sniffed::Skip));
    assert!(matches!(t.push(&ctx(0), C, b"USER a\r\n"), Sniffed::Skip));
    match t.push(&ctx(0), S, b"331 x\r\n") {
        Sniffed::Decided { verdict, replay } => {
            assert_eq!(verdict.proto, AppProto::Ftp);
            let data: Vec<&[u8]> = replay.segments().map(|(_, _, d)| d).collect();
            assert_eq!(data, [&b"220 hi\r\n"[..], b"USER a\r\n"]);
            assert_eq!(replay.stream(S), b"220 hi\r\n331 x\r\n");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        t.push(&ctx(0), C, b"PASS b\r\n"),
        Sniffed::Known(_)
    ));
    // A deciding delivery larger than the table budget still decides.
    let mut t = SniffTable::replaying();
    let _ = t.push(&ctx(0), S, b"220 hi\r\n");
    let _ = t.push(&ctx(0), C, b"USER a\r\n");
    let mut reply = b"331 x\r\n".to_vec();
    reply.resize(2 * MAX_TABLE_BYTES, b'z');
    assert!(matches!(
        t.push(&ctx(0), S, &reply),
        Sniffed::Decided { .. }
    ));
    assert_eq!(t.verdict(FlowId(1)).map(|v| v.proto), Some(AppProto::Ftp));
    t.remove(FlowId(1));
    assert_eq!(t.verdict(FlowId(1)), None);
    // Rejected flows stay rejected; flows with a well-known port are never sniffed.
    let mut t = SniffTable::new();
    assert!(matches!(
        t.push(&ctx(0), C, b"GET / HTTP/1.1\r\n"),
        Sniffed::Skip
    ));
    assert!(matches!(t.push(&ctx(0), S, b"220 hi\r\n"), Sniffed::Skip));
    let mut web = ctx(0);
    web.key = key(50_000, 80);
    assert!(matches!(t.push(&web, S, b"220 hi\r\n"), Sniffed::Skip));
    assert_eq!(t.flows.len(), 1);
}

fn ctx_of(id: i64) -> StreamCtx {
    StreamCtx {
        id: FlowId(id),
        ..ctx(0)
    }
}

/// A greeting of 15 continuation lines of 500 bytes, waiting for its last line (7 755 bytes).
fn long_greeting() -> Vec<u8> {
    let mut g = Vec::new();
    for _ in 0..15 {
        g.extend_from_slice(b"220-");
        g.extend_from_slice(&[b'a'; 500]);
        g.extend_from_slice(b"\r\n");
    }
    g
}

/// Applications of the rules (`evaluations`) stay bounded whatever the cut into segments: data
/// of the side the decision does not wait for, and line ends of keep-alives, do not apply them
/// again. Before, each segment holding a line end did (8 191 for the first case).
#[test]
fn hostile_segments_apply_the_rules_a_bounded_number_of_times() {
    // A pending greeting (one segment, then one byte at a time), then 8 191 client line ends,
    // one per segment, which cannot move the decision on.
    for one_byte in [false, true] {
        let mut s = TcpSniffer::new();
        if one_byte {
            for b in long_greeting() {
                assert_eq!(s.push(&ctx(0), S, &[b]), Sniff::Pending);
            }
        } else {
            assert_eq!(s.push(&ctx(0), S, &long_greeting()), Sniff::Pending);
        }
        let greeting = s.evaluations;
        let mut state = Sniff::Pending;
        for _ in 0..MAX_SNIFF - 1 {
            state = s.push(&ctx(0), C, b"\n");
            if state != Sniff::Pending {
                break;
            }
        }
        eprintln!(
            "greeting one byte at a time: {one_byte}, evaluations: {greeting} then {}",
            s.evaluations
        );
        // One per byte of the greeting's prefix (`220-`), then one per server line end and per
        // 512 bytes, at most.
        let bound = 4 + 15 + long_greeting().len() / text::MAX_LINE;
        assert!(greeting <= bound, "{greeting} > {bound}");
        assert!(s.evaluations - greeting <= 20, "{}", s.evaluations);
        // A segment-merging replaying sniffer rejects as soon as the client speaks.
        assert!(matches!(state, Sniff::Pending | Sniff::Rejected));
    }
    // SIP keep-alives: 8 192 line ends, one per segment.
    let mut s = TcpSniffer::new();
    let mut state = Sniff::Pending;
    for _ in 0..MAX_SNIFF {
        state = s.push(&ctx(0), C, b"\n");
        if state != Sniff::Pending {
            break;
        }
    }
    eprintln!("keep-alives: evaluations {}", s.evaluations);
    assert_eq!(state, Sniff::Rejected);
    assert!(s.evaluations <= 4, "{}", s.evaluations);
    // A SIP head of many short header lines: applied on its first line and its blank line.
    let mut s = TcpSniffer::new();
    s.push(&ctx(0), C, b"OPTIONS sip:a@example.test SIP/2.0\r\n");
    for _ in 0..1000 {
        assert_eq!(s.push(&ctx(0), C, b"X: y\r\n"), Sniff::Pending);
    }
    assert!(s.evaluations <= 2 + 5000 / 512 + 1, "{}", s.evaluations);
}

/// A hostile connection cut into one-byte segments: a long pending greeting, then a client that
/// sends without ending its line. The segments kept, the bytes buffered and the time spent are
/// bounded.
#[test]
fn one_byte_segments_are_bounded_in_memory() {
    let mut s = TcpSniffer::replaying();
    let mut peak = 0;
    for b in long_greeting() {
        assert_eq!(s.push(&ctx(0), S, &[b]), Sniff::Pending);
        peak = peak.max(s.heap_size());
    }
    let mut state = Sniff::Pending;
    for _ in 0..MAX_SNIFF {
        state = s.push(&ctx(0), C, b"x");
        peak = peak.max(s.heap_size());
        if state != Sniff::Pending {
            break;
        }
    }
    assert_eq!(state, Sniff::Rejected);
    assert!(peak <= 2 * MAX_SNIFF + MAX_SEGMENTS * 64 + 256, "{peak}");
    // Alternating one-byte segments: rejected once the segments run out.
    let mut s = TcpSniffer::replaying();
    let mut state = Sniff::Pending;
    for i in 0..10 * MAX_SEGMENTS {
        state = s.push(&ctx(0), if i % 2 == 0 { S } else { C }, b"2");
        if state != Sniff::Pending {
            break;
        }
    }
    assert_eq!(state, Sniff::Rejected);
    eprintln!(
        "pending sniffer peak heap: {peak} bytes; sizes: sniffer {}, segment position {}, \
         table entry {}, starttls {}",
        size_of::<TcpSniffer>(),
        size_of::<Kept>(),
        size_of::<(FlowId, Entry)>(),
        size_of::<starttls::Starttls>(),
    );
}

/// A sniffer that replays and one that does not reach the same verdict, also past
/// [`MAX_SEGMENTS`]: a greeting of 16 lines in 96 segments, then a command and its reply.
#[test]
fn replaying_or_not_gives_the_same_verdict() {
    let mut greeting = Vec::new();
    for _ in 0..15 {
        greeting.extend_from_slice(b"220-hello\r\n");
    }
    greeting.extend_from_slice(b"220 ready\r\n");
    let pieces: Vec<&[u8]> = greeting.chunks(2).collect();
    assert!(pieces.len() > MAX_SEGMENTS);
    let mut states = Vec::new();
    for mut s in [TcpSniffer::new(), TcpSniffer::replaying()] {
        for piece in &pieces {
            s.push(&ctx(0), S, piece);
        }
        s.push(&ctx(0), C, b"USER bob\r\n");
        states.push(s.push(&ctx(0), S, b"331 ok\r\n"));
    }
    assert_eq!(states[0], states[1]);
    assert_eq!(states[0], Sniff::Rejected);
}

/// The segments merged beyond [`MAX_SEGMENTS`] still replay every byte in order (a SIP
/// request sent one byte at a time).
#[test]
fn merged_segments_replay_every_byte() {
    let message: &[u8] = b"OPTIONS sip:a@example.test SIP/2.0\r\n\
        Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
        From: <sip:b@example.test>;tag=1\r\n\
        To: <sip:a@example.test>\r\n\
        Call-ID: x1\r\n\
        CSeq: 1 OPTIONS\r\n\
        Content-Length: 0\r\n\r\n";
    let (head, last) = message.split_at(message.len() - 1);
    let mut s = TcpSniffer::replaying();
    for (frame, b) in (0u64..).zip(head) {
        let at = StreamCtx { frame, ..ctx(0) };
        assert_eq!(s.push(&at, C, &[*b]), Sniff::Pending);
    }
    assert_eq!(s.push(&ctx(0), C, last), detected(AppProto::Sip, S));
    let replay = s.take_replay(&ctx(0));
    assert_eq!(replay.segments().count(), MAX_SEGMENTS);
    // A merged segment carries the context of its last piece, as a reassembled one.
    let frames: Vec<u64> = replay.segments().map(|(c, _, _)| c.frame).collect();
    assert_eq!(frames.first(), Some(&0));
    assert_eq!(frames.last(), Some(&(head.len() as u64 - 1)));
    let client: Vec<u8> = replay
        .segments()
        .flat_map(|(_, _, d)| d.iter().copied())
        .collect();
    assert_eq!(client, head);
    assert_eq!(replay.stream(C), message);
}

/// A table never holds more than [`MAX_PENDING`] sniffers nor [`MAX_TABLE_BYTES`] bytes: the
/// flows beyond are not recognized, the others still are.
#[test]
fn table_bounds_flows_and_bytes() {
    let mut t = SniffTable::replaying();
    for id in 0..i64::try_from(MAX_PENDING).unwrap() + 10 {
        let _ = t.push(&ctx_of(id), S, b"220 ");
    }
    assert_eq!(t.load().0, MAX_PENDING);
    assert!(!t.is_pending(FlowId(i64::try_from(MAX_PENDING).unwrap() + 5)));
    t.clear();
    let greeting = long_greeting();
    let flows = 2 * MAX_TABLE_BYTES / greeting.len();
    let mut kept = 0;
    for id in 0..i64::try_from(flows).unwrap() {
        let _ = t.push(&ctx_of(id), S, &greeting);
        kept += usize::from(t.is_pending(FlowId(id)));
        assert!(t.load().1 <= MAX_TABLE_BYTES);
    }
    assert!(
        kept < flows && kept >= MAX_TABLE_BYTES / greeting.len() - 1,
        "{kept}"
    );
    // Ending flows frees their bytes.
    for id in 0..i64::try_from(flows).unwrap() {
        t.remove(FlowId(id));
    }
    assert_eq!(t.load(), (0, 0));
}

#[test]
fn udp_flows_are_tried_a_few_times() {
    let mut u = UdpTries::new();
    let mut calls = 0;
    for _ in 0..10 {
        let _ = u.check(FlowId(1), || {
            calls += 1;
            None::<()>
        });
    }
    assert_eq!(calls, usize::from(UDP_TRIES));
    // Once recognized, every datagram is examined.
    let mut calls = 0;
    for i in 0..10 {
        let _ = u.check(FlowId(2), || {
            calls += 1;
            (i == 0).then_some(())
        });
    }
    assert_eq!(calls, 10);
    u.remove(FlowId(1));
    assert!(u.check(FlowId(1), || Some(())).is_some());
}
