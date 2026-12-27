//! Tests of the SIP analyzer on the synthetic showcase (`netsift_fixtures::sip`).

use std::fmt::Write as _;

use netsift_fixtures::Scenario;
use netsift_fixtures::sip::{self as fx, sip_hosts};

use super::{SipAnalyzer, SipRecord, SipTransport};
use crate::MessagingConfig;
use crate::record::{Credential, MessagingRecord, SecretState};
use crate::testutil;

fn run(sc: &Scenario) -> (Vec<SipRecord>, Vec<Credential>) {
    let mut analyzer = SipAnalyzer::new(&MessagingConfig::default());
    let records = testutil::run(&mut analyzer, sc.packets());
    let mut sip = Vec::new();
    let mut creds = Vec::new();
    for r in records {
        match r {
            MessagingRecord::Sip(s) => sip.push(*s),
            MessagingRecord::Credential(c) => creds.push(c),
            MessagingRecord::SipRtp(_) => {}
            other => panic!("unexpected record {other:?}"),
        }
    }
    (sip, creds)
}

#[test]
fn showcase_messages_are_all_recorded() {
    let mut sc = Scenario::new();
    let n = fx::sip_showcase(&mut sc);
    let (sip, _) = run(&sc);
    assert_eq!(sip.len(), n.messages());
    assert_eq!(
        sip.iter().filter(|r| r.message.is_request()).count(),
        n.requests
    );
    assert_eq!(
        sip.iter()
            .filter(|r| r.scanner == Some("SIPVicious"))
            .count(),
        n.scanner
    );
    // RTP is never taken for SIP.
    assert!(sip.iter().all(|r| r.src.port == fx::PORT
        || r.dst.port == fx::PORT
        || r.src.port == fx::SCANNER_PORT));
    // Every UDP message carries its flow.
    assert!(sip.iter().all(|r| r.flow_id.is_some()));
}

#[test]
fn tcp_messages_are_framed_across_segments() {
    let mut sc = Scenario::new();
    fx::sip_tcp_call(&mut sc, fx::CALL_TCP, &fx::carol_phone(), &fx::pbx_party());
    let (sip, _) = run(&sc);
    let kinds: Vec<String> = sip
        .iter()
        .map(|r| {
            assert_eq!(r.transport, SipTransport::Tcp);
            match r.message.status() {
                Some(s) => format!("{s} {}", r.message.method().unwrap_or("-")),
                None => r.message.method().unwrap_or("-").to_owned(),
            }
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "INVITE",
            "100 INVITE",
            "180 INVITE",
            "200 INVITE",
            "ACK",
            "BYE",
            "200 BYE"
        ]
    );
    let invite = &sip[0];
    assert_eq!(invite.src.ip, sip_hosts::carol().ip);
    assert_eq!(invite.dst.port, fx::PORT);
    assert!(invite.message.sdp.is_some());
    assert!(invite.message.size > 200, "split over several segments");
    // The 180 came in the same segment as the 100; the 200 answer goes server -> client.
    assert_eq!(sip[2].src.ip, sip_hosts::pbx().ip);
}

#[test]
fn a_gap_or_garbage_abandons_the_direction() {
    use netsift_fixtures::scenario::TcpOptions;
    let mut sc = Scenario::new();
    let mut tcp = sc.tcp_open(
        sip_hosts::alice(),
        sip_hosts::pbx(),
        &TcpOptions::new(fx::PORT),
    );
    tcp.client_send(b"\x16\x03\x01\x00\x05hello");
    tcp.client_send(b"OPTIONS sip:a SIP/2.0\r\nContent-Length: 0\r\n\r\n");
    tcp.server_send(b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n");
    tcp.close();
    let (sip, _) = run(&sc);
    // The client side starts with TLS-like bytes: abandoned; the server side is still read.
    assert_eq!(sip.len(), 1);
    assert_eq!(sip[0].message.status(), Some(200));
}

#[test]
fn digest_authorization_becomes_a_metadata_only_credential() {
    let mut sc = Scenario::new();
    fx::sip_register(
        &mut sc,
        fx::CALL_REGISTER,
        &fx::alice_phone(),
        &fx::pbx_party(),
    );
    let (sip, creds) = run(&sc);
    assert_eq!(sip.len(), 4);
    assert_eq!(sip[1].message.challenge_realm.as_deref(), Some(fx::REALM));
    assert_eq!(creds.len(), 1);
    let c = &creds[0];
    assert_eq!((c.source_protocol, c.kind), ("sip", "sip-digest"));
    assert_eq!(c.secret_state, SecretState::MetadataOnly);
    assert_eq!(c.username.as_deref(), Some("201"));
    assert_eq!(c.domain.as_deref(), Some(fx::REALM));
    assert_eq!((c.secret.as_ref(), c.hashcat_line.as_ref()), (None, None));
    assert_eq!(c.client.unwrap().ip, sip_hosts::alice().ip);
    let keys: Vec<&str> = c.details.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["method", "uri", "algorithm", "header"]);
}

#[test]
fn showcase_records_snapshot() {
    let mut sc = Scenario::new();
    fx::sip_showcase(&mut sc);
    let (sip, creds) = run(&sc);
    let mut s = String::new();
    for r in &sip {
        let m = &r.message;
        let first = match m.status() {
            Some(code) => format!("{code} ({})", m.method().unwrap_or("-")),
            None => m.method().unwrap_or("-").to_owned(),
        };
        let media: Vec<String> = m
            .sdp
            .as_ref()
            .map(|sdp| {
                sdp.media
                    .iter()
                    .map(|x| {
                        let addr = sdp.address(x).map_or("-".to_owned(), |a| a.to_string());
                        format!("{} {addr}:{} {}", x.media, x.port, x.codecs.join("/"))
                    })
                    .collect()
            })
            .unwrap_or_default();
        writeln!(
            s,
            "{} {} {}:{} -> {}:{} {first} call={} cseq={} from={} to={} agent={} scanner={} media=[{}] size={} trunc={}",
            r.ts,
            r.transport.as_str(),
            r.src.ip,
            r.src.port,
            r.dst.ip,
            r.dst.port,
            m.call_id.as_deref().map_or("-", |c| c.get(..c.len().min(40)).unwrap_or(c)),
            m.cseq.map_or("-".to_owned(), |c| c.to_string()),
            m.from.uri.as_deref().unwrap_or("-"),
            m.to.uri.as_deref().unwrap_or("-"),
            m.software().map_or("-", |a| a.get(..a.len().min(24)).unwrap_or(a)),
            r.scanner.unwrap_or("-"),
            media.join(", "),
            m.size,
            m.headers_truncated,
        )
        .unwrap();
    }
    for c in &creds {
        writeln!(s, "credential {c:?}").unwrap();
    }
    insta::assert_snapshot!(s);
}

#[test]
fn a_large_delivery_is_framed_in_pieces_not_abandoned() {
    use crate::analyzer::Analyzer as _;
    use netsift_flow::{Direction, Endpoint, FlowId, FlowKey, StreamCtx};
    let key = FlowKey {
        proto: 6,
        client: Endpoint {
            ip: sip_hosts::alice().ip,
            port: 50_000,
        },
        server: Endpoint {
            ip: sip_hosts::pbx().ip,
            port: fx::PORT,
        },
    };
    let ctx = StreamCtx {
        ts_ns: 1,
        chunk_id: 0,
        frame: 0,
        id: FlowId(7),
        key,
        gap_before: 0,
    };
    let one = b"OPTIONS sip:pbx SIP/2.0\r\nCall-ID: x\r\nContent-Length: 0\r\n\r\n";
    // 2 MiB at once (the reassembler may deliver up to its per-flow buffer).
    let count = 32 * netsift_dissect::sip::MAX_MESSAGE / one.len();
    let data: Vec<u8> = one
        .iter()
        .copied()
        .cycle()
        .take(one.len() * count)
        .collect();
    let mut analyzer = SipAnalyzer::new(&MessagingConfig::default());
    let mut out = Vec::new();
    analyzer.on_stream(&ctx, Direction::ToServer, &data, &mut out);
    assert_eq!(out.len(), count, "{} bytes delivered at once", data.len());
    // Messages are emitted by batches: few are ever held at once.
    assert!(analyzer.peak_pending <= super::analyzer::FRAME_BATCH);
    assert!(analyzer.peak_pending > 0);
}

#[test]
fn sip_off_port_5060_is_recognized_by_content() {
    let (a, b) = (sip_hosts::alice(), sip_hosts::pbx());
    let mut sc = Scenario::new();
    netsift_fixtures::detection::sip_tcp(&mut sc, a, b, 5080);
    netsift_fixtures::detection::sip_udp(&mut sc, (a, 40_100), (b, 5082));
    let (sip, _) = run(&sc);
    let seen: Vec<(SipTransport, u16, bool)> = sip
        .iter()
        .map(|r| {
            let request = r.message.is_request();
            let server = if request { r.dst.port } else { r.src.port };
            (r.transport, server, request)
        })
        .collect();
    assert_eq!(
        seen,
        [
            (SipTransport::Tcp, 5080, true),
            (SipTransport::Tcp, 5080, false),
            (SipTransport::Udp, 5082, true),
            (SipTransport::Udp, 5082, false),
        ]
    );
    // Look-alikes (a SIP-like first line without its headers) are not recorded.
    let mut sc = Scenario::new();
    netsift_fixtures::detection::look_alikes(&mut sc, a, b);
    assert_eq!(run(&sc).0.len(), 0);
}

#[test]
fn malformed_messages_never_keep_a_secret() {
    let mut sc = Scenario::new();
    fx::sip_malformed_secrets(&mut sc, &fx::alice_phone(), &fx::pbx_party());
    let (sip, creds) = run(&sc);
    assert_eq!(sip.len(), 5, "every message is recorded");
    let long = sip
        .iter()
        .find(|r| r.message.raw_truncated)
        .expect("the long message is cut");
    assert!(
        long.message.raw.ends_with("Reply-To: <sip:201:<masked>"),
        "{}",
        long.message.raw
    );
    for r in &sip {
        let shown = format!("{:?} {} {:?}", r, r.message.raw, r.message.start);
        for secret in fx::MALFORMED_SECRETS {
            // A bound may leave a prefix of a secret: none of five characters or more shows.
            assert!(!shown.contains(&secret[..5]), "{secret}: {shown}");
        }
    }
    for c in &creds {
        let shown = format!("{:?} {:?} {:?}", c.username, c.secret, c.details);
        for secret in fx::MALFORMED_SECRETS {
            assert!(!shown.contains(&secret[..5]), "{secret}: {shown}");
        }
    }
}

fn rtp_runs(sc: &Scenario) -> Vec<super::SipRtpRun> {
    let mut analyzer = SipAnalyzer::new(&MessagingConfig::default());
    testutil::run(&mut analyzer, sc.packets())
        .into_iter()
        .filter_map(|r| match r {
            MessagingRecord::SipRtp(run) => Some(run),
            _ => None,
        })
        .collect()
}

#[test]
fn sip_over_websocket_with_bearer_tokens() {
    use netsift_fixtures::sip_oauth as ox;
    let mut sc = Scenario::new();
    ox::sip_oauth_showcase(&mut sc);
    let (sip, creds) = run(&sc);
    let ws: Vec<&SipRecord> = sip
        .iter()
        .filter(|r| r.transport == SipTransport::Ws)
        .collect();
    // Three registrations of 4 messages, a MESSAGE after each of the two accepted ones. The chat
    // WebSocket (a SIP-looking text, subprotocol `chat`) is not SIP.
    assert_eq!(
        ws.len(),
        3 * 4 + 2,
        "{:?}",
        ws.iter().map(|r| r.message.method()).collect::<Vec<_>>()
    );
    assert!(
        ws.iter()
            .all(|r| r.dst.port == ox::WS_PORT || r.src.port == ox::WS_PORT)
    );
    // The fragmented first REGISTER is whole.
    let first = ws
        .iter()
        .find(|r| r.message.call_id.as_deref() == Some(ox::REGISTER_KC))
        .unwrap();
    assert_eq!(first.message.method(), Some("REGISTER"));
    assert_eq!(first.message.cseq, Some(1));
    assert_eq!(
        first.message.user_agent.as_deref(),
        Some("WebPhone/2.4 (WebRTC)")
    );
    // The challenge names the provider.
    let challenge = ws
        .iter()
        .find(|r| {
            r.message.status() == Some(401) && r.message.call_id.as_deref() == Some(ox::REGISTER_KC)
        })
        .unwrap();
    assert_eq!(challenge.provider.as_deref(), Some(ox::KC_HOST));
    let bc = challenge.message.bearer_challenge.as_ref().unwrap();
    assert_eq!(bc.scope.as_deref(), Some("openid sip"));
    // The authenticated REGISTER: claims, never the token.
    let token = ox::dave_token();
    let reg = ws
        .iter()
        .find(|r| r.bearer.is_some() && r.message.call_id.as_deref() == Some(ox::REGISTER_KC))
        .unwrap();
    let b = reg.bearer.as_ref().unwrap();
    assert!(b.jwt && !b.cut);
    assert_eq!(b.length, token.len());
    let claims = b.claims.as_ref().unwrap();
    assert_eq!(claims.preferred_username.as_deref(), Some("dave"));
    assert_eq!(claims.azp.as_deref(), Some("webphone"));
    assert_eq!(claims.iat, Some(ox::TOKEN_IAT));
    assert_eq!(reg.provider.as_deref(), Some(ox::KC_HOST));
    assert!(
        reg.message.bearer.is_none(),
        "the token is taken out of the record"
    );
    for r in &sip {
        let shown = format!("{r:?} {}", r.message.raw);
        assert!(!shown.contains(&token), "token in a record");
        assert!(
            !shown.contains(ox::OPAQUE_TOKEN),
            "opaque token in a record"
        );
    }
    // Credentials: three bearer tokens (two JWT, one opaque), masked as secrets.
    let bearer: Vec<&Credential> = creds.iter().filter(|c| c.kind == "sip-bearer").collect();
    assert_eq!(bearer.len(), 3);
    let dave = bearer
        .iter()
        .find(|c| c.username.as_deref() == Some("dave"))
        .unwrap();
    assert_eq!(dave.secret.as_deref(), Some(&token[..token.len().min(512)]));
    assert_eq!(dave.secret_state, SecretState::Plaintext);
    assert_eq!(dave.domain.as_deref(), Some(ox::KC_HOST));
    let detail = |c: &Credential, k: &str| {
        c.details
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(detail(dave, "token_format").as_deref(), Some("jwt"));
    assert_eq!(detail(dave, "header").as_deref(), Some("Authorization"));
    let erin = bearer
        .iter()
        .find(|c| c.username.as_deref() == Some("erin"))
        .unwrap();
    assert_eq!(
        detail(erin, "header").as_deref(),
        Some("Proxy-Authorization")
    );
    assert_eq!(erin.domain.as_deref(), Some(ox::SSO_HOST));
    let opaque = bearer.iter().find(|c| c.username.is_none()).unwrap();
    assert_eq!(opaque.secret.as_deref(), Some(ox::OPAQUE_TOKEN));
    assert_eq!(detail(opaque, "token_format").as_deref(), Some("opaque"));
    assert!(
        !format!("{opaque:?}").contains(ox::OPAQUE_TOKEN),
        "Debug redacts"
    );
}

#[test]
fn websocket_gaps_and_hostile_frames_never_panic() {
    use netsift_fixtures::sip_oauth as ox;
    let mut sc = Scenario::new();
    ox::ws_register_bearer(
        &mut sc,
        &ox::dave_phone(),
        ox::REGISTER_KC,
        "http://kc.example.test:8080/realms/voip",
        &ox::dave_token(),
        ox::Challenge::Www,
        true,
    );
    let full = run(&sc).0.len();
    assert_eq!(full, 5);
    // Every packet removed in turn (a reassembly hole), and every truncation: no panic, never
    // more messages than the whole connection.
    let packets = sc.packets().to_vec();
    for i in 0..packets.len() {
        let mut copy = packets.clone();
        copy.remove(i);
        let mut analyzer = SipAnalyzer::new(&MessagingConfig::default());
        let n = testutil::run(&mut analyzer, &copy)
            .iter()
            .filter(|r| matches!(r, MessagingRecord::Sip(_)))
            .count();
        assert!(n <= full, "packet {i} removed: {n} messages");
    }
}

#[test]
fn rtp_runs_split_calls_sharing_one_flow() {
    use netsift_fixtures::sip_oauth as ox;
    let mut sc = Scenario::new();
    ox::shared_rtp_calls(&mut sc);
    let runs = rtp_runs(&sc);
    // Two calls, two directions: four runs on one flow, with their exact packets.
    assert_eq!(runs.len(), 4, "{runs:?}");
    let flow = runs[0].flow_id;
    assert!(runs.iter().all(|r| r.flow_id == flow));
    let mut packets: Vec<(u32, u64)> = runs.iter().map(|r| (r.ssrc, r.packets)).collect();
    packets.sort_unstable();
    let (a, b) = (
        ox::SHARED_FIRST_PACKETS as u64,
        ox::SHARED_SECOND_PACKETS as u64,
    );
    assert_eq!(
        packets,
        [
            (0x5100_0001, a),
            (0x5100_0002, a),
            (0x5200_0001, b),
            (0x5200_0002, b)
        ]
    );
    // SIP messages and other UDP never make a run.
    let mut sc = Scenario::new();
    fx::sip_showcase(&mut sc);
    let runs = rtp_runs(&sc);
    assert_eq!(runs.len(), 2, "the complete call: one run each way");
    assert!(runs.iter().all(|r| r.packets == fx::RTP_PACKETS as u64));
}

#[test]
fn a_connection_that_is_not_sip_over_websocket_stays_ignored_until_its_end() {
    use super::ws::WsFlow;
    use crate::analyzer::Analyzer as _;
    use netsift_flow::{
        DirStats, Direction, EndReason, Endpoint, FlowCtx, FlowId, FlowKey, StreamCtx, TcpState,
    };
    let key = FlowKey {
        proto: 6,
        client: Endpoint {
            ip: sip_hosts::alice().ip,
            port: 50_001,
        },
        server: Endpoint {
            ip: sip_hosts::pbx().ip,
            port: 8080,
        },
    };
    let ctx = StreamCtx {
        ts_ns: 1,
        chunk_id: 0,
        frame: 0,
        id: FlowId(9),
        key,
        gap_before: 0,
    };
    let get = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n";
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let mut analyzer = SipAnalyzer::new(&MessagingConfig::default());
    let mut out = Vec::new();
    // Two requests on one keep-alive connection: decided once, then left alone.
    for _ in 0..2 {
        analyzer.on_stream(&ctx, Direction::ToServer, get, &mut out);
        analyzer.on_stream(&ctx, Direction::ToClient, ok, &mut out);
        assert!(matches!(analyzer.ws.get(&ctx.id), Some(WsFlow::Ignored)));
        assert_eq!(analyzer.ws_bytes, 0);
    }
    assert_eq!(out.len(), 0, "{out:?}");
    // The `chat` WebSocket of the showcase (subprotocol not `sip`), segment by segment.
    let mut sc = Scenario::new();
    netsift_fixtures::sip_oauth::not_sip_ws(&mut sc, sip_hosts::alice());
    let records = testutil::run(
        &mut SipAnalyzer::new(&MessagingConfig::default()),
        sc.packets(),
    );
    assert!(
        records
            .iter()
            .all(|r| !matches!(r, MessagingRecord::Sip(_))),
        "{records:?}"
    );
    // Its end forgets it.
    let flow = FlowCtx {
        id: ctx.id,
        key,
        first_ts_ns: 1,
        last_ts_ns: 2,
        to_server: DirStats::default(),
        to_client: DirStats::default(),
        tcp_state: Some(TcpState::Closed),
        end: EndReason::Closed,
    };
    analyzer.on_flow_end(&flow, &mut out);
    assert_eq!(analyzer.ws.len(), 0);
}

#[test]
fn digest_and_bearer_together_give_both_credentials_and_no_token_stays_in_the_text() {
    use netsift_fixtures::sip_oauth as ox;
    let token = ox::dave_token();
    let other = ox::erin_token();
    let register = format!(
        "REGISTER sip:pbx.example.test SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.20.0.21:5060;branch=z9hG4bKdb1\r\n\
         From: <sip:201@pbx.example.test>;tag=a\r\nTo: <sip:201@pbx.example.test>\r\n\
         Call-ID: both-1\r\nCSeq: 2 REGISTER\r\n\
         Authorization: Digest username=\"201\", realm=\"pbx\", nonce=\"n\", uri=\"sip:pbx\", response=\"r\"\r\n\
         Proxy-Authorization: Bearer {token}\r\n\
         X-Auth-Token: {token}\r\n\
         Contact: <sip:201@10.20.0.21?access_token={other}>\r\n\
         Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n{other}",
        other.len()
    );
    let mut sc = Scenario::new();
    sc.udp(
        sip_hosts::alice(),
        sip_hosts::pbx(),
        5060,
        5060,
        register.as_bytes(),
    );
    let (sip, creds) = run(&sc);
    let kinds: Vec<&str> = creds.iter().map(|c| c.kind).collect();
    assert_eq!(kinds, ["sip-digest", "sip-bearer"]);
    let raw = &sip[0].message.raw;
    for t in [&token, &other] {
        let signature = t.rsplit('.').next().unwrap();
        assert!(!raw.contains(signature), "{raw}");
    }
    assert!(raw.contains("X-Auth-Token: <masked>"), "{raw}");
    assert!(raw.contains("access_token=<masked>"), "{raw}");
}

#[test]
fn tokens_out_of_the_authorization_headers_are_masked() {
    use netsift_fixtures::sip_oauth as ox;
    let mut sc = Scenario::new();
    ox::bearer_secrets_elsewhere(&mut sc);
    let (sip, creds) = run(&sc);
    assert_eq!(sip.len(), 2);
    let quoted = ox::quoted_token();
    let signature = quoted.rsplit('.').next().unwrap();
    let challenge = sip[0].message.bearer_challenge.as_ref().unwrap();
    assert_eq!(challenge.error.as_deref(), Some("insufficient_scope"));
    assert_eq!(
        challenge.error_description.as_deref(),
        Some("token <masked> lacks sip")
    );
    for r in &sip {
        let raw = &r.message.raw;
        for secret in [
            signature,
            ox::PLUS_TOKEN,
            ox::PLUS_TOKEN_ENCODED,
            "4b3a2918",
        ] {
            assert!(!raw.contains(secret), "{secret} in {raw}");
        }
    }
    assert!(
        sip[1].message.raw.contains("access_token=<masked>>"),
        "{}",
        sip[1].message.raw
    );
    // The token stays the secret of its credential, whole.
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].secret.as_deref(), Some(ox::PLUS_TOKEN));
}
