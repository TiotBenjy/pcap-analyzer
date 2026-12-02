//! Tests of the credential emitters over synthetic captures (real flow layer).

use netsift_fixtures::Scenario;
use netsift_fixtures::credentials::{
    self as fx, SaslMech,
    credential_hosts::{directory, mail_server},
};
use netsift_fixtures::scenario::{FtpLogin, SnmpGet, TcpOptions};
use netsift_fixtures::scenarios::hosts;

use super::CredentialsAnalyzer;
use crate::TrafficConfig;
use crate::analyzer::Analyzer;
use crate::record::{Credential, SecretState, TrafficRecord};
use crate::testutil::run;

fn creds_of(analyzer: &mut dyn Analyzer<TrafficRecord>, sc: &Scenario) -> Vec<Credential> {
    run(analyzer, sc.packets())
        .into_iter()
        .filter_map(|r| match r {
            TrafficRecord::Credential(c) => Some(c),
            _ => None,
        })
        .collect()
}

fn creds(sc: &Scenario) -> Vec<Credential> {
    creds_of(&mut CredentialsAnalyzer::new(&TrafficConfig::default()), sc)
}

fn detail<'a>(c: &'a Credential, key: &str) -> Option<&'a str> {
    c.details
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

#[test]
fn ftp_login_with_its_result() {
    let mut sc = Scenario::new();
    sc.ftp_login(
        hosts::workstation(),
        hosts::ftp_server(),
        &FtpLogin::default(),
    );
    sc.ftp_login(
        hosts::workstation(),
        hosts::ftp_server(),
        &FtpLogin {
            user: "anonymous".to_owned(),
            password: "guest@example.test".to_owned(),
            accepted: false,
            ..FtpLogin::default()
        },
    );
    let all = creds(&sc);
    assert_eq!(all.len(), 2, "{all:?}");
    let c = &all[0];
    assert_eq!((c.source_protocol, c.kind), ("ftp", "ftp"));
    assert_eq!(c.username.as_deref(), Some("alice"));
    assert_eq!(c.secret.as_deref(), Some("s3cret-fixture"));
    assert_eq!(c.secret_state, SecretState::Plaintext);
    assert_eq!(c.server.map(|s| s.port), Some(21));
    assert_eq!(detail(c, "result"), Some("accepted"));
    assert_eq!(detail(&all[1], "result"), Some("rejected"));
    assert_eq!(detail(&all[1], "anonymous"), Some("true"));
}

#[test]
fn snmp_communities_of_requests_and_responses() {
    let mut sc = Scenario::new();
    sc.snmp_get(hosts::workstation(), hosts::router(), &SnmpGet::default());
    let all = creds(&sc);
    // The request and its response both carry the community: same manager -> agent pair.
    assert_eq!(all.len(), 2);
    for c in &all {
        assert_eq!((c.source_protocol, c.kind), ("snmp", "snmp"));
        assert_eq!(c.secret.as_deref(), Some("public"));
        assert_eq!(c.client.map(|e| e.ip), Some(hosts::workstation().ip));
        assert_eq!(c.server.map(|e| e.port), Some(161));
        assert_eq!(detail(c, "version"), Some("v2c"));
    }
}

#[test]
fn mail_mechanisms() {
    let mut sc = Scenario::new();
    let (ws, mx) = (hosts::workstation(), mail_server());
    fx::smtp_auth(
        &mut sc,
        ws,
        mx,
        SaslMech::Plain,
        "alice@example.test",
        "p1",
        true,
    );
    fx::smtp_auth(&mut sc, ws, mx, SaslMech::Login, "bob", "p2", false);
    fx::smtp_auth(&mut sc, ws, mx, SaslMech::CramMd5, "carol", "", true);
    fx::pop3_login(&mut sc, ws, mx, "dave", "p3");
    fx::imap_login(&mut sc, ws, mx, "erin", "p 4", false);
    let all = creds(&sc);
    let summary: Vec<_> = all
        .iter()
        .map(|c| {
            (
                c.source_protocol,
                detail(c, "mechanism").unwrap_or_default(),
                c.username.clone().unwrap_or_default(),
                c.secret.clone().unwrap_or_default(),
                detail(c, "result").unwrap_or_default(),
            )
        })
        .collect();
    let s = |v: &str| v.to_owned();
    assert_eq!(
        summary,
        vec![
            (
                "smtp",
                "PLAIN",
                s("alice@example.test"),
                s("p1"),
                "accepted"
            ),
            ("smtp", "LOGIN", s("bob"), s("p2"), "rejected"),
            ("smtp", "CRAM-MD5", s("carol"), s(""), "accepted"),
            ("pop3", "USER/PASS", s("dave"), s("p3"), "accepted"),
            ("imap", "LOGIN", s("erin"), s("p 4"), "rejected"),
        ]
    );
    let cram = &all[2];
    assert_eq!(cram.kind, "mail");
    assert_eq!(cram.secret_state, SecretState::Recoverable);
    assert_eq!(cram.hashcat_mode, Some(16400));
    assert!(
        cram.hashcat_line
            .as_deref()
            .unwrap()
            .starts_with("$cram_md5$PDE4OTYu")
    );
}

#[test]
fn ldap_simple_binds() {
    let mut sc = Scenario::new();
    let dn = "cn=svc,dc=corp,dc=example";
    fx::ldap_simple_bind(&mut sc, hosts::workstation(), directory(), dn, "pw-ok", 0);
    fx::ldap_simple_bind(&mut sc, hosts::workstation(), directory(), dn, "pw-bad", 49);
    // Anonymous bind: no credential.
    netsift_fixtures::servers::servers_showcase(&mut sc);
    let all = creds(&sc);
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[0].username.as_deref(), Some(dn));
    assert_eq!(all[0].secret.as_deref(), Some("pw-ok"));
    assert_eq!(detail(&all[0], "result"), Some("accepted"));
    assert_eq!(detail(&all[1], "result"), Some("rejected"));
    assert_eq!(
        detail(&all[1], "result_code"),
        Some("49 (invalidCredentials)")
    );
}

#[test]
fn ldap_bind_split_over_segments() {
    // A tiny MSS splits the BER message over many segments.
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        hosts::workstation(),
        directory(),
        &TcpOptions {
            mss: 5,
            ..TcpOptions::new(389)
        },
    );
    s.client_send(&fx::ldap_bind_request(7, "uid=x", "segmented"));
    s.server_send(&fx::ldap_bind_response(7, 0));
    s.close();
    let all = creds(&sc);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].secret.as_deref(), Some("segmented"));
}

#[test]
fn unanswered_credentials_are_emitted_at_the_end() {
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        hosts::workstation(),
        hosts::ftp_server(),
        &TcpOptions::new(21),
    );
    s.client_send(b"USER bob\r\nPASS never-answered\r\n");
    // No close: the flow ends with the capture.
    let all = creds(&sc);
    assert_eq!(all.len(), 1);
    assert_eq!(detail(&all[0], "result"), None);
}

#[test]
fn midstream_connection_is_reoriented() {
    // Only the server's data and the client's PASS: the flow key may be reversed, the
    // credential still names the FTP server as server.
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        hosts::workstation(),
        hosts::ftp_server(),
        &TcpOptions::new(21),
    );
    s.client_send(b"PASS x\r\n");
    s.server_send(b"230 ok\r\n");
    s.close();
    let mut packets = sc.into_packets();
    packets.drain(..3); // drop the handshake
    let mut a = CredentialsAnalyzer::new(&TrafficConfig::default());
    let out = run(&mut a, &packets);
    let c: Vec<_> = out
        .into_iter()
        .filter_map(|r| match r {
            TrafficRecord::Credential(c) => Some(c),
            _ => None,
        })
        .collect();
    assert_eq!(c.len(), 1, "{c:?}");
    assert_eq!(c[0].server.map(|e| e.port), Some(21));
}

#[test]
fn credentials_per_flow_are_bounded() {
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        hosts::workstation(),
        hosts::ftp_server(),
        &TcpOptions::new(21),
    );
    for i in 0..(super::MAX_PER_FLOW + 20) {
        s.client_send(format!("USER u{i}\r\nPASS p{i}\r\n").as_bytes());
        s.server_send(b"530 no\r\n");
    }
    s.close();
    assert_eq!(creds(&sc).len(), super::MAX_PER_FLOW);
}

#[test]
fn hostile_streams_never_panic() {
    // Random-looking bytes on every parsed port, both directions.
    for port in [21u16, 25, 110, 143, 389, 587] {
        let mut sc = Scenario::new();
        let mut s = sc.tcp_open(hosts::workstation(), mail_server(), &TcpOptions::new(port));
        let junk: Vec<u8> = (0..3000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13).to_le_bytes()[0])
            .collect();
        s.client_send(&junk);
        s.server_send(&junk);
        s.client_send(b"AUTH PLAIN ====\r\nAUTH LOGIN\r\n*\r\na LOGIN {3}\r\n");
        s.server_send(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]);
        s.close();
        let _ = creds(&sc);
    }
    // Truncated SNMP datagrams.
    let mut sc = Scenario::new();
    for cut in [0usize, 1, 2, 5, 9] {
        sc.udp(
            hosts::workstation(),
            hosts::router(),
            40_000,
            161,
            &[0x30, 0x82, 0x01, 0x00, 0x02][..cut.min(5)],
        );
    }
    assert_eq!(creds(&sc).len(), 0);
}

#[test]
fn snmp_communities_per_flow_are_bounded() {
    // A poller reusing one source port: one UDP flow, many requests.
    let mut sc = Scenario::new();
    for i in 0..(super::MAX_PER_FLOW + 30) {
        sc.snmp_get(
            hosts::workstation(),
            hosts::router(),
            &SnmpGet {
                request_id: i32::try_from(i).unwrap(),
                client_port: Some(50_161),
                response: None,
                ..SnmpGet::default()
            },
        );
    }
    assert_eq!(creds(&sc).len(), super::MAX_PER_FLOW);
}

/// SMTP `AUTH CRAM-MD5` with a raw challenge line and a raw client response line.
fn cram_exchange(challenge: &str, response: &str) -> Vec<Credential> {
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(hosts::workstation(), mail_server(), &TcpOptions::new(587));
    s.client_send(b"AUTH CRAM-MD5\r\n");
    s.server_send(format!("334 {challenge}\r\n").as_bytes());
    s.client_send(format!("{response}\r\n").as_bytes());
    s.server_send(b"235 ok\r\n");
    s.close();
    creds(&sc)
}

#[test]
fn cram_md5_needs_a_base64_challenge_for_its_hashcat_line() {
    let response = fx::base64(b"carol 0123456789abcdef0123456789abcdef");
    let ok = cram_exchange(&fx::base64(b"<1.2@mail>"), &response);
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].hashcat_mode, Some(16400));
    // A challenge that is not base64 ('$' would also break the hashcat fields).
    let bad = cram_exchange("not$base64!", &response);
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0].hashcat_mode, None);
    assert_eq!(bad[0].hashcat_line, None);
    assert_eq!(bad[0].username.as_deref(), Some("carol"));
}

#[test]
fn cram_md5_response_without_separator_gives_no_user() {
    let digest = "0123456789abcdef0123456789abcdef";
    let all = cram_exchange(&fx::base64(b"<1.2@mail>"), &fx::base64(digest.as_bytes()));
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].username, None);
}

/// Drives the credentials analyzer without ending the flows.
struct Sink<'a>(&'a mut CredentialsAnalyzer, Vec<TrafficRecord>);
impl netsift_flow::FlowSink for Sink<'_> {
    fn on_packet(&mut self, c: &netsift_flow::PacketCtx, p: &netsift_dissect::Decoded<'_>) {
        self.0.on_packet(c, p, &mut self.1);
    }
    fn on_stream(&mut self, c: &netsift_flow::StreamCtx, d: netsift_flow::Direction, b: &[u8]) {
        self.0.on_stream(c, d, b, &mut self.1);
    }
    fn on_flow_end(&mut self, c: &netsift_flow::FlowCtx) {
        self.0.on_flow_end(c, &mut self.1);
    }
}

#[test]
fn analyzer_state_never_shows_buffered_secrets() {
    // A password line still buffered (no newline yet) and a pending credential.
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        hosts::workstation(),
        hosts::ftp_server(),
        &TcpOptions::new(21),
    );
    s.client_send(b"USER bob\r\nPASS pending-secret\r\nPASS partial-secr");
    let packets = sc.into_packets();
    let mut table = netsift_flow::FlowTable::new(netsift_flow::FlowConfig::default());
    let mut analyzer = CredentialsAnalyzer::new(&TrafficConfig::default());
    let mut sink = Sink(&mut analyzer, Vec::new());
    for (i, p) in packets.iter().enumerate() {
        let wire = u32::try_from(p.data.len()).unwrap();
        table.process(p.ts_ns, 0, i as u64, p.linktype, wire, &p.data, &mut sink);
    }
    let debug = format!("{analyzer:?} {:?}", analyzer.flows);
    assert!(!debug.contains("secr"), "{debug}");
    assert!(!debug.contains("bob"), "{debug}");
}
