//! Each rule on a fresh session: rows that must match, rows that must not, the period, and the
//! proofs (frame or flow, endpoints, facts).

use std::fmt::Write as _;

use netsift_store::{OpenMode, Session, TimeRange};

use super::*;

fn session() -> (tempfile::TempDir, Session) {
    let tmp = tempfile::TempDir::new().unwrap();
    let s = Session::open(tmp.path().join("s"), OpenMode::ReadWrite).unwrap();
    (tmp, s)
}

fn run(s: &Session, id: RuleId, range: Option<TimeRange>) -> (u64, Vec<Evidence>) {
    let rule = RULES.iter().find(|r| r.id == id).unwrap();
    (rule.eval)(s.conn(), Window::new(range)).unwrap()
}

fn fact_of(e: &Evidence, key: FactKey) -> Option<&str> {
    e.facts
        .iter()
        .find(|f| f.key == key)
        .map(|f| f.value.as_str())
}

const ALL: Option<TimeRange> = None;

#[test]
fn every_rule_runs_on_an_empty_session() {
    let (_t, s) = session();
    assert_eq!(evaluate(s.conn(), Window::new(None)).unwrap(), []);
    assert_eq!(
        evaluate(s.conn(), Window::new(TimeRange::new(5, 10))).unwrap(),
        []
    );
    let ids: Vec<RuleId> = RULES.iter().map(|r| r.id).collect();
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), ids.len());
}

#[test]
fn credentials_in_clear_and_crackable() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO credentials (fingerprint, protocol, kind, secret_state, flow_id, client_ip, \
               client_port, server_ip, server_port, username, secret, first_ts, last_ts) VALUES \
             ('a', 'ftp', 'ftp', 'plaintext', 12, '10.0.0.5', 40000, '10.0.0.9', 21, 'alice', 'pw', 100, 200), \
             ('b', 'smb', 'ntlmv2', 'recoverable', 30, '10.0.0.6', 40001, '10.0.0.10', 445, 'bob', NULL, 300, 300), \
             ('c', 'http', 'http-basic', 'metadata-only', 40, '10.0.0.7', 40002, '10.0.0.11', 80, 'carol', NULL, 400, 400);",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::CleartextCredentials, ALL);
    assert_eq!(n, 1);
    let e = &ev[0];
    assert_eq!(e.flow, Some(12));
    assert_eq!(e.ts_ns, Some(100));
    assert_eq!(e.source.as_deref(), Some("10.0.0.5:40000"));
    assert_eq!(e.target.as_deref(), Some("10.0.0.9:21"));
    assert_eq!(fact_of(e, FactKey::User), Some("alice"));
    assert_eq!(fact_of(e, FactKey::Protocol), Some("ftp"));
    // The secret is never a fact.
    assert!(e.facts.iter().all(|f| f.value != "pw"));

    let (n, ev) = run(&s, RuleId::CrackableHashes, ALL);
    assert_eq!(n, 1);
    assert_eq!(ev[0].flow, Some(30));
    assert_eq!(fact_of(&ev[0], FactKey::Kind), Some("ntlmv2"));

    // Folded item: kept when its span overlaps the period, dropped otherwise.
    assert_eq!(
        run(&s, RuleId::CleartextCredentials, TimeRange::new(150, 160)).0,
        1
    );
    assert_eq!(
        run(&s, RuleId::CleartextCredentials, TimeRange::new(201, 1000)).0,
        0
    );
}

/// Access tokens in clear (SIP bearer, OAuth, token sent as an MQTT user name) are plain-text
/// credentials, counted apart for the texts of the finding; an MQTT password is not a token.
#[test]
fn tokens_in_clear_are_counted_apart() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            r#"INSERT INTO credentials (fingerprint, protocol, kind, secret_state, flow_id, username,
                 secret, details, first_ts, last_ts) VALUES
             ('a', 'ftp', 'ftp', 'plaintext', 1, 'alice', 'pw', '[]', 100, 100),
             ('b', 'sip', 'sip-bearer', 'plaintext', 2, 'dave', 'eyJx', '[["method","REGISTER"]]', 200, 200),
             ('c', 'http', 'oauth-token', 'plaintext', 3, NULL, 'at', '[["token_field","access_token"]]', 300, 300),
             ('d', 'mqtt', 'mqtt', 'plaintext', 4, NULL, 'tk', '[["username","token"],["secret_field","username"]]', 400, 400),
             ('e', 'mqtt', 'mqtt', 'plaintext', 5, 'eve', 'pw', '[["client_id","[\"secret_field\","]]', 500, 500),
             ('f', 'sip', 'sip-bearer', 'metadata-only', 6, 'erin', NULL, '[]', 600, 600);"#,
        )
        .unwrap();
    let findings = evaluate(s.conn(), Window::new(None)).unwrap();
    let f = findings
        .iter()
        .find(|f| f.rule == RuleId::CleartextCredentials)
        .unwrap();
    assert_eq!((f.total, f.tokens), (5, 3));
    // In the period of the SIP token only.
    let findings = evaluate(s.conn(), Window::new(TimeRange::new(150, 250))).unwrap();
    assert_eq!((findings[0].total, findings[0].tokens), (1, 1));
    // The other rules never count tokens.
    assert!(
        evaluate(s.conn(), Window::new(None))
            .unwrap()
            .iter()
            .filter(|f| f.rule != RuleId::CleartextCredentials)
            .all(|f| f.tokens == 0)
    );
}

#[test]
fn telnet_and_ftp_without_tls() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO telnet_sessions (flow_id, first_ts, last_ts, client_ip, client_port, server_ip, \
               server_port, username, login) VALUES (5, 10, 20, '10.0.0.1', 5000, '10.0.0.2', 23, 'root', 'accepted'); \
             INSERT INTO ftp_sessions (flow_id, client_ip, client_port, server_ip, server_port, first_ts, \
               last_ts, tls) VALUES (6, '10.0.0.1', 5001, '10.0.0.3', 21, 30, 40, 0), \
               (7, '10.0.0.1', 5002, '10.0.0.4', 21, 50, 60, 1);",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::CleartextRemoteAccess, ALL);
    assert_eq!(n, 2, "the FTP session protected by TLS does not count");
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[0].flow, Some(5));
    assert_eq!(fact_of(&ev[0], FactKey::Protocol), Some("telnet"));
    assert_eq!(fact_of(&ev[0], FactKey::Login), Some("accepted"));
    assert_eq!(ev[1].flow, Some(6));
    assert_eq!(
        run(&s, RuleId::CleartextRemoteAccess, TimeRange::new(25, 45)).0,
        1
    );
}

fn tls_row(id: i64, ts: i64, version: Option<i64>, weak: Option<&str>, issues: i64) -> String {
    format!(
        "INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, sni, \
           version, cipher_name, cipher_weak, outcome, cert_status, cert_issues) VALUES \
         ({id}, {ts}, '10.0.0.1', 50000, '93.184.216.34', 443, 'old.example', {}, \
          'TLS_RSA_WITH_RC4_128_SHA', {}, 'complete', 'present', {issues});",
        version.map_or("NULL".to_owned(), |v| v.to_string()),
        weak.map_or("NULL".to_owned(), |w| format!("'{w}'")),
    )
}

#[test]
fn tls_rules() {
    let (_t, s) = session();
    let rows = [
        tls_row(1, 100, Some(0x0301), Some("rc4"), 0),
        tls_row(2, 200, Some(0x0303), None, 1 | 4),
        tls_row(3, 300, Some(0x0304), None, 0),
        tls_row(4, 400, None, None, 0),
        tls_row(5, 500, Some(0x0300), None, 0),
        tls_row(6, 600, Some(0xfefd), None, 0),
        tls_row(7, 700, Some(0xfeff), None, 0),
    ]
    .concat();
    s.conn().execute_batch(&rows).unwrap();
    // Session 7 is the second session of flow 6 (ADR-064): its evidence links to flow 6.
    s.conn()
        .execute_batch("UPDATE tls_sessions SET flow_id = 6 WHERE id = 7")
        .unwrap();

    let (n, ev) = run(&s, RuleId::ObsoleteTls, ALL);
    assert_eq!(
        n, 3,
        "TLS 1.0, SSL 3.0 and DTLS 1.0; 1.2, 1.3, DTLS 1.2 and unknown are not obsolete"
    );
    assert_eq!(fact_of(&ev[0], FactKey::Version), Some("TLS 1.0"));
    assert_eq!(fact_of(&ev[1], FactKey::Version), Some("SSL 3.0"));
    assert_eq!(fact_of(&ev[2], FactKey::Version), Some("DTLS 1.0"));
    assert_eq!(ev[2].flow, Some(6));
    assert_eq!(fact_of(&ev[0], FactKey::ServerName), Some("old.example"));
    assert_eq!(ev[0].flow, Some(1));

    let (n, ev) = run(&s, RuleId::WeakCipher, ALL);
    assert_eq!(n, 1);
    assert_eq!(
        fact_of(&ev[0], FactKey::Cipher),
        Some("TLS_RSA_WITH_RC4_128_SHA (rc4)")
    );

    let (n, ev) = run(&s, RuleId::CertificateIssues, ALL);
    assert_eq!(n, 1);
    assert_eq!(
        fact_of(&ev[0], FactKey::Issues),
        Some("expired, self-signed")
    );

    // Point records: the timestamp decides.
    assert_eq!(run(&s, RuleId::ObsoleteTls, TimeRange::new(100, 101)).0, 1);
    assert_eq!(run(&s, RuleId::ObsoleteTls, TimeRange::new(101, 500)).0, 0);
}

#[test]
fn port_scan_needs_many_failed_targets() {
    let (_t, s) = session();
    let mut sql = String::new();
    // 30 failed attempts to distinct ports of one host from 10.0.0.66.
    for i in 0..30 {
        write!(sql,
            "INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts, \
               packets_fwd, packets_rev, tcp_state) VALUES ({}, 6, '10.0.0.66', 40000, '10.0.0.1', {}, {}, {}, 1, 1, '{}');",
            1000 + i,
            1 + i,
            1000 + i,
            1000 + i,
            if i % 2 == 0 { "syn_sent" } else { "reset" },
        )
        .unwrap();
    }
    // A busy but legitimate client: 40 established connections.
    for i in 0..40 {
        write!(sql,
            "INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts, \
               packets_fwd, packets_rev, tcp_state) VALUES ({}, 6, '10.0.0.7', {}, '10.0.0.1', 443, 5000, 6000, 10, 10, 'closed');",
            2000 + i,
            30000 + i,
        )
        .unwrap();
    }
    // A client retrying the same closed port 40 times: one target only.
    for i in 0..40 {
        write!(sql,
            "INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts, \
               packets_fwd, packets_rev, tcp_state) VALUES ({}, 6, '10.0.0.8', {}, '10.0.0.1', 8080, 5000, 5000, 1, 1, 'reset');",
            3000 + i,
            31000 + i,
        )
        .unwrap();
    }
    // Thirty targets answered with more than one packet each: not failed attempts.
    for i in 0..30 {
        write!(
            sql,
            "INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts, \
               packets_fwd, packets_rev, tcp_state) VALUES ({}, 6, '10.0.0.9', 40000, '10.0.0.1', {}, 5000, 5000, 2, 2, 'reset');",
            4000 + i,
            1 + i,
        )
        .unwrap();
    }
    s.conn().execute_batch(&sql).unwrap();
    let (n, ev) = run(&s, RuleId::PortScan, ALL);
    assert_eq!(n, 1);
    let e = &ev[0];
    assert_eq!(e.source.as_deref(), Some("10.0.0.66"));
    assert_eq!(e.flow, Some(1000), "first attempt");
    assert_eq!(fact_of(e, FactKey::Attempts), Some("30"));
    assert_eq!(fact_of(e, FactKey::Hosts), Some("1"));
    assert_eq!(fact_of(e, FactKey::Ports), Some("30"));
    // Only 10 attempts in this period: below the threshold.
    assert_eq!(run(&s, RuleId::PortScan, TimeRange::new(1000, 1010)).0, 0);
}

#[test]
fn sip_scanner_per_source() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO sip_messages (id, ts, src_ip, src_port, dst_ip, dst_port, transport, flow_id, \
               kind, method, size, raw, scanner) VALUES \
             (1, 10, '203.0.113.9', 5060, '10.0.0.1', 5060, 'udp', 77, 'request', 'OPTIONS', 10, '', 'sipvicious'), \
             (2, 11, '203.0.113.9', 5060, '10.0.0.2', 5060, 'udp', 78, 'request', 'OPTIONS', 10, '', 'sipvicious'), \
             (3, 12, '10.0.0.5', 5060, '10.0.0.1', 5060, 'udp', 79, 'request', 'INVITE', 10, '', NULL);",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::SipScanner, ALL);
    assert_eq!(n, 1);
    assert_eq!(ev[0].source.as_deref(), Some("203.0.113.9"));
    assert_eq!(ev[0].flow, Some(77));
    assert_eq!(fact_of(&ev[0], FactKey::Tool), Some("sipvicious"));
    assert_eq!(fact_of(&ev[0], FactKey::Attempts), Some("2"));
}

#[test]
fn unusual_ports() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO open_ports (ip, transport, port, evidence, detected, first_ts, last_ts) VALUES \
             ('10.0.0.1', 6, 22, 'syn_ack', 'ssh', 1, 2), \
             ('10.0.0.1', 6, 2222, 'syn_ack', 'ssh', 3, 4), \
             ('10.0.0.2', 6, 4444, 'server_data', 'http', 5, 6), \
             ('10.0.0.2', 6, 8443, 'syn_ack', 'tls', 5, 6), \
             ('10.0.0.2', 6, 3000, 'syn_ack', 'http', 5, 6), \
             ('10.0.0.3', 6, 9999, 'syn_ack', NULL, 5, 6), \
             ('10.0.0.4', 6, 1883, 'syn_ack', 'mqtt', 5, 6), \
             ('10.0.0.4', 6, 1414, 'syn_ack', 'ibm-mq', 5, 6); \
             INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts) VALUES \
             (42, 6, '10.0.0.9', 40000, '10.0.0.1', 2222, 3, 4);",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::UnusualPort, ALL);
    assert_eq!(
        n, 2,
        "SSH on 2222 and HTTP on 4444; standard ports, TLS and unknown services do not count"
    );
    assert_eq!(ev[0].target.as_deref(), Some("10.0.0.1:2222"));
    assert_eq!(ev[0].flow, Some(42));
    assert_eq!(fact_of(&ev[0], FactKey::Service), Some("ssh"));
    assert_eq!(ev[1].target.as_deref(), Some("10.0.0.2:4444"));
}

#[test]
fn mqtt_without_authentication() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO mqtt_connections (flow_id, first_ts, last_ts, client_ip, client_port, server_ip, \
               server_port, transport, client_id, auth, login, end_kind) VALUES \
             (1, 10, 20, '10.0.0.5', 50000, '10.0.0.9', 1883, 'tcp', 'sensor-1', 'none', 'accepted', 'close'), \
             (2, 10, 20, '10.0.0.6', 50001, '10.0.0.9', 1883, 'tcp', 'sensor-2', 'password', 'accepted', 'close'), \
             (3, 10, 20, '10.0.0.7', 50002, '10.0.0.9', 1883, 'tcp', 'sensor-3', 'none', 'rejected', 'close');",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::MqttNoAuth, ALL);
    assert_eq!(n, 1);
    assert_eq!(ev[0].flow, Some(1));
    assert_eq!(ev[0].target.as_deref(), Some("10.0.0.9:1883"));
    assert_eq!(fact_of(&ev[0], FactKey::ClientId), Some("sensor-1"));
}

#[test]
fn ibm_mq_on_system_channels() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO mq_connections (flow_id, first_ts, last_ts, client_ip, client_port, server_ip, \
               server_port, kind, detected_by, channel, qmgr, user_id, login, end_kind) VALUES \
             (1, 10, 20, '10.0.0.5', 50000, '10.0.0.9', 1414, 'client', 'initial-data', 'SYSTEM.DEF.SVRCONN', 'QM1', 'app', NULL, 'close'), \
             (2, 10, 20, '10.0.0.5', 50001, '10.0.0.9', 1414, 'client', 'initial-data', 'SYSTEM.ADMIN.SVRCONN', 'QM1', 'adm', 'rejected', 'close'), \
             (3, 10, 20, '10.0.0.5', 50002, '10.0.0.9', 1414, 'client', 'initial-data', 'APP.SVRCONN', 'QM1', 'app', 'accepted', 'close');",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::IbmMqSystemChannel, ALL);
    assert_eq!(n, 1, "rejected and application channels do not count");
    assert_eq!(
        fact_of(&ev[0], FactKey::Channel),
        Some("SYSTEM.DEF.SVRCONN")
    );
    assert_eq!(fact_of(&ev[0], FactKey::QueueManager), Some("QM1"));
    assert_eq!(fact_of(&ev[0], FactKey::User), Some("app"));
}

#[test]
fn ibm_mq_in_clear() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO mq_connections (flow_id, first_ts, last_ts, client_ip, client_port, server_ip, \
               server_port, kind, detected_by, channel, qmgr, qmgr_requested, long_user_id, user_id, login, end_kind) VALUES \
             (4, 10, 20, '10.0.0.5', 50000, '10.0.0.9', 1414, 'client', 'port', 'APP.SVRCONN', NULL, 'QM1', 'CN=app', 'app', 'accepted', 'close'), \
             (8, 30, 40, '10.0.0.6', 50001, '10.0.0.9', 1414, 'message', 'initial-data', 'TO.QM2', 'QM2', NULL, NULL, NULL, 'rejected', 'reset'); \
             INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, outcome, cert_status) \
               VALUES (50, 15, '10.0.0.7', 50002, '10.0.0.9', 1414, 'complete', 'none'); \
             INSERT INTO telnet_sessions (flow_id, first_ts, last_ts, client_ip, client_port, server_ip, \
               server_port, username, login) VALUES (2, 25, 26, '10.0.0.1', 5000, '10.0.0.2', 23, 'root', 'accepted');",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::CleartextRemoteAccess, ALL);
    assert_eq!(
        n, 3,
        "every IBM MQ connection read in clear, whatever its outcome; TLS does not count"
    );
    let e = &ev[0];
    assert_eq!(e.flow, Some(4));
    assert_eq!(e.ts_ns, Some(10));
    assert_eq!(e.source.as_deref(), Some("10.0.0.5:50000"));
    assert_eq!(e.target.as_deref(), Some("10.0.0.9:1414"));
    assert_eq!(fact_of(e, FactKey::Protocol), Some("ibm-mq"));
    assert_eq!(fact_of(e, FactKey::Channel), Some("APP.SVRCONN"));
    assert_eq!(
        fact_of(e, FactKey::User),
        Some("CN=app"),
        "long user id first"
    );
    assert_eq!(fact_of(e, FactKey::Login), Some("accepted"));
    assert_eq!(
        fact_of(&ev[1], FactKey::Protocol),
        Some("telnet"),
        "in time order"
    );
    assert_eq!(fact_of(&ev[1], FactKey::Channel), None);
    assert_eq!(fact_of(&ev[2], FactKey::User), None);
    assert_eq!(fact_of(&ev[2], FactKey::Login), Some("rejected"));
    // Folded: the connection counts when its span overlaps the period.
    assert_eq!(
        run(&s, RuleId::CleartextRemoteAccess, TimeRange::new(19, 25)).0,
        1
    );
    assert_eq!(
        run(&s, RuleId::CleartextRemoteAccess, TimeRange::new(27, 30)).0,
        0
    );
}

#[test]
fn mqtt_sn_with_a_public_peer() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO hosts (ip, category, first_ts, last_ts) VALUES \
               ('10.0.0.5', 'private', 0, 100), ('203.0.113.9', 'public', 0, 100), \
               ('198.51.100.4', 'public', 0, 100), ('10.0.0.9', 'private', 0, 100); \
             INSERT INTO mqttsn_sessions (id, first_ts, last_ts, client_ip, client_port, gateway_ip, \
               gateway_port, kind, client_id, last_state, expires_ts) VALUES \
             (7, 10, 20, '10.0.0.5', 40000, '203.0.113.9', 1884, 'connected', 'probe-1', 'active', 30), \
             (9, 30, 40, '198.51.100.4', 40001, '10.0.0.9', 1883, 'connectionless', NULL, 'active', 50), \
             (11, 50, 60, '10.0.0.5', 40002, '10.0.0.9', 1883, 'connected', 'probe-2', 'active', 70);",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::MqttSnPublic, ALL);
    assert_eq!(n, 2, "a session between private addresses does not count");
    let e = &ev[0];
    assert_eq!(e.frame, Some(7), "the frame that opened the session");
    assert_eq!(e.flow, None);
    assert_eq!(e.source.as_deref(), Some("10.0.0.5:40000"));
    assert_eq!(e.target.as_deref(), Some("203.0.113.9:1884"));
    assert_eq!(fact_of(e, FactKey::ClientId), Some("probe-1"));
    assert_eq!(
        ev[1].source.as_deref(),
        Some("198.51.100.4:40001"),
        "public client"
    );
    assert_eq!(run(&s, RuleId::MqttSnPublic, TimeRange::new(35, 100)).0, 1);
    assert_eq!(run(&s, RuleId::MqttSnPublic, TimeRange::new(45, 100)).0, 0);
}

/// A file of `smb_files`: id (also seq and time / 10), share, path, direction, status, mime.
type SmbFile<'a> = (i64, &'a str, &'a str, &'a str, &'a str, &'a str);

fn smb_files_sql(files: &[SmbFile<'_>]) -> String {
    let opt = |v: &str| {
        if v.is_empty() {
            "NULL".to_owned()
        } else {
            format!("'{v}'")
        }
    };
    let mut sql = String::new();
    for &(id, share, path, direction, status, mime) in files {
        write!(
            sql,
            "INSERT INTO smb_files (id, flow_id, seq, ts, end_ts, client_ip, client_port, \
               server_ip, server_port, share, path, direction, size, bytes, status, mime) VALUES \
             ({id}, {}, {id}, {ts}, {ts}, '10.0.0.5', 50000, '10.0.0.9', 445, {}, '{path}', \
              '{direction}', 10, 10, '{status}', {});",
            100 + id,
            opt(share),
            opt(mime),
            ts = id * 10,
        )
        .unwrap();
    }
    sql
}

#[test]
fn programs_written_over_smb() {
    const PE: &str = "application/vnd.microsoft.portable-executable";
    let (_t, s) = session();
    // Very long names: only the end of the path is read for the extension.
    let long_program = format!("{}.exe", "a".repeat(20_000));
    let long_name = format!(r"v1.0\{}", "b".repeat(20_000));
    let rows = smb_files_sql(&[
        // Program by its extension (any case), on an ordinary share.
        (1, r"\\FS\tools", r"bin\Setup.EXE", "write", "complete", ""),
        // Any file on an administrative share.
        (2, r"\\10.0.0.9\ADMIN$", "notes.txt", "write", "partial", ""),
        (
            3,
            r"\\FS\c$",
            r"Windows\Temp\a.dat",
            "write",
            "complete",
            "",
        ),
        // Program by its content, under an innocent name.
        (4, r"\\FS\projects", "report.pdf", "write", "complete", PE),
        // Not counted: a read, a refused write, a document, a hidden share, an extension in a
        // folder name only, an unknown share.
        (5, r"\\FS\tools", "tool.exe", "read", "complete", ""),
        (6, r"\\FS\ADMIN$", "svc.exe", "write", "failed", ""),
        (7, r"\\FS\projects", "plan.docx", "write", "complete", ""),
        (8, r"\\FS\data$", "x.txt", "write", "complete", ""),
        (
            9,
            r"\\FS\projects",
            r"setup.exe\readme",
            "write",
            "complete",
            "",
        ),
        (10, "", "exec.txt", "write", "complete", ""),
        // Counted: a program with a very long name.
        (11, r"\\FS\projects", &long_program, "write", "complete", ""),
        // Not counted: a long name without extension, a shortcut, an alternate data stream (a
        // limit of the rule: the stream name hides the extension).
        (12, r"\\FS\projects", &long_name, "write", "complete", ""),
        (13, r"\\FS\projects", "Desktop.lnk", "write", "complete", ""),
        (
            14,
            r"\\FS\projects",
            "a.exe:payload",
            "write",
            "complete",
            "",
        ),
    ]);
    s.conn().execute_batch(&rows).unwrap();
    let (n, ev) = run(&s, RuleId::SmbExecutableWrite, ALL);
    assert_eq!(n, 5);
    assert_eq!(ev[4].flow, Some(111), "the program with a long name");
    let files: Vec<_> = ev
        .iter()
        .take(4)
        .map(|e| fact_of(e, FactKey::File))
        .collect();
    assert_eq!(
        files,
        [
            Some(r"bin\Setup.EXE"),
            Some("notes.txt"),
            Some(r"Windows\Temp\a.dat"),
            Some("report.pdf")
        ]
    );
    let e = &ev[0];
    assert_eq!(e.flow, Some(101));
    assert_eq!(e.ts_ns, Some(10));
    assert_eq!(e.source.as_deref(), Some("10.0.0.5:50000"));
    assert_eq!(e.target.as_deref(), Some("10.0.0.9:445"));
    assert_eq!(fact_of(e, FactKey::Share), Some(r"\\FS\tools"));
    assert_eq!(
        fact_of(&ev[3], FactKey::Format),
        Some("application/vnd.microsoft.portable-executable")
    );
    // Point records: the time of the first data decides.
    assert_eq!(
        run(&s, RuleId::SmbExecutableWrite, TimeRange::new(15, 35)).0,
        2
    );
    assert_eq!(
        run(&s, RuleId::SmbExecutableWrite, TimeRange::new(41, 105)).0,
        0
    );
}

#[test]
fn misleading_documents() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO objects (sha256, size, mime, occurrences, first_ts, last_ts, flow_id, seq, \
               client_ip, server_ip, server_port, uri, format, category, mismatch, declared_type) VALUES \
             ('aa', 10, 'application/x-dosexec', 1, 10, 10, 9, 0, '10.0.0.5', '10.0.0.9', 80, \
              '/files/invoice.pdf?x=1', 'exe', 'executable', 1, 'application/pdf'), \
             ('bb', 10, 'application/pdf', 1, 10, 10, 10, 0, '10.0.0.5', '10.0.0.9', 80, \
              '/files/report.pdf', 'pdf', 'document', 0, 'application/pdf'), \
             ('cc', 10, 'image/png', 1, 10, 10, 11, 0, '10.0.0.5', '10.0.0.9', 80, \
              '/logo.jpg', 'png', 'image', 1, 'image/jpeg');",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::MisleadingDocument, ALL);
    assert_eq!(
        n, 1,
        "images belong to Pictures; matching names do not count"
    );
    assert_eq!(ev[0].flow, Some(9));
    assert_eq!(fact_of(&ev[0], FactKey::File), Some("invoice.pdf"));
    assert_eq!(fact_of(&ev[0], FactKey::Format), Some("exe"));
}

#[test]
fn smb1_sessions() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO smb_sessions (flow_id, client_ip, server_ip, first_ts, last_ts, protocol, dialect) VALUES \
             (1, '10.0.0.5', '10.0.0.9', 10, 20, 'smb1', 'NT LM 0.12'), \
             (2, '10.0.0.5', '10.0.0.9', 10, 20, 'smb2', '3.1.1');",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::Smb1, ALL);
    assert_eq!(n, 1);
    assert_eq!(fact_of(&ev[0], FactKey::Dialect), Some("NT LM 0.12"));
}

#[test]
fn arp_conflicts_point_to_a_frame() {
    let (_t, s) = session();
    s.conn()
        .execute_batch(
            "INSERT INTO arp_bindings (ip, mac, first_ts, last_ts) VALUES \
             ('10.0.0.1', 'aa:aa:aa:aa:aa:01', 10, 20), ('10.0.0.1', 'bb:bb:bb:bb:bb:02', 15, 30), \
             ('10.0.0.2', 'aa:aa:aa:aa:aa:03', 10, 20); \
             INSERT INTO arp_messages (id, ts, frame, operation, kind, sender_mac, sender_ip) VALUES \
             (1, 10, 7, 2, 'reply', 'aa:aa:aa:aa:aa:01', '10.0.0.1'), \
             (2, 15, 9, 2, 'reply', 'bb:bb:bb:bb:bb:02', '10.0.0.1');",
        )
        .unwrap();
    let (n, ev) = run(&s, RuleId::ArpConflict, ALL);
    assert_eq!(n, 1);
    assert_eq!(ev[0].target.as_deref(), Some("10.0.0.1"));
    assert_eq!(ev[0].frame, Some(7));
    assert_eq!(
        fact_of(&ev[0], FactKey::Mac),
        Some("aa:aa:aa:aa:aa:01, bb:bb:bb:bb:bb:02")
    );
    // Only one binding overlaps [21, 40): no conflict in that period.
    assert_eq!(run(&s, RuleId::ArpConflict, TimeRange::new(21, 40)).0, 0);
    // The proof is a frame of the period.
    let (_, ev) = run(&s, RuleId::ArpConflict, TimeRange::new(15, 20));
    assert_eq!(ev[0].frame, Some(9));
}

#[test]
fn evidence_is_bounded_and_findings_sorted() {
    let (_t, s) = session();
    let mut sql = String::new();
    for i in 0..25 {
        write!(sql,
            "INSERT INTO credentials (fingerprint, protocol, kind, secret_state, flow_id, first_ts, last_ts) \
             VALUES ('p{i}', 'ftp', 'ftp', 'plaintext', {i}, {i}, {i});"
        )
        .unwrap();
    }
    sql.push_str(&tls_row(1, 100, Some(0x0303), None, 4));
    s.conn().execute_batch(&sql).unwrap();
    let findings = evaluate(s.conn(), Window::new(None)).unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].rule, RuleId::CleartextCredentials);
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].total, 25);
    assert_eq!(findings[0].evidence.len(), MAX_EVIDENCE);
    assert_eq!(findings[1].rule, RuleId::CertificateIssues);
    assert_eq!(severity(RuleId::PortScan), Severity::High);
}
