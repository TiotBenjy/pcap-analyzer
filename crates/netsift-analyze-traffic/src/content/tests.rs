//! Recognition by content across the analyzers of the group (ADR-056): `core` (protocol of the
//! flow), `ports` (detected service) and `credentials`, on synthetic captures.

use std::collections::BTreeMap;

use netsift_fixtures::Scenario;
use netsift_fixtures::credentials::{self as fx, SaslMech, credential_hosts::mail_server};
use netsift_fixtures::detection::{self, TextProto};
use netsift_fixtures::proto::snmp::{PduType, SnmpMessage, SnmpValue, SnmpVersion};
use netsift_fixtures::scenario::{FtpLogin, TcpOptions, TlsHandshake};
use netsift_fixtures::scenarios::hosts;

use super::*;
use crate::TrafficConfig;
use crate::core::CoreAnalyzer;
use crate::credentials::CredentialsAnalyzer;
use crate::ports::{PortsAnalyzer, merge_ports};
use crate::record::TrafficRecord;
use crate::testutil::run;

#[test]
fn sip_and_snmp_datagrams() {
    let options = b"OPTIONS sip:a@b SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\n\
From: <sip:c@d>;tag=1\r\nTo: <sip:a@b>\r\nCall-ID: x\r\nCSeq: 1 OPTIONS\r\n\r\n";
    assert_eq!(udp_service(options), Some(AppProto::Sip));
    assert_eq!(
        udp_service(&snmp(PduType::GetRequest)),
        Some(AppProto::Snmp)
    );
    for other in [
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        b"\x30\x03\x02\x01\x00",
        b"",
        b"\x80\x00",
    ] {
        assert_eq!(udp_service(other), None);
    }
}

fn snmp(pdu: PduType) -> Vec<u8> {
    SnmpMessage {
        version: SnmpVersion::V2c,
        community: "public".to_owned(),
        pdu,
        request_id: 1,
        error_status: 0,
        error_index: 0,
        varbinds: vec![(vec![1, 3, 6, 1, 2, 1, 1, 5, 0], SnmpValue::Null)],
    }
    .encode()
}

/// Every protocol of ADR-056 on a port that does not identify it, and HTTP/2 with prior
/// knowledge.
fn off_port() -> Scenario {
    let (ws, mail) = (hosts::workstation(), mail_server());
    let mut sc = Scenario::new();
    sc.ftp_login(
        ws,
        mail,
        &FtpLogin {
            banner: "Welcome".to_owned(),
            tcp: TcpOptions::new(2121),
            ..FtpLogin::default()
        },
    );
    fx::smtp_auth_on(
        &mut sc,
        (ws, mail, 2525),
        SaslMech::Plain,
        "bob",
        "pw-smtp",
        true,
    );
    fx::pop3_login_on(&mut sc, (ws, mail, 1110), "carol", "pw-pop3");
    fx::imap_login_on(&mut sc, (ws, mail, 1143), "dave", "pw-imap", true);
    fx::ldap_simple_bind_on(
        &mut sc,
        (ws, mail, 1389),
        "cn=admin,dc=example,dc=test",
        "pw-ldap",
        0,
    );
    detection::sip_tcp(&mut sc, ws, mail, 5080);
    detection::h2c(&mut sc, ws, mail, 8888);
    detection::sip_udp(&mut sc, (ws, 40_100), (mail, 5082));
    sc.udp(ws, mail, 40_200, 1161, &snmp(PduType::GetRequest));
    sc.udp(mail, ws, 1161, 40_200, &snmp(PduType::Response));
    sc
}

fn flow_protos(sc: &Scenario) -> BTreeMap<(u8, u16), Option<&'static str>> {
    let mut core = CoreAnalyzer::new(&TrafficConfig::default());
    run(&mut core, sc.packets())
        .into_iter()
        .filter_map(|r| match r {
            TrafficRecord::Flow(f) => Some((
                (f.flow.key.proto, f.flow.key.server.port),
                f.app_proto.map(AppProto::as_str),
            )),
            _ => None,
        })
        .collect()
}

/// Detected service and banner of each open port, by (transport, port).
type Detected = BTreeMap<(u8, u16), (Option<&'static str>, Option<String>)>;

fn detected_ports(sc: &Scenario) -> Detected {
    let mut ports = PortsAnalyzer::new(&TrafficConfig::default());
    merge_ports(&run(&mut ports, sc.packets()))
        .into_iter()
        .map(|p| ((p.transport, p.port), (p.detected, p.banner)))
        .collect()
}

fn credentials(sc: &Scenario) -> Vec<(&'static str, u16, Option<String>)> {
    let mut creds = CredentialsAnalyzer::new(&TrafficConfig::default());
    run(&mut creds, sc.packets())
        .into_iter()
        .filter_map(|r| match r {
            TrafficRecord::Credential(c) => Some((
                c.source_protocol,
                c.server.map_or(0, |s| s.port),
                c.secret.clone(),
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn protocols_off_their_ports_are_recognized() {
    let sc = off_port();
    let expected = [
        ((6, 2121), "ftp"),
        ((6, 2525), "smtp"),
        ((6, 1110), "pop3"),
        ((6, 1143), "imap"),
        ((6, 1389), "ldap"),
        ((6, 5080), "sip"),
        ((6, 8888), "http"),
        ((17, 5082), "sip"),
        ((17, 1161), "snmp"),
    ];
    let flows = flow_protos(&sc);
    let ports = detected_ports(&sc);
    for (key, proto) in expected {
        assert_eq!(flows.get(&key), Some(&Some(proto)), "flow {key:?}");
        assert_eq!(
            ports.get(&key).and_then(|p| p.0),
            Some(proto),
            "port {key:?}"
        );
    }
    // The greeting of a greeting protocol is its banner.
    assert_eq!(ports[&(6, 2121)].1.as_deref(), Some("220 Welcome"));
    assert_eq!(
        ports[&(6, 1110)].1.as_deref(),
        Some("+OK POP3 server ready")
    );

    let creds = credentials(&sc);
    for (source, port, secret) in [
        ("ftp", 2121, "s3cret-fixture"),
        ("smtp", 2525, "pw-smtp"),
        ("pop3", 1110, "pw-pop3"),
        ("imap", 1143, "pw-imap"),
        ("ldap", 1389, "pw-ldap"),
        ("snmp", 1161, "public"),
    ] {
        assert!(
            creds
                .iter()
                .any(|c| c.0 == source && c.1 == port && c.2.as_deref() == Some(secret)),
            "{source} {port}: {creds:?}"
        );
    }
}

#[test]
fn look_alikes_are_not_recognized() {
    let mut sc = Scenario::new();
    detection::look_alikes(&mut sc, hosts::workstation(), mail_server());
    let flows = flow_protos(&sc);
    assert!(!flows.is_empty());
    assert!(flows.values().all(Option::is_none), "{flows:?}");
    let ports = detected_ports(&sc);
    // HTTP is told by its own rule (`detect_service`), not by the shared recognition.
    for (key, (detected, _)) in &ports {
        assert!(
            matches!(detected, None | Some("http")),
            "{key:?}: {detected:?}"
        );
    }
    assert_eq!(credentials(&sc).len(), 0);
}

#[test]
fn starttls_ends_line_parsing_and_keeps_the_label() {
    let (ws, mail) = (hosts::workstation(), mail_server());
    let mut sc = Scenario::new();
    for proto in TextProto::ALL {
        let hs = TlsHandshake {
            complete: true,
            ..TlsHandshake::new("mail.example.test")
        };
        detection::starttls(&mut sc, (ws, mail, proto.port()), proto, &hs);
        detection::starttls(&mut sc, (ws, mail, proto.port() + 10_000), proto, &hs);
    }
    let flows = flow_protos(&sc);
    for proto in TextProto::ALL {
        for port in [proto.port(), proto.port() + 10_000] {
            assert_eq!(flows.get(&(6, port)), Some(&Some(proto.label())), "{port}");
        }
    }
    assert_eq!(credentials(&sc).len(), 0);
}
