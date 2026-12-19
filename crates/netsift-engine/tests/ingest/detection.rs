//! Protocols recognized by content (ADR-056): flow labels, open ports, credentials, FTP sessions,
//! SIP messages and the TLS sessions that follow an upgrade (`STARTTLS`) are the same with one
//! file or chunks, and with 1, 4 or 7 shards; look-alike traffic is never recognized.

use netsift_engine::IngestReport;
use netsift_fixtures::credentials::{self as fx, SaslMech};
use netsift_fixtures::detection::{self, TextProto};
use netsift_fixtures::scenario::{FtpLogin, TcpOptions, TlsHandshake};
use netsift_fixtures::scenarios::hosts;
use netsift_fixtures::{Encoding, Naming, Scenario, write_file};
use netsift_store::{Catalog, OpenMode};
use tempfile::TempDir;

use crate::support::{options, rows, run, split, traffic};

/// Server ports of the scenario that the dump looks at.
const PORTS: &str = "21, 110, 143, 587, 1110, 1143, 1389, 2121, 2525, 5080, 5082, 7000, 7001, \
                     6380, 8081, 9000, 9090, 9998, 9999, 10021, 10110, 10143, 10587";

fn scenario() -> Scenario {
    let (ws, server) = (hosts::workstation(), hosts::web_server());
    let mut sc = Scenario::starting_at(1_700_000_100_000_000_000);
    sc.ftp_login(
        ws,
        server,
        &FtpLogin {
            banner: "Welcome".to_owned(),
            tcp: TcpOptions::new(2121),
            ..FtpLogin::default()
        },
    );
    fx::smtp_auth_on(
        &mut sc,
        (ws, server, 2525),
        SaslMech::Login,
        "bob",
        "pw-smtp",
        true,
    );
    fx::pop3_login_on(&mut sc, (ws, server, 1110), "carol", "pw-pop3");
    fx::imap_login_on(&mut sc, (ws, server, 1143), "dave", "pw-imap", false);
    fx::ldap_simple_bind_on(
        &mut sc,
        (ws, server, 1389),
        "cn=admin,dc=example,dc=test",
        "pw",
        0,
    );
    detection::sip_tcp(&mut sc, ws, server, 5080);
    detection::sip_udp(&mut sc, (ws, 40_100), (server, 5082));
    for proto in TextProto::ALL {
        let hs = TlsHandshake {
            complete: true,
            ..TlsHandshake::new(&format!("{}.example.test", proto.label()))
        };
        detection::starttls(&mut sc, (ws, server, proto.port()), proto, &hs);
        detection::starttls(&mut sc, (ws, server, proto.port() + 10_000), proto, &hs);
    }
    detection::look_alikes(&mut sc, ws, server);
    sc
}

#[test]
fn recognition_by_content_is_the_same_on_any_shard_count_and_chunking() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut packets = traffic();
    packets.extend(scenario().into_packets());
    packets.sort_by_key(|p| p.ts_ns);

    let single = tmp.path().join("detection.pcapng");
    write_file(&single, &packets, &Encoding::pcapng()).unwrap();
    let reference = run(&catalog, &single, &options(1));
    let dir = tmp.path().join("chunks");
    split(&dir, &packets, Naming::Dumpcap, vec![Encoding::pcap()]);

    let dump = |report: &IngestReport| {
        let session = catalog
            .open_session(&report.session, OpenMode::ReadOnly)
            .unwrap();
        let mut out = rows(
            &session,
            &format!(
                "SELECT 'flow ' || transport || ' ' || dst_port || ' ' || coalesce(app_proto, '-') \
                 FROM flows WHERE dst_port IN ({PORTS}) ORDER BY id"
            ),
        );
        out.extend(rows(
            &session,
            &format!(
                "SELECT 'port ' || transport || ' ' || port || ' ' || coalesce(detected, '-') || \
                 ' ' || coalesce(banner, '-') FROM open_ports WHERE port IN ({PORTS}) \
                 ORDER BY transport, port"
            ),
        ));
        out.extend(rows(
            &session,
            "SELECT 'cred ' || protocol || ' ' || server_port || ' ' || coalesce(username, '-') \
             FROM credentials ORDER BY protocol, server_port, username",
        ));
        out.extend(rows(
            &session,
            "SELECT 'ftp ' || server_port || ' ' || coalesce(banner, '-') || ' ' || \
             coalesce(username, '-') || ' ' || tls FROM ftp_sessions ORDER BY flow_id",
        ));
        out.extend(rows(
            &session,
            "SELECT 'sip ' || transport || ' ' || src_port || ' ' || dst_port || ' ' || kind \
             FROM sip_messages ORDER BY ts, src_port",
        ));
        out.extend(rows(
            &session,
            "SELECT 'tls ' || server_port || ' ' || coalesce(starttls, '-') || ' ' || \
             coalesce(sni, '-') || ' ' || outcome FROM tls_sessions ORDER BY id",
        ));
        out
    };
    let want = dump(&reference);
    for line in [
        "flow 6 2121 ftp",
        "flow 6 2525 smtp",
        "flow 6 1110 pop3",
        "flow 6 1143 imap",
        "flow 6 1389 ldap",
        "flow 6 5080 sip",
        "flow 17 5082 sip",
        "flow 6 10587 smtp",
        "flow 6 7000 -",
        "flow 6 9090 -",
        "flow 17 9999 -",
        "port 6 2121 ftp 220 Welcome",
        "port 6 1389 ldap -",
        "port 17 5082 sip -",
        "cred ftp 2121 alice",
        "cred imap 1143 dave",
        "cred ldap 1389 cn=admin,dc=example,dc=test",
        "cred pop3 1110 carol",
        "cred smtp 2525 bob",
        "ftp 2121 Welcome alice 0",
        "ftp 10021 Files of example.test ready - 1",
        "sip tcp 5080 ",
        "sip udp 40100 5082 request",
        "tls 587 smtp smtp.example.test complete",
        "tls 10143 imap imap.example.test complete",
        "tls 10021 ftp ftp.example.test complete",
        "tls 10110 pop3 pop3.example.test complete",
    ] {
        assert!(
            want.iter().any(|l| l.starts_with(line)),
            "{line} not in {want:#?}"
        );
    }
    for shards in [1, 4, 7] {
        let chunked = run(&catalog, &dir, &options(shards));
        assert_eq!(dump(&chunked), want, "{shards} shards");
    }
}
