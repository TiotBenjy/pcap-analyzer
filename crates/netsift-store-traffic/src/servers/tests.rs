use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::migrate::migrate;
use crate::schema::SESSION_SCHEMA;

fn db() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn, &SESSION_SCHEMA).unwrap();
    conn
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

fn dhcp(ts: i64, op: u8, msg_type: &str, src: Ipv4Addr, xid: u32) -> DhcpRow {
    DhcpRow {
        ts,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
        op,
        msg_type: Some(msg_type.to_owned()),
        xid,
        client_mac: Some([2, 0, 0, 0, 0, 0x30]),
        ciaddr: None,
        yiaddr: None,
        siaddr: None,
        giaddr: None,
        server_id: None,
        requested_ip: None,
        subnet_mask: None,
        routers: Vec::new(),
        dns_servers: Vec::new(),
        lease_s: None,
        hostname: None,
    }
}

/// DORA of `laptop-30` with 192.168.1.1, plus an OFFER relayed by 10.9.9.9 for 192.168.1.1.
fn dhcp_rows() -> Vec<ServerRow> {
    let server = v4(192, 168, 1, 1);
    let lease = v4(192, 168, 1, 30);
    let mut discover = dhcp(10, 1, "discover", Ipv4Addr::UNSPECIFIED, 7);
    discover.hostname = Some("laptop-30".to_owned());
    let mut offer = dhcp(20, 2, "offer", server, 7);
    offer.yiaddr = Some(lease);
    offer.server_id = Some(server);
    offer.routers = vec![server];
    let mut request = dhcp(30, 1, "request", Ipv4Addr::UNSPECIFIED, 7);
    request.requested_ip = Some(lease);
    request.hostname = Some("laptop-30".to_owned());
    let mut ack = dhcp(40, 2, "ack", server, 7);
    ack.yiaddr = Some(lease);
    ack.server_id = Some(server);
    ack.lease_s = Some(3600);
    let mut relayed = dhcp(50, 2, "offer", v4(10, 9, 9, 9), 8);
    relayed.yiaddr = Some(v4(192, 168, 1, 31));
    relayed.server_id = Some(server);
    [discover, offer, request, ack, relayed]
        .into_iter()
        .map(|d| ServerRow::Dhcp(Box::new(d)))
        .collect()
}

fn ntp(ts: i64, client: u8, stratum: u8, reference: &str) -> ServerRow {
    ServerRow::Ntp(NtpRow {
        ts,
        server_ip: IpAddr::V4(v4(203, 0, 113, 123)),
        client_ip: IpAddr::V4(v4(192, 168, 1, client)),
        broadcast: false,
        version: 4,
        stratum,
        reference: reference.to_owned(),
    })
}

fn krb(ts: i64, kind: &str, realm: Option<&str>, code: Option<i32>) -> ServerRow {
    ServerRow::Kerberos(KerberosRow {
        ts,
        server_ip: IpAddr::V4(v4(192, 168, 1, 5)),
        client_ip: IpAddr::V4(v4(192, 168, 1, 30)),
        kind: kind.to_owned(),
        realm: realm.map(str::to_owned),
        error_code: code,
    })
}

fn server_rows() -> Vec<ServerRow> {
    let mut rows = dhcp_rows();
    rows.extend([
        ntp(100, 30, 2, "192.0.2.1"),
        ntp(200, 30, 3, "192.0.2.2"),
        ntp(150, 31, 2, "192.0.2.1"),
        krb(300, "error", Some("CORP.EXAMPLE"), Some(25)),
        krb(310, "as_rep", Some("CORP.EXAMPLE"), None),
        krb(320, "tgs_rep", None, None),
        krb(330, "tgs_rep", Some("CORP.EXAMPLE"), None),
    ]);
    rows
}

/// Rows of the other analyzers the roles are derived from (written as their writers would).
const OTHERS: &str = "
    INSERT INTO hosts (ip, names, first_ts, last_ts) VALUES
        ('192.168.1.1', '[\"router.lan\"]', 0, 1000),
        ('192.168.1.5', '[\"dc.corp.example\"]', 0, 1000),
        ('192.168.1.30', '[]', 0, 1000),
        ('203.0.113.123', '[]', 0, 1000);
    INSERT INTO dns_messages (ts, transport, proto, client_ip, client_port, server_ip,
        server_port, responder_ip, txid, opcode, qname, qtype, latency_ns, answers,
        has_query, has_response) VALUES
        (400, 17, 'dns', '192.168.1.30', 5000, '192.168.1.1', 53, NULL, 1, 'QUERY',
         '_ldap._tcp.dc._msdcs.corp.example', 'SRV', 5,
         '[{\"n\":\"_ldap._tcp.dc._msdcs.corp.example\",\"t\":\"SRV\",\"v\":\"0 100 389 DC.corp.example\",\"ttl\":600}]',
         1, 1),
        (410, 17, 'dns', '192.168.1.31', 5001, '192.168.1.1', 53, NULL, 2, 'QUERY',
         '_kerberos._udp.corp.example', 'SRV', 5,
         '[{\"n\":\"_kerberos._udp.corp.example\",\"t\":\"SRV\",\"v\":\"0 100 88 dc.corp.example\",\"ttl\":600}]',
         1, 1),
        (420, 17, 'dns', '192.168.1.30', 5002, '192.168.1.1', 53, NULL, 3, 'QUERY',
         'unanswered.example', 'A', NULL, '[]', 1, 0),
        (430, 17, 'mdns', '192.168.1.30', 5353, '224.0.0.251', 5353, '192.168.1.40', 0,
         'QUERY', 'printer.local', 'A', 9, '[]', 1, 1);
    INSERT INTO open_ports (ip, transport, port, evidence, first_ts, last_ts) VALUES
        ('192.168.1.5', 6, 389, 'syn_ack', 500, 510),
        ('192.168.1.5', 6, 22, 'syn_ack', 500, 510);
    INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts)
        VALUES (1, 6, '192.168.1.30', 40000, '192.168.1.5', 389, 500, 510),
               (2, 6, '192.168.1.31', 40001, '192.168.1.5', 389, 505, 515);
    INSERT INTO smb_sessions (flow_id, client_ip, server_ip, first_ts, last_ts, dialect) VALUES
        (3, '192.168.1.30', '192.168.1.20', 600, 650, 'SMB 2.1'),
        (4, '192.168.1.31', '192.168.1.20', 700, 750, 'SMB 3.1.1');
    INSERT INTO smb_announces (src_ip, server_name, dst_name, server_type, announce_count,
        first_ts, last_ts) VALUES
        ('192.168.1.5', 'DC', 'CORP<1B>', 4107, 3, 800, 900),
        ('192.168.1.20', 'FILES', 'CORP<1D>', 3, 2, 800, 900),
        ('192.168.1.40', 'WS', 'CORP<1D>', 1, 2, 800, 900);
    INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip, server_port,
        ts, end_ts, method_group, status_key, status_class, resp_ts) VALUES
        (5, 0, '192.168.1.30', 40002, '203.0.113.80', 80, 950, 960, 'GET', 200, '2xx', 955),
        (5, 1, '192.168.1.30', 40002, '203.0.113.80', 80, 970, 980, 'GET', -1, 'none', NULL);
";

fn insert(conn: &Connection, rows: &[ServerRow]) {
    for row in rows {
        row.insert(conn).unwrap();
    }
}

/// Every piece of evidence of up to 1000 servers per role (roles materialized first, as at the
/// end of an import).
fn all(conn: &Connection, role: Option<&str>) -> Vec<EvidenceEntry> {
    materialize_roles(conn).unwrap();
    let q = EvidenceQuery {
        role,
        categories: None,
        limit: 1000,
        search: None,
    };
    evidence(conn, &q).unwrap().entries
}

fn rows(conn: &Connection, sql: &str) -> Vec<String> {
    conn.prepare(sql)
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn render(entries: &[EvidenceEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        writeln!(
            out,
            "{} {} {} count={} clients={:?} {}..{} example={:?} names={:?}",
            e.role,
            e.ip,
            e.kind,
            e.count,
            e.clients,
            e.first_ts,
            e.last_ts,
            e.example,
            e.host.names
        )
        .unwrap();
    }
    out
}

#[test]
fn evidence_of_every_role() {
    let conn = db();
    conn.execute_batch(OTHERS).unwrap();
    insert(&conn, &server_rows());
    let entries = all(&conn, None);
    insta::assert_snapshot!(render(&entries));

    let dhcp = all(&conn, Some("dhcp"));
    assert!(dhcp.iter().all(|e| e.role == "dhcp"));
    // The relayed OFFER is credited to the server it names (option 54), not to the relay.
    assert!(dhcp.iter().all(|e| e.ip == IpAddr::V4(v4(192, 168, 1, 1))));
    let offer = dhcp.iter().find(|e| e.kind == "dhcp_offer").unwrap();
    assert_eq!(
        (offer.count, offer.example.as_deref()),
        (2, Some("192.168.1.31"))
    );

    let roles: i64 = conn
        .query_row("SELECT count(*) FROM server_roles", [], |r| r.get(0))
        .unwrap();
    assert_eq!(roles, 8);
    // The light view of the Overview counter agrees with the evidence view, and the tables with
    // their source views.
    for (table, cols) in [
        (
            "server_evidence",
            "role, ip, kind, count, clients, first_ts, last_ts, example",
        ),
        ("server_roles", "role, ip"),
    ] {
        let q = |t: &str| {
            rows(
                &conn,
                &format!("SELECT json_array({cols}) FROM {t} ORDER BY 1"),
            )
        };
        assert_eq!(q(table), q(&format!("{table}_source")));
    }
    assert_eq!(
        rows(
            &conn,
            "SELECT role || ' ' || ip FROM server_roles ORDER BY 1"
        ),
        rows(
            &conn,
            "SELECT DISTINCT role || ' ' || ip FROM server_evidence ORDER BY 1"
        )
    );
}

/// Flows and clients of the open ports of a role, from the source view.
fn open_port_evidence(conn: &Connection) -> Vec<String> {
    rows(
        conn,
        "SELECT ip || ' ' || role || ' ' || count || ' ' || clients || ' ' || example \
         FROM server_evidence_source WHERE kind = 'open_port' ORDER BY 1",
    )
}

#[test]
fn open_ports_read_their_flows_in_one_pass_without_an_index() {
    let conn = db();
    conn.execute_batch(OTHERS).unwrap();
    conn.execute_batch(
        "INSERT INTO open_ports (ip, transport, port, evidence, first_ts, last_ts) VALUES
             ('192.168.1.6', 17, 53, 'udp_reply', 500, 510),
             ('192.168.1.6', 6, 53, 'syn_ack', 500, 510),
             ('192.168.1.7', 6, 445, 'syn_ack', 500, 510);
         INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts)
         VALUES (10, 17, '192.168.1.30', 40010, '192.168.1.6', 53, 500, 510),
                (11, 17, '192.168.1.30', 40011, '192.168.1.6', 53, 500, 510),
                (12, 6, '192.168.1.31', 40012, '192.168.1.6', 53, 500, 510),
                (13, 6, '192.168.1.31', 40013, '192.168.1.6', 445, 500, 510);",
    )
    .unwrap();
    let indexed = open_port_evidence(&conn);
    assert_eq!(
        indexed,
        [
            "192.168.1.5 ldap 2 2 389/tcp",
            "192.168.1.6 dns 1 1 53/tcp",
            "192.168.1.6 dns 2 1 53/udp",
            "192.168.1.7 smb 0 0 445/tcp",
        ]
    );
    // A session read before its step `indexes`: same rows, `flows` read once (not once per port).
    conn.execute_batch("DROP INDEX flows_service; DROP INDEX flows_dst_port;")
        .unwrap();
    assert_eq!(open_port_evidence(&conn), indexed);
    let plan: Vec<String> = conn
        .prepare("EXPLAIN QUERY PLAN SELECT * FROM server_evidence_source WHERE kind = 'open_port'")
        .unwrap()
        .query_map([], |r| r.get(3))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let on_flows: Vec<&String> = plan.iter().filter(|d| d.contains("flows")).collect();
    assert!(
        on_flows.len() == 1 && on_flows.iter().all(|d| d.starts_with("SCAN flows")),
        "{plan:#?}"
    );
}

#[test]
fn many_servers_of_one_role_never_hide_another_role() {
    let conn = db();
    // An HTTP scan: 21 000 distinct responders (more than any global cut), and one DHCP server.
    conn.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 21000)
         INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip,
             server_port, ts, end_ts, method_group, status_key, status_class, resp_ts)
         SELECT i, 0, '10.0.0.1', 40000, '172.16.' || (i / 256) || '.' || (i % 256), 80,
                i, i, 'GET', 200, '2xx', i FROM n;",
    )
    .unwrap();
    let mut ack = dhcp(5, 2, "ack", v4(192, 168, 1, 1), 1);
    ack.yiaddr = Some(v4(192, 168, 1, 30));
    ServerRow::Dhcp(Box::new(ack)).insert(&conn).unwrap();
    let q = EvidenceQuery {
        role: None,
        categories: None,
        limit: 50,
        search: None,
    };
    materialize_roles(&conn).unwrap();
    let got = evidence(&conn, &q).unwrap();
    assert_eq!(
        got.totals,
        vec![("dhcp".to_owned(), 1), ("http".to_owned(), 21_000)]
    );
    assert_eq!(got.entries.iter().filter(|e| e.role == "http").count(), 50);
    assert!(got.entries.iter().any(|e| e.role == "dhcp"));
}

#[test]
fn the_search_keeps_the_servers_by_address_prefix_or_name() {
    let conn = db();
    conn.execute_batch(
        "INSERT INTO hosts (ip, names, category, first_ts, last_ts) VALUES
             ('198.51.100.1', '[\"Web.Example.test\"]', 'public', 0, 1),
             ('198.51.100.2', '[]', 'public', 0, 1),
             ('192.168.1.80', '[\"intranet.corp\"]', 'private', 0, 1),
             ('192.168.1.81', '[\"Café.lan\",\"print\"]', 'private', 0, 1);
         INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip,
             server_port, ts, end_ts, method_group, status_key, status_class, resp_ts) VALUES
             (1, 0, '10.0.0.1', 1, '198.51.100.1', 80, 1, 1, 'GET', 200, '2xx', 1),
             (2, 0, '10.0.0.1', 1, '198.51.100.2', 80, 3, 3, 'GET', 200, '2xx', 3),
             (3, 0, '10.0.0.1', 1, '192.168.1.80', 80, 5, 5, 'GET', 200, '2xx', 5),
             (4, 0, '10.0.0.1', 1, '192.168.1.81', 80, 7, 7, 'GET', 200, '2xx', 7);",
    )
    .unwrap();
    materialize_roles(&conn).unwrap();
    let found = |search: &str| -> (Vec<String>, Vec<(String, u64)>) {
        let q = EvidenceQuery {
            role: None,
            categories: None,
            limit: 50,
            search: Some(search),
        };
        let got = evidence(&conn, &q).unwrap();
        let mut ips: Vec<String> = got.entries.iter().map(|e| e.ip.to_string()).collect();
        ips.sort();
        (ips, got.totals)
    };
    // A prefix of the address, not any substring of it.
    assert_eq!(found("198.51").0, ["198.51.100.1", "198.51.100.2"]);
    assert_eq!(found("51.100").0, Vec::<String>::new());
    // A part of a name, any case; the total of the role counts the matching servers only.
    assert_eq!(
        found("EXAMPLE"),
        (
            vec!["198.51.100.1".to_owned()],
            vec![("http".to_owned(), 1)]
        )
    );
    assert_eq!(found("corp").0, ["192.168.1.80"]);
    // Any letter is folded, not only ASCII ones (P7.7); the JSON between two names never matches.
    assert_eq!(found("CAFÉ").0, ["192.168.1.81"]);
    assert_eq!(found("lan\",\"print").0, Vec::<String>::new());
    assert_eq!(found("\"").0, Vec::<String>::new());
}

#[test]
fn the_category_filter_applies_before_the_limit() {
    let conn = db();
    conn.execute_batch(
        "INSERT INTO hosts (ip, category, first_ts, last_ts) VALUES
             ('198.51.100.1', 'public', 0, 1), ('198.51.100.2', 'public', 0, 1),
             ('192.168.1.80', 'private', 0, 1);
         INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip,
             server_port, ts, end_ts, method_group, status_key, status_class, resp_ts) VALUES
             (1, 0, '10.0.0.1', 1, '198.51.100.1', 80, 1, 1, 'GET', 200, '2xx', 1),
             (1, 1, '10.0.0.1', 1, '198.51.100.1', 80, 2, 2, 'GET', 200, '2xx', 2),
             (2, 0, '10.0.0.1', 1, '198.51.100.2', 80, 3, 3, 'GET', 200, '2xx', 3),
             (2, 1, '10.0.0.1', 1, '198.51.100.2', 80, 4, 4, 'GET', 200, '2xx', 4),
             (3, 0, '10.0.0.1', 1, '192.168.1.80', 80, 5, 5, 'GET', 200, '2xx', 5),
             (4, 0, '10.0.0.1', 1, '203.0.113.9', 80, 6, 6, 'GET', 200, '2xx', 6);",
    )
    .unwrap();
    let private = ["private".to_owned()];
    let q = EvidenceQuery {
        role: Some("http"),
        categories: Some(&private),
        limit: 1,
        search: None,
    };
    materialize_roles(&conn).unwrap();
    let got = evidence(&conn, &q).unwrap();
    // The weakest server is the only private one; 203.0.113.9 has no host row: kept for the
    // caller, which decides from the address.
    assert_eq!(got.totals, vec![("http".to_owned(), 2)]);
    assert_eq!(got.entries.len(), 1);
    let ips: Vec<String> = all(&conn, Some("http"))
        .iter()
        .map(|e| e.ip.to_string())
        .collect();
    assert_eq!(
        ips,
        [
            "198.51.100.1",
            "198.51.100.2",
            "192.168.1.80",
            "203.0.113.9"
        ]
    );
    assert!(
        ["192.168.1.80", "203.0.113.9"].contains(&got.entries[0].ip.to_string().as_str()),
        "{:?}",
        got.entries
    );
}

#[test]
fn a_relayed_reply_seen_on_both_legs_counts_once() {
    let conn = db();
    let server = v4(10, 0, 0, 1);
    let relay = v4(192, 168, 5, 1);
    // Server -> relay, then relay -> client (sent from giaddr), same transaction.
    let mut to_relay = dhcp(10, 2, "offer", server, 77);
    to_relay.giaddr = Some(relay);
    to_relay.server_id = Some(server);
    let mut to_client = to_relay.clone();
    to_client.ts = 11;
    to_client.src_ip = IpAddr::V4(relay);
    // Only the relay leg of another transaction: still counted.
    let mut alone = to_client.clone();
    alone.xid = 78;
    for d in [to_relay, to_client, alone] {
        ServerRow::Dhcp(Box::new(d)).insert(&conn).unwrap();
    }
    let dhcp = all(&conn, Some("dhcp"));
    assert_eq!(dhcp.len(), 1);
    assert_eq!(
        (dhcp[0].ip.to_string().as_str(), dhcp[0].count),
        ("10.0.0.1", 2)
    );
}

#[test]
fn upserts_do_not_depend_on_arrival_order() {
    let a = db();
    let b = db();
    let rows = server_rows();
    insert(&a, &rows);
    let mut reversed = rows;
    reversed.reverse();
    insert(&b, &reversed);
    let dump = |conn: &Connection| {
        let entries = all(conn, None);
        let ntp: String = conn
            .query_row(
                "SELECT group_concat(server_ip || client_ip || responses || version || stratum \
                 || reference || first_ts || last_ts, ';') FROM ntp_responses",
                [],
                |r| r.get(0),
            )
            .unwrap();
        format!("{}{ntp}", render(&entries))
    };
    assert_eq!(dump(&a), dump(&b));
}

#[test]
fn ties_are_broken_deterministically() {
    for order in [[0, 1], [1, 0]] {
        let conn = db();
        let rows = [ntp(5, 30, 2, "A"), ntp(5, 30, 2, "B")];
        for i in order {
            rows[i].insert(&conn).unwrap();
        }
        let reference: String = conn
            .query_row("SELECT reference FROM ntp_responses", [], |r| r.get(0))
            .unwrap();
        assert_eq!(reference, "B");
    }
}

#[test]
fn finalize_names_leased_hosts_only() {
    let conn = db();
    conn.execute_batch(OTHERS).unwrap();
    insert(&conn, &server_rows());
    // An ACK naming the host itself, for an address never seen in the traffic.
    let mut ghost = dhcp(60, 2, "ack", v4(192, 168, 1, 1), 9);
    ghost.yiaddr = Some(v4(192, 168, 1, 99));
    ghost.hostname = Some("ghost".to_owned());
    ServerRow::Dhcp(Box::new(ghost)).insert(&conn).unwrap();
    finalize(&conn).unwrap();
    finalize(&conn).unwrap();
    let names = |ip: &str| -> String {
        conn.query_row("SELECT names FROM hosts WHERE ip = ?1", [ip], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(names("192.168.1.30"), r#"["laptop-30"]"#);
    assert_eq!(names("192.168.1.1"), r#"["router.lan"]"#);
    let ghost: i64 = conn
        .query_row(
            "SELECT count(*) FROM hosts WHERE ip = '192.168.1.99'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ghost, 0);
}

#[test]
fn an_upgraded_session_is_not_analyzed() {
    let conn = db();
    assert!(analyzed(&conn).unwrap());
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, 'dhcp_messages,server_evidence,server_roles')",
        [crate::session::TABLES_ADDED_AFTER_IMPORT],
    )
    .unwrap();
    assert!(!analyzed(&conn).unwrap());
    assert_eq!(
        crate::traffic::count_rows(&conn, "server_roles").unwrap(),
        None
    );
    conn.execute_batch("DROP TABLE server_roles; DROP TABLE server_evidence")
        .unwrap();
    assert!(!analyzed(&conn).unwrap());
}

/// Servers of every role, many of them tied (same evidence sum): HTTP responders with 1 to 4
/// responses, some also serving DNS, plus the showcase rows.
fn tied_servers(conn: &Connection) {
    conn.execute_batch(OTHERS).unwrap();
    insert(conn, &server_rows());
    conn.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1200)
         INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip,
             server_port, ts, end_ts, method_group, status_key, status_class, resp_ts)
         SELECT 100 + i, 0, '10.0.0.' || (i % 5), 40000, '172.16.' || (i % 300 / 100) || '.'
                || (i % 100), 80, i, i, 'GET', 200, '2xx', CASE WHEN i % 7 = 0 THEN NULL ELSE i END
         FROM n;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 90)
         INSERT INTO dns_messages (ts, transport, proto, client_ip, client_port, server_ip,
             server_port, txid, opcode, qname, qtype, answers, has_query, has_response)
         SELECT 2000 + i, 17, 'dns', '10.0.0.9', 6000 + i, '172.16.0.' || (i % 30), 53, i,
                'QUERY', 'n' || i || '.example', 'A', '[]', 1, 1
         FROM n;",
    )
    .unwrap();
    materialize_roles(conn).unwrap();
}

#[test]
fn stored_ranks_read_the_same_evidence_as_ranking_at_read_time() {
    let conn = db();
    tied_servers(&conn);
    // Every role of the source views is in the fixture, so that each is compared below.
    assert_eq!(
        rows(&conn, "SELECT DISTINCT role FROM server_ranks ORDER BY 1"),
        ["dhcp", "dns", "http", "kerberos", "ldap", "ntp", "smb"]
    );
    let http: i64 = conn
        .query_row(
            "SELECT count(*) FROM server_ranks WHERE role = 'http'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(http > 250, "{http}");
    for role in [None, Some("http"), Some("dns"), Some("smb"), Some("nope")] {
        for limit in [1, 2, 7, 50, 1000] {
            let q = EvidenceQuery {
                role,
                categories: None,
                limit,
                search: None,
            };
            let want = ranking_evidence(&conn, &q, limit).unwrap();
            let got = ranked_evidence(&conn, role, limit).unwrap();
            assert_eq!(got.totals, want.totals, "{role:?} {limit}");
            assert_eq!(
                render(&got.entries),
                render(&want.entries),
                "{role:?} {limit}"
            );
        }
    }
    // `evidence` reads the stored ranks once the step is recorded.
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('finalizers', ?1)",
        [FINALIZER.marker()],
    )
    .unwrap();
    assert!(FINALIZER.done(&conn).unwrap());
    let q = EvidenceQuery {
        role: None,
        categories: None,
        limit: 5,
        search: None,
    };
    assert_eq!(
        evidence(&conn, &q).unwrap(),
        ranked_evidence(&conn, None, 5).unwrap()
    );
}

#[test]
fn the_ranked_query_reads_ranks_and_evidence_by_key() {
    let conn = db();
    tied_servers(&conn);
    let plan = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> String {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        stmt.query_map(params, |r| r.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let every = plan(
        &ranked_sql(
            "server_ranks r INDEXED BY server_ranks_rank",
            "r.rank <= ?1",
        ),
        &[&10],
    );
    assert!(
        every.contains("SEARCH r USING INDEX server_ranks_rank (rank<?)"),
        "{every}"
    );
    let one = plan(
        &ranked_sql("server_ranks r", "r.role = ?1 AND r.rank <= ?2"),
        &[&"http", &10],
    );
    assert!(
        one.contains("SEARCH r USING PRIMARY KEY (role=? AND rank<?)"),
        "{one}"
    );
    for p in [every, one] {
        assert!(
            p.contains("SEARCH e USING INDEX server_evidence_role_ip"),
            "{p}"
        );
        assert!(!p.contains("SCAN") && !p.contains("TEMP B-TREE"), "{p}");
    }
}

/// MQTT connections (one seen from the client side only, as in a one-sided capture that started
/// after the handshake: no packet of the server, so neither an MQTT packet nor a SYN-ACK, and no
/// `open_ports` row for 192.168.1.52), IBM MQ connections (one without answer of the queue manager)
/// and their well-known ports seen open.
const BROKERS: &str = "
    INSERT INTO mqtt_connections (flow_id, first_ts, last_ts, client_ip, client_port, server_ip,
        server_port, transport, packets_s2c, broker_software, end_kind) VALUES
        (10, 100, 200, '192.168.1.60', 40000, '192.168.1.50', 1883, 'tcp', 4, NULL, 'close'),
        (11, 300, 400, '192.168.1.61', 40001, '192.168.1.50', 1883, 'tcp', 6,
         'mosquitto version 2.0.18', 'close'),
        (12, 500, 600, '192.168.1.62', 40002, '192.168.1.51', 8080, 'ws', 2, NULL, 'close'),
        (13, 700, 800, '192.168.1.62', 40003, '192.168.1.52', 1883, 'tcp', 0, NULL, 'capture');
    INSERT INTO mq_connections (flow_id, first_ts, last_ts, client_ip, client_port, server_ip,
        server_port, kind, detected_by, qmgr_requested, qmgr, gets, end_kind) VALUES
        (20, 100, 900, '192.168.1.70', 41000, '192.168.1.45', 1414, 'client', 'port', 'QM1',
         'QM1', 1, 'disc'),
        (21, 950, 990, '192.168.1.71', 41001, '192.168.1.45', 1414, 'client', 'port', NULL,
         'QM1', 0, 'disc'),
        (22, 100, 200, '192.168.1.72', 41002, '192.168.1.46', 1415, 'unknown', 'initial-data',
         'QM2', NULL, 0, 'reset');
    INSERT INTO open_ports (ip, transport, port, evidence, first_ts, last_ts) VALUES
        ('192.168.1.50', 6, 1883, 'syn_ack', 100, 400),
        ('192.168.1.53', 6, 8883, 'syn_ack', 100, 400),
        ('192.168.1.45', 6, 1414, 'syn_ack', 100, 990),
        ('192.168.1.54', 17, 1883, 'udp_reply', 100, 400);
";

#[test]
fn brokers_and_queue_managers_are_servers() {
    let conn = db();
    conn.execute_batch(BROKERS).unwrap();
    let mqtt = all(&conn, Some("mqtt"));
    insta::assert_snapshot!(render(&mqtt));
    let ibm_mq = all(&conn, Some("ibm_mq"));
    insta::assert_snapshot!(render(&ibm_mq));
    // The broker never seen answering and the UDP port are not brokers; the queue manager that
    // never answered is not one either.
    let ips = |entries: &[EvidenceEntry]| {
        let mut v: Vec<String> = entries.iter().map(|e| e.ip.to_string()).collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    assert_eq!(ips(&mqtt), ["192.168.1.50", "192.168.1.51", "192.168.1.53"]);
    assert_eq!(ips(&ibm_mq), ["192.168.1.45"]);
    let software = mqtt
        .iter()
        .find(|e| e.kind == "mqtt_connection" && e.ip.to_string() == "192.168.1.50")
        .unwrap();
    assert_eq!(
        (
            software.count,
            software.clients,
            software.example.as_deref()
        ),
        (2, Some(2), Some("mosquitto version 2.0.18"))
    );
    let ws = mqtt
        .iter()
        .find(|e| e.ip.to_string() == "192.168.1.51")
        .unwrap();
    assert_eq!(ws.example.as_deref(), Some("8080/ws"));
    let qm = ibm_mq.iter().find(|e| e.kind == "mq_connection").unwrap();
    assert_eq!(
        (qm.count, qm.clients, qm.example.as_deref()),
        (2, Some(2), Some("QM1"))
    );
    assert_eq!(
        rows(
            &conn,
            "SELECT role || ' ' || ip FROM server_roles ORDER BY 1"
        ),
        rows(
            &conn,
            "SELECT DISTINCT role || ' ' || ip FROM server_evidence ORDER BY 1"
        )
    );
}

/// DHCP replies of a rogue server: an OFFER for the transaction 7 also answered by the router,
/// and an ACK carrying the router identifier; a relayed reply (relay leg sent from giaddr, server
/// leg captured too) raises nothing.
fn rogue_rows() -> Vec<ServerRow> {
    let router = v4(192, 168, 1, 1);
    let rogue = v4(192, 168, 1, 66);
    let reply = |ts, kind: &str, src, xid, server_id, mac: u8| {
        let mut d = dhcp(ts, 2, kind, src, xid);
        d.server_id = Some(server_id);
        d.client_mac = Some([2, 0, 0, 0, 0, mac]);
        ServerRow::Dhcp(Box::new(d))
    };
    let mut relay_leg = dhcp(90, 2, "offer", v4(10, 9, 9, 9), 9);
    relay_leg.server_id = Some(router);
    relay_leg.giaddr = Some(v4(10, 9, 9, 9));
    relay_leg.client_mac = Some([2, 0, 0, 0, 0, 0x40]);
    vec![
        reply(20, "offer", router, 7, router, 0x30),
        reply(25, "offer", rogue, 7, rogue, 0x30),
        reply(40, "ack", router, 7, router, 0x30),
        reply(60, "ack", rogue, 8, router, 0x31),
        reply(70, "nak", rogue, 10, router, 0x33),
        reply(85, "offer", router, 9, router, 0x40),
        ServerRow::Dhcp(Box::new(relay_leg)),
    ]
}

fn render_signals(s: &Signals) -> String {
    let mut out = format!("total={}\n", s.total);
    for e in &s.entries {
        writeln!(
            out,
            "{} {} {} count={} {}..{} other={:?}",
            e.role,
            e.ip,
            e.kind,
            e.count,
            e.first_ts,
            e.last_ts,
            e.other.as_ref().map(|(ip, _)| ip.to_string()),
        )
        .unwrap();
    }
    out
}

#[test]
fn rogue_dhcp_servers_are_signaled() {
    let conn = db();
    insert(&conn, &rogue_rows());
    conn.execute_batch(
        "INSERT INTO hosts (ip, names, first_ts, last_ts, category) VALUES
             ('192.168.1.66', '[\"rogue.lan\"]', 0, 100, 'private');",
    )
    .unwrap();
    // Read from the source view before the step, from the table after: the same rows.
    let before = signals(&conn, None, None, 50).unwrap();
    materialize_roles(&conn).unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
        [crate::finalize::MARKER_KEY, &FINALIZER.marker()],
    )
    .unwrap();
    assert_eq!(signal_relation(&conn).unwrap(), "server_signals");
    let after = signals(&conn, None, None, 50).unwrap();
    assert_eq!(before, after);
    insta::assert_snapshot!(render_signals(&after));
    let mismatch = after
        .entries
        .iter()
        .find(|e| e.kind == "dhcp_id_mismatch")
        .unwrap();
    assert_eq!(mismatch.ip.to_string(), "192.168.1.1");
    let (other, host) = mismatch.other.as_ref().unwrap();
    assert_eq!(other.to_string(), "192.168.1.66");
    assert_eq!(host.names, ["rogue.lan"]);
    // Filters: role, category (a server absent from hosts passes), limit.
    assert_eq!(signals(&conn, Some("mqtt"), None, 50).unwrap().total, 0);
    let private = signals(&conn, Some("dhcp"), Some(&["public".to_owned()]), 50).unwrap();
    assert!(
        private
            .entries
            .iter()
            .all(|e| e.ip.to_string() == "192.168.1.1")
    );
    let one = signals(&conn, None, None, 1).unwrap();
    assert_eq!((one.entries.len(), one.total), (1, after.total));
}

#[test]
fn roles_of_analyzers_added_after_the_import_are_not_analyzed() {
    let conn = db();
    assert_eq!(unanalyzed_roles(&conn).unwrap(), Vec::<&str>::new());
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, 'mq_connections,mqtt_connections,mqtt_packets')",
        [crate::session::TABLES_ADDED_AFTER_IMPORT],
    )
    .unwrap();
    assert_eq!(unanalyzed_roles(&conn).unwrap(), ["mqtt", "ibm_mq"]);
    assert!(analyzed(&conn).unwrap());
}
