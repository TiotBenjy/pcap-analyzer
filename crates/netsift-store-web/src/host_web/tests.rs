use rusqlite::{Connection, params};

use super::*;
use crate::dns::{DnsAnswerRow, DnsRow};
use crate::migrate::migrate;
use crate::schema::SESSION_SCHEMA;

const CLIENT: &str = "192.168.1.10";
const RESOLVER: &str = "192.168.1.1";

fn db() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn, &SESSION_SCHEMA).unwrap();
    conn
}

fn dns(
    conn: &Connection,
    ts: i64,
    client: &str,
    qname: &str,
    rcode: &str,
    answers: &[(&str, &str, &str)],
) {
    DnsRow {
        ts,
        flow_id: Some(1),
        transport: 17,
        proto: "dns".to_owned(),
        client_ip: client.parse().unwrap(),
        client_port: 50_000,
        server_ip: RESOLVER.parse().unwrap(),
        server_port: 53,
        responder_ip: None,
        txid: u16::try_from(ts % 60_000).unwrap(),
        opcode: "QUERY".to_owned(),
        qname: qname.to_owned(),
        qtype: if qname.starts_with("v6") { "AAAA" } else { "A" }.to_owned(),
        nb_suffix: None,
        flags: 0x8180,
        rcode: Some(rcode.to_owned()),
        latency_ns: Some(1_000),
        answers: answers
            .iter()
            .map(|(n, t, v)| DnsAnswerRow {
                name: (*n).to_owned(),
                rtype: (*t).to_owned(),
                value: (*v).to_owned(),
                ttl: 60,
            })
            .collect(),
        has_query: true,
        has_response: true,
        pending: false,
    }
    .insert(conn)
    .unwrap();
}

fn http(conn: &Connection, flow: i64, client: &str, server: &str, host: &str, ts: i64) {
    conn.execute(
        "INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip, \
         server_port, ts, end_ts, method_group, status_key, status_class, host) \
         VALUES (?1, 0, ?2, 40000, ?3, 80, ?4, ?4, 'GET', 200, '2xx', ?5)",
        params![flow, client, server, ts, host],
    )
    .unwrap();
}

fn tls(conn: &Connection, flow: i64, client: &str, server: &str, sni: &str, ts: i64) {
    conn.execute(
        "INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, \
         sni, outcome, cert_status) VALUES (?1, ?2, ?3, 40000, ?4, 443, ?5, 'complete', 'none')",
        params![flow, ts, client, server, sni],
    )
    .unwrap();
}

fn sample() -> Connection {
    let conn = db();
    for i in 0..3 {
        dns(
            &conn,
            10 + i,
            CLIENT,
            "example.com",
            "NOERROR",
            &[("example.com", "A", "93.184.216.34")],
        );
    }
    dns(&conn, 20, CLIENT, "missing.example", "NXDOMAIN", &[]);
    dns(
        &conn,
        30,
        CLIENT,
        "v6.example",
        "NOERROR",
        &[("v6.example", "AAAA", "2001:db8::1")],
    );
    // Another client resolves the same name; a CNAME chain names the address too.
    dns(
        &conn,
        40,
        "192.168.1.11",
        "www.example.com",
        "NOERROR",
        &[
            ("www.example.com", "CNAME", "example.com"),
            ("example.com", "A", "93.184.216.34"),
        ],
    );
    // A neighbouring address must not match.
    dns(
        &conn,
        50,
        CLIENT,
        "other.example",
        "NOERROR",
        &[("other.example", "A", "93.184.216.340")],
    );
    crate::dns::finalize(&conn).unwrap();
    http(&conn, 1, CLIENT, "93.184.216.34", "example.com", 100);
    http(&conn, 2, CLIENT, "93.184.216.34", "example.com", 110);
    http(&conn, 3, CLIENT, "10.0.0.5", "intranet", 120);
    http(&conn, 4, "10.0.0.6", CLIENT, "laptop.lan", 130);
    tls(&conn, 5, CLIENT, "93.184.216.34", "example.com", 200);
    tls(&conn, 6, "10.0.0.6", "93.184.216.34", "example.com", 210);
    conn
}

fn names(list: &[Named]) -> Vec<(String, u64)> {
    list.iter().map(|n| (n.name.clone(), n.count)).collect()
}

#[test]
fn dns_http_and_tls_of_a_client() {
    let conn = sample();
    let w = host_web(&conn, CLIENT.parse().unwrap(), None).unwrap();
    assert_eq!((w.dns_queries, w.dns_names, w.dns_errors), (6, 4, 1));
    let asked: Vec<_> = w
        .asked
        .iter()
        .map(|a| (a.name.as_str(), a.count, a.errors))
        .collect();
    assert_eq!(
        asked,
        [
            ("example.com", 3, 0),
            ("missing.example", 1, 1),
            ("other.example", 1, 0),
            ("v6.example", 1, 0)
        ]
    );
    assert_eq!(w.asked[3].types, ["AAAA"]);
    assert_eq!(w.resolved, []);
    assert_eq!(
        names(&w.http_requested),
        [("example.com".to_owned(), 2), ("intranet".to_owned(), 1)]
    );
    assert_eq!(names(&w.http_served), [("laptop.lan".to_owned(), 1)]);
    assert_eq!(names(&w.tls_requested), [("example.com".to_owned(), 1)]);
    assert_eq!(w.tls_served, []);
    let rows: Vec<_> = w
        .activity
        .iter()
        .map(|a| (a.protocol, a.role, a.count, a.peers))
        .collect();
    assert_eq!(
        rows,
        [
            ("dns", "client", 6, 1),
            ("http", "client", 3, 2),
            ("http", "server", 1, 1),
            ("tls", "client", 1, 1)
        ]
    );
}

#[test]
fn names_resolving_to_an_address_and_server_roles() {
    let conn = sample();
    let w = host_web(&conn, "93.184.216.34".parse().unwrap(), None).unwrap();
    let resolved: Vec<_> = w
        .resolved
        .iter()
        .map(|r| (r.name.as_str(), r.proto.as_str(), r.count))
        .collect();
    assert_eq!(resolved, [("example.com", "dns", 4)]);
    assert_eq!(names(&w.tls_served), [("example.com".to_owned(), 2)]);
    let v6 = host_web(&conn, "2001:db8::1".parse().unwrap(), None).unwrap();
    assert_eq!(v6.resolved.len(), 1);
    assert_eq!(v6.resolved[0].name, "v6.example");
    // The resolver answered every query.
    let r = host_web(&conn, RESOLVER.parse().unwrap(), None).unwrap();
    assert_eq!(r.activity.len(), 1);
    assert_eq!(
        (r.activity[0].role, r.activity[0].count, r.activity[0].peers),
        ("server", 7, 2)
    );
}

#[test]
fn a_range_keeps_the_records_inside() {
    let conn = sample();
    let w = host_web(&conn, CLIENT.parse().unwrap(), TimeRange::new(20, 115)).unwrap();
    assert_eq!((w.dns_queries, w.dns_names, w.dns_errors), (3, 3, 1));
    assert_eq!(names(&w.http_requested), [("example.com".to_owned(), 2)]);
    assert_eq!(w.tls_requested, []);
    let resolved = host_web(
        &conn,
        "93.184.216.34".parse().unwrap(),
        TimeRange::new(35, 45),
    )
    .unwrap();
    assert_eq!(resolved.resolved.len(), 1);
    assert_eq!(resolved.resolved[0].count, 1);
}
