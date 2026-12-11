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
    // Hosts present: the step `dns` gives them their resolved names.
    for ip in [
        CLIENT,
        RESOLVER,
        "93.184.216.34",
        "2001:db8::1",
        "192.168.1.11",
        "10.0.0.5",
        "10.0.0.6",
    ] {
        conn.execute(
            "INSERT INTO hosts (ip, first_ts, last_ts) VALUES (?1, 0, 0)",
            [ip],
        )
        .unwrap();
    }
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

#[test]
fn the_queries_of_a_client_do_without_their_index() {
    let conn = sample();
    let ip: IpAddr = CLIENT.parse().unwrap();
    let with = host_web(&conn, ip, None).unwrap();
    // Dropped by an import or an append (ADR-023, ADR-040): the plain table, same answer.
    conn.execute_batch("DROP INDEX dns_messages_client")
        .unwrap();
    assert_eq!(client_messages(&conn).unwrap(), "dns_messages");
    assert_eq!(host_web(&conn, ip, None).unwrap(), with);
    // A query naming the missing index fails with the error that `host_web` replays.
    let e = read(
        &conn,
        ip,
        None,
        "dns_messages INDEXED BY dns_messages_client",
    )
    .unwrap_err();
    assert!(is_missing_index(&e), "{e}");
}

/// The HTTP and TLS queries of a host read one index each, covering (migration 2600); on the server
/// side, the names come grouped and the clients sorted by the index (no temporary tree for the
/// grouping of the names), over the session and a range.
#[test]
fn http_and_tls_queries_of_a_host_are_covered_by_an_index() {
    let conn = sample();
    conn.execute_batch("ANALYZE").unwrap();
    let plan = |sql: &str| -> String {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let rows = stmt.query_map([], |r| r.get::<_, String>(3)).unwrap();
        rows.map(Result::unwrap).collect::<Vec<_>>().join("\n")
    };
    for (table, value, client, server) in [
        (
            "http_transactions",
            "host",
            "http_transactions_client",
            "http_transactions_server_host",
        ),
        (
            "tls_sessions",
            "sni",
            "tls_sessions_client",
            "tls_sessions_server_ip",
        ),
    ] {
        for ts in ["", " AND ts >= 1 AND ts < 2"] {
            let served = plan(&format!(
                "SELECT {value} AS v, count(*) FROM {table} WHERE server_ip = 'x' \
                 AND {value} IS NOT NULL AND {value} <> ''{ts} GROUP BY v ORDER BY 2 DESC, v"
            ));
            assert!(
                served.contains(&format!("COVERING INDEX {server}")),
                "{served}"
            );
            assert!(!served.contains("FOR GROUP BY"), "{served}");
            let asked = plan(&format!(
                "SELECT +{value} AS v, count(*) FROM {table} WHERE client_ip = 'x' \
                 AND +{value} IS NOT NULL AND +{value} <> ''{ts} GROUP BY v ORDER BY 2 DESC, v"
            ));
            assert!(
                asked.contains(&format!("COVERING INDEX {client}")),
                "{asked}"
            );
            for (ip, index) in [("server_ip", server), ("client_ip", client)] {
                let activity = plan(&format!(
                    "SELECT count(*), count(DISTINCT client_ip), min(ts), max(ts) FROM {table} \
                     WHERE {ip} = 'x'{ts}"
                ));
                assert!(
                    activity.contains(&format!("COVERING INDEX {index}")),
                    "{activity}"
                );
            }
        }
    }
}

/// Query timings of the « DNS et web » section on a large synthetic session
/// (`docs/perf/hosts.md`). Run with
/// `./x.sh cargo test --release -p netsift-store-web host_web::tests::timings -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, run on demand in release mode"]
#[allow(clippy::too_many_lines)] // Data generation, then one timing per host.
fn timings() {
    use std::time::Instant;

    const MESSAGES: i64 = 500_000;
    let conn = db();
    conn.execute_batch("BEGIN").unwrap();
    {
        let mut dns = conn
            .prepare(
                "INSERT INTO dns_messages (ts, flow_id, transport, proto, client_ip, client_port, \
                 server_ip, server_port, txid, opcode, qname, qtype, rcode, answers, answers_text, \
                 has_query, has_response) VALUES (?1, ?1, 17, ?7, ?2, 50000, ?8, 53, \
                 ?1 % 65536, 'QUERY', ?3, 'A', ?4, ?5, ?6, 1, ?1 % 20 <> 7)",
            )
            .unwrap();
        for i in 0..MESSAGES {
            // One client in five is 10.0.0.2 (100 000 queries); one answer in ten is 93.184.216.34.
            let client = if i % 5 == 0 {
                "10.0.0.2".to_owned()
            } else {
                format!("10.1.{}.{}", i % 200, i % 250)
            };
            let name = format!("name-{}.example.test", i % 5_000);
            let value = if i % 10 == 0 {
                "93.184.216.34".to_owned()
            } else {
                format!("198.51.{}.{}", i % 100, i % 250)
            };
            let answers =
                format!("[{{\"n\":\"{name}\",\"t\":\"A\",\"v\":\"{value}\",\"ttl\":60}}]");
            let rcode = if i % 50 == 0 { "NXDOMAIN" } else { "NOERROR" };
            // Mostly unicast DNS to four resolvers, some mDNS, LLMNR and NBNS.
            let proto = [
                "dns", "dns", "dns", "dns", "dns", "dns", "dns", "mdns", "llmnr", "nbns",
            ][usize::try_from(i % 10).unwrap()];
            let server = if proto == "dns" {
                format!("10.0.0.{}", 1 + i % 4)
            } else {
                "224.0.0.251".to_owned()
            };
            dns.execute(rusqlite::params![
                i * 1_000_000_000,
                client,
                name,
                rcode,
                answers,
                format!("{name} {value}"),
                proto,
                server
            ])
            .unwrap();
        }
        let mut http = conn
            .prepare(
                "INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip, \
                 server_port, ts, end_ts, method_group, status_key, status_class, host) \
                 VALUES (?1, 0, ?2, 40000, '93.184.216.34', 80, ?3, ?3, 'GET', 200, '2xx', ?4)",
            )
            .unwrap();
        for i in 0..200_000_i64 {
            let client = if i % 4 == 0 {
                "10.0.0.2".to_owned()
            } else {
                format!("10.1.{}.{}", i % 200, i % 250)
            };
            http.execute(rusqlite::params![
                i,
                client,
                i * 1_000_000_000,
                format!("site-{}.test", i % 300)
            ])
            .unwrap();
        }
    }
    conn.execute_batch(
        "INSERT INTO hosts (ip, first_ts, last_ts) VALUES ('10.0.0.1', 0, 0), ('10.0.0.2', 0, 0), \
         ('93.184.216.34', 0, 0), ('10.1.3.3', 0, 0);
         COMMIT",
    )
    .unwrap();
    crate::dns::finalize(&conn).unwrap();
    conn.execute_batch("ANALYZE").unwrap();
    // Size of the covering index of the queries of a client (migration 2400).
    let pages = |conn: &Connection| -> i64 {
        conn.query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap()
    };
    let with = pages(&conn);
    conn.execute_batch("DROP INDEX dns_messages_client; VACUUM")
        .unwrap();
    let without = pages(&conn);
    conn.execute_batch(
        "CREATE INDEX dns_messages_client ON dns_messages (client_ip, ts, qname, qtype, rcode, server_ip) \
         WHERE has_query = 1; ANALYZE",
    )
    .unwrap();
    let all = pages(&conn);
    println!(
        "dns_messages_client: {} pages of {} (file without it: {without})",
        all - without,
        all.max(with)
    );

    let time = |label: &str, f: &mut dyn FnMut()| {
        f();
        let mut samples: Vec<u128> = (0..5)
            .map(|_| {
                let t = Instant::now();
                f();
                t.elapsed().as_micros()
            })
            .collect();
        samples.sort_unstable();
        #[allow(clippy::cast_precision_loss)]
        let ms = samples[2] as f64 / 1000.0;
        println!("{label}: median {ms:.1} ms");
    };
    let hour = TimeRange::new(200_000 * 1_000_000_000, 203_600 * 1_000_000_000);
    for (label, ip) in [
        ("heavy client", "10.0.0.2"),
        ("resolved server", "93.184.216.34"),
        ("resolver", "10.0.0.1"),
        ("light client", "10.1.3.3"),
    ] {
        let ip: IpAddr = ip.parse().unwrap();
        time(&format!("web {label}, session"), &mut || {
            host_web(&conn, ip, None).unwrap();
        });
        time(&format!("web {label}, 1 h"), &mut || {
            host_web(&conn, ip, hour).unwrap();
        });
    }
}
