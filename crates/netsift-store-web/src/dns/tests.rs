use std::path::Path;

use super::*;
use crate::range::query_row_ranged;
use crate::records::HostRow;
use crate::session::{OpenMode, Session};
use crate::testing::{STEPS, StoreRecord};
use netsift_store_core::WriteRecord;

const MS: i64 = 1_000_000;
const T0: i64 = 1_700_000_000_000_000_000;

fn row(ts: i64, proto: &str, client: &str, server: &str, qname: &str) -> DnsRow {
    DnsRow {
        ts,
        flow_id: Some(1),
        transport: 17,
        proto: proto.to_owned(),
        client_ip: client.parse().unwrap(),
        client_port: 50_000,
        server_ip: server.parse().unwrap(),
        server_port: 53,
        responder_ip: None,
        txid: 1,
        opcode: "QUERY".to_owned(),
        qname: qname.to_owned(),
        qtype: "A".to_owned(),
        nb_suffix: None,
        flags: 0x8180,
        rcode: Some("NOERROR".to_owned()),
        latency_ns: Some(2 * MS),
        answers: Vec::new(),
        has_query: true,
        has_response: true,
        pending: false,
    }
}

fn answer(name: &str, rtype: &str, value: &str) -> DnsAnswerRow {
    DnsAnswerRow {
        name: name.to_owned(),
        rtype: rtype.to_owned(),
        value: value.to_owned(),
        ttl: 60,
    }
}

fn host(ip: &str, country: Option<&str>) -> StoreRecord {
    StoreRecord::Host(HostRow {
        ip: ip.parse().unwrap(),
        macs: Vec::new(),
        names: Vec::new(),
        country: country.map(str::to_owned),
        category: Some("private".to_owned()),
        first_ts: T0,
        last_ts: T0,
    })
}

/// A broadcast NBNS query, its unicast answer (as a separate response-only row), a second
/// responder, and an unanswered LLMNR multicast query.
fn group_rows() -> Vec<StoreRecord> {
    let mut query = row(T0, "nbns", "192.168.1.10", "192.168.1.255", "WPAD");
    query.server_port = 137;
    query.client_port = 137;
    query.qtype = "NB".to_owned();
    query.nb_suffix = Some(0);
    query.rcode = Some("timeout".to_owned());
    query.latency_ns = None;
    query.has_response = false;
    query.pending = true;
    query.flags = 0x0110;
    let mut response = row(T0 + 3 * MS, "nbns", "192.168.1.10", "192.168.1.20", "WPAD");
    response.server_port = 137;
    response.client_port = 137;
    response.qtype = "NB".to_owned();
    response.has_query = false;
    response.latency_ns = None;
    response.answers = vec![answer("WPAD", "NB", "192.168.1.20")];
    let mut second = response.clone();
    second.ts = T0 + 4 * MS;
    second.server_ip = "192.168.1.30".parse().unwrap();
    second.answers = vec![answer("WPAD", "NB", "192.168.1.30")];
    let mut llmnr = row(
        T0 + 10 * MS,
        "llmnr",
        "192.168.1.10",
        "224.0.0.252",
        "printer",
    );
    llmnr.rcode = Some("timeout".to_owned());
    llmnr.latency_ns = None;
    llmnr.has_response = false;
    llmnr.pending = true;
    vec![
        StoreRecord::Dns(Box::new(query)),
        StoreRecord::Dns(Box::new(response)),
        StoreRecord::Dns(Box::new(second)),
        StoreRecord::Dns(Box::new(llmnr)),
    ]
}

/// Plain DNS traffic: two answered names, a NXDOMAIN, a timeout.
fn dns_rows() -> Vec<StoreRecord> {
    let mut a = row(
        T0 + 20 * MS,
        "dns",
        "192.168.1.10",
        "192.168.1.1",
        "www.example.test",
    );
    a.answers = vec![answer("www.example.test", "A", "203.0.113.80")];
    let mut b = row(
        T0 + 21 * MS,
        "dns",
        "192.168.1.10",
        "192.168.1.1",
        "www.example.test",
    );
    b.latency_ns = Some(4 * MS);
    let mut cname = row(
        T0 + 22 * MS,
        "dns",
        "192.168.1.10",
        "8.8.8.8",
        "secure.example.test",
    );
    cname.answers = vec![
        answer("secure.example.test", "CNAME", "edge.cdn.example.net"),
        answer("edge.cdn.example.net", "A", "198.51.100.43"),
    ];
    let mut nx = row(
        T0 + 23 * MS,
        "dns",
        "192.168.1.10",
        "192.168.1.1",
        "missing.example.test",
    );
    nx.rcode = Some("NXDOMAIN".to_owned());
    let mut lost = row(
        T0 + 24 * MS,
        "dns",
        "192.168.1.11",
        "192.168.1.1",
        "lost.example.test",
    );
    lost.qtype = "AAAA".to_owned();
    lost.rcode = Some("timeout".to_owned());
    lost.latency_ns = None;
    lost.has_response = false;
    vec![
        StoreRecord::Dns(Box::new(a)),
        StoreRecord::Dns(Box::new(b)),
        StoreRecord::Dns(Box::new(cname)),
        StoreRecord::Dns(Box::new(nx)),
        StoreRecord::Dns(Box::new(lost)),
    ]
}

fn hosts() -> Vec<StoreRecord> {
    vec![
        host("192.168.1.10", None),
        host("192.168.1.1", None),
        host("192.168.1.20", None),
        host("203.0.113.80", None),
        host("8.8.8.8", Some("US")),
    ]
}

fn import(dir: &Path, records: Vec<StoreRecord>) -> Session {
    let session = Session::open(dir, OpenMode::Import).unwrap();
    let writer = crate::testing::writer(session);
    writer.send_batch(records).unwrap();
    writer.finish().unwrap();
    Session::open(dir, OpenMode::ReadOnly).unwrap()
}

fn all_records() -> Vec<StoreRecord> {
    let mut v = hosts();
    v.extend(group_rows());
    v.extend(dns_rows());
    v
}

/// Content of the DNS tables and host names, without the arrival-order row ids.
fn dump(conn: &Connection) -> String {
    let mut out = String::new();
    let mut stmt = conn
        .prepare(
            "SELECT ts, proto, client_ip, server_ip, responder_ip, qname, rcode, latency_ns, \
             answers, has_query, has_response, pending, pair_id FROM dns_messages \
             ORDER BY ts, server_ip, qname",
        )
        .unwrap();
    let rows = stmt
        .query_map([], |r| {
            Ok(format!(
                "msg {} {} {} -> {} responder={:?} {} rcode={:?} latency={:?} {} q={} r={} \
                 pending={} pair={:?}",
                r.get::<_, i64>(0)? - T0,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, Option<i64>>(12)?,
            ))
        })
        .unwrap();
    for r in rows {
        out.push_str(&r.unwrap());
        out.push('\n');
    }
    let mut stmt = conn
        .prepare(
            "SELECT id, proto, client_ip, server_ip, messages, errors, names, top_names \
             FROM dns_pairs ORDER BY id",
        )
        .unwrap();
    let rows = stmt
        .query_map([], |r| {
            Ok(format!(
                "pair {} {} {} -> {} messages={} errors={} names={} top={}",
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, String>(7)?,
            ))
        })
        .unwrap();
    for r in rows {
        out.push_str(&r.unwrap());
        out.push('\n');
    }
    let mut stmt = conn
        .prepare("SELECT ip, names FROM hosts ORDER BY ip")
        .unwrap();
    let rows = stmt
        .query_map([], |r| {
            Ok(format!(
                "host {} {}",
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?
            ))
        })
        .unwrap();
    for r in rows {
        out.push_str(&r.unwrap());
        out.push('\n');
    }
    out
}

#[test]
fn end_of_import_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), all_records());
    insta::assert_snapshot!(dump(session.conn()));
}

#[test]
fn the_import_records_its_end_of_import_step() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), all_records());
    let markers = crate::query::get_meta(session.conn(), crate::finalize::MARKER_KEY)
        .unwrap()
        .unwrap_or_default();
    assert!(markers.split(',').any(|m| m == "dns:1"), "{markers}");
}

#[test]
fn result_does_not_depend_on_arrival_order() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let mut reversed = all_records();
    reversed.reverse();
    let first = dump(import(a.path(), all_records()).conn());
    let second = dump(import(b.path(), reversed).conn());
    assert_eq!(first, second);
}

#[test]
fn group_query_pairs_with_the_earliest_response() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), all_records());
    let conn = session.conn();
    let (responder, rcode, latency, pending): (Option<String>, String, i64, i64) = conn
        .query_row(
            "SELECT responder_ip, rcode, latency_ns, pending FROM dns_messages \
             WHERE proto = 'nbns' AND has_query = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(responder.as_deref(), Some("192.168.1.20"));
    assert_eq!(rcode, "NOERROR");
    assert_eq!(latency, 3 * MS);
    assert_eq!(pending, 0);
    // The second responder stays as a response-only transaction.
    let alone: i64 = conn
        .query_row(
            "SELECT count(*) FROM dns_messages WHERE proto = 'nbns' AND has_query = 0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(alone, 1);
    // The LLMNR query had no answer: a timeout.
    let llmnr: (String, i64) = conn
        .query_row(
            "SELECT rcode, pending FROM dns_messages WHERE proto = 'llmnr'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(llmnr, ("timeout".to_owned(), 0));
}

#[test]
fn responses_outside_the_window_are_not_paired() {
    let dir = tempfile::tempdir().unwrap();
    let mut rows = group_rows();
    rows.truncate(2);
    if let StoreRecord::Dns(r) = &mut rows[1] {
        r.ts = T0 + PAIR_WINDOW_NS + 1;
    }
    let session = import(dir.path(), rows);
    let n: i64 = session
        .conn()
        .query_row("SELECT count(*) FROM dns_messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2);
}

#[test]
fn resolved_names_feed_known_hosts_only() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), all_records());
    let conn = session.conn();
    let names = |ip: &str| -> Option<String> {
        conn.query_row("SELECT names FROM hosts WHERE ip = ?1", [ip], |r| r.get(0))
            .ok()
    };
    assert_eq!(
        names("203.0.113.80").as_deref(),
        Some(r#"["www.example.test"]"#)
    );
    assert_eq!(names("192.168.1.20").as_deref(), Some(r#"["WPAD"]"#));
    // 198.51.100.43 was resolved but never seen in the traffic: no host row.
    assert_eq!(names("198.51.100.43"), None);
}

#[test]
fn names_of_hosts_added_by_an_append_do_not_depend_on_their_number() {
    let dir = tempfile::tempdir().unwrap();
    // The session before an append: 203.0.113.80 is resolved but not a host yet.
    let mut records: Vec<StoreRecord> = hosts()
        .into_iter()
        .filter(|h| !matches!(h, StoreRecord::Host(h) if h.ip.to_string() == "203.0.113.80"))
        .collect();
    records.extend(group_rows());
    records.extend(dns_rows());
    drop(import(dir.path(), records));
    let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
    let conn = session.conn();
    let max = |table: &str| -> i64 {
        conn.query_row(&format!("SELECT max(rowid) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    let (messages, base_hosts) = (max("dns_messages"), max("hosts"));
    // The append brings the host.
    conn.execute(
        "INSERT INTO hosts (ip, first_ts, last_ts) VALUES ('203.0.113.80', 0, 0)",
        [],
    )
    .unwrap();
    let names = |resolved: &Resolved| -> Vec<(String, String)> {
        conn.execute_batch("SAVEPOINT probe").unwrap();
        feed_host_names(conn, resolved).unwrap();
        let rows = conn
            .prepare("SELECT ip, names FROM hosts ORDER BY ip")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        conn.execute_batch("ROLLBACK TO probe; RELEASE probe")
            .unwrap();
        rows
    };
    let few = names_since(conn, messages, base_hosts, 1).unwrap();
    assert_eq!(
        few,
        Resolved::Since {
            messages,
            hosts: base_hosts
        }
    );
    assert_eq!(
        names_since(conn, messages, base_hosts, 0).unwrap(),
        Resolved::All
    );
    let searched = names(&few);
    assert!(searched.contains(&(
        "203.0.113.80".to_owned(),
        r#"["www.example.test"]"#.to_owned()
    )));
    assert_eq!(searched, names(&Resolved::All));
}

#[test]
fn stats_count_every_category() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), all_records());
    let s = stats(session.conn(), None).unwrap();
    assert_eq!(s.total, 8);
    // NXDOMAIN, two timeouts.
    assert_eq!(s.errors, 3);
    let get = |v: &[Bucket], k: &str| {
        v.iter()
            .find(|b| b.key.as_deref() == Some(k))
            .map_or(0, |b| b.count)
    };
    assert_eq!(get(&s.protocols, "dns"), 5);
    assert_eq!(get(&s.protocols, "nbns"), 2);
    assert_eq!(get(&s.protocols, "llmnr"), 1);
    assert_eq!(get(&s.rcodes, "timeout"), 2);
    assert_eq!(get(&s.rcodes, "NXDOMAIN"), 1);
    assert_eq!(get(&s.qtypes, "A"), 5);
    assert_eq!(get(&s.qtypes, "AAAA"), 1);
    assert_eq!(
        s.countries,
        vec![CountryBucket {
            country: Some("US".to_owned()),
            servers: 1,
            messages: 1
        }]
    );
    assert_eq!(s.country_unknown.messages, 7);
    assert_eq!(s.latency_p50_ns, Some(2 * MS));
    assert_eq!(s.latency_p95_ns, Some(3 * MS));
}

#[test]
fn pairs_filters_search_and_pagination() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), all_records());
    let conn = session.conn();
    let all = DnsFilter::default();
    let (page, total) = pairs_page(conn, &all, &PageRequest::first(100)).unwrap();
    assert_eq!(total, 6);
    assert_eq!(page.items.len(), 6);
    assert_eq!(page.items[0].messages, 3);
    assert_eq!(
        page.items[0].top_names,
        ["www.example.test", "missing.example.test"]
    );

    // Keyset pagination returns every pair once.
    let mut seen = Vec::new();
    let mut request = PageRequest::first(2);
    loop {
        let (page, _) = pairs_page(conn, &all, &request).unwrap();
        seen.extend(page.items.iter().map(|p| p.id));
        match page.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => break,
        }
    }
    seen.sort_unstable();
    assert_eq!(seen, vec![1, 2, 3, 4, 5, 6]);

    let only = |protocols: &[&str], errors_only: bool, search: Option<&str>| {
        let filter = DnsFilter {
            protocols: protocols.iter().map(|p| (*p).to_owned()).collect(),
            errors_only,
            search: search.map(str::to_owned),
            range: None,
        };
        pairs_page(conn, &filter, &PageRequest::first(100))
            .unwrap()
            .1
    };
    assert_eq!(only(&["nbns"], false, None), 2);
    assert_eq!(only(&["dns", "llmnr"], true, None), 3);
    assert_eq!(only(&[], false, None), 0);
    assert_eq!(only(&["bogus"], false, None), 0);
    // Search: case-insensitive substring of names, addresses and answers.
    assert_eq!(
        only(&["dns", "mdns", "llmnr", "nbns"], false, Some("wpad")),
        2
    );
    assert_eq!(
        only(
            &["dns", "mdns", "llmnr", "nbns"],
            false,
            Some("cdn.example")
        ),
        1
    );
    assert_eq!(
        only(&["dns", "mdns", "llmnr", "nbns"], false, Some("8.8.8")),
        1
    );
    assert_eq!(
        only(&["dns", "mdns", "llmnr", "nbns"], false, Some("mi")),
        1
    );
    assert_eq!(
        only(&["dns", "mdns", "llmnr", "nbns"], false, Some("\"%_")),
        0
    );
    assert_eq!(only(&["dns", "mdns", "llmnr", "nbns"], false, Some("%")), 0);
    // Answers are searched by value, never through their JSON keys.
    assert_eq!(
        only(&["dns", "mdns", "llmnr", "nbns"], false, Some("ttl")),
        0
    );
    assert_eq!(
        only(&["dns", "mdns", "llmnr", "nbns"], false, Some("tt")),
        0
    );
    assert_eq!(
        only(&["dns", "mdns", "llmnr", "nbns"], false, Some("198.51.100")),
        1
    );
}

#[test]
fn messages_of_a_pair_in_time_order() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), all_records());
    let conn = session.conn();
    let (pairs, _) = pairs_page(conn, &DnsFilter::default(), &PageRequest::first(1)).unwrap();
    let pair = pairs.items[0].id;
    let (page, total) = messages_page(
        conn,
        Some(pair),
        &DnsFilter::default(),
        &PageRequest::first(2),
    )
    .unwrap();
    assert_eq!(total, 3);
    assert_eq!(page.items.len(), 2);
    assert!(page.items[0].ts <= page.items[1].ts);
    assert_eq!(page.items[0].answers[0].value, "203.0.113.80");
    let (rest, _) = messages_page(
        conn,
        Some(pair),
        &DnsFilter::default(),
        &PageRequest {
            limit: 2,
            cursor: page.next_cursor,
        },
    )
    .unwrap();
    assert_eq!(rest.items.len(), 1);
    assert_eq!(rest.items[0].rcode.as_deref(), Some("NXDOMAIN"));
    assert_eq!(rest.next_cursor, None);

    let errors = DnsFilter {
        errors_only: true,
        ..DnsFilter::default()
    };
    let (_, n) = messages_page(conn, None, &errors, &PageRequest::first(10)).unwrap();
    assert_eq!(n, 3);
    let search = DnsFilter {
        search: Some("WPAD".to_owned()),
        ..DnsFilter::default()
    };
    let (found, n) = messages_page(conn, None, &search, &PageRequest::first(10)).unwrap();
    assert_eq!(n, 2);
    assert!(found.items.iter().all(|m| m.proto == "nbns"));
}

#[test]
fn servers_with_geolocation() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), all_records());
    let (page, total) = servers_page(session.conn(), &PageRequest::first(100), None).unwrap();
    assert_eq!(total, 5);
    let first = &page.items[0];
    assert_eq!(first.ip.to_string(), "192.168.1.1");
    assert_eq!(first.messages, 4);
    assert_eq!(first.clients, 2);
    assert_eq!(first.protocols, ["dns"]);
    let google = page
        .items
        .iter()
        .find(|s| s.ip.to_string() == "8.8.8.8")
        .unwrap();
    assert_eq!(google.host.country.as_deref(), Some("US"));
}

#[test]
fn finalize_is_idempotent_and_handles_empty_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), Vec::new());
    assert_eq!(stats(session.conn(), None).unwrap(), DnsStats::default());
    drop(session);
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), all_records());
    let before = dump(session.conn());
    drop(session);
    let rw = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
    finalize(rw.conn()).unwrap();
    assert_eq!(dump(rw.conn()), before);
}

/// A session whose rows were written but whose end-of-import step never ran (interrupted
/// import, recovered as `incomplete`).
fn unfinalized(dir: &Path) {
    let session = Session::open(dir, OpenMode::ReadWrite).unwrap();
    for record in all_records() {
        match record {
            StoreRecord::Dns(r) => r.insert(session.conn()).unwrap(),
            StoreRecord::Host(h) => StoreRecord::Host(h).insert(session.conn()).unwrap(),
        }
    }
}

fn pair_count(session: &Session) -> i64 {
    session
        .conn()
        .query_row("SELECT count(*) FROM dns_pairs", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn an_unfinalized_session_is_finalized_at_opening() {
    use crate::session::Upgrade;
    let dir = tempfile::tempdir().unwrap();
    unfinalized(dir.path());

    // A read-only server never writes: readable, steps still pending, no error.
    let session = Session::open_finished(dir.path(), Upgrade::Refuse, STEPS).unwrap();
    assert_eq!(pair_count(&session), 0);
    assert!(!crate::finalize::steps_complete(session.conn(), STEPS).unwrap());
    // Without the search index, a pattern folded like it (rows not paired yet).
    let found = |q: &str| {
        let filter = DnsFilter {
            search: Some(q.to_owned()),
            ..DnsFilter::default()
        };
        messages_page(session.conn(), None, &filter, &PageRequest::first(10))
            .unwrap()
            .1
    };
    assert!(found("wpad") > 0);
    assert_eq!(found("WPAD"), found("wpad"));
    assert_eq!(found("wPa"), found("wpad"));
    drop(session);

    let session = Session::open_finished(dir.path(), Upgrade::Apply, STEPS).unwrap();
    assert_eq!(session.mode(), OpenMode::ReadOnly);
    assert!(crate::finalize::steps_complete(session.conn(), STEPS).unwrap());
    assert_eq!(pair_count(&session), 6);
    let search = DnsFilter {
        search: Some("wpad".to_owned()),
        ..DnsFilter::default()
    };
    let (_, n) = messages_page(session.conn(), None, &search, &PageRequest::first(10)).unwrap();
    assert_eq!(n, 2, "search index rebuilt");
    let before = dump(session.conn());
    drop(session);

    // Idempotent: the next opening finds nothing to do and changes nothing.
    let session = Session::open_finished(dir.path(), Upgrade::Apply, STEPS).unwrap();
    assert_eq!(dump(session.conn()), before);
}

#[test]
fn filled_tables_leave_the_list_of_tables_added_after_the_import() {
    use crate::session::{TABLES_ADDED_AFTER_IMPORT, Upgrade, tables_added_after_import};
    let set = |value: &str| {
        let s = Session::open(tempfile::tempdir().unwrap().keep(), OpenMode::ReadWrite).unwrap();
        s.conn()
            .execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                [TABLES_ADDED_AFTER_IMPORT, value],
            )
            .unwrap();
        s.dir().to_path_buf()
    };
    // The DNS analyzer never ran: nothing derived, everything stays listed.
    let old = set("dns_fts,dns_messages,dns_pairs");
    let session = Session::open_finished(&old, Upgrade::Apply, STEPS).unwrap();
    assert_eq!(tables_added_after_import(session.conn()).unwrap().len(), 3);
    // Its data is there (only the derived tables were added): they are filled now.
    let derived = set("dns_fts,dns_pairs,later_items");
    let session = Session::open_finished(&derived, Upgrade::Apply, STEPS).unwrap();
    assert_eq!(
        tables_added_after_import(session.conn())
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        ["later_items"]
    );
    for dir in [old, derived] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Statistics as computed before P6.6b (one statement per figure), for the equivalence test.
#[allow(clippy::too_many_lines)] // One former statement per figure.
fn stats_before(conn: &Connection, range: Option<TimeRange>) -> DnsStats {
    let plan = PointSql::new(conn, "dns_messages", "ts", range).unwrap();
    let w = plan.where_();
    let a = plan.and();
    let buckets = |sql: &str| -> Vec<Bucket> {
        query_ranged(conn, sql, &[], range, |r| {
            Ok(Bucket {
                key: r.get(0)?,
                count: u(r.get(1)?),
            })
        })
        .unwrap()
    };
    let protocols = buckets(&format!(
        "SELECT proto, count(*) FROM dns_messages{w} GROUP BY proto ORDER BY 2 DESC, 1"
    ));
    let protocol_errors = buckets(&format!(
        "SELECT proto, count(*) FROM dns_messages WHERE is_error = 1{a} GROUP BY proto \
         ORDER BY 2 DESC, 1"
    ));
    let (total, errors, answered): (i64, i64, i64) = query_row_ranged(
        conn,
        &format!(
            "SELECT count(*), coalesce(sum(is_error), 0), \
             coalesce(sum(has_query AND has_response), 0) FROM dns_messages{w}"
        ),
        &[],
        range,
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .unwrap();
    let (rcodes, rcode_other) = top(
        buckets(&format!(
            "SELECT rcode, count(*) FROM dns_messages{w} GROUP BY rcode ORDER BY 2 DESC, 1"
        )),
        STATS_TOP,
    );
    let (qtypes, qtype_other) = top(
        buckets(&format!(
            "SELECT qtype, count(*) FROM dns_messages WHERE qtype <> '' AND has_query = 1{a} \
             GROUP BY qtype ORDER BY 2 DESC, 1"
        )),
        STATS_TOP,
    );
    // Percentiles by `OFFSET` over the response times of the plan.
    let n: i64 = query_row_ranged(
        conn,
        &format!("SELECT count(*) FROM dns_messages WHERE latency_ns IS NOT NULL{a}"),
        &[],
        range,
        |r| r.get(0),
    )
    .unwrap();
    let nth = |i: i64| -> Option<i64> {
        query_row_ranged(
            conn,
            &format!(
                "SELECT latency_ns FROM dns_messages WHERE latency_ns IS NOT NULL{a} \
                 ORDER BY latency_ns LIMIT 1 OFFSET ?1"
            ),
            &[&i],
            range,
            |r| r.get(0),
        )
        .ok()
    };
    let (latency_p50_ns, latency_p95_ns) = if answered > 0 && n > 0 {
        let at = |percent: i64| (n - 1) * percent / 100;
        (nth(at(50)), nth(at(95)))
    } else {
        (None, None)
    };
    // Countries counted inside the range, pair by pair.
    let countries_sql = if range.is_some() {
        format!(
            "SELECT h.country, count(DISTINCT p.server_ip), sum(p.rn) \
             FROM {RANGE_PAIR_COUNTS} p LEFT JOIN hosts h ON h.ip = p.server_ip \
             WHERE p.rn > 0 GROUP BY h.country ORDER BY 3 DESC, 1"
        )
    } else {
        "SELECT h.country, count(DISTINCT p.server_ip), sum(p.messages) \
         FROM dns_pairs p LEFT JOIN hosts h ON h.ip = p.server_ip \
         GROUP BY h.country ORDER BY 3 DESC, 1"
            .to_owned()
    };
    let mut countries: Vec<CountryBucket> = query_ranged(conn, &countries_sql, &[], range, |r| {
        Ok(CountryBucket {
            country: r.get(0)?,
            servers: u(r.get(1)?),
            messages: u(r.get(2)?),
        })
    })
    .unwrap();
    let unknown = countries.iter().position(|c| c.country.is_none());
    let country_unknown = unknown.map_or_else(CountryBucket::default, |i| countries.remove(i));
    countries.truncate(STATS_TOP);
    DnsStats {
        total: u(total),
        errors: u(errors),
        answered: u(answered),
        protocols,
        protocol_errors,
        rcodes,
        rcode_other,
        qtypes,
        qtype_other,
        countries,
        country_unknown,
        latency_p50_ns,
        latency_p95_ns,
    }
}

/// Messages of four protocols, outcomes (errors, timeouts, none expected), query types and
/// response times over two minutes, from several clients to several servers.
fn mixed_rows() -> Vec<StoreRecord> {
    let mut v = hosts();
    for i in 0..600_i64 {
        let proto = ["dns", "dns", "mdns", "llmnr", "nbns", "dns"][usize::try_from(i % 6).unwrap()];
        let client = format!("192.168.1.{}", 10 + i % 7);
        let server = match proto {
            "dns" => ["192.168.1.1", "8.8.8.8"][usize::try_from(i % 2).unwrap()].to_owned(),
            "mdns" => "224.0.0.251".to_owned(),
            "llmnr" => "224.0.0.252".to_owned(),
            _ => "192.168.1.255".to_owned(),
        };
        let mut r = row(
            T0 + i * 200 * MS,
            proto,
            &client,
            &server,
            &format!("n{}.test", i % 11),
        );
        r.qtype =
            ["A", "AAAA", "TXT", "", "A", "SRV", "PTR"][usize::try_from(i % 7).unwrap()].to_owned();
        r.rcode = match i % 9 {
            0 => Some("NXDOMAIN".to_owned()),
            1 | 2 => Some("timeout".to_owned()),
            3 => None,
            4 => Some("SERVFAIL".to_owned()),
            _ => Some("NOERROR".to_owned()),
        };
        r.has_response = !matches!(i % 9, 1..=3);
        r.has_query = i % 13 != 0;
        r.latency_ns = (r.has_query && r.has_response).then_some((i * 7919 % 97) * MS);
        r.txid = u16::try_from(i).unwrap();
        v.push(StoreRecord::Dns(Box::new(r)));
    }
    v
}

/// The one-pass statistics (P6.6b) equal the former statements, over the session and over ranges
/// of every width (narrow and wide plans); the pairs and servers of a range count the messages
/// and errors of the range, as a grouping of the messages does, whether read inside the range or
/// from outside (ranges holding most of the messages).
#[test]
fn stats_pairs_and_servers_equal_a_grouping_of_the_messages() {
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), mixed_rows());
    let conn = session.conn();
    let mut ranges = vec![None];
    for (from, to) in [
        (0, 120),
        (0, 1),
        (30, 31),
        (5, 90),
        (60, 61),
        (119, 500),
        (300, 400),
    ] {
        ranges.push(TimeRange::new(T0 + from * 1_000 * MS, T0 + to * 1_000 * MS));
    }
    let mut forms = std::collections::BTreeSet::new();
    for range in ranges {
        if let Some(r) = range {
            forms.insert(mostly_inside(conn, r).unwrap());
        }
        assert_eq!(
            stats(conn, range).unwrap(),
            stats_before(conn, range),
            "{range:?}"
        );
        let (from, to) = range.map_or((i64::MIN, i64::MAX), |r| (r.from_ns(), r.to_ns()));
        let expected: Vec<(i64, u64, u64)> = conn
            .prepare(
                "SELECT pair_id, count(*), sum(is_error) FROM dns_messages \
                 WHERE ts >= ?1 AND ts < ?2 GROUP BY pair_id ORDER BY 2 DESC, 1 DESC",
            )
            .unwrap()
            .query_map([from, to], |r| Ok((r.get(0)?, u(r.get(1)?), u(r.get(2)?))))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let filter = DnsFilter {
            range,
            ..DnsFilter::default()
        };
        let (page, total) = pairs_page(conn, &filter, &PageRequest::first(500)).unwrap();
        let got: Vec<(i64, u64, u64)> = page
            .items
            .iter()
            .map(|p| (p.id, p.messages, p.errors))
            .collect();
        assert_eq!(got, expected, "{range:?}");
        assert_eq!(total, u64::try_from(expected.len()).unwrap());
        let errors_only = DnsFilter {
            errors_only: true,
            ..filter.clone()
        };
        let (page, _) = pairs_page(conn, &errors_only, &PageRequest::first(500)).unwrap();
        assert!(page.items.iter().all(|p| p.errors > 0), "{range:?}");
        assert_eq!(
            page.items.len(),
            expected.iter().filter(|e| e.2 > 0).count(),
            "{range:?}"
        );
        let servers: Vec<(String, u64, u64, u64)> = conn
            .prepare(
                "SELECT server_ip, count(*), sum(is_error), count(DISTINCT client_ip) \
                 FROM dns_messages WHERE ts >= ?1 AND ts < ?2 GROUP BY server_ip \
                 ORDER BY 2 DESC, 1 DESC",
            )
            .unwrap()
            .query_map([from, to], |r| {
                Ok((r.get(0)?, u(r.get(1)?), u(r.get(2)?), u(r.get(3)?)))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let (page, total) = servers_page(conn, &PageRequest::first(500), range).unwrap();
        let got: Vec<(String, u64, u64, u64)> = page
            .items
            .iter()
            .map(|s| (s.ip.to_string(), s.messages, s.errors, s.clients))
            .collect();
        assert_eq!(got, servers, "{range:?}");
        assert_eq!(total, u64::try_from(servers.len()).unwrap());
        // Errors only, through `rcode` (the list of messages).
        let (_, errors) = messages_page(conn, None, &errors_only, &PageRequest::first(1)).unwrap();
        assert_eq!(
            errors,
            expected.iter().map(|e| e.2).sum::<u64>(),
            "{range:?}"
        );
    }
    // Both forms of the pairs of a range are exercised.
    assert_eq!(forms.len(), 2, "{forms:?}");
}

/// Statistics of a capture with many distinct outcomes and query types (a hostile one can forge
/// thousands of `RCODE{n}` and 65 536 `TYPE{n}`): the same figures as the former statements, and
/// the fold keeps one entry per outcome and per type, never one per group.
#[test]
fn stats_fold_many_outcomes_and_types_in_bounded_maps() {
    let mut v = hosts();
    let (rcodes, qtypes) = (40_i64, 150_i64);
    for i in 0..rcodes * qtypes {
        let mut r = row(
            T0 + i * MS,
            ["dns", "mdns", "llmnr", "nbns"][usize::try_from(i % 4).unwrap()],
            "192.168.1.10",
            "192.168.1.1",
            "x.test",
        );
        r.rcode = Some(format!("RCODE{}", i % rcodes));
        r.qtype = format!("TYPE{}", i / rcodes);
        r.txid = u16::try_from(i % 65_536).unwrap();
        v.push(StoreRecord::Dns(Box::new(r)));
    }
    let dir = tempfile::tempdir().unwrap();
    let session = import(dir.path(), v);
    let conn = session.conn();
    for range in [
        None,
        TimeRange::new(T0, T0 + 3_000 * MS),
        TimeRange::new(T0 + 100 * MS, T0 + 200 * MS),
    ] {
        assert_eq!(
            stats(conn, range).unwrap(),
            stats_before(conn, range),
            "{range:?}"
        );
    }
    // Every (protocol, outcome, type, sides) group is distinct here, the maps are not.
    let mut tally = Tally::default();
    for i in 0..400_i64 * 1_000 {
        let rcode = format!("RCODE{}", i % 400);
        let qtype = format!("TYPE{}", i / 400);
        tally.add(
            ["dns", "mdns"][usize::try_from(i % 2).unwrap()],
            Some(&rcode),
            &qtype,
            true,
            i % 3 == 0,
            1,
            0,
        );
        assert!(tally.rcodes.len() <= 400 && tally.qtypes.len() <= 1_000);
    }
    assert_eq!(tally.total, 400_000);
    assert_eq!((tally.rcodes.len(), tally.qtypes.len()), (400, 1_000));
    assert_eq!(tally.protocols.len(), 2);
}

/// The pairs (address, name) of the answers before P7.6: two passes of `json_each`, reference of
/// [`add_resolved`].
const FORMER_RESOLVED: &str =
    "INSERT OR IGNORE INTO temp.dns_resolved (ip, name) SELECT ip, name FROM (
     SELECT json_extract(a.value, '$.v') AS ip, json_extract(a.value, '$.n') AS name
     FROM dns_messages m, json_each(m.answers) a
     WHERE json_extract(a.value, '$.t') IN ('A', 'AAAA', 'NB')
     UNION
     SELECT json_extract(a.value, '$.v'), m.qname
     FROM dns_messages m, json_each(m.answers) a
     WHERE m.qtype IN ('A', 'AAAA') AND json_extract(a.value, '$.t') IN ('A', 'AAAA'))";

/// Pairs of `temp.dns_resolved` filled by `fill`, filtered as [`resolve`] does.
fn resolved_pairs(conn: &Connection, fill: impl FnOnce(&Connection)) -> Vec<(String, String)> {
    conn.execute_batch(
        "DROP TABLE IF EXISTS temp.dns_resolved;
         CREATE TEMP TABLE dns_resolved (ip TEXT NOT NULL, name TEXT NOT NULL,
                                         PRIMARY KEY (ip, name)) WITHOUT ROWID;",
    )
    .unwrap();
    fill(conn);
    conn.execute_batch(
        "DELETE FROM temp.dns_resolved
         WHERE ip IS NULL OR name IS NULL OR name = '' OR length(CAST(name AS BLOB)) > 255
            OR ip NOT IN (SELECT ip FROM hosts);",
    )
    .unwrap();
    conn.prepare("SELECT ip, name FROM temp.dns_resolved ORDER BY ip, name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn resolved_names_match_the_former_statement_whatever_the_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let mut records: Vec<StoreRecord> = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "2001:db8::1"]
        .into_iter()
        .map(|ip| host(ip, None))
        .collect();
    let message = |i: i64, qname: &str, qtype: &str, answers: Vec<DnsAnswerRow>| {
        let mut r = row(T0 + i * MS, "dns", "10.0.0.9", "10.0.0.53", qname);
        r.txid = u16::try_from(i).unwrap();
        r.qtype = qtype.to_owned();
        r.answers = answers;
        StoreRecord::Dns(Box::new(r))
    };
    records.extend([
        // Owner and question names, one of them beyond ASCII.
        message(
            1,
            "café.example",
            "A",
            vec![answer("café.example", "A", "10.0.0.1")],
        ),
        // A CNAME chain: the owner of the address record, and the question name.
        message(
            2,
            "www.example",
            "A",
            vec![
                answer("www.example", "CNAME", "edge.example"),
                answer("edge.example", "A", "10.0.0.2"),
                answer("Edge.Example", "A", "10.0.0.2"),
            ],
        ),
        message(
            3,
            "v6.example",
            "AAAA",
            vec![answer("v6.example", "AAAA", "2001:db8::1")],
        ),
        // NetBIOS: the owner only, the question is not an address query.
        message(4, "WPAD", "NB", vec![answer("WPAD", "NB", "10.0.0.3")]),
        // An address answer to another question: its owner only.
        message(
            5,
            "1.0.0.10.in-addr.arpa",
            "PTR",
            vec![answer("x.example", "A", "10.0.0.1")],
        ),
        // No answer, an address that is not a host, the same pair again.
        message(6, "empty.example", "A", Vec::new()),
        message(
            7,
            "far.example",
            "A",
            vec![answer("far.example", "A", "198.51.100.7")],
        ),
        message(
            8,
            "café.example",
            "A",
            vec![answer("café.example", "A", "10.0.0.1")],
        ),
    ]);
    drop(import(dir.path(), records));
    let session = Session::open(dir.path(), OpenMode::ReadWrite).unwrap();
    let conn = session.conn();
    let reference = resolved_pairs(conn, |c| {
        c.execute(FORMER_RESOLVED, []).unwrap();
    });
    assert!(reference.contains(&("10.0.0.1".to_owned(), "café.example".to_owned())));
    assert_eq!(reference.len(), 7, "{reference:?}");
    for limits in [
        ResolvedLimits::DEFAULT,
        // Every pair written alone, every address looked up in `hosts`.
        ResolvedLimits {
            batch: 1,
            max_loaded: 0,
        },
        ResolvedLimits {
            batch: 2,
            max_loaded: 3,
        },
    ] {
        let pairs = resolved_pairs(conn, |c| {
            add_resolved_with(c, "1", "hosts", limits).unwrap();
        });
        assert_eq!(pairs, reference, "{limits:?}");
    }
}
