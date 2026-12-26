use std::fmt::Write as _;

use rusqlite::Connection;

use super::*;
use crate::connections::HostTrafficRow;
use crate::connections::tests::{conv, db, host};
use crate::ports::OpenPortRow;
use crate::records::FlowRow;
use crate::testing::StoreRecord;

#[allow(clippy::needless_pass_by_value)] // Called with record literals.
fn insert(conn: &Connection, record: StoreRecord) {
    record.insert(conn).unwrap();
}

fn traffic(ip: &str, sent: u64, received: u64) -> StoreRecord {
    StoreRecord::HostTraffic(HostTrafficRow {
        ip: ip.parse().unwrap(),
        bytes_sent: sent,
        bytes_received: received,
        packets_sent: sent / 100,
        packets_received: received / 100,
    })
}

fn flow(id: u64, src: &str, dst: &str, span: (i64, i64), fwd: u64, rev: u64) -> StoreRecord {
    StoreRecord::Flow(FlowRow {
        id,
        transport: 6,
        src_ip: src.parse().unwrap(),
        src_port: 40_000,
        dst_ip: dst.parse().unwrap(),
        dst_port: 443,
        first_ts: span.0,
        last_ts: span.1,
        bytes_fwd: fwd,
        bytes_rev: rev,
        packets_fwd: 1,
        packets_rev: 1,
        app_proto: Some("tls".to_owned()),
        tcp_state: None,
    })
}

fn timed(mut h: netsift_store_core::HostRow, first: i64, last: i64) -> StoreRecord {
    h.first_ts = first;
    h.last_ts = last;
    StoreRecord::Host(h)
}

/// Five hosts: a LAN client, a LAN server, two public hosts (one without country), and a host seen
/// only by ARP (no traffic).
fn small(conn: &Connection) {
    let mut client = host("192.168.1.10", "private", None, &["laptop.lan"]);
    client.macs = vec![[0x08, 0x00, 0x27, 0, 0, 1]];
    insert(conn, timed(client, 100, 900));
    insert(
        conn,
        timed(
            host("192.168.1.1", "private", None, &["Server.LAN"]),
            0,
            1_000,
        ),
    );
    insert(
        conn,
        timed(
            host("93.184.216.34", "public", Some("US"), &["example.com"]),
            200,
            300,
        ),
    );
    insert(
        conn,
        timed(host("2001:db8::1", "public", None, &[]), 400, 500),
    );
    insert(
        conn,
        timed(host("192.168.1.99", "private", None, &[]), 50, 50),
    );
    insert(conn, traffic("192.168.1.10", 5_000, 50_000));
    insert(conn, traffic("192.168.1.1", 40_000, 4_000));
    insert(conn, traffic("93.184.216.34", 10_000, 1_000));
    insert(conn, traffic("2001:db8::1", 100, 100));
}

fn ips(page: &Page<HostEntry>) -> Vec<String> {
    page.items.iter().map(|e| e.ip.to_string()).collect()
}

fn all(conn: &Connection, filter: &HostFilter, sort: HostSort, limit: u32) -> Vec<String> {
    let mut out = Vec::new();
    let mut request = PageRequest::first(limit);
    loop {
        let p = page(conn, filter, sort, &request).unwrap();
        out.extend(ips(&p));
        match p.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => return out,
        }
    }
}

#[test]
fn the_list_sorts_by_volume_recency_and_address() {
    let conn = db();
    small(&conn);
    let f = HostFilter::default();
    assert_eq!(
        all(&conn, &f, HostSort::Bytes, 2),
        [
            "192.168.1.10",
            "192.168.1.1",
            "93.184.216.34",
            "2001:db8::1",
            "192.168.1.99"
        ]
    );
    assert_eq!(
        all(&conn, &f, HostSort::LastSeen, 3),
        [
            "192.168.1.1",
            "192.168.1.10",
            "2001:db8::1",
            "93.184.216.34",
            "192.168.1.99"
        ]
    );
    assert_eq!(
        all(&conn, &f, HostSort::Address, 10),
        [
            "192.168.1.1",
            "192.168.1.10",
            "192.168.1.99",
            "2001:db8::1",
            "93.184.216.34"
        ]
    );
    assert_eq!(count(&conn, &f).unwrap(), 5);
    // The host seen only by ARP has no traffic.
    let arp = page(&conn, &f, HostSort::Address, &PageRequest::first(10)).unwrap();
    let only_arp = arp
        .items
        .iter()
        .find(|e| e.ip.to_string() == "192.168.1.99")
        .unwrap();
    assert_eq!((only_arp.bytes_sent, only_arp.bytes_received), (0, 0));
    let laptop = arp
        .items
        .iter()
        .find(|e| e.ip.to_string() == "192.168.1.10")
        .unwrap();
    assert_eq!(laptop.macs, ["08:00:27:00:00:01"]);
    assert_eq!(laptop.info.names, ["laptop.lan"]);
    assert_eq!((laptop.packets_sent, laptop.packets_received), (50, 500));
}

#[test]
fn the_list_filters_by_text_category_and_country() {
    let conn = db();
    small(&conn);
    let q = |text: &str| HostFilter {
        q: Some(text.to_owned()),
        ..HostFilter::default()
    };
    // Address prefix.
    assert_eq!(
        all(&conn, &q("192.168.1.1"), HostSort::Address, 10),
        ["192.168.1.1", "192.168.1.10"]
    );
    assert_eq!(
        all(&conn, &q("2001:DB8"), HostSort::Address, 10),
        ["2001:db8::1"]
    );
    // Part of a name, case-insensitive; not inside an address.
    assert_eq!(
        all(&conn, &q("server"), HostSort::Address, 10),
        ["192.168.1.1"]
    );
    assert_eq!(
        all(&conn, &q("168.1"), HostSort::Address, 10),
        Vec::<String>::new()
    );
    let public = HostFilter {
        categories: Some(vec!["public".to_owned()]),
        ..HostFilter::default()
    };
    assert_eq!(count(&conn, &public).unwrap(), 2);
    let us = HostFilter {
        country: Some(CountryFilter::Code("us".to_owned())),
        ..public.clone()
    };
    assert_eq!(all(&conn, &us, HostSort::Bytes, 10), ["93.184.216.34"]);
    let none = HostFilter {
        country: Some(CountryFilter::None),
        ..public
    };
    assert_eq!(all(&conn, &none, HostSort::Bytes, 10), ["2001:db8::1"]);
}

#[test]
fn stats_count_the_categories_and_countries() {
    let conn = db();
    small(&conn);
    let s = stats(&conn).unwrap();
    assert_eq!(s.hosts, 5);
    assert_eq!(
        s.categories,
        vec![("private".to_owned(), 3), ("public".to_owned(), 2)]
    );
    assert_eq!(s.countries, vec![(None, 4), (Some("US".to_owned()), 1)]);
}

#[test]
fn the_summary_counts_peers_and_flows() {
    let conn = db();
    small(&conn);
    insert(
        &conn,
        StoreRecord::Conversation(conv("192.168.1.10", "192.168.1.1", 10, 20, &["dns"])),
    );
    insert(
        &conn,
        StoreRecord::Conversation(conv("192.168.1.10", "93.184.216.34", 30, 40, &["tls"])),
    );
    // The opposite direction: the same peer.
    insert(
        &conn,
        StoreRecord::Conversation(conv("192.168.1.1", "192.168.1.10", 1, 2, &["dns"])),
    );
    insert(
        &conn,
        flow(1, "192.168.1.10", "192.168.1.1", (100, 200), 10, 20),
    );
    insert(
        &conn,
        flow(2, "192.168.1.10", "93.184.216.34", (300, 400), 30, 40),
    );
    insert(
        &conn,
        flow(3, "192.168.1.1", "192.168.1.10", (500, 600), 1, 2),
    );

    let ip: IpAddr = "192.168.1.10".parse().unwrap();
    let s = summary(&conn, ip, None).unwrap().unwrap();
    assert_eq!(s.peers, 2);
    assert_eq!((s.flows_initiated, s.flows_received), (2, 1));
    assert_eq!(s.entry.bytes_sent, 5_000);
    // Flows overlapping the range only.
    let s = summary(&conn, ip, TimeRange::new(250, 550))
        .unwrap()
        .unwrap();
    assert_eq!((s.flows_initiated, s.flows_received), (1, 1));
    assert!(
        summary(&conn, "10.9.9.9".parse().unwrap(), None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_timeline_spreads_each_flow_over_its_span() {
    let conn = db();
    small(&conn);
    // 0..1000 ns would be below the narrowest bucket: use seconds.
    let s = 1_000_000_000_i64;
    // Initiated: 1000 bytes out, 100 in, over [0, 4 s) -> 250 / 25 per second.
    insert(
        &conn,
        flow(1, "192.168.1.10", "192.168.1.1", (0, 4 * s - 1), 1_000, 100),
    );
    // Received: instantaneous, at 5.5 s: 70 bytes from the peer (forward), 7 back.
    insert(
        &conn,
        flow(
            2,
            "93.184.216.34",
            "192.168.1.10",
            (5 * s + s / 2, 5 * s + s / 2),
            70,
            7,
        ),
    );
    // Another host's flow.
    insert(
        &conn,
        flow(3, "192.168.1.1", "93.184.216.34", (0, 9 * s), 9, 9),
    );

    let ip: IpAddr = "192.168.1.10".parse().unwrap();
    let t = timeline(&conn, ip, TimeRange::new(0, 8 * s).unwrap(), 8).unwrap();
    assert_eq!((t.start_ns, t.bucket_ns), (0, s));
    assert_eq!(t.sent, [250, 250, 250, 250, 0, 7, 0, 0]);
    assert_eq!(t.received, [25, 25, 25, 25, 0, 70, 0, 0]);
    // A period cutting the first flow keeps the part inside only.
    let t = timeline(&conn, ip, TimeRange::new(2 * s, 6 * s).unwrap(), 2).unwrap();
    assert_eq!(t.bucket_ns, 2 * s);
    assert_eq!(t.sent, [500, 7]);
    assert_eq!(t.received, [50, 70]);
    // A period without any flow, and an empty period.
    let t = timeline(&conn, ip, TimeRange::new(20 * s, 30 * s).unwrap(), 10).unwrap();
    assert_eq!(t.sent, [0; 10]);
    let t = timeline(&conn, ip, TimeRange::new(5, 5).unwrap(), 10).unwrap();
    assert_eq!(t.sent, Vec::<u64>::new());
}

#[test]
fn peers_and_services_of_a_host() {
    let conn = db();
    small(&conn);
    insert(
        &conn,
        StoreRecord::Conversation(conv("192.168.1.10", "192.168.1.1", 10, 20, &["dns"])),
    );
    insert(
        &conn,
        StoreRecord::Conversation(conv(
            "93.184.216.34",
            "192.168.1.1",
            300,
            400,
            &["http", "tcp"],
        )),
    );
    insert(
        &conn,
        StoreRecord::Conversation(conv("192.168.1.1", "93.184.216.34", 5, 6, &["ntp", "udp"])),
    );
    for (port, transport, service) in [(53, 17, "domain"), (80, 6, "http"), (443, 6, "https")] {
        insert(
            &conn,
            StoreRecord::OpenPort(OpenPortRow {
                ip: "192.168.1.1".parse().unwrap(),
                transport,
                port,
                evidence: "syn_ack".to_owned(),
                service: Some(service.to_owned()),
                detected: (port == 443).then(|| "http".to_owned()),
                banner: None,
                first_ts: 10,
                last_ts: 20,
            }),
        );
    }
    insert(&conn, flow(1, "192.168.1.10", "192.168.1.1", (0, 1), 1, 1));
    insert(&conn, flow(2, "93.184.216.34", "192.168.1.1", (0, 1), 1, 1));
    let mut f = flow(3, "93.184.216.34", "192.168.1.1", (0, 1), 1, 1);
    if let StoreRecord::Flow(r) = &mut f {
        r.dst_port = 80;
    }
    insert(&conn, f);

    let server: IpAddr = "192.168.1.1".parse().unwrap();
    let (total, list) = peers(&conn, server, 1).unwrap();
    assert_eq!(total, 2);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].ip.to_string(), "93.184.216.34");
    // Server -> peer: 400 + 5, peer -> server: 300 + 6.
    assert_eq!((list[0].bytes_sent, list[0].bytes_received), (405, 306));
    assert_eq!(list[0].info.names, ["example.com"]);
    assert_eq!(list[0].protocols, ["http", "ntp", "tcp", "udp"]);

    let s = services(&conn, server).unwrap();
    let mut text = String::new();
    for p in &s.ports {
        writeln!(
            text,
            "{}/{} {:?} {:?} clients={}",
            p.row.port, p.row.transport, p.row.service, p.row.detected, p.clients
        )
        .unwrap();
    }
    assert_eq!(
        text,
        "80/6 Some(\"http\") None clients=1\n\
         443/6 Some(\"https\") Some(\"http\") clients=2\n\
         53/17 Some(\"domain\") None clients=0\n"
    );
    assert_eq!(s.ports_total, 3);
    assert_eq!(s.client_protocols, ["ntp", "udp"]);
    assert_eq!(s.server_protocols, ["dns", "http", "tcp"]);
}

/// Query timings of the traffic sections of the host page on a large synthetic session
/// (`docs/perf/hosts.md`). Run with
/// `./x.sh cargo test --release -p netsift-store-traffic hosts::tests::timings -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, run on demand in release mode"]
#[allow(clippy::too_many_lines, clippy::cast_possible_wrap)] // Data generation, then one timing per query.
fn timings() {
    use std::time::Instant;

    const S: i64 = 1_000_000_000;
    const HOSTS: u32 = 50_000;
    const FLOWS: i64 = 800_000;
    let conn = db();
    let ip = |n: u32| -> String {
        if n.is_multiple_of(5) {
            std::net::Ipv4Addr::from(0x5100_0000 + n).to_string()
        } else {
            std::net::Ipv4Addr::from(0x0a00_0000 + n).to_string()
        }
    };
    conn.execute_batch("BEGIN").unwrap();
    {
        let mut host = conn
            .prepare(
                "INSERT INTO hosts (ip, macs, names, country, category, first_ts, last_ts) \
                 VALUES (?1, '[\"08:00:27:00:00:01\"]', ?2, ?3, ?4, ?5, ?6)",
            )
            .unwrap();
        let mut traffic = conn
            .prepare(
                "INSERT INTO host_traffic (ip, bytes_sent, bytes_received, packets_sent, \
                 packets_received) VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .unwrap();
        for n in 1..=HOSTS {
            let public = n.is_multiple_of(5);
            let names = if n % 3 == 0 {
                format!("[\"host-{n}.example.test\"]")
            } else {
                "[]".to_owned()
            };
            host.execute(rusqlite::params![
                ip(n),
                names,
                public.then_some(["US", "FR", "DE"][(n % 3) as usize]),
                if public { "public" } else { "private" },
                i64::from(n % 1000) * S,
                (604_800 - i64::from(n % 1000)) * S
            ])
            .unwrap();
            traffic
                .execute(rusqlite::params![
                    ip(n),
                    n * 13 % 1_000_000,
                    n * 7 % 2_000_000,
                    n % 1000,
                    n % 2000
                ])
                .unwrap();
        }
        // Flows over 7 days; host 1 (a resolver) answers one flow in two.
        let mut flow = conn
            .prepare(
                "INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, \
                 last_ts, bytes_fwd, bytes_rev, packets_fwd, packets_rev) \
                 VALUES (?1, 17, ?2, 40000, ?3, 53, ?4, ?5, 80, 120, 1, 1)",
            )
            .unwrap();
        let mut conv = conn
            .prepare(
                "INSERT INTO conversations (src_ip, dst_ip, first_ts, last_ts, bytes_fwd, bytes_rev, \
                 packets_fwd, packets_rev, flows, protocols) VALUES (?1, ?2, 0, ?3, 80, 120, 1, 1, \
                 1, '[\"dns\",\"udp\"]') ON CONFLICT (src_ip, dst_ip) DO UPDATE SET \
                 bytes_fwd = bytes_fwd + 80, bytes_rev = bytes_rev + 120, flows = flows + 1",
            )
            .unwrap();
        for i in 0..FLOWS {
            let src = 2 + u32::try_from(i % i64::from(HOSTS - 1)).unwrap();
            let dst = if i % 2 == 0 {
                1
            } else {
                2 + u32::try_from((i * 7919) % i64::from(HOSTS - 1)).unwrap()
            };
            let first = i * 604_800 / FLOWS * S;
            let last = first + (i % 60) * S + if i % 1000 == 0 { 7_200 * S } else { 0 };
            flow.execute(rusqlite::params![i, ip(src), ip(dst), first, last])
                .unwrap();
            conv.execute(rusqlite::params![ip(src), ip(dst), last])
                .unwrap();
        }
        let mut port = conn
            .prepare(
                "INSERT INTO open_ports (ip, transport, port, evidence, service, first_ts, last_ts) \
                 VALUES (?1, ?2, ?3, 'syn_ack', 'svc', 0, ?4)",
            )
            .unwrap();
        for p in 1..=150 {
            port.execute(rusqlite::params![
                ip(1),
                if p == 53 { 17 } else { 6 },
                p,
                604_800 * S
            ])
            .unwrap();
        }
    }
    conn.execute_batch("COMMIT").unwrap();
    crate::testing::run_steps(&conn);
    conn.execute_batch("ANALYZE").unwrap();
    // Size of the covering flow indexes (migration 2400) against the indexes they replace.
    let pages = |conn: &Connection| -> i64 {
        conn.query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap()
    };
    conn.execute_batch("VACUUM").unwrap();
    let with = pages(&conn);
    conn.execute_batch(
        "DROP INDEX flows_host_src; DROP INDEX flows_host_dst; \
         CREATE INDEX flows_src_ip ON flows (src_ip); CREATE INDEX flows_dst_ip ON flows (dst_ip); VACUUM",
    )
    .unwrap();
    let before = pages(&conn);
    conn.execute_batch(
        "DROP INDEX flows_src_ip; DROP INDEX flows_dst_ip; \
         CREATE INDEX flows_host_src ON flows (src_ip, first_ts, last_ts, bytes_fwd, bytes_rev); \
         CREATE INDEX flows_host_dst ON flows (dst_ip, first_ts, last_ts, bytes_fwd, bytes_rev); ANALYZE",
    )
    .unwrap();
    println!("flow indexes: {with} pages with the covering indexes, {before} with the former ones");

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
    let heavy: IpAddr = ip(1).parse().unwrap();
    let light: IpAddr = ip(3).parse().unwrap();
    let all = HostFilter::default();
    let public = HostFilter {
        categories: Some(vec!["public".to_owned()]),
        country: Some(CountryFilter::Code("FR".to_owned())),
        ..HostFilter::default()
    };
    let text = HostFilter {
        q: Some("host-4".to_owned()),
        ..HostFilter::default()
    };
    let week = TimeRange::new(0, 604_801 * S).unwrap();
    let hour = TimeRange::new(300_000 * S, 303_600 * S).unwrap();
    time("list bytes (page + count)", &mut || {
        page(&conn, &all, HostSort::Bytes, &PageRequest::first(100)).unwrap();
        count(&conn, &all).unwrap();
    });
    time("list last seen", &mut || {
        page(&conn, &all, HostSort::LastSeen, &PageRequest::first(100)).unwrap();
    });
    time("list public FR (page + count)", &mut || {
        page(&conn, &public, HostSort::Bytes, &PageRequest::first(100)).unwrap();
        count(&conn, &public).unwrap();
    });
    time("list search (page + count)", &mut || {
        page(&conn, &text, HostSort::Bytes, &PageRequest::first(100)).unwrap();
        count(&conn, &text).unwrap();
    });
    time("stats", &mut || {
        stats(&conn).unwrap();
    });
    time("summary heavy host", &mut || {
        summary(&conn, heavy, None).unwrap();
    });
    time("summary heavy host, 1 h", &mut || {
        summary(&conn, heavy, Some(hour)).unwrap();
    });
    time("summary light host", &mut || {
        summary(&conn, light, None).unwrap();
    });
    time("timeline heavy host, session", &mut || {
        timeline(&conn, heavy, week, 120).unwrap();
    });
    time("timeline heavy host, 1 h", &mut || {
        timeline(&conn, heavy, hour, 120).unwrap();
    });
    time("timeline light host, session", &mut || {
        timeline(&conn, light, week, 120).unwrap();
    });
    time("peers heavy host", &mut || {
        peers(&conn, heavy, 20).unwrap();
    });
    time("peers light host", &mut || {
        peers(&conn, light, 20).unwrap();
    });
    time("services heavy host", &mut || {
        services(&conn, heavy).unwrap();
    });
    time("roles heavy host", &mut || {
        crate::network::host_roles(&conn, &[heavy]).unwrap();
    });
}

#[test]
fn names_are_searched_folded_beyond_ascii_one_by_one() {
    let conn = db();
    small(&conn);
    insert(
        &conn,
        timed(
            host("192.168.1.20", "private", None, &["Café.lan", "print"]),
            10,
            20,
        ),
    );
    let q = |text: &str| HostFilter {
        q: Some(text.to_owned()),
        ..HostFilter::default()
    };
    assert_eq!(
        all(&conn, &q("CAFÉ"), HostSort::Address, 10),
        ["192.168.1.20"]
    );
    assert_eq!(
        all(&conn, &q("café.LAN"), HostSort::Address, 10),
        ["192.168.1.20"]
    );
    // Never across two names, nor on the JSON syntax between them.
    assert_eq!(
        all(&conn, &q("lan\",\"print"), HostSort::Address, 10),
        Vec::<String>::new()
    );
    assert_eq!(
        all(&conn, &q("\","), HostSort::Address, 10),
        Vec::<String>::new()
    );
}
