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
