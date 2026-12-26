use std::net::{IpAddr, Ipv4Addr};

use rusqlite::Connection;

use super::*;
use crate::migrate::migrate;
use crate::schema::SESSION_SCHEMA;

fn db() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn, &SESSION_SCHEMA).unwrap();
    conn
}

fn v4(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, last))
}

fn mac(last: u8) -> [u8; 6] {
    [2, 0, 0, 0, 0, last]
}

/// `sender` (IP and MAC suffix) tells `target`.
fn row(ts: i64, kind: &'static str, sender: (u8, u8), target: u8, unsolicited: bool) -> ArpRow {
    ArpRow {
        ts,
        frame: u64::try_from(ts).unwrap(),
        operation: if kind == "reply" { 2 } else { 1 },
        kind,
        sender_mac: Some(mac(sender.1)),
        sender_ip: Some(if kind == "probe" {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            v4(sender.0)
        }),
        target_mac: None,
        target_ip: Some(v4(target)),
        unsolicited,
        binds: kind != "probe",
    }
}

/// .1 at :01 (router) answers .10 at :10; :66 claims .1 at t=50..70 with unsolicited replies.
fn fill(conn: &Connection) {
    let rows = [
        row(10, "request", (10, 10), 1, false),
        row(11, "reply", (1, 1), 10, false),
        row(20, "probe", (30, 30), 30, false),
        row(30, "gratuitous", (30, 30), 30, false),
        row(50, "reply", (1, 66), 10, true),
        row(60, "reply", (1, 66), 10, true),
        row(70, "reply", (66, 66), 10, false),
        row(80, "reply", (1, 1), 10, false),
    ];
    for r in rows {
        r.insert(conn).unwrap();
    }
}

#[test]
fn messages_fold_into_bindings() {
    let conn = db();
    fill(&conn);
    let counts = kind_counts(&conn, None).unwrap();
    assert_eq!(
        (
            counts.get("request"),
            counts.get("reply"),
            counts.get("gratuitous"),
            counts.get("probe"),
            counts.unsolicited,
            counts.total()
        ),
        (1, 5, 1, 1, 2, 8)
    );
    let page = bindings_page(
        &conn,
        &BindingFilters::default(),
        &PageRequest::first(10),
        None,
    )
    .unwrap();
    let rows: Vec<_> = page
        .items
        .iter()
        .map(|b| {
            (
                b.ip.to_string(),
                b.mac.clone(),
                b.first_ts,
                b.last_ts,
                b.messages,
                b.conflict,
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (
                "192.168.1.10".into(),
                "02:00:00:00:00:0a".into(),
                10,
                10,
                1,
                false
            ),
            (
                "192.168.1.1".into(),
                "02:00:00:00:00:01".into(),
                11,
                80,
                2,
                true
            ),
            (
                "192.168.1.30".into(),
                "02:00:00:00:00:1e".into(),
                30,
                30,
                1,
                false
            ),
            (
                "192.168.1.1".into(),
                "02:00:00:00:00:42".into(),
                50,
                60,
                2,
                true
            ),
            (
                "192.168.1.66".into(),
                "02:00:00:00:00:42".into(),
                70,
                70,
                1,
                false
            ),
        ]
    );
    let f = binding_figures(&conn, None).unwrap();
    assert_eq!((f.bindings, f.addresses, f.conflicts), (5, 4, 1));
    let top = top_senders(&conn, 2, None).unwrap();
    assert_eq!(top[0].messages, 2);
    assert_eq!(top.len(), 2);
}

#[test]
fn message_filters_and_pages() {
    let conn = db();
    fill(&conn);
    let kinds = MessageFilters {
        kinds: vec!["reply".into(), "probe".into()],
        ..MessageFilters::default()
    };
    assert_eq!(count_messages(&conn, &kinds, None).unwrap(), 6);
    let by_ip = MessageFilters {
        ip: Some(v4(30)),
        ..MessageFilters::default()
    };
    assert_eq!(count_messages(&conn, &by_ip, None).unwrap(), 2);
    let by_mac = MessageFilters {
        mac: Some("02:00:00:00:00:42".into()),
        unsolicited: true,
        ..MessageFilters::default()
    };
    assert_eq!(count_messages(&conn, &by_mac, None).unwrap(), 2);
    // Pages of 3 cover every message once, in time order.
    let mut seen = Vec::new();
    let mut request = PageRequest::first(3);
    loop {
        let page = messages_page(&conn, &MessageFilters::default(), &request, None).unwrap();
        seen.extend(page.items.iter().map(|m| m.ts));
        match page.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, vec![10, 11, 20, 30, 50, 60, 70, 80]);
    assert_eq!(period(&conn, None).unwrap(), Some((10, 80)));
}

#[test]
fn conflicts_and_their_signs() {
    let conn = db();
    fill(&conn);
    let (items, total) = conflicts(&conn, 10, 16, None).unwrap();
    assert_eq!(total, 1);
    let c = &items[0];
    assert_eq!(c.ip, v4(1));
    assert_eq!(c.mac_count, 2);
    assert_eq!(
        c.sides
            .iter()
            .map(|s| (s.mac.as_str(), s.other_ips, s.unsolicited))
            .collect::<Vec<_>>(),
        vec![("02:00:00:00:00:01", 0, 0), ("02:00:00:00:00:42", 1, 2)]
    );
    assert_eq!(c.signs, vec!["simultaneous", "unsolicited", "multiple_ips"]);
    let only = BindingFilters {
        conflicts: true,
        q: None,
    };
    assert_eq!(count_bindings(&conn, &only, None).unwrap(), 2);
    let search = BindingFilters {
        q: Some("00:1E".into()),
        conflicts: false,
    };
    assert_eq!(count_bindings(&conn, &search, None).unwrap(), 1);
    // A literal `%` matches nothing.
    let wild = BindingFilters {
        q: Some("%".into()),
        conflicts: false,
    };
    assert_eq!(count_bindings(&conn, &wild, None).unwrap(), 0);
}

#[test]
fn successive_owners_are_told_apart() {
    assert_eq!(overlap(vec![(0, 10), (11, 20)]), None);
    assert_eq!(overlap(vec![(11, 20), (0, 11)]), Some((11, 11)));
    // Instants covered twice lie between the second start and the second end.
    assert_eq!(
        overlap(vec![(0, 100), (50, 60), (90, 200)]),
        Some((50, 100))
    );
    let facts = |spans_overlap, close_messages| SignFacts {
        spans_overlap,
        close_messages,
        ..SignFacts::default()
    };
    assert_eq!(signs(facts(false, Some(false))), vec!["successive"]);
    assert_eq!(signs(facts(true, Some(false))), vec!["successive"]);
    assert_eq!(signs(facts(true, Some(true))), vec!["simultaneous"]);
    // Messages not read (too many): the periods decide.
    assert_eq!(signs(facts(true, None)), vec!["simultaneous"]);
}

/// "Simultaneous" is judged on messages close in time, not on periods of activity: a MAC address
/// seen at both ends of the capture and another one in the middle, far from both, took turns.
#[test]
fn simultaneous_means_messages_close_in_time() {
    const S: i64 = 1_000_000_000;
    let conn = db();
    for ts in [0, 1_000 * S] {
        row(ts, "reply", (1, 1), 10, false).insert(&conn).unwrap();
    }
    row(500 * S, "reply", (1, 66), 10, false)
        .insert(&conn)
        .unwrap();
    let ip = v4(1).to_string();
    let f = conflict_signs(&conn, &ip, None, &mut { usize::MAX }).unwrap();
    assert!(f.spans_overlap);
    assert_eq!(f.close_messages, Some(false));
    assert_eq!(
        conflicts(&conn, 10, 16, None).unwrap().0[0].signs,
        vec!["successive"]
    );
    // A reply of the router 20 s after the other card: both answer.
    row(520 * S, "reply", (1, 1), 10, false)
        .insert(&conn)
        .unwrap();
    assert_eq!(
        conflict_signs(&conn, &ip, None, &mut { usize::MAX })
            .unwrap()
            .close_messages,
        Some(true)
    );
    // Outside a range that keeps only the first two messages.
    let early = TimeRange::new(0, 510 * S);
    assert_eq!(
        conflict_signs(&conn, &ip, early, &mut { usize::MAX })
            .unwrap()
            .close_messages,
        Some(false)
    );
    // The two messages of the overlap, read within a budget, or not read beyond it.
    let mut budget = 2;
    let f = conflict_signs(&conn, &ip, None, &mut budget).unwrap();
    assert_eq!((f.close_messages, budget), (Some(true), 0));
    let mut budget = 1;
    let f = conflict_signs(&conn, &ip, None, &mut budget).unwrap();
    assert_eq!((f.close_messages, budget), (None, 0));
    assert_eq!(signs(f)[0], "simultaneous");
}

/// The signs read every MAC address of the conflict, not only those the list shows.
#[test]
fn signs_read_beyond_the_listed_sides() {
    let conn = db();
    for m in 0..20_u8 {
        row(i64::from(m) * 10, "reply", (1, m), 10, m == 19)
            .insert(&conn)
            .unwrap();
    }
    let (items, _) = conflicts(&conn, 10, 16, None).unwrap();
    assert_eq!(items[0].sides.len(), 16);
    assert_eq!(items[0].mac_count, 20);
    assert!(
        items[0].signs.contains(&"unsolicited"),
        "{:?}",
        items[0].signs
    );
}

/// The address filter reads both address indexes in order: same pages as the plain condition,
/// under any range and with the other filters.
#[test]
fn address_filter_pages_match_the_plain_condition() {
    let conn = db();
    fill_random(&conn);
    for range in ranges() {
        for (ip, kinds, unsolicited) in [
            (v4(3), vec![], false),
            (v4(7), vec!["reply".to_owned()], false),
            (v4(20), vec![], true),
            (v4(99), vec![], false),
        ] {
            let filters = MessageFilters {
                ip: Some(ip),
                kinds,
                unsolicited,
                ..MessageFilters::default()
            };
            let c = filters.conditions(range);
            let want: Vec<i64> = conn
                .prepare(&format!(
                    "SELECT m.id FROM arp_messages m WHERE {} ORDER BY m.ts, m.id",
                    c.sql().unwrap()
                ))
                .unwrap()
                .query_map(c.params().as_slice(), |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            for limit in [1, 7, 500] {
                let mut got = Vec::new();
                let mut request = PageRequest::first(limit);
                loop {
                    let page = messages_page(&conn, &filters, &request, range).unwrap();
                    got.extend(page.items.iter().map(|m| m.id));
                    match page.next_cursor {
                        Some(c) => request.cursor = Some(c),
                        None => break,
                    }
                }
                assert_eq!(got, want, "{ip} {range:?} limit {limit}");
            }
        }
    }
    // Each side walks its address index in order: no sort of every message of the address.
    let plan: String = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT m.id FROM arp_messages m WHERE m.sender_ip = '192.168.1.3' \
             AND m.ts >= 0 AND (m.ts > 0 OR m.id > 0) ORDER BY m.ts, m.id LIMIT 10",
        )
        .unwrap()
        .query_map([], |r| r.get::<_, String>(3))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(plan.contains("arp_messages_sender_ip"), "{plan}");
    assert!(!plan.contains("TEMP B-TREE"), "{plan}");
}

#[test]
fn a_range_keeps_the_messages_and_overlapping_bindings() {
    let conn = db();
    fill(&conn);
    // [45, 65): the two spoofed replies.
    let r = TimeRange::new(45, 65).unwrap();
    let counts = kind_counts(&conn, Some(r)).unwrap();
    assert_eq!((counts.total(), counts.unsolicited), (2, 2));
    assert_eq!(
        count_messages(&conn, &MessageFilters::default(), Some(r)).unwrap(),
        2
    );
    assert_eq!(period(&conn, Some(r)).unwrap(), Some((50, 60)));
    // Bindings active then: the router (11..80) and the intruder for .1 (50..60).
    let f = binding_figures(&conn, Some(r)).unwrap();
    assert_eq!((f.bindings, f.addresses, f.conflicts), (2, 1, 1));
    let (items, _) = conflicts(&conn, 10, 16, Some(r)).unwrap();
    // The intruder's own address (70) is outside the range.
    assert_eq!(items[0].sides[1].other_ips, 0);
    let top = top_senders(&conn, 10, Some(r)).unwrap();
    assert_eq!(top.len(), 1);
    assert_eq!(
        (top[0].mac.as_str(), top[0].messages),
        ("02:00:00:00:00:42", 2)
    );
    let page = bindings_page(
        &conn,
        &BindingFilters::default(),
        &PageRequest::first(10),
        Some(r),
    )
    .unwrap();
    assert_eq!(page.items.len(), 2);
    assert!(page.items.iter().all(|b| b.conflict));
    // Conflicts only under a range: judged between the bindings active in it.
    let only = BindingFilters {
        conflicts: true,
        q: None,
    };
    let early = TimeRange::new(0, 40).unwrap();
    let none = bindings_page(&conn, &only, &PageRequest::first(10), Some(early)).unwrap();
    assert!(
        none.items.is_empty(),
        "the intruder is not active before 50"
    );
    assert_eq!(count_bindings(&conn, &only, Some(early)).unwrap(), 0);
    let both = bindings_page(&conn, &only, &PageRequest::first(10), Some(r)).unwrap();
    assert_eq!(
        both.items
            .iter()
            .map(|b| b.mac.as_str())
            .collect::<Vec<_>>(),
        vec!["02:00:00:00:00:01", "02:00:00:00:00:42"]
    );
    assert_eq!(count_bindings(&conn, &only, Some(r)).unwrap(), 2);
    // Without range the same filter keeps every binding of a conflicting address.
    let all = bindings_page(&conn, &only, &PageRequest::first(10), None).unwrap();
    assert_eq!(all.items.len(), 2);
    // Unsolicited filter through its partial index.
    let unsolicited = MessageFilters {
        unsolicited: true,
        ..MessageFilters::default()
    };
    assert_eq!(count_messages(&conn, &unsolicited, Some(r)).unwrap(), 2);
    // Outside of every message.
    let empty = TimeRange::new(1000, 2000).unwrap();
    assert_eq!(kind_counts(&conn, Some(empty)).unwrap().total(), 0);
    assert_eq!(period(&conn, Some(empty)).unwrap(), None);
}

/// Bindings of many senders over time: a few addresses claimed by several MAC addresses, one
/// MAC address claiming several addresses, couples seen once or along the whole capture.
fn fill_random(conn: &Connection) {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for i in 0..3_000_i64 {
        let ts = i * 7 + i64::try_from(next(5)).unwrap();
        let kind = KINDS[usize::try_from(next(4)).unwrap()];
        let ip = u8::try_from(next(24)).unwrap();
        let mac = u8::try_from(next(12)).unwrap();
        row(
            ts,
            kind,
            (ip, mac),
            u8::try_from(next(30)).unwrap(),
            next(9) == 0,
        )
        .insert(conn)
        .unwrap();
    }
    conn.execute(
        "INSERT INTO hosts (ip, first_ts, last_ts, names, category, country) \
         VALUES ('192.168.1.3', 0, 1, '[\"nas\"]', 'private', NULL)",
        [],
    )
    .unwrap();
}

/// Ranges of the equivalence tests over [`fill_random`] (about 21 000 ns).
fn ranges() -> Vec<Option<TimeRange>> {
    let mut out = vec![None];
    for (from, to) in [
        (0, 21_100),
        (5_000, 5_100),
        (7_000, 7_007),
        (10_000, 16_000),
        (20_990, 30_000),
        (100, 100),
        (40_000, 50_000),
    ] {
        out.push(TimeRange::new(from, to));
    }
    out
}

/// The figures and the conflicts of the view before P6.6a.
fn former_figures(conn: &Connection, range: Option<TimeRange>) -> BindingFigures {
    let a = and_overlap(range, "first_ts", "last_ts");
    query_row_ranged(
        conn,
        &format!(
            "SELECT count(*), count(DISTINCT ip), \
                    (SELECT count(*) FROM (SELECT ip FROM arp_bindings WHERE 1{a} \
                     GROUP BY ip HAVING count(*) > 1)) \
             FROM arp_bindings WHERE 1{a}"
        ),
        &[],
        range,
        |r| {
            Ok(BindingFigures {
                bindings: count(r.get(0)?),
                addresses: count(r.get(1)?),
                conflicts: count(r.get(2)?),
            })
        },
    )
    .unwrap()
}

fn former_heads(
    conn: &Connection,
    limit: u32,
    range: Option<TimeRange>,
) -> Vec<(IpAddr, u64, EndpointInfo)> {
    let a = and_overlap(range, "first_ts", "last_ts");
    query_ranged(
        conn,
        &format!(
            "SELECT c.ip, c.n, h.names, h.category, h.country FROM \
             (SELECT ip, count(*) AS n FROM arp_bindings WHERE 1{a} GROUP BY ip \
              HAVING count(*) > 1) c LEFT JOIN hosts h ON h.ip = c.ip \
             ORDER BY c.n DESC, c.ip LIMIT ?1"
        ),
        &[&limit],
        range,
        |r| {
            let raw: String = r.get(0)?;
            Ok((ip(&raw, 0)?, count(r.get(1)?), endpoint(r, 2)?))
        },
    )
    .unwrap()
}

/// Every binding the former list gave, in its order: (ip, mac, conflict), and their number.
fn former_bindings(
    conn: &Connection,
    filters: &BindingFilters,
    range: Option<TimeRange>,
) -> (Vec<(IpAddr, String, bool)>, u64) {
    let exists = match range {
        None => "EXISTS (SELECT 1 FROM arp_bindings o WHERE o.ip = b.ip AND o.mac <> b.mac)",
        Some(_) => {
            "EXISTS (SELECT 1 FROM arp_bindings o WHERE o.ip = b.ip AND o.mac <> b.mac \
             AND o.first_ts < ? AND o.last_ts >= ?)"
        }
    };
    // The placeholders of the select come first.
    let mut values = overlap_values(range);
    let mut w = vec!["1".to_owned()];
    if let Some(q) = filters
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
    {
        let mut p = String::from("%");
        for c in q.to_ascii_lowercase().chars() {
            if matches!(c, '%' | '_' | '\\') {
                p.push('\\');
            }
            p.push(c);
        }
        p.push('%');
        w.push("(b.ip LIKE ? ESCAPE '\\' OR b.mac LIKE ? ESCAPE '\\')".to_owned());
        values.extend([Value::Text(p.clone()), Value::Text(p)]);
    }
    if filters.conflicts {
        w.push(exists.to_owned());
        values.extend(overlap_values(range));
    }
    if range.is_some() {
        w.push("b.first_ts < ? AND b.last_ts >= ?".to_owned());
        values.extend(overlap_values(range));
    }
    let w = format!(" WHERE {}", w.join(" AND "));
    let mut stmt = conn
        .prepare(&format!(
            "SELECT b.ip, b.mac, {exists} FROM arp_bindings b{w} ORDER BY b.first_ts, b.rowid"
        ))
        .unwrap();
    let rows: Vec<(IpAddr, String, bool)> = stmt
        .query_map(rusqlite::params_from_iter(values), |r| {
            let raw: String = r.get(0)?;
            Ok((ip(&raw, 0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let n = u64::try_from(rows.len()).unwrap();
    (rows, n)
}

/// P6.6a: the figures, the conflicts and the binding list answer as the former queries, under
/// every range and filter.
#[test]
fn bindings_answer_like_the_former_queries() {
    let conn = db();
    fill_random(&conn);
    let mut conflicting = 0;
    for range in ranges() {
        assert_eq!(
            binding_figures(&conn, range).unwrap(),
            former_figures(&conn, range),
            "{range:?}"
        );
        for limit in [0, 1, 3, 100] {
            let (entries, total) = conflicts(&conn, limit, 4, range).unwrap();
            assert_eq!(total, former_figures(&conn, range).conflicts);
            let heads: Vec<_> = entries
                .into_iter()
                .map(|e| (e.ip, e.mac_count, e.info))
                .collect();
            assert_eq!(
                heads,
                former_heads(&conn, limit, range),
                "{range:?} {limit}"
            );
        }
        for filters in [
            BindingFilters::default(),
            BindingFilters {
                conflicts: true,
                q: None,
            },
            BindingFilters {
                conflicts: false,
                q: Some(" 168.1.1".to_owned()),
            },
            BindingFilters {
                conflicts: true,
                q: Some(":0A".to_owned()),
            },
            BindingFilters {
                conflicts: false,
                q: Some("%".to_owned()),
            },
        ] {
            let (expected, n) = former_bindings(&conn, &filters, range);
            conflicting += expected.iter().filter(|b| b.2).count();
            assert_eq!(count_bindings(&conn, &filters, range).unwrap(), n);
            let mut got = Vec::new();
            let mut request = PageRequest::first(7);
            loop {
                let page = bindings_page(&conn, &filters, &request, range).unwrap();
                got.extend(page.items.into_iter().map(|b| (b.ip, b.mac, b.conflict)));
                match page.next_cursor {
                    Some(c) => request.cursor = Some(c),
                    None => break,
                }
            }
            assert_eq!(got, expected, "{range:?} {filters:?}");
        }
    }
    assert!(conflicting > 100, "{conflicting}");
}

/// Forged worst case of `docs/perf/arp.md`: 1 000 000 binding messages over 7 days, half of them
/// from distinct (IP, MAC) couples (a sweep of spoofed senders), half claiming one address from
/// distinct MAC addresses, plus a LAN of 200 hosts. Run on demand in release mode:
/// `./x.sh cargo test --release -p netsift-store-local --lib arp::tests::timings -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, run on demand in release mode"]
fn timings() {
    const S: i64 = 1_000_000_000;
    const N: i64 = 1_000_000;
    let conn = db();
    let total = 7 * 86_400 * S;
    let step = total / N;
    conn.execute_batch("BEGIN").unwrap();
    for i in 0..N {
        let ts = i * step;
        let [a, b, c, d] = u32::try_from(i).unwrap().to_be_bytes();
        let row = match i % 4 {
            // Spoofed senders: a distinct couple each.
            0 | 1 => ArpRow {
                kind: "gratuitous",
                sender_mac: Some([2, a, b, c, d, 1]),
                sender_ip: Some(IpAddr::V4(Ipv4Addr::new(10, b, c, d))),
                ..row(ts, "gratuitous", (1, 1), 1, false)
            },
            // One address claimed by distinct MAC addresses.
            2 => ArpRow {
                sender_mac: Some([2, a, b, c, d, 2]),
                ..row(ts, "reply", (1, 1), 10, true)
            },
            // The LAN.
            _ => row(ts, "request", (b % 200, b % 200), d % 200, false),
        };
        row.insert(&conn).unwrap();
    }
    conn.execute_batch("COMMIT; ANALYZE").unwrap();
    crate::testutil::keep(&conn, "arp");
    for (name, range) in [
        ("whole", None),
        ("1 h", TimeRange::new(total / 2, total / 2 + 3_600 * S)),
        ("half", TimeRange::new(total / 4, total * 3 / 4)),
        ("6 days", TimeRange::new(total / 14, total * 13 / 14)),
    ] {
        let time = |label: &str, f: &dyn Fn()| crate::testutil::time(name, label, f);
        time("kinds + period", &|| {
            kind_counts(&conn, range).unwrap();
            period(&conn, range).unwrap();
        });
        time("figures", &|| {
            binding_figures(&conn, range).unwrap();
        });
        time("top senders", &|| {
            top_senders(&conn, 10, range).unwrap();
        });
        time("bindings page + count", &|| {
            bindings_page(
                &conn,
                &BindingFilters::default(),
                &PageRequest::first(200),
                range,
            )
            .unwrap();
            count_bindings(&conn, &BindingFilters::default(), range).unwrap();
        });
        let search = BindingFilters {
            conflicts: false,
            q: Some("10.1.2".to_owned()),
        };
        time("search page + count", &|| {
            bindings_page(&conn, &search, &PageRequest::first(200), range).unwrap();
            count_bindings(&conn, &search, range).unwrap();
        });
        time("conflicts", &|| {
            conflicts(&conn, 100, 16, range).unwrap();
        });
        time("messages page + count", &|| {
            messages_page(
                &conn,
                &MessageFilters::default(),
                &PageRequest::first(200),
                range,
            )
            .unwrap();
            count_messages(&conn, &MessageFilters::default(), range).unwrap();
        });
        let only = BindingFilters {
            conflicts: true,
            q: None,
        };
        time("conflict filter page", &|| {
            bindings_page(&conn, &only, &PageRequest::first(200), range).unwrap();
        });
        time("conflict filter count", &|| {
            count_bindings(&conn, &only, range).unwrap();
        });
    }
}

/// Forged worst case of the conflict signs (`docs/perf/arp.md`): 100 addresses each claimed in
/// turn by two MAC addresses, one message every 40 s (never close enough), 10 000 messages each,
/// and one address claimed the same way by 400 000 messages. Run on demand:
/// `./x.sh test -p netsift-store-local --run-ignored only sign_timings --no-capture`.
#[test]
#[ignore = "measurement, run on demand"]
fn sign_timings() {
    const S: i64 = 1_000_000_000;
    let conn = db();
    conn.execute_batch("BEGIN").unwrap();
    let claim = |ip: Ipv4Addr, n: i64, side: u8| {
        for i in 0..n {
            let side_mac = u8::try_from(i % 2).unwrap() + side;
            ArpRow {
                sender_mac: Some([2, 0, 0, ip.octets()[2], ip.octets()[3], side_mac]),
                sender_ip: Some(IpAddr::V4(ip)),
                ..row(i * 40 * S, "reply", (1, 1), 1, true)
            }
            .insert(&conn)
            .unwrap();
        }
    };
    for k in 0..100u8 {
        claim(Ipv4Addr::new(10, 0, 1, k), 10_000, 0);
    }
    claim(Ipv4Addr::new(10, 0, 2, 1), 400_000, 0);
    conn.execute_batch("COMMIT; ANALYZE").unwrap();
    let time = |label: &str, f: &dyn Fn()| crate::testutil::time("whole", label, f);
    time("signs, 10 000 messages", &|| {
        conflict_signs(&conn, "10.0.1.7", None, &mut { usize::MAX }).unwrap();
    });
    time("signs, 400 000 messages", &|| {
        let facts = conflict_signs(&conn, "10.0.2.1", None, &mut { usize::MAX }).unwrap();
        assert_eq!(facts.close_messages, None);
    });
    time("conflicts, 101 with their signs", &|| {
        let (list, total) = conflicts(&conn, 100, 16, None).unwrap();
        assert_eq!((list.len(), total), (100, 101));
    });
}
