use super::*;
use crate::migrate::migrate;
use crate::schema::SESSION_SCHEMA;

fn db() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn, &SESSION_SCHEMA).unwrap();
    conn
}

fn mac_row(last: u8, vendor: Option<&str>, frames: u64, ts: (i64, i64)) -> EthMacRow {
    EthMacRow {
        mac: [0x08, 0x00, 0x27, 0, 0, last],
        vendor: vendor.map(str::to_owned),
        registry: vendor.map(|_| "ma-l".to_owned()),
        kind: "unicast".to_owned(),
        local: false,
        group: None,
        frames_sent: frames,
        bytes_sent: frames * 100,
        frames_received: 0,
        bytes_received: 0,
        first_ts: ts.0,
        last_ts: ts.1,
        vlans: Vec::new(),
    }
}

fn insert(conn: &Connection, row: &EthernetRow) {
    row.insert(conn).unwrap();
}

fn macs(conn: &Connection, filter: &MacFilter, sort: MacSort) -> Vec<String> {
    let mut out = Vec::new();
    let mut request = PageRequest::first(2);
    loop {
        let page = macs_page(conn, filter, sort, &request).unwrap();
        out.extend(page.items.into_iter().map(|e| e.addr.mac));
        match page.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => break,
        }
    }
    out
}

#[test]
fn address_deltas_merge() {
    let conn = db();
    let mut a = mac_row(1, Some("PCS Systemtechnik GmbH"), 2, (10, 20));
    a.vlans = vec!["10".to_owned()];
    insert(&conn, &EthernetRow::Mac(a));
    let mut b = mac_row(1, Some("PCS Systemtechnik GmbH"), 3, (5, 15));
    b.frames_received = 4;
    b.bytes_received = 400;
    b.vlans = vec!["100.20".to_owned(), "10".to_owned()];
    insert(&conn, &EthernetRow::Mac(b));

    let page = macs_page(
        &conn,
        &MacFilter::default(),
        MacSort::Frames,
        &PageRequest::first(10),
    )
    .unwrap();
    let [e] = page.items.as_slice() else {
        panic!("one address")
    };
    assert_eq!(e.addr.mac, "08:00:27:00:00:01");
    assert_eq!((e.frames_sent, e.bytes_sent), (5, 500));
    assert_eq!((e.frames_received, e.bytes_received), (4, 400));
    assert_eq!((e.first_ts, e.last_ts), (5, 20));
    assert_eq!(e.vlans, vec!["10".to_owned(), "100.20".to_owned()]);
    assert_eq!(e.registry.as_deref(), Some("ma-l"));
}

#[test]
fn json_sets_keep_the_smallest_in_text_and_numeric_order() {
    let conn = db();
    // Two deltas of 16 values each: the 16 smallest of the 32 remain, VLANs in text order.
    for half in [0u16, 1] {
        let mut r = mac_row(1, None, 1, (1, 1));
        r.vlans = (0..16u16).map(|i| (i * 2 + half + 1).to_string()).collect();
        insert(&conn, &EthernetRow::Mac(r));
        insert(
            &conn,
            &EthernetRow::Pair(EthPairRow {
                src: [0x08, 0x00, 0x27, 0, 0, 1],
                dst: [0x08, 0x00, 0x27, 0, 0, 2],
                frames: 1,
                bytes: 1,
                first_ts: 1,
                last_ts: 1,
                ethertypes: (0..16i32)
                    .map(|i| 0x0600 + i * 2 + i32::from(half))
                    .collect(),
                vlans: Vec::new(),
            }),
        );
    }
    let mut labels: Vec<String> = (1..=32u16).map(|v| v.to_string()).collect();
    labels.sort();
    labels.truncate(MAX_SET);
    let page = macs_page(
        &conn,
        &MacFilter::default(),
        MacSort::Frames,
        &PageRequest::first(10),
    )
    .unwrap();
    assert_eq!(page.items[0].vlans, labels);
    let pairs = pairs_page(
        &conn,
        &PairFilter::default(),
        PairSort::Frames,
        &PageRequest::first(10),
    )
    .unwrap();
    assert_eq!(
        pairs.items[0].ethertypes,
        (0..16i32).map(|i| 0x0600 + i).collect::<Vec<_>>()
    );
}

#[test]
fn json_sets_stay_bounded() {
    let conn = db();
    for i in 0..40u32 {
        let mut r = mac_row(1, None, 1, (1, 1));
        r.vlans = vec![format!("{i:03}")];
        insert(&conn, &EthernetRow::Mac(r));
    }
    let page = macs_page(
        &conn,
        &MacFilter::default(),
        MacSort::Frames,
        &PageRequest::first(10),
    )
    .unwrap();
    assert_eq!(page.items[0].vlans.len(), MAX_SET);
    assert_eq!(page.items[0].frames_sent, 40);
}

fn sample(conn: &Connection) {
    insert(
        conn,
        &EthernetRow::Mac(mac_row(1, Some("PCS Systemtechnik GmbH"), 10, (100, 200))),
    );
    insert(
        conn,
        &EthernetRow::Mac(mac_row(2, Some("PCS Systemtechnik GmbH"), 30, (300, 400))),
    );
    insert(
        conn,
        &EthernetRow::Mac(mac_row(3, Some("Cisco Systems, Inc"), 20, (150, 350))),
    );
    let mut local = mac_row(4, None, 5, (50, 60));
    local.mac = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x01];
    local.local = true;
    local.vlans = vec!["10".to_owned()];
    insert(conn, &EthernetRow::Mac(local));
    let mut unknown = mac_row(5, None, 1, (500, 600));
    unknown.mac = [0x00, 0xff, 0xff, 0x00, 0x00, 0x05];
    insert(conn, &EthernetRow::Mac(unknown));
    let mut bcast = mac_row(6, None, 0, (100, 600));
    bcast.mac = [0xff; 6];
    bcast.kind = "broadcast".to_owned();
    bcast.local = true;
    bcast.frames_received = 7;
    insert(conn, &EthernetRow::Mac(bcast));
}

#[test]
fn address_sorts_and_keyset_pages() {
    let conn = db();
    sample(&conn);
    let all = MacFilter::default();
    assert_eq!(
        macs(&conn, &all, MacSort::Frames),
        vec![
            "08:00:27:00:00:02",
            "08:00:27:00:00:03",
            "08:00:27:00:00:01",
            "ff:ff:ff:ff:ff:ff",
            "52:55:0a:00:02:01",
            "00:ff:ff:00:00:05",
        ]
    );
    assert_eq!(
        macs(&conn, &all, MacSort::Mac).first().map(String::as_str),
        Some("00:ff:ff:00:00:05")
    );
    assert_eq!(
        macs(&conn, &all, MacSort::FirstSeen)
            .first()
            .map(String::as_str),
        Some("52:55:0a:00:02:01")
    );
    assert_eq!(
        macs(&conn, &all, MacSort::LastSeen)
            .last()
            .map(String::as_str),
        Some("52:55:0a:00:02:01")
    );
    assert_eq!(count_macs(&conn, &all).unwrap(), 6);
}

#[test]
fn address_filters() {
    let conn = db();
    sample(&conn);
    let f = |filter: MacFilter| macs(&conn, &filter, MacSort::Mac);
    // Address in any notation, or vendor name (case-insensitive).
    for q in ["08:00:27", "08-00-27", "080027", "pcs system"] {
        assert_eq!(
            f(MacFilter {
                q: Some(q.to_owned()),
                ..MacFilter::default()
            })
            .len(),
            if q.starts_with("pcs") { 2 } else { 3 },
            "{q}"
        );
    }
    // LIKE wildcards are literal.
    assert_eq!(
        f(MacFilter {
            q: Some("%".to_owned()),
            ..MacFilter::default()
        })
        .len(),
        0
    );
    assert_eq!(
        f(MacFilter {
            class: Some(MacClass::Unicast),
            ..MacFilter::default()
        })
        .len(),
        5
    );
    assert_eq!(
        f(MacFilter {
            class: Some(MacClass::Local),
            ..MacFilter::default()
        }),
        vec!["52:55:0a:00:02:01"]
    );
    assert_eq!(
        f(MacFilter {
            class: Some(MacClass::Group),
            ..MacFilter::default()
        }),
        vec!["ff:ff:ff:ff:ff:ff"]
    );
    assert_eq!(
        f(MacFilter {
            vendor: Some(VendorKey::Named("Cisco Systems, Inc".to_owned())),
            ..MacFilter::default()
        }),
        vec!["08:00:27:00:00:03"]
    );
    assert_eq!(
        f(MacFilter {
            vendor: Some(VendorKey::Unknown),
            ..MacFilter::default()
        }),
        vec!["00:ff:ff:00:00:05"]
    );
    assert_eq!(
        f(MacFilter {
            vendor: Some(VendorKey::Local),
            ..MacFilter::default()
        }),
        vec!["52:55:0a:00:02:01"]
    );
    assert_eq!(
        f(MacFilter {
            vlan: Some("10".to_owned()),
            ..MacFilter::default()
        }),
        vec!["52:55:0a:00:02:01"]
    );
}

#[test]
fn time_range_keeps_overlapping_rows_with_session_counters() {
    let conn = db();
    sample(&conn);
    // [250, 320): .02 (300..400), .03 (150..350) and the broadcast (100..600).
    let range = TimeRange::new(250, 320);
    let filter = MacFilter {
        range,
        ..MacFilter::default()
    };
    assert_eq!(
        macs(&conn, &filter, MacSort::Mac),
        vec![
            "08:00:27:00:00:02",
            "08:00:27:00:00:03",
            "ff:ff:ff:ff:ff:ff"
        ]
    );
    let page = macs_page(&conn, &filter, MacSort::Frames, &PageRequest::first(1)).unwrap();
    assert_eq!(page.items[0].frames_sent, 30);
    let c = counts(&conn, range).unwrap();
    assert_eq!(
        (c.macs, c.unicast, c.local, c.group, c.vendors),
        (3, 2, 0, 1, 2)
    );
    let v = vendor_counts(&conn, 10, range).unwrap();
    assert_eq!(
        v,
        vec![
            (VendorKey::Named("Cisco Systems, Inc".to_owned()), 1),
            (VendorKey::Named("PCS Systemtechnik GmbH".to_owned()), 1),
        ]
    );
    // A disjoint range: nothing, never an error.
    let none = TimeRange::new(10_000, 20_000);
    assert_eq!(
        count_macs(
            &conn,
            &MacFilter {
                range: none,
                ..MacFilter::default()
            }
        )
        .unwrap(),
        0
    );
    assert_eq!(counts(&conn, none).unwrap(), EthCounts::default());
}

#[test]
fn vendor_bars_group_local_and_unknown() {
    let conn = db();
    sample(&conn);
    let v = vendor_counts(&conn, 10, None).unwrap();
    assert_eq!(
        v,
        vec![
            (VendorKey::Named("PCS Systemtechnik GmbH".to_owned()), 2),
            (VendorKey::Named("Cisco Systems, Inc".to_owned()), 1),
            (VendorKey::Unknown, 1),
            (VendorKey::Local, 1),
        ]
    );
    assert_eq!(vendor_counts(&conn, 1, None).unwrap().len(), 1);
    let c = counts(&conn, None).unwrap();
    assert_eq!(
        (c.macs, c.unicast, c.local, c.group, c.vendors),
        (6, 5, 1, 1, 2)
    );
}

fn pair(
    src: u8,
    dst: u8,
    frames: u64,
    ts: (i64, i64),
    types: &[i32],
    vlans: &[&str],
) -> EthernetRow {
    EthernetRow::Pair(EthPairRow {
        src: [0x08, 0x00, 0x27, 0, 0, src],
        dst: [0x08, 0x00, 0x27, 0, 0, dst],
        frames,
        bytes: frames * 64,
        first_ts: ts.0,
        last_ts: ts.1,
        ethertypes: types.to_vec(),
        vlans: vlans.iter().map(|v| (*v).to_owned()).collect(),
    })
}

fn pairs(conn: &Connection, filter: &PairFilter, sort: PairSort) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut request = PageRequest::first(2);
    loop {
        let page = pairs_page(conn, filter, sort, &request).unwrap();
        out.extend(page.items.into_iter().map(|e| (e.src.mac, e.dst.mac)));
        match page.next_cursor {
            Some(c) => request.cursor = Some(c),
            None => break,
        }
    }
    out
}

#[test]
fn pairs_merge_filter_and_page() {
    let conn = db();
    sample(&conn);
    insert(&conn, &pair(1, 2, 5, (100, 150), &[0x0800], &[]));
    insert(
        &conn,
        &pair(1, 2, 5, (120, 180), &[0x86dd, 0x0800], &["10"]),
    );
    insert(&conn, &pair(2, 1, 3, (300, 310), &[0x0800], &[]));
    insert(&conn, &pair(3, 1, 20, (160, 170), &[0x88cc], &[]));
    insert(&conn, &pair(3, 2, 1, (390, 395), &[0x42], &["100.20"]));

    let page = pairs_page(
        &conn,
        &PairFilter::default(),
        PairSort::Frames,
        &PageRequest::first(10),
    )
    .unwrap();
    assert_eq!(page.items.len(), 4);
    let top = &page.items[0];
    assert_eq!(
        (top.src.mac.as_str(), top.frames),
        ("08:00:27:00:00:03", 20)
    );
    assert_eq!(top.src.vendor.as_deref(), Some("Cisco Systems, Inc"));
    let merged = &page.items[1];
    assert_eq!((merged.frames, merged.bytes), (10, 640));
    assert_eq!((merged.first_ts, merged.last_ts), (100, 180));
    assert_eq!(merged.ethertypes, vec![0x0800, 0x86dd]);
    assert_eq!(merged.vlans, vec!["10".to_owned()]);

    let all = PairFilter::default();
    assert_eq!(pairs(&conn, &all, PairSort::Frames).len(), 4);
    assert_eq!(
        pairs(&conn, &all, PairSort::FirstSeen)[0].0,
        "08:00:27:00:00:01"
    );
    assert_eq!(
        pairs(&conn, &all, PairSort::LastSeen)[0].1,
        "08:00:27:00:00:02"
    );
    assert_eq!(count_pairs(&conn, &all).unwrap(), 4);

    let by = |f: PairFilter| pairs(&conn, &f, PairSort::Frames).len();
    assert_eq!(
        by(PairFilter {
            mac: Some("08-00-27-00-00-03".to_owned()),
            ..PairFilter::default()
        }),
        2
    );
    assert_eq!(
        by(PairFilter {
            mac: Some("08:00:27:00:00:01".to_owned()),
            ..PairFilter::default()
        }),
        3
    );
    assert_eq!(
        by(PairFilter {
            q: Some("cisco".to_owned()),
            ..PairFilter::default()
        }),
        2
    );
    assert_eq!(
        count_pairs(
            &conn,
            &PairFilter {
                q: Some("cisco".to_owned()),
                ..PairFilter::default()
            }
        )
        .unwrap(),
        2
    );
    assert_eq!(
        by(PairFilter {
            vlan: Some("100.20".to_owned()),
            ..PairFilter::default()
        }),
        1
    );
    assert_eq!(
        by(PairFilter {
            ethertype: Some(0x86dd),
            ..PairFilter::default()
        }),
        1
    );
    assert_eq!(
        by(PairFilter {
            range: TimeRange::new(300, 391),
            ..PairFilter::default()
        }),
        2
    );
}

#[test]
fn ethertypes_and_vlans() {
    let conn = db();
    let vol = |frames, first, last| EthVolume {
        frames,
        bytes: frames * 60,
        first_ts: first,
        last_ts: last,
    };
    insert(&conn, &EthernetRow::Type(0x0800, vol(10, 1, 50)));
    insert(&conn, &EthernetRow::Type(0x0800, vol(5, 0, 40)));
    insert(&conn, &EthernetRow::Type(0x42, vol(2, 60, 70)));
    insert(&conn, &EthernetRow::Type(-1, vol(1, 5, 5)));
    let t = ethertypes(&conn, None).unwrap();
    assert_eq!(
        t.iter().map(|e| e.ethertype).collect::<Vec<_>>(),
        vec![0x0800, 0x42, -1]
    );
    assert_eq!(
        (
            t[0].volume.frames,
            t[0].volume.first_ts,
            t[0].volume.last_ts
        ),
        (15, 0, 50)
    );
    assert_eq!(ethertypes(&conn, TimeRange::new(55, 100)).unwrap().len(), 1);

    let vlan = |ids: &[u16], tpid, frames| {
        EthernetRow::Vlan(EthVlanRow {
            ids: ids.to_vec(),
            outer_tpid: tpid,
            volume: vol(frames, 10, 20),
        })
    };
    insert(&conn, &vlan(&[10], 0x8100, 4));
    insert(&conn, &vlan(&[100, 20], 0x8100, 1));
    insert(&conn, &vlan(&[100, 20], 0x88a8, 1));
    let l = vlans(&conn, None).unwrap();
    assert_eq!(l.len(), 2);
    assert_eq!(
        (l[0].stack.as_str(), l[0].depth, l[0].outer_tpid),
        ("10", 1, 0x8100)
    );
    let q = &l[1];
    assert_eq!(
        (q.stack.as_str(), q.outer_id, q.inner_id, q.depth),
        ("100.20", 100, 20, 2)
    );
    assert_eq!((q.outer_tpid, q.volume.frames), (0x88a8, 2));
    let c = counts(&conn, None).unwrap();
    assert_eq!(
        (c.frames, c.bytes, c.vlans, c.tagged_frames),
        (18, 1080, 2, 6)
    );
    // A stack without identifier is ignored.
    insert(&conn, &vlan(&[], 0x8100, 1));
    assert_eq!(vlans(&conn, None).unwrap().len(), 2);
}

#[test]
fn module_count_over_a_range() {
    let conn = db();
    sample(&conn);
    let n = crate::range::ModuleRows::EthernetMacs
        .count(&conn, TimeRange::new(250, 320).unwrap())
        .unwrap();
    assert_eq!(n, 3);
}

/// Addresses of every class (registered vendors in mixed case, unknown, locally administered,
/// multicast), some tagged, and the pairs between them, at random times.
#[allow(clippy::too_many_lines)]
fn fill_random(conn: &Connection) {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let vendors = [
        Some("PCS Systemtechnik GmbH"),
        Some("Cisco Systems, Inc"),
        Some("ACME 08"),
        None,
    ];
    let stacks = ["10", "100.20", "20", "1"];
    let mut addrs = Vec::new();
    for i in 0..120_u8 {
        let class = next(4);
        let first = 0x08 | (u8::from(class == 1) << 1) | u8::from(class == 2);
        let mac = [first, 0x00, 0x27, 0, i / 50, i];
        let vendor = if class == 0 {
            vendors[usize::try_from(next(4)).unwrap()]
        } else {
            None
        };
        addrs.push(mac);
        for _ in 0..=next(3) {
            let t = i64::try_from(next(10_000)).unwrap();
            let span = i64::try_from(next(3)).unwrap() * i64::try_from(next(2_000)).unwrap();
            let vlans = if next(4) == 0 {
                vec![stacks[usize::try_from(next(4)).unwrap()].to_owned()]
            } else {
                Vec::new()
            };
            insert(
                conn,
                &EthernetRow::Mac(EthMacRow {
                    mac,
                    vendor: vendor.map(str::to_owned),
                    registry: vendor.map(|_| "ma-l".to_owned()),
                    kind: if class == 2 { "multicast" } else { "unicast" }.to_owned(),
                    local: class == 1,
                    group: None,
                    frames_sent: next(5),
                    bytes_sent: next(5) * 60,
                    frames_received: next(3),
                    bytes_received: next(3) * 60,
                    first_ts: t,
                    last_ts: t + span,
                    vlans,
                }),
            );
        }
    }
    let ethertypes = [0x0800, 0x86dd, 0x0806, 1, -1];
    for _ in 0..600 {
        let src = addrs[usize::try_from(next(120)).unwrap()];
        let dst = addrs[usize::try_from(next(120)).unwrap()];
        let t = i64::try_from(next(10_000)).unwrap();
        let vlans = if next(5) == 0 {
            vec![stacks[usize::try_from(next(4)).unwrap()].to_owned()]
        } else {
            Vec::new()
        };
        insert(
            conn,
            &EthernetRow::Pair(EthPairRow {
                src,
                dst,
                frames: next(4),
                bytes: next(4) * 60,
                first_ts: t,
                last_ts: t + i64::try_from(next(1_500)).unwrap(),
                ethertypes: vec![ethertypes[usize::try_from(next(5)).unwrap()]],
                vlans,
            }),
        );
    }
    for (key, frames) in [(0x0800, 900), (0x86dd, 30), (0x0806, 60), (1, 5), (-1, 5)] {
        insert(
            conn,
            &EthernetRow::Type(
                key,
                EthVolume {
                    frames,
                    bytes: frames * 60,
                    first_ts: 0,
                    last_ts: 12_000,
                },
            ),
        );
    }
    for (stack, frames) in [("10", 200), ("100.20", 20), ("20", 5)] {
        let ids = stack.split('.').map(|v| v.parse().unwrap()).collect();
        insert(
            conn,
            &EthernetRow::Vlan(EthVlanRow {
                ids,
                outer_tpid: 0x8100,
                volume: EthVolume {
                    frames,
                    bytes: frames * 60,
                    first_ts: 0,
                    last_ts: 12_000,
                },
            }),
        );
    }
}

/// `%q%` of the former searches (LIKE wildcards escaped).
fn former_like(s: &str) -> String {
    let mut out = String::from("%");
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// The address normalized as the former search did.
fn former_mac_text(q: &str) -> String {
    let lower = q.trim().to_ascii_lowercase();
    if lower.len() >= 4
        && lower.len() <= 12
        && lower.len().is_multiple_of(2)
        && lower.bytes().all(|b| b.is_ascii_hexdigit())
    {
        lower
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":")
    } else {
        lower.replace(['-', '.'], ":")
    }
}

/// Every address of the former list, in its order.
fn former_macs(conn: &Connection, f: &MacFilter, sort: MacSort) -> Vec<String> {
    let mut w = vec!["1".to_owned()];
    let mut values: Vec<Value> = Vec::new();
    if let Some(q) = f.q.as_deref().filter(|q| !q.trim().is_empty()) {
        w.push("(m.mac LIKE ? ESCAPE '\\' OR m.vendor LIKE ? ESCAPE '\\')".to_owned());
        values.push(Value::Text(former_like(&former_mac_text(q))));
        values.push(Value::Text(former_like(q.trim())));
    }
    match f.class {
        None => {}
        Some(MacClass::Unicast) => w.push("m.kind = 'unicast'".to_owned()),
        Some(MacClass::Local) => w.push("m.kind = 'unicast' AND m.local = 1".to_owned()),
        Some(MacClass::Group) => w.push("m.kind != 'unicast'".to_owned()),
    }
    match &f.vendor {
        None => {}
        Some(VendorKey::Named(v)) => {
            w.push("m.kind = 'unicast' AND m.local = 0 AND m.vendor = ?".to_owned());
            values.push(Value::Text(v.clone()));
        }
        Some(VendorKey::Local) => w.push("m.kind = 'unicast' AND m.local = 1".to_owned()),
        Some(VendorKey::Unknown) => {
            w.push("m.kind = 'unicast' AND m.local = 0 AND m.vendor IS NULL".to_owned());
        }
    }
    if let Some(v) = &f.vlan {
        w.push("EXISTS (SELECT 1 FROM json_each(m.vlans) WHERE value = ?)".to_owned());
        values.push(Value::Text(v.clone()));
    }
    if let Some(r) = f.range {
        w.push("m.first_ts < ? AND m.last_ts >= ?".to_owned());
        values.extend(r.values().into_iter().rev());
    }
    let (key, desc) = sort.key(false);
    let dir = if desc { "DESC" } else { "ASC" };
    let mut stmt = conn
        .prepare(&format!(
            "SELECT m.mac FROM eth_macs m WHERE {} ORDER BY {key} {dir}, m.mac {dir}",
            w.join(" AND ")
        ))
        .unwrap();
    stmt.query_map(rusqlite::params_from_iter(values), |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// Every pair of the former list, in its order.
fn former_pairs(conn: &Connection, f: &PairFilter, sort: PairSort) -> Vec<(String, String)> {
    let mut w = vec!["1".to_owned()];
    let mut values: Vec<Value> = Vec::new();
    if let Some(q) = f.q.as_deref().filter(|q| !q.trim().is_empty()) {
        w.push(
            "(p.src_mac LIKE ? ESCAPE '\\' OR p.dst_mac LIKE ? ESCAPE '\\' \
             OR s.vendor LIKE ? ESCAPE '\\' OR d.vendor LIKE ? ESCAPE '\\')"
                .to_owned(),
        );
        let mac = former_like(&former_mac_text(q));
        let text = former_like(q.trim());
        values.extend([
            Value::Text(mac.clone()),
            Value::Text(mac),
            Value::Text(text.clone()),
            Value::Text(text),
        ]);
    }
    if let Some(m) = &f.mac {
        w.push("(p.src_mac = ? OR p.dst_mac = ?)".to_owned());
        values.extend([Value::Text(m.clone()), Value::Text(m.clone())]);
    }
    if let Some(v) = &f.vlan {
        w.push("EXISTS (SELECT 1 FROM json_each(p.vlans) WHERE value = ?)".to_owned());
        values.push(Value::Text(v.clone()));
    }
    if let Some(t) = f.ethertype {
        w.push("EXISTS (SELECT 1 FROM json_each(p.ethertypes) WHERE value = ?)".to_owned());
        values.push(Value::Integer(i64::from(t)));
    }
    if let Some(r) = f.range {
        w.push("p.first_ts < ? AND p.last_ts >= ?".to_owned());
        values.extend(r.values().into_iter().rev());
    }
    let (key, desc) = sort.key(false);
    let dir = if desc { "DESC" } else { "ASC" };
    let mut stmt = conn
        .prepare(&format!(
            "SELECT p.src_mac, p.dst_mac FROM {PAIR_FROM} WHERE {} \
             ORDER BY {key} {dir}, {PAIR_KEY} {dir}",
            w.join(" AND ")
        ))
        .unwrap();
    stmt.query_map(rusqlite::params_from_iter(values), |r| {
        Ok((r.get(0)?, r.get(1)?))
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

fn former_vendor_counts(
    conn: &Connection,
    limit: u32,
    range: Option<TimeRange>,
) -> Vec<(VendorKey, u64)> {
    let a = and_overlap(range, "first_ts", "last_ts");
    query_ranged(
        conn,
        &format!(
            "SELECT local, CASE WHEN local = 1 THEN NULL ELSE vendor END AS v, count(*) AS n \
             FROM eth_macs WHERE kind = 'unicast'{a} GROUP BY local, v \
             ORDER BY n DESC, local, v IS NULL, v LIMIT ?1"
        ),
        &[&limit.min(MAX_VENDORS)],
        range,
        |r| {
            let local: bool = r.get(0)?;
            let vendor: Option<String> = r.get(1)?;
            let key = match (local, vendor) {
                (true, _) => VendorKey::Local,
                (false, Some(v)) => VendorKey::Named(v),
                (false, None) => VendorKey::Unknown,
            };
            Ok((key, count(r.get(2)?)))
        },
    )
    .unwrap()
}

fn former_vendors(conn: &Connection, range: Option<TimeRange>) -> u64 {
    let w = where_overlap(range, "first_ts", "last_ts");
    query_row_ranged(
        conn,
        &format!(
            "SELECT count(DISTINCT CASE WHEN kind = 'unicast' AND local = 0 THEN vendor END) \
             FROM eth_macs{w}"
        ),
        &[],
        range,
        |r| Ok(count(r.get(0)?)),
    )
    .unwrap()
}

/// P6.6a: the counters, the vendors and both lists answer as the former queries, under every
/// range, filter and sort.
#[test]
#[allow(clippy::too_many_lines)]
fn lists_and_counters_answer_like_the_former_queries() {
    let conn = db();
    fill_random(&conn);
    let text = |s: &str| Some(s.to_owned());
    let mut rows = 0;
    for range in [
        None,
        TimeRange::new(0, 20_000),
        TimeRange::new(3_000, 3_200),
        TimeRange::new(5_000, 9_000),
        TimeRange::new(50_000, 60_000),
    ] {
        let c = counts(&conn, range).unwrap();
        assert_eq!(c.vendors, former_vendors(&conn, range), "{range:?}");
        for limit in [1, 3, 12, 100] {
            assert_eq!(
                vendor_counts(&conn, limit, range).unwrap(),
                former_vendor_counts(&conn, limit, range),
                "{range:?} {limit}"
            );
        }
        let mac_filters = [
            MacFilter::default(),
            MacFilter {
                q: text("08-00-27-00-01"),
                ..MacFilter::default()
            },
            MacFilter {
                q: text("cisco"),
                ..MacFilter::default()
            },
            MacFilter {
                q: text("ACME 0"),
                ..MacFilter::default()
            },
            MacFilter {
                q: text("_"),
                ..MacFilter::default()
            },
            MacFilter {
                class: Some(MacClass::Unicast),
                ..MacFilter::default()
            },
            MacFilter {
                class: Some(MacClass::Local),
                ..MacFilter::default()
            },
            MacFilter {
                class: Some(MacClass::Group),
                ..MacFilter::default()
            },
            MacFilter {
                vendor: Some(VendorKey::Named("Cisco Systems, Inc".to_owned())),
                ..MacFilter::default()
            },
            MacFilter {
                vendor: Some(VendorKey::Local),
                q: text("27"),
                ..MacFilter::default()
            },
            MacFilter {
                vendor: Some(VendorKey::Unknown),
                ..MacFilter::default()
            },
            MacFilter {
                vlan: text("10"),
                ..MacFilter::default()
            },
            MacFilter {
                vlan: text("20"),
                class: Some(MacClass::Unicast),
                ..MacFilter::default()
            },
        ];
        for filter in mac_filters {
            let filter = MacFilter { range, ..filter };
            for sort in [
                MacSort::Frames,
                MacSort::Bytes,
                MacSort::FirstSeen,
                MacSort::LastSeen,
                MacSort::Mac,
            ] {
                let expected = former_macs(&conn, &filter, sort);
                rows += expected.len();
                assert_eq!(macs(&conn, &filter, sort), expected, "{filter:?} {sort:?}");
                assert_eq!(
                    count_macs(&conn, &filter).unwrap(),
                    u64::try_from(expected.len()).unwrap()
                );
            }
        }
        let pair_filters = [
            PairFilter::default(),
            PairFilter {
                q: text("080027000101"),
                ..PairFilter::default()
            },
            PairFilter {
                q: text("systemtechnik"),
                ..PairFilter::default()
            },
            PairFilter {
                q: text("Acme"),
                ..PairFilter::default()
            },
            PairFilter {
                mac: text("08:00:27:00:00:05"),
                ..PairFilter::default()
            },
            PairFilter {
                vlan: text("10"),
                ..PairFilter::default()
            },
            PairFilter {
                vlan: text("20"),
                ..PairFilter::default()
            },
            PairFilter {
                ethertype: Some(0x86dd),
                ..PairFilter::default()
            },
            PairFilter {
                ethertype: Some(1),
                ..PairFilter::default()
            },
            PairFilter {
                ethertype: Some(-1),
                q: text("08"),
                ..PairFilter::default()
            },
        ];
        for filter in pair_filters {
            let filter = PairFilter { range, ..filter };
            for sort in [
                PairSort::Frames,
                PairSort::Bytes,
                PairSort::FirstSeen,
                PairSort::LastSeen,
            ] {
                let expected = former_pairs(&conn, &filter, sort);
                rows += expected.len();
                assert_eq!(pairs(&conn, &filter, sort), expected, "{filter:?} {sort:?}");
                assert_eq!(
                    count_pairs(&conn, &filter).unwrap(),
                    u64::try_from(expected.len()).unwrap()
                );
            }
        }
    }
    assert!(rows > 10_000, "{rows}");
}

/// Forged worst case of `docs/perf/ethernet.md`: a flood of frames with random source and
/// destination addresses (`macof`), one address row per end and one pair row per frame, as the
/// analyzer writes them when every address is new, over 7 days, plus a LAN of 200 devices. About
/// one random universally administered address in 64 falls in a registered prefix. Run on demand
/// in release mode:
/// `./x.sh cargo test --release -p netsift-store-local --lib ethernet::tests::timings -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, run on demand in release mode"]
#[allow(clippy::too_many_lines)]
fn timings() {
    const S: i64 = 1_000_000_000;
    const FRAMES: u64 = 1_000_000;
    let conn = db();
    let total = 7 * 86_400 * S;
    let step = total / i64::try_from(FRAMES).unwrap();
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mac_of = |r: u64| -> EthMacRow {
        let b = r.to_be_bytes();
        let mac = [b[0], b[1], b[2], b[3], b[4], b[5]];
        let group = mac[0] & 1 == 1;
        let local = mac[0] & 2 == 2;
        let vendor =
            (!group && !local && b[6].is_multiple_of(64)).then(|| format!("Vendor {}", b[7]));
        EthMacRow {
            mac,
            registry: vendor.as_ref().map(|_| "ma-l".to_owned()),
            vendor,
            kind: if group { "multicast" } else { "unicast" }.to_owned(),
            local,
            group: None,
            frames_sent: 0,
            bytes_sent: 0,
            frames_received: 0,
            bytes_received: 0,
            first_ts: 0,
            last_ts: 0,
            vlans: Vec::new(),
        }
    };
    conn.execute_batch("BEGIN").unwrap();
    for i in 0..FRAMES {
        let ts = i64::try_from(i).unwrap() * step;
        let (src, dst) = if i % 10 == 0 {
            // The LAN: 200 devices of one vendor.
            let a = [0x08, 0x00, 0x27, 0, 0, u8::try_from(i / 10 % 200).unwrap()];
            let b = [0x08, 0x00, 0x27, 0, 0, u8::try_from(i / 7 % 200).unwrap()];
            let row = |mac| EthMacRow {
                mac,
                ..mac_row(0, Some("PCS Systemtechnik GmbH"), 0, (ts, ts))
            };
            (row(a), row(b))
        } else {
            (mac_of(next()), mac_of(next()))
        };
        let sent = EthMacRow {
            frames_sent: 1,
            bytes_sent: 60,
            first_ts: ts,
            last_ts: ts,
            ..src.clone()
        };
        let received = EthMacRow {
            frames_received: 1,
            bytes_received: 60,
            first_ts: ts,
            last_ts: ts,
            ..dst.clone()
        };
        insert(&conn, &EthernetRow::Mac(sent));
        insert(&conn, &EthernetRow::Mac(received));
        insert(
            &conn,
            &EthernetRow::Pair(EthPairRow {
                src: src.mac,
                dst: dst.mac,
                frames: 1,
                bytes: 60,
                first_ts: ts,
                last_ts: ts,
                ethertypes: vec![0x0800],
                vlans: Vec::new(),
            }),
        );
    }
    insert(
        &conn,
        &EthernetRow::Type(
            0x0800,
            EthVolume {
                frames: FRAMES,
                bytes: FRAMES * 60,
                first_ts: 0,
                last_ts: total,
            },
        ),
    );
    conn.execute_batch("COMMIT; ANALYZE").unwrap();
    let rows: i64 = conn
        .query_row("SELECT count(*) FROM eth_macs", [], |r| r.get(0))
        .unwrap();
    println!("{rows} addresses, {FRAMES} frames");
    crate::testutil::keep(&conn, "ethernet");
    for (name, range) in [
        ("whole", None),
        ("1 h", TimeRange::new(total / 2, total / 2 + 3_600 * S)),
        ("half", TimeRange::new(total / 4, total * 3 / 4)),
        ("6 days", TimeRange::new(total / 14, total * 13 / 14)),
    ] {
        let time = |label: &str, f: &dyn Fn()| crate::testutil::time(name, label, f);
        time("stats", &|| {
            counts(&conn, range).unwrap();
            vendor_counts(&conn, 12, range).unwrap();
            ethertypes(&conn, range).unwrap();
            vlans(&conn, range).unwrap();
        });
        let mac_list = |label: &str, filter: MacFilter, sort: MacSort| {
            let filter = MacFilter { range, ..filter };
            time(label, &|| {
                macs_page(&conn, &filter, sort, &PageRequest::first(100)).unwrap();
                count_macs(&conn, &filter).unwrap();
            });
        };
        let pair_list = |label: &str, filter: PairFilter, sort: PairSort| {
            let filter = PairFilter { range, ..filter };
            time(label, &|| {
                pairs_page(&conn, &filter, sort, &PageRequest::first(100)).unwrap();
                count_pairs(&conn, &filter).unwrap();
            });
        };
        let text = |s: &str| Some(s.to_owned());
        mac_list("macs", MacFilter::default(), MacSort::Frames);
        mac_list(
            "unicast by bytes",
            MacFilter {
                class: Some(MacClass::Unicast),
                ..MacFilter::default()
            },
            MacSort::Bytes,
        );
        mac_list(
            "q oui",
            MacFilter {
                q: text("08-00-27"),
                ..MacFilter::default()
            },
            MacSort::Frames,
        );
        mac_list(
            "q vendor",
            MacFilter {
                q: text("Vendor 7"),
                ..MacFilter::default()
            },
            MacSort::Frames,
        );
        mac_list(
            "vendor filter",
            MacFilter {
                vendor: Some(VendorKey::Named("Vendor 12".to_owned())),
                ..MacFilter::default()
            },
            MacSort::Frames,
        );
        mac_list(
            "local by last seen",
            MacFilter {
                class: Some(MacClass::Local),
                ..MacFilter::default()
            },
            MacSort::LastSeen,
        );
        mac_list(
            "vlan",
            MacFilter {
                vlan: text("10"),
                ..MacFilter::default()
            },
            MacSort::Frames,
        );
        pair_list("pairs", PairFilter::default(), PairSort::Frames);
        pair_list(
            "pairs by last seen + q",
            PairFilter {
                q: text("08:00:27:00:00:0"),
                ..PairFilter::default()
            },
            PairSort::LastSeen,
        );
        pair_list(
            "pairs of a mac",
            PairFilter {
                mac: text("08:00:27:00:00:01"),
                ..PairFilter::default()
            },
            PairSort::Frames,
        );
        pair_list(
            "pairs of an ethertype",
            PairFilter {
                ethertype: Some(0x86dd),
                ..PairFilter::default()
            },
            PairSort::Frames,
        );
    }
}
