use super::*;
use crate::migrate::migrate;
use crate::schema::SESSION_SCHEMA;

fn db() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn, &SESSION_SCHEMA).unwrap();
    conn
}

fn ap(bssid: u8, ssid: Option<&[u8]>, channel: Option<u8>, enc: u8, beacons: u64) -> WifiRow {
    WifiRow::AccessPoint(WifiApRow {
        bssid: [0x00, 0x00, 0x0c, 0, 0, bssid],
        vendor: Some("Cisco".to_owned()),
        ssid: ssid.map(<[u8]>::to_vec),
        channel,
        encryption: enc,
        beacons,
        probe_responses: 0,
        first_ts: 10,
        last_ts: 20,
    })
}

#[test]
fn access_point_deltas_merge_strongest_values() {
    let conn = db();
    // First seen WPA2 on channel 6 with a named SSID.
    ap(1, Some(b"HomeNet"), Some(6), 3, 2)
        .insert(&conn)
        .unwrap();
    // Later deltas: a wildcard (NULL ssid), a higher channel and a stronger encryption.
    ap(1, None, Some(36), 4, 3).insert(&conn).unwrap();

    let page = access_points_page(
        &conn,
        &ApFilter::default(),
        WifiSort::Frames,
        &PageRequest::first(10),
    )
    .unwrap();
    assert_eq!(page.items.len(), 1);
    let e = &page.items[0];
    assert_eq!(e.ssid.as_deref(), Some(&b"HomeNet"[..]));
    assert_eq!(e.channel, Some(36));
    assert_eq!(e.encryption, 4);
    assert_eq!(e.beacons, 5);
}

#[test]
fn encryption_filter_and_counts() {
    let conn = db();
    ap(1, Some(b"a"), Some(1), 0, 1).insert(&conn).unwrap();
    ap(2, Some(b"b"), Some(6), 4, 1).insert(&conn).unwrap();
    WifiRow::ProbeRequest(WifiProbeRow {
        station: [0xda, 0, 0, 0, 0, 1],
        vendor: None,
        ssid: b"HomeNet".to_vec(),
        count: 2,
        first_ts: 5,
        last_ts: 9,
    })
    .insert(&conn)
    .unwrap();
    WifiRow::Broadcast(WifiBroadcastRow {
        mac: [0xda, 0, 0, 0, 0, 1],
        vendor: None,
        frames: 3,
        first_ts: 5,
        last_ts: 9,
    })
    .insert(&conn)
    .unwrap();
    WifiRow::ClientLink(WifiLinkRow {
        src: [0xda, 0, 0, 0, 0, 1],
        dst: [0xda, 0, 0, 0, 0, 2],
        src_vendor: None,
        dst_vendor: None,
        frames: 4,
        first_ts: 5,
        last_ts: 9,
    })
    .insert(&conn)
    .unwrap();

    let open = count_access_points(
        &conn,
        &ApFilter {
            encryption: Some(0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(open, 1);

    let c = counts(&conn, None).unwrap();
    assert_eq!(
        (
            c.access_points,
            c.probe_requests,
            c.broadcast,
            c.client_links
        ),
        (2, 1, 1, 1)
    );
    assert_eq!(c.total(), 5);
}

#[test]
fn probe_requests_fold_by_station_and_ssid() {
    let conn = db();
    for _ in 0..2 {
        WifiRow::ProbeRequest(WifiProbeRow {
            station: [0xda, 0, 0, 0, 0, 1],
            vendor: None,
            ssid: b"HomeNet".to_vec(),
            count: 1,
            first_ts: 5,
            last_ts: 9,
        })
        .insert(&conn)
        .unwrap();
    }
    let page = probe_requests_page(
        &conn,
        &ProbeFilter::default(),
        WifiSort::Frames,
        &PageRequest::first(10),
    )
    .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].count, 2);
}

/// Reads every page of `limit` rows of a list through its cursor.
fn all_pages<T>(limit: u32, mut page: impl FnMut(&PageRequest) -> Page<T>) -> Vec<T> {
    let mut out = Vec::new();
    let mut request = PageRequest::first(limit);
    for _ in 0..100 {
        let p = page(&request);
        assert!(p.items.len() <= limit as usize);
        out.extend(p.items);
        match p.next_cursor {
            Some(cursor) => request.cursor = Some(cursor),
            None => return out,
        }
    }
    panic!("pagination did not end");
}

const SORTS: [WifiSort; 3] = [WifiSort::Frames, WifiSort::FirstSeen, WifiSort::LastSeen];

/// Rows of every list with tied counters and times, inserted in a scrambled order.
fn paged_db() -> Connection {
    let conn = db();
    for i in [3u8, 0, 6, 1, 5, 2, 4] {
        // Counters tied in pairs; frames_total = beacons + probe responses (both vary).
        WifiRow::AccessPoint(WifiApRow {
            bssid: [0x00, 0x00, 0x0c, 0, 0, i],
            vendor: None,
            ssid: Some(vec![b'a' + i]),
            channel: Some(i),
            encryption: 0,
            beacons: u64::from(i / 2),
            probe_responses: u64::from(i % 2),
            first_ts: i64::from(i % 3),
            last_ts: 10 + i64::from(i % 2),
        })
        .insert(&conn)
        .unwrap();
        // A wildcard and two SSIDs per station, one of them a prefix of the other.
        for ssid in [&b""[..], b"Home", b"HomeNet"] {
            WifiRow::ProbeRequest(WifiProbeRow {
                station: [0xda, 0, 0, 0, 0, i],
                vendor: None,
                ssid: ssid.to_vec(),
                count: u64::from(i % 2) + 1,
                first_ts: i64::from(i % 2),
                last_ts: 10,
            })
            .insert(&conn)
            .unwrap();
        }
        WifiRow::Broadcast(WifiBroadcastRow {
            mac: [0xda, 0, 0, 0, 1, i],
            vendor: None,
            frames: u64::from(i % 3),
            first_ts: 1,
            last_ts: 10 + i64::from(i % 2),
        })
        .insert(&conn)
        .unwrap();
        for dst in [1u8, 2] {
            WifiRow::ClientLink(WifiLinkRow {
                src: [0xda, 0, 0, 0, 2, i],
                dst: [0xda, 0, 0, 0, 3, dst],
                src_vendor: None,
                dst_vendor: None,
                frames: u64::from(dst),
                first_ts: i64::from(i % 2),
                last_ts: 10,
            })
            .insert(&conn)
            .unwrap();
        }
    }
    conn
}

#[test]
fn small_pages_list_every_row_once_in_order() {
    let conn = paged_db();
    let first = PageRequest::first(100);
    for sort in SORTS {
        let ap = ApFilter::default();
        let full = access_points_page(&conn, &ap, sort, &first).unwrap().items;
        assert_eq!(full.len(), 7);
        let paged = all_pages(2, |r| access_points_page(&conn, &ap, sort, r).unwrap());
        assert_eq!(paged, full, "access points {sort:?}");

        let probe = ProbeFilter::default();
        let full = probe_requests_page(&conn, &probe, sort, &first)
            .unwrap()
            .items;
        assert_eq!(full.len(), 21);
        let paged = all_pages(2, |r| probe_requests_page(&conn, &probe, sort, r).unwrap());
        assert_eq!(paged, full, "probe requests {sort:?}");

        let mac = MacFilter::default();
        let full = broadcast_page(&conn, &mac, sort, &first).unwrap().items;
        assert_eq!(full.len(), 7);
        let paged = all_pages(2, |r| broadcast_page(&conn, &mac, sort, r).unwrap());
        assert_eq!(paged, full, "broadcast {sort:?}");

        let link = LinkFilter::default();
        let full = client_links_page(&conn, &link, sort, &first).unwrap().items;
        assert_eq!(full.len(), 14);
        let paged = all_pages(3, |r| client_links_page(&conn, &link, sort, r).unwrap());
        assert_eq!(paged, full, "client links {sort:?}");
    }
}

#[test]
fn access_points_sort_on_beacons_and_probe_responses() {
    let conn = paged_db();
    let paged = all_pages(2, |r| {
        access_points_page(&conn, &ApFilter::default(), WifiSort::Frames, r).unwrap()
    });
    let totals: Vec<u64> = paged
        .iter()
        .map(|a| a.beacons + a.probe_responses)
        .collect();
    assert_eq!(totals, [3, 3, 2, 2, 1, 1, 0]);
    // Ties by BSSID, descending like the sort.
    assert_eq!(paged[0].bssid, "00:00:0c:00:00:06");
    assert_eq!(paged[1].bssid, "00:00:0c:00:00:05");
}

/// Ties are broken by the natural key, never by the insertion order: two databases filled in
/// opposite orders list the same rows in the same order.
#[test]
fn tie_breaks_do_not_depend_on_the_insertion_order() {
    let rows: Vec<WifiRow> = (0u8..4)
        .flat_map(|i| {
            [
                WifiRow::ProbeRequest(WifiProbeRow {
                    station: [0xda, 0, 0, 0, 0, i % 2],
                    vendor: None,
                    ssid: vec![b'a' + i],
                    count: 1,
                    first_ts: 1,
                    last_ts: 2,
                }),
                WifiRow::ClientLink(WifiLinkRow {
                    src: [0xda, 0, 0, 0, 0, i % 2],
                    dst: [0xda, 0, 0, 0, 1, i],
                    src_vendor: None,
                    dst_vendor: None,
                    frames: 1,
                    first_ts: 1,
                    last_ts: 2,
                }),
            ]
        })
        .collect();
    let list = |rows: &mut dyn Iterator<Item = &WifiRow>| {
        let conn = db();
        for r in rows {
            r.insert(&conn).unwrap();
        }
        let probes: Vec<(String, Vec<u8>)> = all_pages(1, |r| {
            probe_requests_page(&conn, &ProbeFilter::default(), WifiSort::Frames, r).unwrap()
        })
        .into_iter()
        .map(|p| (p.station, p.ssid))
        .collect();
        let links: Vec<(String, String)> = all_pages(1, |r| {
            client_links_page(&conn, &LinkFilter::default(), WifiSort::Frames, r).unwrap()
        })
        .into_iter()
        .map(|l| (l.src, l.dst))
        .collect();
        (probes, links)
    };
    let forward = list(&mut rows.iter());
    let backward = list(&mut rows.iter().rev());
    assert_eq!(forward, backward);
    assert_eq!(forward.0.len(), 4);
    assert_eq!(forward.1.len(), 4);
}
