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
