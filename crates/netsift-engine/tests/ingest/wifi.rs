//! Wi-Fi: the four 802.11 inventory aggregates fold the same way on any shard count and whether
//! the capture is one file or several chunks. Management frames reach shard 0, data frames that
//! carry IP reach the shard of their IP pair: one row gets deltas from several shards.

use std::fmt::Write as _;

use netsift_engine::IngestReport;
use netsift_fixtures::wifi::WifiLink;
use netsift_fixtures::{
    Encoding, Naming, Scenario, SplitBy, SplitOptions, split_to_dir, write_file,
};
use netsift_store::{Catalog, OpenMode};
use tempfile::TempDir;

use crate::support::{options, rows, run};

/// The four Wi-Fi tables, without their row ids (which depend on the arrival order), in a stable
/// order.
fn wifi_tables(catalog: &Catalog, report: &IngestReport) -> String {
    let session = catalog
        .open_session(&report.session, OpenMode::ReadOnly)
        .unwrap();
    let mut s = String::new();
    for r in rows(
        &session,
        "SELECT bssid || ' ssid=' || coalesce(CAST(ssid AS TEXT), '-') || ' ch=' || \
         coalesce(channel, '-') || ' enc=' || encryption || ' b=' || beacons || ' pr=' || \
         probe_responses || ' ' || coalesce(vendor, '-') || ' ' || first_ts || '..' || last_ts \
         FROM wifi_access_points ORDER BY bssid",
    ) {
        writeln!(s, "ap {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT station || ' ssid=' || CAST(ssid AS TEXT) || ' n=' || count || ' ' || \
         first_ts || '..' || last_ts FROM wifi_probe_requests ORDER BY station, ssid",
    ) {
        writeln!(s, "probe {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT mac || ' n=' || frames || ' ' || first_ts || '..' || last_ts \
         FROM wifi_broadcast ORDER BY mac",
    ) {
        writeln!(s, "broadcast {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT src_mac || ' -> ' || dst_mac || ' n=' || frames || ' ' || first_ts || '..' || \
         last_ts FROM wifi_client_links ORDER BY src_mac, dst_mac",
    ) {
        writeln!(s, "link {r}").unwrap();
    }
    s
}

/// Imports the showcase on `link` as one file, then as chunks on 1, 4 and 7 shards; returns the
/// tables of the single file after checking that the other imports give the same.
fn import_everywhere(link: WifiLink) -> String {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut sc = Scenario::new();
    netsift_fixtures::wifi::wifi_showcase_on(&mut sc, link);
    // IP data frames: spread over the flow shards by IP pair, folded into the same rows.
    netsift_fixtures::wifi::wifi_ip_data_on(&mut sc, link);
    let packets = sc.into_packets();

    let file = tmp.path().join("wifi.pcap");
    write_file(&file, &packets, &Encoding::pcap()).unwrap();
    let single = run(&catalog, &file, &options(1));

    let dir = tmp.path().join("chunks");
    let opts = SplitOptions::new(SplitBy::Packets(3), Naming::Dumpcap);
    split_to_dir(&dir, &packets, &opts).unwrap();
    let reference = wifi_tables(&catalog, &single);
    for shards in [1, 4, 7] {
        let chunked = run(&catalog, &dir, &options(shards));
        assert_eq!(
            wifi_tables(&catalog, &chunked),
            reference,
            "{link:?}, {shards} shards"
        );
    }
    reference
}

#[test]
fn wifi_inventory_is_the_same_on_any_shard_count() {
    let reference = import_everywhere(WifiLink::Radiotap);
    assert!(reference.contains("enc=4"), "{reference}"); // the WPA3 access point
    insta::assert_snapshot!("wifi_tables", reference);
    // Plain 802.11 frames (no radiotap) give the same inventory.
    assert_eq!(import_everywhere(WifiLink::Plain), reference);
}
