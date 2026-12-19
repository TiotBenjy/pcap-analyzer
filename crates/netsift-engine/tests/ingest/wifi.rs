//! Wi-Fi: the four 802.11 inventory aggregates fold the same way on any shard count and whether
//! the capture is one file or several chunks.

use std::fmt::Write as _;

use netsift_engine::IngestReport;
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

#[test]
fn wifi_inventory_is_the_same_on_any_shard_count() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut sc = Scenario::new();
    netsift_fixtures::wifi::wifi_showcase(&mut sc);
    let packets = sc.into_packets();

    let file = tmp.path().join("wifi.pcap");
    write_file(&file, &packets, &Encoding::pcap()).unwrap();
    let single = run(&catalog, &file, &options(1));

    let dir = tmp.path().join("chunks");
    let opts = SplitOptions::new(SplitBy::Packets(3), Naming::Dumpcap);
    split_to_dir(&dir, &packets, &opts).unwrap();
    let one = run(&catalog, &dir, &options(1));
    let four = run(&catalog, &dir, &options(4));
    let seven = run(&catalog, &dir, &options(7));

    let reference = wifi_tables(&catalog, &single);
    assert!(reference.contains("ap "), "{reference}");
    assert!(reference.contains("enc=4"), "{reference}"); // the WPA3 access point
    assert!(reference.contains("probe "), "{reference}");
    assert!(reference.contains("link "), "{reference}");
    assert_eq!(wifi_tables(&catalog, &one), reference);
    assert_eq!(wifi_tables(&catalog, &four), reference);
    assert_eq!(wifi_tables(&catalog, &seven), reference);
}
