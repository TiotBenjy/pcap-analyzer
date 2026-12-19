//! Wi-Fi view: IEEE 802.11 inventory (access points, probe requests, broadcast, client links).
//!
//! The 802.11 frames go on their own capture interface (index 1), so the pcapng demo carries a
//! second interface description block with link type `IEEE802_11_RADIOTAP` (a monitor-mode
//! capture), next to the Ethernet one.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;
use netsift_fixtures::wifi::WifiLink;

use super::Showcase;

/// Gap between two rounds of the Wi-Fi showcase.
const WIFI_EVERY_SECONDS: i64 = 8;
/// Capture interface of the 802.11 frames (its IDB carries link type `IEEE802_11_RADIOTAP`).
const WIFI_INTERFACE: u32 = 1;

pub(super) const SHOWCASE: Showcase = Showcase {
    // Above every other showcase: the 802.11 frames use a new interface, so the existing
    // Ethernet captures stay byte for byte the same.
    rank: 180,
    add,
    // Wi-Fi frames have their own link type, so they cannot share the single-linktype pcap.
    single: false,
    #[cfg(test)]
    check: |session| {
        let count = |table: &str| -> i64 {
            session
                .conn()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count("wifi_access_points"), 6, "wifi access points");
        assert!(count("wifi_probe_requests") >= 4, "wifi probe requests");
        assert!(count("wifi_broadcast") >= 4, "wifi broadcast");
        assert!(count("wifi_client_links") >= 2, "wifi client links");
    },
};

/// Wi-Fi inventory (`netsift_fixtures::wifi`), one round every few seconds over the `seconds`
/// following `start`, merged into `packets` on interface [`WIFI_INTERFACE`].
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let mut sc = Scenario::starting_at(start + 3 * NS_PER_SEC);
    sc.set_interface(WIFI_INTERFACE);
    while sc.now() < start + seconds * NS_PER_SEC {
        netsift_fixtures::wifi::wifi_showcase_on(&mut sc, WifiLink::Radiotap);
        sc.advance(WIFI_EVERY_SECONDS * NS_PER_SEC);
    }
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}
