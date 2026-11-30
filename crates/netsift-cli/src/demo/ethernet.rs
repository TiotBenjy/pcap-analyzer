//! Ethernet view: vendors, VLAN and Q-in-Q tags, EtherTypes.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Gap between two rounds of the link-layer showcase (Ethernet view).
const ETHERNET_EVERY_SECONDS: i64 = 10;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 60,
    add,
    single: true,
    #[cfg(test)]
    check: |_| {},
};

/// Link-layer showcase (`netsift_fixtures::ethernet`: vendors, VLAN and Q-in-Q tags, EtherTypes),
/// one round every few seconds over the `seconds` following `start`, merged into `packets`.
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let mut sc = Scenario::starting_at(start + 2 * NS_PER_SEC);
    while sc.now() < start + seconds * NS_PER_SEC {
        netsift_fixtures::ethernet::ethernet_showcase(&mut sc);
        sc.advance(ETHERNET_EVERY_SECONDS * NS_PER_SEC);
    }
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}
