//! SSDP view: every message kind, IPv6, malformed datagrams, then periodic announcements.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Gap between two periodic SSDP rounds; every third round carries a search.
const SSDP_EVERY_SECONDS: i64 = 10;
const SSDP_SEARCH_EVERY: usize = 3;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 30,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// SSDP traffic of the SSDP view (`netsift_fixtures::ssdp`): the showcase once (every message
/// kind, IPv6, malformed datagrams), then periodic announcements over the `seconds` following
/// `start`, merged into `packets` (sorted by time).
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let mut sc = Scenario::starting_at(start + 2 * NS_PER_SEC).with_seed(0x5353_4450);
    netsift_fixtures::ssdp::ssdp_showcase(&mut sc);
    let mut round = 0;
    loop {
        sc.advance(SSDP_EVERY_SECONDS * NS_PER_SEC);
        if sc.now() >= start + seconds * NS_PER_SEC {
            break;
        }
        netsift_fixtures::ssdp::ssdp_round(&mut sc, round, SSDP_SEARCH_EVERY);
        round += 1;
    }
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// Every message kind, and devices announced over the whole capture.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (kinds, devices): (i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(DISTINCT kind), (SELECT count(*) FROM ssdp_devices) \
             FROM ssdp_messages",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(kinds, 4);
    assert_eq!(devices, 5);
}
