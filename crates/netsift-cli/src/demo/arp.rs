//! ARP view: probe, gratuitous ARP and cache poisoning, then periodic refreshes.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Gap between two rounds of ARP cache refreshes.
const ARP_EVERY_SECONDS: i64 = 7;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 50,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// ARP showcase (probe, gratuitous ARP, cache poisoning) at the start, then cache refreshes
/// and repeated poisoning every few seconds for `seconds`, so that the ARP view has rows under
/// any time range.
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let mut sc = Scenario::starting_at(start + 2 * NS_PER_SEC).with_seed(0x4152);
    netsift_fixtures::arp::arp_showcase(&mut sc);
    netsift_fixtures::arp::arp_background(
        &mut sc,
        start + seconds * NS_PER_SEC,
        ARP_EVERY_SECONDS * NS_PER_SEC,
    );
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// Refreshes over the whole capture and two conflicting addresses.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (messages, conflicts): (i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(*), (SELECT count(*) FROM (SELECT ip FROM arp_bindings \
             GROUP BY ip HAVING count(*) > 1)) FROM arp_messages",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(messages > 100, "{messages}");
    assert_eq!(conflicts, 2);
}
