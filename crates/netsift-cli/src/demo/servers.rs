//! Servers view: a rogue DHCP server next to the router (two servers answering one transaction, a
//! reply carrying the router identifier from another address). The legitimate infrastructure
//! exchanges stay in `demo_packets` (captures unchanged); the MQTT brokers and IBM MQ queue
//! managers come from their own showcases.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 185,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// The rogue DHCP exchanges (`netsift_fixtures::servers::rogue_dhcp`) once, a few seconds after
/// `start`, merged into `packets` (sorted by time).
fn add(packets: &mut Vec<Packet>, start: i64, _seconds: i64) {
    let mut sc = Scenario::starting_at(start + 9 * NS_PER_SEC).with_seed(0x5345_5256);
    netsift_fixtures::servers::rogue_dhcp(&mut sc);
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// Both DHCP signals, and the broker and queue manager roles of the messaging showcases.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (mismatch, competing, roles): (i64, i64, i64) = session
        .conn()
        .query_row(
            "SELECT (SELECT count(*) FROM server_signals WHERE kind = 'dhcp_id_mismatch'), \
                    (SELECT count(*) FROM server_signals WHERE kind = 'dhcp_competing'), \
                    (SELECT count(DISTINCT role) FROM server_roles \
                     WHERE role IN ('mqtt', 'ibm_mq'))",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((mismatch, competing, roles), (1, 2, 2));
}
