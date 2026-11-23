//! SIP view: calls in every final state with RTP, a Digest registration, a scanner sweep.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Gap between two periodic SIP rounds (a short call, and a registration refresh every other round).
const SIP_EVERY_SECONDS: i64 = 9;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 40,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// SIP traffic of the SIP view (`netsift_fixtures::sip`): the showcase once (complete, rejected,
/// cancelled and TCP calls with RTP, a Digest registration, a scanner sweep), then periodic calls
/// over the `seconds` following `start`, merged into `packets` (sorted by time).
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let mut sc = Scenario::starting_at(start + 3 * NS_PER_SEC).with_seed(0x5349_5000);
    netsift_fixtures::sip::sip_showcase(&mut sc);
    let mut round = 0;
    loop {
        sc.advance(SIP_EVERY_SECONDS * NS_PER_SEC);
        if sc.now() >= start + seconds * NS_PER_SEC {
            break;
        }
        netsift_fixtures::sip::sip_round(&mut sc, round);
        round += 1;
    }
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// Calls in every final state over the whole capture, registrations, a scanner.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (states, registrations, scanners): (i64, i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(DISTINCT state) FILTER (WHERE method = 'INVITE' \
             AND state IN ('completed', 'rejected', 'cancelled')), \
             count(*) FILTER (WHERE method = 'REGISTER'), \
             (SELECT count(*) FROM sip_messages WHERE scanner IS NOT NULL) FROM sip_dialogs",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(states, 3, "completed, rejected, cancelled");
    assert!(registrations > 3, "{registrations}");
    assert_eq!(scanners, 4);
}
