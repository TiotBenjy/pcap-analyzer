//! IBM MQ view: client and message channels, refusals, privileged users, a public queue manager
//! and TLS channels, then periodic rounds.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Gap between two periodic IBM MQ rounds (one order put, a reply read every other round).
const IBM_MQ_EVERY_SECONDS: i64 = 15;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 120,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// IBM MQ connections of the IBM MQ view (`netsift_fixtures::ibm_mq`): the showcase once, then a
/// round every `IBM_MQ_EVERY_SECONDS` over the `seconds` following `start`, merged into
/// `packets`.
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let mut sc = Scenario::starting_at(start + 6 * NS_PER_SEC).with_seed(0x4942_4d51);
    netsift_fixtures::ibm_mq::ibm_mq_showcase(&mut sc);
    let mut round = 0;
    loop {
        sc.advance(IBM_MQ_EVERY_SECONDS * NS_PER_SEC);
        if sc.now() >= start + seconds * NS_PER_SEC {
            break;
        }
        netsift_fixtures::ibm_mq::ibm_mq_round(&mut sc, round);
        round += 1;
    }
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// The showcase, periodic rounds, TLS channels and credentials.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (connections, rejected, creds, channels): (i64, i64, i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(*), sum(login = 'rejected'), (SELECT count(*) FROM credentials \
             WHERE protocol = 'ibm-mq'), (SELECT count(*) FROM tls_sessions \
             WHERE mq_channel IS NOT NULL) FROM mq_connections",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert!(connections > 20, "{connections}");
    assert_eq!(rejected, 6);
    assert_eq!(creds, 13);
    assert_eq!(channels, 2);
}
