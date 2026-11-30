//! Telnet view: logins accepted and rejected, rich negotiation, truncated transcript.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Gap between two periodic Telnet logins on the switch.
const TELNET_EVERY_SECONDS: i64 = 30;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 80,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// Telnet sessions of the Telnet view (`netsift_fixtures::telnet`): the showcase once (logins
/// accepted and rejected, rich negotiation, truncated transcript), then a switch login every
/// `TELNET_EVERY_SECONDS` over the `seconds` following `start`, merged into `packets`.
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let mut sc = Scenario::starting_at(start + 3 * NS_PER_SEC).with_seed(0x5445_4c4e);
    netsift_fixtures::telnet::telnet_showcase(&mut sc);
    let mut round = 0;
    loop {
        sc.advance(TELNET_EVERY_SECONDS * NS_PER_SEC);
        if sc.now() >= start + seconds * NS_PER_SEC {
            break;
        }
        netsift_fixtures::telnet::telnet_round(&mut sc, round);
        round += 1;
    }
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// The showcase, periodic logins, and their credentials.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (sessions, truncated, logins): (i64, i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(*), sum(truncated), (SELECT count(*) FROM credentials \
             WHERE protocol = 'telnet') FROM telnet_sessions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(sessions > 6, "{sessions}");
    assert_eq!(truncated, 1);
    assert!(logins >= 9, "{logins}");
}
