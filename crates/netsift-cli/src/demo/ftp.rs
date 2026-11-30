//! FTP view: passive, active and EPSV sessions, refused login, interrupted download, AUTH TLS.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Gap between two small FTP sessions (login, download of a text file).
const FTP_EVERY_SECONDS: i64 = 9;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 70,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// FTP sessions of the FTP view (`netsift_fixtures::ftp`): the showcase once (passive, active,
/// EPSV over IPv6, refused login, interrupted download, AUTH TLS), then a small session every few
/// seconds over the `seconds` following `start`, merged into `packets` (sorted by time).
fn add(packets: &mut Vec<Packet>, start: i64, seconds: i64) {
    let mut sc = Scenario::starting_at(start + 3 * NS_PER_SEC).with_seed(0x4654_5000);
    netsift_fixtures::ftp::ftp_showcase(&mut sc);
    let mut round = 0;
    loop {
        sc.advance(FTP_EVERY_SECONDS * NS_PER_SEC);
        if sc.now() >= start + seconds * NS_PER_SEC {
            break;
        }
        netsift_fixtures::ftp::ftp_round(&mut sc, round);
        round += 1;
    }
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// The showcase sessions, then periodic ones; files stored as objects.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (sessions, stored): (i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(*), (SELECT count(*) FROM objects WHERE source = 'ftp') \
             FROM ftp_sessions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(sessions > 10, "{sessions}");
    assert!(stored > 3, "{stored}");
}
