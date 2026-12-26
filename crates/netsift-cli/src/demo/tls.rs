//! TLS view: versions 1.0 to 1.3, weak suites, certificates, DTLS over UDP (chunked capture
//! only).

use netsift_fixtures::Packet;
use netsift_fixtures::dtls;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::scenarios::{hosts, tls_showcase_from_port};
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

/// Rounds of the TLS showcase (versions, weak suites, certificates) merged into the chunked
/// capture, one every `TLS_SHOWCASE_EVERY_SECONDS` from the fifth second.
const TLS_SHOWCASE_ROUNDS: u16 = 8;
const TLS_SHOWCASE_EVERY_SECONDS: i64 = 20;
/// Second of the DTLS showcase (DTLS 1.2 and 1.3 over UDP, two handshakes on one flow).
const DTLS_SHOWCASE_SECOND: i64 = 75;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 20,
    add,
    single: false,
    #[cfg(test)]
    check,
};

/// A fixed number of rounds from `start`: the duration is not used.
fn add(packets: &mut Vec<Packet>, start: i64, _seconds: i64) {
    for round in 0..TLS_SHOWCASE_ROUNDS {
        let at = start + (5 + i64::from(round) * TLS_SHOWCASE_EVERY_SECONDS) * NS_PER_SEC;
        let mut sc = Scenario::starting_at(at).with_seed(u64::from(round) + 100);
        tls_showcase_from_port(&mut sc, 40_000 + round * 10);
        packets.extend(sc.into_packets());
    }
    let mut sc = Scenario::starting_at(start + DTLS_SHOWCASE_SECOND * NS_PER_SEC).with_seed(99);
    dtls::showcase(&mut sc, hosts::workstation(), hosts::tls_server());
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// Varied TLS sessions: TLS 1.0 to 1.3, weak suites, certificates, DTLS 1.2 and 1.3.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    let (versions, weak, certs, dtls): (i64, i64, i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(DISTINCT version), sum(cipher_weak IS NOT NULL), \
             (SELECT count(*) FROM tls_certificates), sum(transport = 'udp') FROM tls_sessions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(versions, 5);
    assert_eq!(dtls, 4);
    assert!(weak >= 24, "{weak}");
    assert!(certs >= 5, "{certs}");
}
