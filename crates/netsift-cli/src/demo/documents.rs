//! Documents view: PDF, Office, ODF, archives, executables and scripts fetched over HTTP and
//! exchanged over FTP, two of them under a misleading name.

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 130,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// The documents showcase (`netsift_fixtures::documents`) once, a few seconds after `start`,
/// merged into `packets` (sorted by time).
fn add(packets: &mut Vec<Packet>, start: i64, _seconds: i64) {
    let mut sc = Scenario::starting_at(start + 5 * NS_PER_SEC).with_seed(0x444f_4353);
    netsift_fixtures::documents::documents_showcase(&mut sc);
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// Every document of the showcase, classified, the misleading ones flagged.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    use netsift_fixtures::documents::{DOCUMENT_OBJECTS, MISLEADING_OBJECTS};
    let (documents, misleading, categories): (i64, i64, i64) = session
        .conn()
        .query_row(
            "SELECT count(*), sum(mismatch), count(DISTINCT category) FROM documents",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    // The FTP rounds of the demo add their text files.
    assert!(documents >= i64::try_from(DOCUMENT_OBJECTS).unwrap(), "{documents}");
    assert_eq!(misleading, i64::try_from(MISLEADING_OBJECTS).unwrap());
    assert_eq!(categories, 4);
}
