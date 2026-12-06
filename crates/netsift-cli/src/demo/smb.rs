//! SMB view, Documents and Pictures: files read and written over SMB2/3 on a projects share (in
//! order, out of order, compound, partial, refused), and an encrypted SMB 3.1.1 session. The NTLM
//! authentication of the SMB view stays in `demo_packets` (captures unchanged).

use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::time::NS_PER_SEC;

use super::Showcase;

pub(super) const SHOWCASE: Showcase = Showcase {
    rank: 170,
    add,
    single: true,
    #[cfg(test)]
    check,
};

/// The SMB files showcase (`netsift_fixtures::smb_files`) once, a few seconds after `start`,
/// merged into `packets` (sorted by time).
fn add(packets: &mut Vec<Packet>, start: i64, _seconds: i64) {
    let mut sc = Scenario::starting_at(start + 7 * NS_PER_SEC).with_seed(0x534d_4246);
    netsift_fixtures::smb_files::smb_files_showcase(&mut sc);
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);
}

/// Every complete file stored as an object, the partial ones counted, the encrypted session
/// flagged.
#[cfg(test)]
fn check(session: &netsift_store::Session) {
    use netsift_fixtures::smb_files::{SMB_IMAGES, SMB_OBJECTS, SMB_PARTIAL};
    let (objects, images, incomplete, encrypted): (i64, i64, i64, i64) = session
        .conn()
        .query_row(
            "SELECT (SELECT count(*) FROM objects WHERE source = 'smb'), \
                    (SELECT count(*) FROM pictures WHERE source = 'smb'), \
                    (SELECT count(*) FROM smb_files WHERE status <> 'complete'), \
                    (SELECT count(*) FROM smb_sessions WHERE encrypted > 0)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(objects, i64::try_from(SMB_OBJECTS).unwrap());
    assert_eq!(images, i64::try_from(SMB_IMAGES).unwrap());
    assert_eq!(incomplete, i64::try_from(SMB_PARTIAL).unwrap());
    assert_eq!(encrypted, 1);
}
