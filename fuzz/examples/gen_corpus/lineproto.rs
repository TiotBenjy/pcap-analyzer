//! `lineproto`: FTP, SMTP, POP3 and IMAP streams, behind a selector byte.

use super::{Flow, Out, Result, Seeds, segments_of};

pub const SEEDS: Seeds = Seeds {
    flow,
    ..Seeds::NONE
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    let sport = flow.key.server.port;
    if flow.udp || !matches!(sport, 21 | 25 | 110 | 143 | 587 | 2525) {
        return Ok(());
    }
    let sel = match sport {
        21 => 0u8,
        25 | 587 | 2525 => 1,
        110 => 2,
        _ => 3,
    };
    let mut d = vec![sel];
    d.extend_from_slice(&segments_of(flow));
    out.put("lineproto", name, &d)
}
