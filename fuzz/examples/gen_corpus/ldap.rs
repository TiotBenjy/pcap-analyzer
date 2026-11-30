//! `ldap`: LDAP streams.

use super::{Flow, Out, Result, Seeds, segments_of};

pub const SEEDS: Seeds = Seeds {
    flow,
    ..Seeds::NONE
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    if !flow.udp && matches!(flow.key.server.port, 389 | 3268) {
        out.put("ldap", name, &segments_of(flow))?;
    }
    Ok(())
}
