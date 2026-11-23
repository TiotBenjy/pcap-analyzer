//! `dns`: DNS, NBNS, mDNS and LLMNR datagrams.

use super::{Flow, Out, Result, Seeds, udp_payloads};

pub const SEEDS: Seeds = Seeds {
    flow,
    ..Seeds::NONE
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    if flow.udp && matches!(flow.key.server.port, 53 | 137 | 5353 | 5355) {
        for payload in udp_payloads(flow) {
            out.put("dns", name, payload)?;
        }
    }
    Ok(())
}
