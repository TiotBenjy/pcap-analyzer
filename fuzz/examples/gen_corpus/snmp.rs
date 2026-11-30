//! `snmp`: SNMP datagrams.

use super::{Flow, Out, Result, Seeds, udp_payloads};

pub const SEEDS: Seeds = Seeds {
    flow,
    ..Seeds::NONE
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    if flow.udp && matches!(flow.key.server.port, 161 | 162) {
        for payload in udp_payloads(flow) {
            out.put("snmp", name, payload)?;
        }
    }
    Ok(())
}
