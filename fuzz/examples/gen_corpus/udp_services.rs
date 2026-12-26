//! `udp_services`: DHCP, DHCPv6, Kerberos, NTP, SSDP and SIP, over UDP and (Kerberos, SIP) TCP.

use super::{Flow, Out, Result, Seeds, side, udp_payloads};

pub const SEEDS: Seeds = Seeds {
    flow,
    ..Seeds::NONE
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    match (flow.udp, flow.key.server.port) {
        (true, 67 | 68 | 88 | 123 | 546 | 547 | 1900 | 5060) => {
            for payload in udp_payloads(flow) {
                out.put("udp_services", name, payload)?;
            }
        }
        (false, 88 | 5060) => out.put("udp_services", name, &side(flow, true))?,
        _ => {}
    }
    Ok(())
}
