//! `mqtt`: MQTT streams of the showcase, behind a selector byte.

use netsift_fixtures::mqtt;

use super::{Flow, Out, Result, Seeds, scenario, segments_of};

pub const SEEDS: Seeds = Seeds {
    sources: || vec![scenario("mqtt", &mqtt::mqtt_showcase)],
    flow,
    ..Seeds::NONE
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    let sport = flow.key.server.port;
    if flow.udp || !matches!(sport, 1883 | 11883) {
        return Ok(());
    }
    let segs = segments_of(flow);
    for sel in [u8::from(sport == 11883), 0x80] {
        let mut d = vec![sel];
        d.extend_from_slice(&segs);
        out.put("mqtt", name, &d)?;
    }
    Ok(())
}
