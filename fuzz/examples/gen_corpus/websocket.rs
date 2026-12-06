//! `websocket`: the WebSocket flows of the MQTT over WebSocket showcase, for the pure reader
//! (with and without `permessage-deflate`) and for the `mqtt` analyzer (also in the `mqtt`
//! target, behind its selector).

use netsift_fixtures::mqtt_ws;

use super::{Flow, Out, Result, Seeds, scenario, segments_of};

pub const SEEDS: Seeds = Seeds {
    sources: || vec![scenario("mqtt_ws", &mqtt_ws::mqtt_ws_showcase)],
    flow,
    ..Seeds::NONE
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    let sport = flow.key.server.port;
    if flow.udp || !matches!(sport, mqtt_ws::WS_PORT | mqtt_ws::WS_PLAIN_PORT) {
        return Ok(());
    }
    let segs = segments_of(flow);
    for sel in [0, 0x80, 0x81] {
        let mut d = vec![sel];
        d.extend_from_slice(&segs);
        out.put("websocket", name, &d)?;
    }
    // The `mqtt` target on port 11883: the WebSocket path starts on any port.
    let mut d = vec![1];
    d.extend_from_slice(&segs);
    out.put("mqtt", name, &d)
}
