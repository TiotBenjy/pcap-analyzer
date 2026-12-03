//! MQTT-SN: a selector byte, then a conversation ([`netsift_fuzz::segments`]) whose segments are
//! UDP datagrams. Each datagram goes to the pure parser (`netsift_dissect::mqtt_sn`: length
//! forms, forwarder encapsulation, every message type of MQTT-SN 1.2, strict CONNECT test), then
//! is read again as a sequence of messages. The selector is reserved for the `mqtt_sn` analyzer
//! (bit 7: parser only; bit 0: port 1884 or 10000), which does not exist yet.
#![no_main]

use libfuzzer_sys::fuzz_target;
use netsift_analyze::dissect::mqtt_sn::{self, Body};
use netsift_fuzz::{MAX_ITEMS, segments};

fuzz_target!(|data: &[u8]| {
    let Some((_sel, rest)) = data.split_first() else {
        return;
    };
    for seg in segments(rest) {
        let datagram = seg.data;
        let _ = mqtt_sn::header(datagram);
        let parsed = mqtt_sn::parse_datagram(datagram);
        if let Err(e) = &parsed {
            assert!(
                e.forwarder
                    .as_ref()
                    .is_none_or(|f| f.node_id.len() <= mqtt_sn::MAX_NODE_ID)
            );
        }
        if let Ok(d) = parsed {
            assert!(d.message.size() >= usize::from(d.message.header.header_len));
            assert!(
                d.forwarder
                    .as_ref()
                    .is_none_or(|f| f.node_id.len() <= mqtt_sn::MAX_NODE_ID)
            );
            match &d.message.body {
                Body::Gwinfo {
                    gw_add: Some(a), ..
                } => {
                    assert!(a.bytes.len() <= mqtt_sn::MAX_GW_ADD);
                    let _ = a.ip();
                }
                Body::Publish(p) => assert!(p.data.bytes.len() <= mqtt_sn::MAX_EXCERPT),
                Body::Connect(c) => assert!(c.client_id.value.len() <= mqtt_sn::MAX_CLIENT_ID),
                Body::Register(r) => assert!(r.topic_name.value.len() <= mqtt_sn::MAX_TOPIC),
                _ => {}
            }
            let _ = (d.exact(), format!("{d:?}"));
        }
        let _ = mqtt_sn::is_strict_connect(datagram);
        let mut pos = 0usize;
        for _ in 0..MAX_ITEMS {
            match datagram.get(pos..).map(mqtt_sn::parse_message) {
                Some(Ok((_, used))) if used > 0 => pos = pos.saturating_add(used),
                _ => break,
            }
        }
    }
});
