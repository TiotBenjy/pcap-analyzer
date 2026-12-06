//! MQTT-SN: a selector byte, then a conversation ([`netsift_fuzz::segments`]) whose segments are
//! UDP datagrams. Bit 7 of the selector sends each datagram to the pure parser
//! (`netsift_dissect::mqtt_sn`: length forms, forwarder encapsulation, every message type of
//! MQTT-SN 1.2, strict CONNECT test), read again as a sequence of messages. Otherwise the
//! datagrams go through a flow table to the `mqtt_sn` analyzer, between a client and a gateway
//! on port 1884 (bit 0 clear) or 10000 (bit 0 set): the gap byte of a segment moves the clock
//! (ten seconds per unit, so that UDP flows and sessions expire) and, when odd, the client port
//! (wake-up from another port).
#![no_main]

use libfuzzer_sys::fuzz_target;
use netsift_analyze::dissect::linktype;
use netsift_analyze::dissect::mqtt_sn::{self, Body};
use netsift_analyze::flow::{FlowConfig, FlowTable};
use netsift_analyze::mqtt_sn::MqttSnAnalyzer;
use netsift_analyze::{Analyzer, Record, lift};
use netsift_fuzz::{
    BASE_TS_NS, CLIENT_IP, Fanout, MAX_ITEMS, SERVER_IP, Segment, Sink, analyzer_config, finish,
    segments, udp_frame,
};

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let segs = segments(rest);
    if sel & 0x80 != 0 {
        for seg in &segs {
            parse(seg.data);
        }
        return;
    }
    let port = if sel & 1 == 0 { 1884 } else { 10_000 };
    drive(&segs, port);
});

fn parse(datagram: &[u8]) {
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

fn drive(segs: &[Segment<'_>], gateway_port: u16) {
    let mut analyzers: Vec<Box<dyn Analyzer<Record>>> =
        vec![lift(MqttSnAnalyzer::new(&analyzer_config().messaging))];
    let mut sink = Sink::default();
    let mut table = FlowTable::new(FlowConfig::default());
    let mut fanout = Fanout {
        analyzers: &mut analyzers,
        sink: &mut sink,
    };
    let mut ts = BASE_TS_NS;
    let mut client_port: u16 = 40_000;
    for (frame, seg) in (0u64..).zip(segs.iter().take(MAX_ITEMS)) {
        let gap = i64::try_from(seg.gap).unwrap_or(i64::MAX).min(1_000);
        ts = ts
            .saturating_add(1_000_000)
            .saturating_add(gap.saturating_mul(10_000_000_000));
        if seg.gap % 2 == 1 {
            client_port = client_port.wrapping_add(1);
        }
        let (src, dst) = if seg.to_server {
            ((CLIENT_IP, client_port), (SERVER_IP, gateway_port))
        } else {
            ((SERVER_IP, gateway_port), (CLIENT_IP, client_port))
        };
        let bytes = udp_frame(src, dst, seg.data);
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        table.process(ts, 0, frame, linktype::RAW, len, &bytes, &mut fanout);
    }
    table.finish(&mut fanout);
    finish(fanout.analyzers, fanout.sink);
}
