//! WebSocket (RFC 6455): a selector byte, then a conversation ([`netsift_fuzz::segments`]). Bit 7
//! of the selector reads the conversation with the pure reader (`netsift_dissect::websocket`):
//! the handshake heads on the first segment of each direction, then each direction's segments
//! through a frame decoder (bit 0: `permessage-deflate` negotiated), and the search of a frame
//! boundary after a loss (`aligned`, `resync_offset`, whose offset must be aligned). Otherwise the conversation
//! goes to `on_stream` of the `mqtt` analyzer on port 80, where a first `GET ` starts the
//! WebSocket path of MQTT (ADR-044).
#![no_main]

use libfuzzer_sys::fuzz_target;
use netsift_analyze::dissect::websocket::{self, Decoder};
use netsift_analyze::mqtt::MqttAnalyzer;
use netsift_analyze::{Analyzer, Record, lift};
use netsift_fuzz::{Sink, analyzer_config, drive_stream, segments};

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let segs = segments(rest);
    if sel & 0x80 != 0 {
        let mut decoders = [Decoder::new(sel & 1 != 0), Decoder::new(sel & 1 != 0)];
        let mut first = [true, true];
        for s in &segs {
            let d = usize::from(!s.to_server);
            if first[d] {
                first[d] = false;
                let _ = websocket::request_head(s.data);
                let _ = websocket::response_head(s.data);
            }
            decoders[d].feed(s.data, &mut |_| {});
            let masked = s.to_server;
            if let Some(at) = websocket::resync_offset(s.data, masked, sel & 1 != 0) {
                assert!(websocket::aligned(&s.data[at..], masked, sel & 1 != 0));
            }
        }
        return;
    }
    let mut analyzers: Vec<Box<dyn Analyzer<Record>>> =
        vec![lift(MqttAnalyzer::new(&analyzer_config().messaging))];
    let mut sink = Sink::default();
    drive_stream(&mut analyzers, 49152, 80, &segs, &mut sink);
});
