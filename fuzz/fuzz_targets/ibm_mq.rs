//! IBM MQ: a selector byte, then a conversation ([`netsift_fuzz::segments`]). The bytes of each
//! direction are read as one stream of transmission segments by the pure parser
//! (`netsift_dissect::ibm_mq`): strict detection of the initial data, segment headers (`TSH `,
//! `TSHM`, both byte orders), and the body of each segment from a bounded prefix (initial data,
//! user ID data, MQI calls with MQOD / MQMD / MQPMO / MQGMO / MQCSP, transmission queue headers).
//! A gap restarts the stream. This is the reading of selectors with bit 7 set; bit 6 reads the
//! rest of the input as a TLS server name instead (`channel_from_sni`). With bits 7 and 6 clear,
//! the conversation goes to `on_stream` of the `ibm_mq` analyzer (bit 0: port 1414, or port 1415
//! where only a strict initial data counts).
#![no_main]

use libfuzzer_sys::fuzz_target;
use netsift_analyze::dissect::ibm_mq::{self, Body, CallDetail, HeaderStatus};
use netsift_analyze::ibm_mq::IbmMqAnalyzer;
use netsift_analyze::{Analyzer, Record, lift};
use netsift_fuzz::{Sink, analyzer_config, drive_stream, segments};

/// Decodes every segment of `stream`.
fn parse_stream(stream: &[u8]) {
    let _ = ibm_mq::starts_initial_data(stream);
    let mut pos = 0usize;
    while let Some(buf) = stream.get(pos..) {
        let HeaderStatus::Valid(h) = ibm_mq::segment_header(buf) else {
            break;
        };
        let data = buf.get(h.header_len()..).unwrap_or_default();
        let prefix = data
            .get(..data.len().min(ibm_mq::MAX_PREFIX))
            .unwrap_or_default();
        let body = ibm_mq::decode_body(&h, prefix);
        if let Body::Call(c) = &body {
            match &c.detail {
                CallDetail::Put { message, .. } | CallDetail::Get { message, .. } => {
                    if let Some(m) = message {
                        assert!(m.excerpt.len() <= ibm_mq::MAX_EXCERPT);
                        assert!(m.excerpt.len() <= m.in_segment);
                    }
                }
                CallDetail::None | CallDetail::Conn(_) | CallDetail::Open(_) => {}
            }
        }
        let _ = format!("{body:?}");
        let Ok(len) = usize::try_from(h.length) else {
            break;
        };
        pos = pos.saturating_add(len);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    if sel & 0x40 != 0 {
        let name = String::from_utf8_lossy(rest);
        if let Some(channel) = ibm_mq::channel_from_sni(&name) {
            assert!(channel.len() <= ibm_mq::MAX_CHANNEL_NAME);
        }
        return;
    }
    let segs = segments(rest);
    if sel & 0x80 == 0 {
        let port = if sel & 1 == 0 { 1414 } else { 1415 };
        let mut analyzers: Vec<Box<dyn Analyzer<Record>>> =
            vec![lift(IbmMqAnalyzer::new(&analyzer_config().messaging))];
        let mut sink = Sink::default();
        drive_stream(&mut analyzers, 49152, port, &segs, &mut sink);
        return;
    }
    for to_server in [true, false] {
        let mut stream = Vec::new();
        for seg in segs.iter().filter(|s| s.to_server == to_server) {
            if seg.gap > 0 {
                parse_stream(&stream);
                stream.clear();
            }
            stream.extend_from_slice(seg.data);
        }
        parse_stream(&stream);
    }
});
