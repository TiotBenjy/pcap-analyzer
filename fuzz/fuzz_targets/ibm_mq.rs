//! IBM MQ: a selector byte, then a conversation ([`netsift_fuzz::segments`]). The bytes of each
//! direction are read as one stream of transmission segments by the pure parser
//! (`netsift_dissect::ibm_mq`): strict detection of the initial data, segment headers (`TSH `,
//! `TSHM`, both byte orders), and the body of each segment from a bounded prefix (initial data,
//! user ID data, MQI calls with MQOD / MQMD / MQPMO / MQGMO / MQCSP, transmission queue headers),
//! and the channel name of a TLS server name (first bytes of the stream as text).
//! A gap restarts the stream. The selector is reserved for the `ibm_mq` analyzer (bit 7 clear),
//! which does not exist yet: every input goes to the parser.
#![no_main]

use libfuzzer_sys::fuzz_target;
use netsift_analyze::dissect::ibm_mq::{self, Body, CallDetail, HeaderStatus};
use netsift_fuzz::segments;

/// Decodes every segment of `stream`.
fn parse_stream(stream: &[u8]) {
    let _ = ibm_mq::starts_initial_data(stream);
    if let Ok(name) = std::str::from_utf8(stream.get(..stream.len().min(256)).unwrap_or_default()) {
        let _ = ibm_mq::channel_from_sni(name);
    }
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
    let Some((_sel, rest)) = data.split_first() else {
        return;
    };
    let segs = segments(rest);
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
