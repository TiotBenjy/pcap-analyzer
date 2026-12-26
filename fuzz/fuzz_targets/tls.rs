//! TLS (`tls`). Mode byte modulo 4: 0, the pure parsers on the rest of the input (record layer
//! reassembly, client and server hellos, JA3 / JA4, X.509 certificate); 1 and 3, the TLS
//! analyzer fed with a conversation ([`netsift_fuzz::segments`]) on one TCP flow to port 443
//! (several sessions on one connection included); 2, DTLS (P7.8): the pure DTLS parsers on
//! the segments taken as datagrams of both sides, then the analyzer on the same datagrams over
//! UDP (a gap byte with its low bit set moves the client to another port).
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use netsift_analyze::dissect::linktype;
use netsift_analyze::flow::{FlowConfig, FlowTable};
use netsift_analyze::tls::dtls::{self, DtlsDir};
use netsift_analyze::tls::stream::{DirParser, Event};
use netsift_analyze::tls::{TlsAnalyzer, cert, fingerprint, hello};
use netsift_analyze::{Analyzer, Record, lift};
use netsift_fuzz::{
    BASE_TS_NS, CLIENT_IP, Fanout, MAX_ITEMS, SERVER_IP, Segment, Sink, analyzer_config,
    drive_stream, finish, segments, udp_frame,
};

/// Handshake message bound of the analyzer's default settings.
static MAX_MESSAGE: LazyLock<usize> =
    LazyLock::new(|| analyzer_config().web.tls.max_handshake_message);

fn handshake(msg: &[u8]) {
    let (Some(&kind), Some(body)) = (msg.first(), msg.get(4..)) else {
        return;
    };
    match kind {
        1 => {
            if let Some(ch) = hello::parse_client_hello(body) {
                let _ = (ch.approx_size(), ch.offered_version());
                let _ = fingerprint::ja3(&ch);
                let _ = fingerprint::ja4(&ch);
            }
        }
        2 => {
            if let Some(sh) = hello::parse_server_hello(body) {
                let _ = (sh.approx_size(), sh.version());
            }
        }
        _ => {}
    }
}

/// DTLS: pure parsers, then the analyzer over UDP.
fn datagrams(segs: &[Segment<'_>]) {
    let (mut client, mut server) = (DtlsDir::default(), DtlsDir::default());
    let mut events = Vec::new();
    for seg in segs.iter().take(MAX_ITEMS) {
        let _ = (dtls::hello_type(seg.data), dtls::client_random(seg.data));
        let side = if seg.to_server {
            &mut client
        } else {
            &mut server
        };
        side.feed(seg.data, *MAX_MESSAGE, &mut events);
        let _ = side.buffered();
    }
    for e in &events {
        if let Event::Handshake(msg) = e {
            let (Some(&kind), Some(body)) = (msg.first(), msg.get(4..)) else {
                continue;
            };
            match kind {
                1 => {
                    let _ = dtls::client_hello_as_tls(body)
                        .and_then(|b| hello::parse_client_hello(&b))
                        .map(|ch| fingerprint::ja4_over(&ch, 'd'));
                }
                2 => {
                    let _ = dtls::parse_server_hello(body).map(|sh| sh.version());
                }
                _ => handshake(msg),
            }
        }
    }
    let mut analyzers: Vec<Box<dyn Analyzer<Record>>> =
        vec![lift(TlsAnalyzer::new(&analyzer_config().web))];
    let mut sink = Sink::default();
    let mut table = FlowTable::new(FlowConfig::default());
    let mut fanout = Fanout {
        analyzers: &mut analyzers,
        sink: &mut sink,
    };
    let mut ts = BASE_TS_NS;
    let mut client_port: u16 = 40_000;
    for (frame, seg) in (0u64..).zip(segs.iter().take(MAX_ITEMS)) {
        ts = ts.saturating_add(1_000_000);
        if seg.gap % 2 == 1 {
            client_port = client_port.wrapping_add(1);
        }
        let (src, dst) = if seg.to_server {
            ((CLIENT_IP, client_port), (SERVER_IP, 5684))
        } else {
            ((SERVER_IP, 5684), (CLIENT_IP, client_port))
        };
        let bytes = udp_frame(src, dst, seg.data);
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        table.process(ts, 0, frame, linktype::RAW, len, &bytes, &mut fanout);
    }
    table.finish(&mut fanout);
    finish(fanout.analyzers, fanout.sink);
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 3 == 2 {
        datagrams(&segments(rest));
        return;
    }
    if mode & 1 == 1 {
        let mut analyzers: Vec<Box<dyn Analyzer<Record>>> =
            vec![lift(TlsAnalyzer::new(&analyzer_config().web))];
        let mut sink = Sink::default();
        drive_stream(&mut analyzers, 49152, 443, &segments(rest), &mut sink);
        return;
    }
    // Record layer, fed in two halves (records split across segments).
    let mut parser = DirParser::default();
    let mut events = Vec::new();
    let (a, b) = rest.split_at(rest.len() / 2);
    parser.feed(a, *MAX_MESSAGE, &mut events);
    parser.feed(b, *MAX_MESSAGE, &mut events);
    let _ = parser.buffered();
    for e in &events {
        if let Event::Handshake(msg) = e {
            handshake(msg);
        }
    }
    // Bare handshake bodies and certificates.
    let _ = hello::parse_client_hello(rest).map(|ch| fingerprint::ja4(&ch));
    let _ = hello::parse_server_hello(rest);
    if let Some(info) = cert::parse(rest) {
        let _ = info.weak_key();
    }
});
