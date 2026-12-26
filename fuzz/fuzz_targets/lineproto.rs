//! Line protocols: the credentials analyzer (`credentials::lineproto`: FTP, SMTP AUTH, POP3,
//! IMAP) and, on the FTP port, the `ftp` analyzer (transcript, data-channel announcements) and
//! the pure FTP line parsers of `netsift_dissect::ftp`. The TLS analyzer follows the same
//! conversation to its upgrade (`STARTTLS`, `STLS`, `AUTH TLS`, `detect::starttls`). On a port
//! that identifies nothing, the content recognizer (`detect`, ADR-056) decides, and every
//! analyzer that uses it (flows, open ports, credentials, FTP, SIP, TLS) replays the segments.
//! A selector byte picks the server port, then a conversation ([`netsift_fuzz::segments`]) is
//! fed to `on_stream` of one TCP flow.
#![no_main]

use libfuzzer_sys::fuzz_target;
use netsift_analyze::core::CoreAnalyzer;
use netsift_analyze::detect::starttls::Starttls;
use netsift_analyze::dissect::ftp;
use netsift_analyze::ftp::FtpAnalyzer;
use netsift_analyze::ports::PortsAnalyzer;
use netsift_analyze::sip::SipAnalyzer;
use netsift_analyze::tls::TlsAnalyzer;
use netsift_analyze::{Analyzer, AppProto, CredentialsAnalyzer, Record, lift};
use netsift_fuzz::{Sink, analyzer_config, drive_stream, segments};

/// FTP, SMTP, POP3, IMAP, then a port that identifies nothing (recognition by content).
const PORTS: [u16; 5] = [21, 25, 110, 143, 2121];

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let port = PORTS[usize::from(sel) % PORTS.len()];
    let config = analyzer_config();
    let mut analyzers: Vec<Box<dyn Analyzer<Record>>> = vec![
        lift(CredentialsAnalyzer::new(&config.traffic)),
        lift(TlsAnalyzer::new(&config.web)),
    ];
    let segs = segments(rest);
    if matches!(port, 21 | 2121) {
        analyzers.push(lift(FtpAnalyzer::new(&config.files)));
        for line in String::from_utf8_lossy(rest).lines() {
            if let Some(cmd) = ftp::parse_command(line) {
                let _ = ftp::parse_port_arg(cmd.arg);
                let _ = ftp::parse_eprt_arg(cmd.arg);
                let _ = ftp::parse_lprt_arg(cmd.arg);
            }
            if let Some(reply) = ftp::parse_reply(line) {
                let _ = ftp::parse_pasv_reply(reply.text);
                let _ = ftp::parse_epsv_reply(reply.text);
                let _ = ftp::parse_lpsv_reply(reply.text);
            }
        }
    }
    if port == 2121 {
        analyzers.push(lift(CoreAnalyzer::new(&config.traffic)));
        analyzers.push(lift(PortsAnalyzer::new(&config.traffic)));
        analyzers.push(lift(SipAnalyzer::new(&config.messaging)));
    }
    // The upgrade follower alone, on the same conversation, for each protocol.
    for proto in [
        AppProto::Ftp,
        AppProto::Smtp,
        AppProto::Pop3,
        AppProto::Imap,
    ] {
        if let Some(mut t) = Starttls::new(proto) {
            for seg in &segs {
                let _ = t.feed(!seg.to_server, seg.data, seg.gap > 0);
            }
        }
    }
    let mut sink = Sink::default();
    drive_stream(&mut analyzers, 49152, port, &segs, &mut sink);
});
