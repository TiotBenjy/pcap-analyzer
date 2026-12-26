//! The `ssdp` analyzer: every UDP datagram from or to port 1900 (multicast `239.255.255.250`,
//! `ff02::c`, `ff05::c`, or unicast answers) becomes one [`SsdpRecord`], as does a search response
//! sent between two other ports (a device answering from another port than 1900, recognized by
//! its content: an `HTTP/1.x` status line with `ST` and `USN`). Stateless, so nothing is
//! buffered: memory does not grow with the capture.

use netsift_dissect::Decoded;
use netsift_flow::{Endpoint, PacketCtx};

use super::parser::{self, SsdpKind, SsdpMessage};
use crate::LocalConfig;
use crate::analyzer::{Analyzer, AnalyzerId, RecordSink};
use crate::record::LocalRecord;

/// SSDP port (`UPnP` Device Architecture, section 1).
pub const SSDP_PORT: u16 = 1900;

/// One SSDP datagram (`ssdp_messages`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsdpRecord {
    pub ts: i64,
    pub src: Endpoint,
    pub dst: Endpoint,
    /// The destination is a multicast address.
    pub multicast: bool,
    pub message: SsdpMessage,
}

/// See the module documentation.
#[derive(Debug, Default)]
pub struct SsdpAnalyzer;

impl SsdpAnalyzer {
    pub const ID: AnalyzerId = AnalyzerId("ssdp");

    pub fn new(_config: &LocalConfig) -> Self {
        Self
    }
}

impl Analyzer<LocalRecord> for SsdpAnalyzer {
    fn id(&self) -> AnalyzerId {
        Self::ID
    }

    fn on_packet(
        &mut self,
        ctx: &PacketCtx,
        pkt: &Decoded<'_>,
        out: &mut dyn RecordSink<LocalRecord>,
    ) {
        let Some(udp) = pkt.udp() else { return };
        let Some(ip) = pkt.ip() else { return };
        if pkt.payload.is_empty() {
            return;
        }
        let message = if udp.src_port == SSDP_PORT || udp.dst_port == SSDP_PORT {
            parser::parse(pkt.payload)
        } else if let Some(m) = off_port_response(pkt.payload) {
            m
        } else {
            return;
        };
        out.emit(LocalRecord::Ssdp(Box::new(SsdpRecord {
            ts: ctx.ts_ns,
            src: Endpoint {
                ip: ip.src,
                port: udp.src_port,
            },
            dst: Endpoint {
                ip: ip.dst,
                port: udp.dst_port,
            },
            multicast: ip.dst.is_multicast(),
            message,
        })));
    }
}

/// A search response away from port 1900: an `HTTP/1.x` status line (checked before parsing, so
/// that other UDP traffic costs one comparison) with the `ST` and `USN` headers of a response.
fn off_port_response(payload: &[u8]) -> Option<SsdpMessage> {
    if !payload
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"HTTP/1."))
    {
        return None;
    }
    let m = parser::parse(payload);
    (m.kind == SsdpKind::Response && m.target.is_some() && m.usn.is_some()).then_some(m)
}
