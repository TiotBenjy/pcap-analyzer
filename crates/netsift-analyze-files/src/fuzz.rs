//! Entry point of the `smb` cargo-fuzz target (`fuzz/`, feature `fuzzing`, never enabled by the
//! application), re-exported by `netsift_analyze::fuzz`. It reaches parsers that are private to
//! their module without widening the public API: it runs them on arbitrary bytes and drops what
//! they return.

use std::net::{IpAddr, Ipv4Addr};

use netsift_flow::{Direction, Endpoint, FlowCtx, FlowId, FlowKey, StreamCtx};

use crate::FilesConfig;
use crate::analyzer::Analyzer;
use crate::ftp::RetentionBudget;
use crate::smb::segments::Segments;
use crate::smb::{SmbAnalyzer, browser, message, os};

/// Most NBSS frames walked in one input.
const MAX_FRAMES: usize = 64;

/// Most stream pieces or reassembly operations taken from one input.
const MAX_OPS: usize = 256;

/// SMB and NetBIOS (`smb::message`, `smb::browser`, `smb::os`): the input as a sequence of NBSS
/// frames, as one bare PDU, and as a NetBIOS datagram (UDP 138); then as the two directions of
/// one SMB connection driven through the analyzer (framing, large messages, file tracking and
/// reassembly, small bounds so that they are reached), and as operations on the reassembly of
/// one file (`smb::segments`).
pub fn smb(data: &[u8]) {
    frames(data);
    connection(data);
    segments(data);
}

fn frames(data: &[u8]) {
    let mut rest = data;
    for _ in 0..MAX_FRAMES {
        let Some((_, _, total)) = message::nbss_header(rest) else {
            break;
        };
        let end = total.min(rest.len());
        if let Some(pdu) = rest.get(4..end) {
            let _ = message::parse_pdu(pdu);
        }
        match rest.get(end..) {
            Some(next) if !next.is_empty() => rest = next,
            _ => break,
        }
    }
    let _ = message::parse_pdu(data);
    if let Some(a) = browser::parse_datagram(data) {
        let _ = a.destination.display();
        let _ = os::os_label(a.os_major, a.os_minor);
    }
}

/// The input cut in pieces, each one after a flag byte (bit 6: to the client, bit 7: lost bytes
/// before it, as many as the low 4 bits) and its length (`u16`, little endian).
pub fn connection_input(pieces: &[(bool, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (to_client, piece) in pieces {
        for part in piece.chunks(usize::from(u16::MAX)) {
            out.push(if *to_client { 0x40 } else { 0 });
            out.extend_from_slice(&u16::try_from(part.len()).unwrap_or(0).to_le_bytes());
            out.extend_from_slice(part);
        }
    }
    out
}

fn connection(data: &[u8]) {
    let mut config = FilesConfig::default();
    config.smb.max_pdu = 512;
    config.smb.max_total_buffer = 64 * 1024;
    config.smb.max_retained_bytes = 256 * 1024;
    config.smb.object_max_bytes = 128 * 1024;
    config.smb.max_open_files = 8;
    config.smb.budget = std::sync::Arc::new(RetentionBudget::new(config.smb.max_retained_bytes));
    let mut analyzer = SmbAnalyzer::new(&config);
    let key = FlowKey {
        proto: 6,
        client: Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            port: 50_000,
        },
        server: Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            port: 445,
        },
    };
    let id = FlowId::from_first_frame(1);
    let mut out = Vec::new();
    let mut rest = data;
    for i in 0..MAX_OPS {
        let Some(([head, lo, hi], tail)) = rest.split_first_chunk::<3>() else {
            break;
        };
        let (head, len) = (*head, usize::from(u16::from_le_bytes([*lo, *hi])));
        let (piece, tail) = tail.split_at(len.min(tail.len()));
        let ctx = StreamCtx {
            ts_ns: i64::try_from(i).unwrap_or(0),
            chunk_id: 0,
            frame: 0,
            id,
            key,
            gap_before: u64::from(head >> 7) * u64::from(head & 0x0f),
        };
        let dir = if head & 0x40 == 0 {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        analyzer.on_stream(&ctx, dir, piece, &mut out);
        rest = tail;
    }
    let end = FlowCtx {
        id,
        key,
        first_ts_ns: 0,
        last_ts_ns: 1,
        to_server: netsift_flow::DirStats::default(),
        to_client: netsift_flow::DirStats::default(),
        tcp_state: None,
        end: netsift_flow::EndReason::EndOfCapture,
    };
    analyzer.on_flow_end(&end, &mut out);
    analyzer.finish(&mut out);
}

/// Insertions of the input's own bytes at offsets read from it, into one file.
fn segments(data: &[u8]) {
    let budget = RetentionBudget::new(1 << 20);
    let mut s = Segments::default();
    let mut rest = data;
    for _ in 0..MAX_OPS {
        let Some((head, tail)) = rest.split_first_chunk::<3>() else {
            break;
        };
        let offset = u64::from(u16::from_le_bytes([head[0], head[1]])) * 7;
        let len = usize::from(head[2]).min(tail.len());
        let (piece, tail) = tail.split_at(len);
        if !s.insert(offset, piece, &budget) {
            break;
        }
        let _ = s.whole(offset.saturating_add(len as u64));
        rest = tail;
    }
    s.release(&budget);
}

#[cfg(test)]
mod tests {
    use netsift_fixtures::proto::smb::{self, Head};

    #[test]
    fn entry_point_accepts_any_bytes() {
        let samples: [&[u8]; 5] = [
            b"",
            b"\x00\x00\x00\x04\xfeSMB",
            b"NTLMSSP\x00\x03\x00\x00\x00",
            b"/login?password=x\nAuthorization: Basic dTpw\n\npassword=a%2",
            b"\x30\x03\x02\x01\x00",
        ];
        for s in samples {
            super::smb(s);
        }
        // A real exchange: open, large read, close.
        let messages = [
            (false, smb::create_request(Head::new(1, 1, 1), "f.bin", 1)),
            (
                true,
                smb::create_response(Head::new(1, 1, 1), (1, 1), 2000, false),
            ),
            (
                false,
                smb::read_request(Head::new(2, 1, 1), (1, 1), 0, 2000),
            ),
            (true, smb::read_response(Head::new(2, 1, 1), &[7; 2000])),
        ];
        let framed: Vec<(bool, Vec<u8>)> =
            messages.iter().map(|(d, m)| (*d, smb::nbss(m))).collect();
        let pieces: Vec<(bool, &[u8])> = framed.iter().map(|(d, m)| (*d, m.as_slice())).collect();
        let conn = super::connection_input(&pieces);
        super::smb(&conn);
    }
}
