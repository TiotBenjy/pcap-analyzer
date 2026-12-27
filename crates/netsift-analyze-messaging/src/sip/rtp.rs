//! RTP streams counted exactly (P7.11, `docs/specs/sip.md`, ADR-067): the `sip` analyzer cuts
//! the RTP packets of each UDP flow into **runs** (one synchronization source, SSRC, without a
//! silence longer than [`IDLE_NS`]), so that the end-of-import step `sip` can give each call the
//! packets that belong to it, even when one flow carries several calls (same address and port
//! reused within the UDP flow timeout).
//!
//! A datagram is taken for RTP (RFC 3550 section 5.1) when both ports are 1024 or above and
//! none is a SIP port, it holds at least the fixed header and its CSRC list, its version is 2
//! and its payload type is not one of RTCP (72 to 76 once the marker bit is cleared). A run is
//! **confirmed** by a second packet of the same SSRC whose sequence number follows the previous
//! one by 1 to [`MAX_SEQ_STEP`] (modulo 2^16): only confirmed runs are emitted, with all their
//! packets, so that a random datagram that looks like RTP leaves nothing behind. The audio is
//! never read: only the 12-byte header.
//!
//! Bounds (ADR-023): at most [`SipConfig::max_rtp_flows`](super::SipConfig) flows followed per
//! shard (its share of the global bound) and [`MAX_STREAMS`] SSRC per flow (beyond, the oldest
//! run is closed). A flow not followed is counted whole by the step, as before.
//! Runs only depend on the packets of their flow, which one shard sees in order: the result is
//! the same whatever the number of shards or the chunking.

use std::collections::HashMap;

use netsift_flow::FlowId;

/// A silence longer than this (ns) closes a run: the next packet of the same SSRC starts another
/// one (a port reused by the next call with the same SSRC is still told apart in time).
pub const IDLE_NS: i64 = 5_000_000_000;
/// Largest sequence step that confirms a run (packets lost in between allowed).
pub const MAX_SEQ_STEP: u16 = 100;
/// SSRC followed per flow.
pub const MAX_STREAMS: usize = 4;

/// One run of RTP packets of a flow (`sip_rtp_runs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipRtpRun {
    pub flow_id: FlowId,
    pub ssrc: u32,
    /// Payload type of the first packet.
    pub payload_type: u8,
    pub first_ts: i64,
    pub last_ts: i64,
    pub packets: u64,
    /// Bytes on the wire (as the flow counters).
    pub bytes: u64,
}

/// The header fields used: SSRC, sequence number, payload type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub ssrc: u32,
    pub seq: u16,
    pub payload_type: u8,
}

/// The RTP header of a UDP payload, when it has the shape of one (see the module).
pub fn header(payload: &[u8]) -> Option<RtpHeader> {
    let [b0, b1, s0, s1, _, _, _, _, c0, c1, c2, c3, ..] = *payload else {
        return None;
    };
    if b0 >> 6 != 2 {
        return None;
    }
    let csrc = usize::from(b0 & 0x0f);
    if payload.len() < 12 + 4 * csrc {
        return None;
    }
    let payload_type = b1 & 0x7f;
    if (72..=76).contains(&payload_type) {
        return None;
    }
    Some(RtpHeader {
        ssrc: u32::from_be_bytes([c0, c1, c2, c3]),
        seq: u16::from_be_bytes([s0, s1]),
        payload_type,
    })
}

#[derive(Debug, Clone)]
struct Stream {
    run: SipRtpRun,
    last_seq: u16,
    confirmed: bool,
}

/// The runs being built, per flow.
#[derive(Debug, Default)]
pub(super) struct RtpTable {
    flows: HashMap<FlowId, Vec<Stream>>,
}

impl RtpTable {
    /// Counts one RTP packet of `flow`; closed runs are pushed to `done`. A new flow beyond
    /// `max_flows` is not followed.
    pub(super) fn packet(
        &mut self,
        flow: FlowId,
        ts: i64,
        wire_len: u32,
        h: RtpHeader,
        max_flows: usize,
        done: &mut Vec<SipRtpRun>,
    ) {
        if !self.flows.contains_key(&flow) && self.flows.len() >= max_flows {
            return;
        }
        let streams = self.flows.entry(flow).or_default();
        let bytes = u64::from(wire_len);
        if let Some(i) = streams.iter().position(|s| s.run.ssrc == h.ssrc) {
            let idle = streams
                .get(i)
                .is_some_and(|s| ts.saturating_sub(s.run.last_ts) > IDLE_NS);
            if !idle {
                if let Some(s) = streams.get_mut(i) {
                    let step = h.seq.wrapping_sub(s.last_seq);
                    if (1..=MAX_SEQ_STEP).contains(&step) {
                        s.confirmed = true;
                    }
                    s.last_seq = h.seq;
                    s.run.last_ts = s.run.last_ts.max(ts);
                    s.run.packets = s.run.packets.saturating_add(1);
                    s.run.bytes = s.run.bytes.saturating_add(bytes);
                }
                return;
            }
            let old = streams.swap_remove(i);
            if old.confirmed {
                done.push(old.run);
            }
        } else if streams.len() >= MAX_STREAMS {
            // The run silent for the longest time leaves room.
            if let Some(i) = streams
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| (s.run.last_ts, s.run.ssrc))
                .map(|(i, _)| i)
            {
                let old = streams.swap_remove(i);
                if old.confirmed {
                    done.push(old.run);
                }
            }
        }
        streams.push(Stream {
            run: SipRtpRun {
                flow_id: flow,
                ssrc: h.ssrc,
                payload_type: h.payload_type,
                first_ts: ts,
                last_ts: ts,
                packets: 1,
                bytes,
            },
            last_seq: h.seq,
            confirmed: false,
        });
    }

    /// End of a flow: its confirmed runs, by start then SSRC.
    pub(super) fn end(&mut self, flow: FlowId, done: &mut Vec<SipRtpRun>) {
        if let Some(streams) = self.flows.remove(&flow) {
            let mut runs: Vec<SipRtpRun> = streams
                .into_iter()
                .filter(|s| s.confirmed)
                .map(|s| s.run)
                .collect();
            runs.sort_by_key(|r| (r.first_ts, r.ssrc));
            done.extend(runs);
        }
    }

    /// End of the import: every confirmed run left, by flow.
    pub(super) fn finish(&mut self, done: &mut Vec<SipRtpRun>) {
        let mut ids: Vec<FlowId> = self.flows.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            self.end(id, done);
        }
    }

    #[cfg(test)]
    pub(super) fn followed(&self) -> usize {
        self.flows.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtp(ssrc: u32, seq: u16) -> Vec<u8> {
        let mut p = vec![0x80, 0, 0, 0, 0, 0, 0, 0];
        p[2..4].copy_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&ssrc.to_be_bytes());
        p.extend_from_slice(&[0u8; 160]);
        p
    }

    #[test]
    fn headers_are_recognized_strictly() {
        assert_eq!(
            header(&rtp(7, 9)),
            Some(RtpHeader {
                ssrc: 7,
                seq: 9,
                payload_type: 0
            })
        );
        assert_eq!(header(&[0x80; 11]), None, "shorter than the fixed header");
        assert_eq!(header(&[0x40; 20]), None, "version 1");
        let mut rtcp = rtp(1, 1);
        rtcp[1] = 200; // SR: marker set, payload type 72
        assert_eq!(header(&rtcp), None);
        let mut csrc = rtp(1, 1);
        csrc[0] = 0x8f; // 15 CSRC: 72 bytes of header
        assert!(header(&csrc).is_some());
        csrc.truncate(40);
        assert_eq!(header(&csrc), None);
        assert_eq!(header(b"INVITE sip:a SIP/2.0"), None, "SIP text");
    }

    #[test]
    fn runs_split_by_ssrc_and_silence_and_need_confirmation() {
        let mut t = RtpTable::default();
        let mut done = Vec::new();
        let f = FlowId(1);
        let s = 1_000_000_000;
        // Call 1: SSRC 10, 3 packets; call 2 reuses the flow 2 s later with SSRC 20.
        for (i, seq) in [(0i64, 100u16), (1, 101), (2, 102)] {
            let h = header(&rtp(10, seq)).unwrap();
            t.packet(f, i * 20_000_000, 200, h, 8, &mut done);
        }
        for (i, seq) in [(0i64, 5u16), (1, 6)] {
            let h = header(&rtp(20, seq)).unwrap();
            t.packet(f, 2 * s + i * 20_000_000, 200, h, 8, &mut done);
        }
        // A lone datagram of another SSRC never confirmed.
        t.packet(f, 3 * s, 50, header(&rtp(30, 1)).unwrap(), 8, &mut done);
        // SSRC 10 again after a long silence: a new run.
        t.packet(f, 20 * s, 200, header(&rtp(10, 400)).unwrap(), 8, &mut done);
        t.packet(
            f,
            20 * s + 1,
            200,
            header(&rtp(10, 401)).unwrap(),
            8,
            &mut done,
        );
        t.end(f, &mut done);
        let summary: Vec<(u32, u64, u64, i64)> = done
            .iter()
            .map(|r| (r.ssrc, r.packets, r.bytes, r.first_ts))
            .collect();
        assert_eq!(
            summary,
            [(10, 3, 600, 0), (20, 2, 400, 2 * s), (10, 2, 400, 20 * s)]
        );
    }

    #[test]
    fn bounded_flows_and_streams() {
        let mut t = RtpTable::default();
        let mut done = Vec::new();
        for flow in 0..10 {
            t.packet(
                FlowId(flow),
                0,
                1,
                header(&rtp(1, 1)).unwrap(),
                4,
                &mut done,
            );
        }
        assert_eq!(t.followed(), 4);
        // Many SSRC on one flow: at most MAX_STREAMS at once, the oldest closed first.
        let f = FlowId(0);
        for ssrc in 0..20u32 {
            let ts = i64::from(ssrc) * 1000;
            t.packet(f, ts, 1, header(&rtp(ssrc + 100, 1)).unwrap(), 4, &mut done);
            t.packet(
                f,
                ts + 1,
                1,
                header(&rtp(ssrc + 100, 2)).unwrap(),
                4,
                &mut done,
            );
        }
        t.finish(&mut done);
        assert_eq!(done.len(), 20, "every confirmed run is emitted once");
        assert_eq!(t.followed(), 0);
    }
}
