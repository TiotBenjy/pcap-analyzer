//! The `wifi` analyzer: an inventory of IEEE 802.11 management traffic and topology for the
//! Wi-Fi view (`docs/specs/wifi.md`). Four additive aggregates, folded per shard and emitted as
//! commutative deltas (the `ethernet` model):
//!
//! - **access points**: one row per BSSID seen in a beacon (subtype 8) or probe response (5),
//!   with its SSID, channel and announced encryption (strongest kept) and its beacon / probe
//!   response counts;
//! - **probe requests**: one row per (station, SSID) a client probes for (SSID empty = wildcard);
//! - **broadcast**: senders of frames addressed to broadcast or multicast (addr1), by source MAC;
//! - **client to client**: direct data frames (`to_ds = from_ds = 0`) between two stations, with
//!   a unicast destination and neither endpoint being the frame's own BSSID (addr3), by pair.
//!
//! Every decision is local to one frame, so the result is purely additive: it depends neither on
//! the number of flow shards nor on the chunk boundaries. Frames without an IP layer (management,
//! control, non-IP data) all reach shard 0, but a data frame that carries IP (LLC/SNAP) goes to
//! the shard of its IP pair, so the deltas of one row may come from several shards. The maps are
//! bounded per shard and flushed when one is full, when packet time advances by
//! `flush_interval_ns`, and at the end; the store adds the deltas up (saturating counters,
//! `first_ts` = min, `last_ts` = max, SSID / channel / encryption = the largest value), so flush
//! moments and shard counts do not change the result.
//!
//! Corrupted frames are skipped whole: a frame whose radiotap header flags a bad FCS, or whose
//! radiotap / 802.11 header does not decode, adds nothing (its addresses and body cannot be
//! trusted, and the store keeps the largest SSID and channel, so one bad frame would stick).

use std::collections::HashMap;

use netsift_dissect::mgmt::{self, Encryption};
use netsift_dissect::{Decoded, Layer, MacAddr, WifiFrameType};
use netsift_flow::PacketCtx;

use crate::analyzer::{Analyzer, AnalyzerId, RecordSink};
use crate::oui;
use crate::record::LocalRecord;

/// Management subtypes whose body this analyzer reads.
const SUBTYPE_PROBE_REQUEST: u8 = 4;
const SUBTYPE_PROBE_RESPONSE: u8 = 5;
const SUBTYPE_BEACON: u8 = 8;

/// Settings of the `wifi` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiConfig {
    /// Maximum number of entries aggregated per map and per shard before a flush.
    pub max_pending: usize,
    /// Pending deltas are flushed when packet time advances this much (ns).
    pub flush_interval_ns: i64,
}

impl Default for WifiConfig {
    fn default() -> Self {
        Self {
            max_pending: 16_384,
            // As `ethernet` / `connections`: memory is bounded by `max_pending`.
            flush_interval_ns: 3_600 * 1_000_000_000,
        }
    }
}

/// Additive delta of one access point (keyed by BSSID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApDelta {
    pub bssid: [u8; 6],
    pub vendor: Option<&'static str>,
    /// Raw SSID bytes of the latest advertisement in the interval (the store keeps the strongest).
    pub ssid: Option<Vec<u8>>,
    pub channel: Option<u8>,
    /// Encryption rank ([`Encryption::rank`]).
    pub encryption: u8,
    pub beacons: u64,
    pub probe_responses: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Additive delta of one probe request target (keyed by station and SSID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeDelta {
    pub station: [u8; 6],
    pub vendor: Option<&'static str>,
    /// Raw SSID bytes probed for (empty: wildcard probe).
    pub ssid: Vec<u8>,
    pub count: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Additive delta of one broadcast/multicast sender (keyed by source MAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastDelta {
    pub mac: [u8; 6],
    pub vendor: Option<&'static str>,
    pub frames: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Additive delta of one station-to-station link (keyed by source and destination MAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkDelta {
    pub src: [u8; 6],
    pub dst: [u8; 6],
    pub src_vendor: Option<&'static str>,
    pub dst_vendor: Option<&'static str>,
    pub frames: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Records of the `wifi` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WifiRecord {
    AccessPoint(ApDelta),
    ProbeRequest(ProbeDelta),
    Broadcast(BroadcastDelta),
    ClientLink(LinkDelta),
}

#[derive(Debug, Clone)]
struct PendingAp {
    ssid: Option<Vec<u8>>,
    channel: Option<u8>,
    encryption: Encryption,
    beacons: u64,
    probe_responses: u64,
    first_ts: i64,
    last_ts: i64,
}

#[derive(Debug, Clone, Copy)]
struct PendingCount {
    frames: u64,
    first_ts: i64,
    last_ts: i64,
}

impl PendingCount {
    fn new(ts: i64) -> Self {
        Self {
            frames: 0,
            first_ts: ts,
            last_ts: ts,
        }
    }

    fn add(&mut self, ts: i64) {
        self.frames = self.frames.saturating_add(1);
        self.first_ts = self.first_ts.min(ts);
        self.last_ts = self.last_ts.max(ts);
    }
}

/// See the module documentation.
#[derive(Debug)]
pub struct WifiAnalyzer {
    max_pending: usize,
    flush_interval_ns: i64,
    aps: HashMap<[u8; 6], PendingAp>,
    probes: HashMap<([u8; 6], Vec<u8>), PendingCount>,
    broadcast: HashMap<[u8; 6], PendingCount>,
    links: HashMap<([u8; 6], [u8; 6]), PendingCount>,
    since: Option<i64>,
}

impl WifiAnalyzer {
    pub const ID: AnalyzerId = AnalyzerId("wifi");

    pub fn new(config: &crate::LocalConfig) -> Self {
        Self {
            max_pending: config.wifi.max_pending.max(1),
            flush_interval_ns: config.wifi.flush_interval_ns.max(0),
            aps: HashMap::new(),
            probes: HashMap::new(),
            broadcast: HashMap::new(),
            links: HashMap::new(),
            since: None,
        }
    }

    fn full(&self) -> bool {
        self.aps.len() >= self.max_pending
            || self.probes.len() >= self.max_pending
            || self.broadcast.len() >= self.max_pending
            || self.links.len() >= self.max_pending
    }

    fn access_point(&mut self, bssid: [u8; 6], ts: i64, body: &mgmt::MgmtBody, beacon: bool) {
        let ap = self.aps.entry(bssid).or_insert_with(|| PendingAp {
            ssid: None,
            channel: None,
            encryption: Encryption::Open,
            beacons: 0,
            probe_responses: 0,
            first_ts: ts,
            last_ts: ts,
        });
        if beacon {
            ap.beacons = ap.beacons.saturating_add(1);
        } else {
            ap.probe_responses = ap.probe_responses.saturating_add(1);
        }
        ap.first_ts = ap.first_ts.min(ts);
        ap.last_ts = ap.last_ts.max(ts);
        if let Some(ssid) = &body.ssid
            && !is_hidden(ssid)
        {
            ap.ssid = Some(ssid.clone());
        }
        if body.channel.is_some() {
            ap.channel = body.channel;
        }
        ap.encryption = ap.encryption.max(body.encryption);
    }

    fn probe_request(&mut self, station: [u8; 6], ssid: Vec<u8>, ts: i64) {
        self.probes
            .entry((station, ssid))
            .or_insert_with(|| PendingCount::new(ts))
            .add(ts);
    }

    fn broadcast_sender(&mut self, mac: [u8; 6], ts: i64) {
        self.broadcast
            .entry(mac)
            .or_insert_with(|| PendingCount::new(ts))
            .add(ts);
    }

    fn client_link(&mut self, src: [u8; 6], dst: [u8; 6], ts: i64) {
        self.links
            .entry((src, dst))
            .or_insert_with(|| PendingCount::new(ts))
            .add(ts);
    }

    fn flush(&mut self, out: &mut dyn RecordSink<LocalRecord>) {
        let emit = |out: &mut dyn RecordSink<LocalRecord>, r: WifiRecord| {
            out.emit(LocalRecord::Wifi(Box::new(r)));
        };
        let mut aps: Vec<_> = self.aps.drain().collect();
        aps.sort_unstable_by_key(|(bssid, _)| *bssid);
        for (bssid, ap) in aps {
            emit(
                out,
                WifiRecord::AccessPoint(ApDelta {
                    bssid,
                    vendor: oui::vendor(bssid).map(|a| a.organization),
                    ssid: ap.ssid,
                    channel: ap.channel,
                    encryption: ap.encryption.rank(),
                    beacons: ap.beacons,
                    probe_responses: ap.probe_responses,
                    first_ts: ap.first_ts,
                    last_ts: ap.last_ts,
                }),
            );
        }
        let mut probes: Vec<_> = self.probes.drain().collect();
        probes.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        for ((station, ssid), c) in probes {
            emit(
                out,
                WifiRecord::ProbeRequest(ProbeDelta {
                    station,
                    vendor: oui::vendor(station).map(|a| a.organization),
                    ssid,
                    count: c.frames,
                    first_ts: c.first_ts,
                    last_ts: c.last_ts,
                }),
            );
        }
        let mut broadcast: Vec<_> = self.broadcast.drain().collect();
        broadcast.sort_unstable_by_key(|(mac, _)| *mac);
        for (mac, c) in broadcast {
            emit(
                out,
                WifiRecord::Broadcast(BroadcastDelta {
                    mac,
                    vendor: oui::vendor(mac).map(|a| a.organization),
                    frames: c.frames,
                    first_ts: c.first_ts,
                    last_ts: c.last_ts,
                }),
            );
        }
        let mut links: Vec<_> = self.links.drain().collect();
        links.sort_unstable_by_key(|(key, _)| *key);
        for ((src, dst), c) in links {
            emit(
                out,
                WifiRecord::ClientLink(LinkDelta {
                    src,
                    dst,
                    src_vendor: oui::vendor(src).map(|a| a.organization),
                    dst_vendor: oui::vendor(dst).map(|a| a.organization),
                    frames: c.frames,
                    first_ts: c.first_ts,
                    last_ts: c.last_ts,
                }),
            );
        }
    }
}

/// True for a receiver address that makes a frame a broadcast or multicast frame.
fn is_group(mac: MacAddr) -> bool {
    mac == MacAddr::BROADCAST || mac.is_multicast()
}

/// Whether the 802.11 header of `pkt` can be trusted: no bad FCS flagged by radiotap and no
/// decoding error in the radiotap or 802.11 header (a truncated header still fills some addresses
/// and leaves the whole frame as the payload). Errors in the layers above (LLC, IP...) do not
/// matter here.
fn trusted(pkt: &Decoded<'_>) -> bool {
    if pkt.link.radiotap.is_some_and(|r| r.bad_fcs) {
        return false;
    }
    !pkt
        .error
        .is_some_and(|e| matches!(e.layer, Layer::Radiotap | Layer::Ieee80211))
}

/// A hidden network: an SSID element that is empty or only NUL bytes (some access points hide
/// their name by blanking it rather than leaving it out).
fn is_hidden(ssid: &[u8]) -> bool {
    ssid.iter().all(|b| *b == 0)
}

impl Analyzer<LocalRecord> for WifiAnalyzer {
    fn id(&self) -> AnalyzerId {
        Self::ID
    }

    fn on_packet(
        &mut self,
        ctx: &PacketCtx,
        pkt: &Decoded<'_>,
        out: &mut dyn RecordSink<LocalRecord>,
    ) {
        let Some(w) = pkt.link.wifi else {
            return;
        };
        if !trusted(pkt) {
            return;
        }
        let ts = ctx.ts_ns;
        let since = *self.since.get_or_insert(ts);
        if self.full() || ts.saturating_sub(since) >= self.flush_interval_ns {
            self.flush(out);
            self.since = Some(ts);
        }

        if w.frame_type == WifiFrameType::Management {
            match w.subtype {
                SUBTYPE_BEACON | SUBTYPE_PROBE_RESPONSE => {
                    if let Some(bssid) = w.bssid {
                        let body = mgmt::parse(w.subtype, pkt.payload);
                        self.access_point(bssid.0, ts, &body, w.subtype == SUBTYPE_BEACON);
                    }
                }
                SUBTYPE_PROBE_REQUEST => {
                    // No SSID element, or a malformed one: not a wildcard probe, no row.
                    if let Some(station) = w.addr2
                        && let Some(ssid) = mgmt::parse(SUBTYPE_PROBE_REQUEST, pkt.payload).ssid
                    {
                        self.probe_request(station.0, ssid, ts);
                    }
                }
                // Association requests (subtype 0) and the other subtypes: no inventory row.
                _ => {}
            }
        }

        // Broadcast / multicast senders (addr1 = receiver, addr2 = transmitter).
        if let (Some(receiver), Some(sender)) = (w.addr1, w.addr2)
            && is_group(receiver)
        {
            self.broadcast_sender(sender.0, ts);
        }

        // Direct station-to-station data frames.
        if w.frame_type == WifiFrameType::Data
            && !w.to_ds
            && !w.from_ds
            && let (Some(dst), Some(src)) = (w.addr1, w.addr2)
            && !is_group(dst)
            && Some(dst) != w.bssid
            && Some(src) != w.bssid
        {
            self.client_link(src.0, dst.0, ts);
        }
    }

    fn finish(&mut self, out: &mut dyn RecordSink<LocalRecord>) {
        self.flush(out);
        self.since = None;
    }
}

#[cfg(test)]
mod tests;
