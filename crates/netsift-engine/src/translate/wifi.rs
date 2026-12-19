//! Translation of the `wifi` analyzer's records into `wifi_access_points`, `wifi_probe_requests`,
//! `wifi_broadcast` and `wifi_client_links` rows.

use netsift_analyze::wifi::WifiRecord;
use netsift_store::wifi::{WifiApRow, WifiBroadcastRow, WifiLinkRow, WifiProbeRow, WifiRow};

pub(super) fn wifi_row(record: WifiRecord) -> WifiRow {
    match record {
        WifiRecord::AccessPoint(a) => WifiRow::AccessPoint(WifiApRow {
            bssid: a.bssid,
            vendor: a.vendor.map(str::to_owned),
            ssid: a.ssid,
            channel: a.channel,
            encryption: a.encryption,
            beacons: a.beacons,
            probe_responses: a.probe_responses,
            first_ts: a.first_ts,
            last_ts: a.last_ts,
        }),
        WifiRecord::ProbeRequest(p) => WifiRow::ProbeRequest(WifiProbeRow {
            station: p.station,
            vendor: p.vendor.map(str::to_owned),
            ssid: p.ssid,
            count: p.count,
            first_ts: p.first_ts,
            last_ts: p.last_ts,
        }),
        WifiRecord::Broadcast(b) => WifiRow::Broadcast(WifiBroadcastRow {
            mac: b.mac,
            vendor: b.vendor.map(str::to_owned),
            frames: b.frames,
            first_ts: b.first_ts,
            last_ts: b.last_ts,
        }),
        WifiRecord::ClientLink(l) => WifiRow::ClientLink(WifiLinkRow {
            src: l.src,
            dst: l.dst,
            src_vendor: l.src_vendor.map(str::to_owned),
            dst_vendor: l.dst_vendor.map(str::to_owned),
            frames: l.frames,
            first_ts: l.first_ts,
            last_ts: l.last_ts,
        }),
    }
}
