//! Synthetic IEEE 802.11 traffic for the Wi-Fi view and the dissection tests: beacons and probe
//! responses (access points with an SSID, a channel and an announced encryption), probe requests
//! (clients searching for a network), broadcast frames and direct station-to-station data frames.
//!
//! Frames are plain 802.11 (`LINKTYPE_IEEE802_11`, no radiotap) built by hand. Addresses reuse
//! real IEEE assignment prefixes (made-up device parts); SSIDs and devices are invented. No
//! EAPOL, key material or handshake is produced: the view is an inventory only (`docs/specs/wifi.md`).

use crate::scenario::Scenario;

/// `LINKTYPE_IEEE802_11` (IEEE 802.11 without a radiotap pseudo-header).
pub const LINKTYPE_IEEE802_11: u32 = 105;

/// Broadcast receiver address.
const BROADCAST: [u8; 6] = [0xff; 6];

/// Announced encryption of an access point in the showcase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Open,
    Wep,
    Wpa2,
    Wpa3,
}

/// BSSIDs and stations of the showcase (prefixes of real IEEE assignments).
pub mod macs {
    /// MA-L `00:00:0c` (Cisco Systems): enterprise access point.
    pub const AP_CISCO: [u8; 6] = [0x00, 0x00, 0x0c, 0xa1, 0xb2, 0xc3];
    /// MA-L `b8:27:eb` (Raspberry Pi Foundation): a hotspot running on a Pi.
    pub const AP_RASPBERRY: [u8; 6] = [0xb8, 0x27, 0xeb, 0x44, 0x55, 0x66];
    /// MA-L `1c:87:74` is MA-M territory; use `00:1b:21` (Intel) for an old home router.
    pub const AP_INTEL: [u8; 6] = [0x00, 0x1b, 0x21, 0x10, 0x20, 0x30];
    /// MA-L `08:00:27` (PCS/VirtualBox): a guest access point.
    pub const AP_VBOX: [u8; 6] = [0x08, 0x00, 0x27, 0xaa, 0xbb, 0xcc];
    /// Intel laptop station.
    pub const STA_LAPTOP: [u8; 6] = [0x00, 0x1b, 0x21, 0x77, 0x88, 0x99];
    /// Locally administered (randomized) phone station.
    pub const STA_PHONE: [u8; 6] = [0xda, 0xa1, 0x19, 0x3c, 0x4e, 0x7f];
    /// Locally administered tablet station.
    pub const STA_TABLET: [u8; 6] = [0x52, 0x55, 0x0a, 0x11, 0x22, 0x33];
    /// Ad-hoc (IBSS) BSSID used by the direct station-to-station frames.
    pub const IBSS: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
}

/// An SSID information element (id 0).
fn ssid_ie(ssid: &[u8]) -> Vec<u8> {
    element(0, ssid)
}

/// A DS Parameter Set information element (id 3): the current channel.
fn ds_ie(channel: u8) -> Vec<u8> {
    element(3, &[channel])
}

/// An RSN information element (id 48) advertising one AKM suite (2 = PSK / WPA2, 8 = SAE / WPA3).
fn rsn_ie(akm: u8) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_le_bytes()); // version
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]); // group cipher CCMP
    body.extend_from_slice(&1u16.to_le_bytes()); // pairwise count
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]); // pairwise CCMP
    body.extend_from_slice(&1u16.to_le_bytes()); // AKM count
    body.extend_from_slice(&[0x00, 0x0f, 0xac, akm]);
    body.extend_from_slice(&[0x00, 0x00]); // RSN capabilities
    element(48, &body)
}

/// A `(id, len, data)` information element.
fn element(id: u8, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + data.len());
    v.push(id);
    v.push(u8::try_from(data.len()).unwrap_or(u8::MAX));
    v.extend_from_slice(data);
    v
}

/// Security elements and whether the Capabilities Privacy bit is set.
fn security(sec: Security) -> (bool, Vec<u8>) {
    match sec {
        Security::Open => (false, Vec::new()),
        Security::Wep => (true, Vec::new()),
        Security::Wpa2 => (true, rsn_ie(2)),
        Security::Wpa3 => (true, rsn_ie(8)),
    }
}

/// A 24-byte management MAC header for `subtype` (type 0), with its three addresses.
fn mgmt_header(subtype: u8, addr1: [u8; 6], addr2: [u8; 6], addr3: [u8; 6]) -> Vec<u8> {
    let mut v = vec![subtype << 4, 0x00]; // frame control (version 0, type 0, subtype)
    v.extend_from_slice(&[0x00, 0x00]); // duration
    v.extend_from_slice(&addr1);
    v.extend_from_slice(&addr2);
    v.extend_from_slice(&addr3);
    v.extend_from_slice(&[0x00, 0x00]); // sequence control
    v
}

/// A beacon (subtype 8) from `bssid` advertising `ssid`, `channel` and `sec`.
pub fn beacon(bssid: [u8; 6], ssid: &[u8], channel: u8, sec: Security) -> Vec<u8> {
    access_point_frame(8, BROADCAST, bssid, ssid, channel, sec)
}

/// A probe response (subtype 5) from `bssid` to `station`.
pub fn probe_response(
    bssid: [u8; 6],
    station: [u8; 6],
    ssid: &[u8],
    channel: u8,
    sec: Security,
) -> Vec<u8> {
    access_point_frame(5, station, bssid, ssid, channel, sec)
}

fn access_point_frame(
    subtype: u8,
    addr1: [u8; 6],
    bssid: [u8; 6],
    ssid: &[u8],
    channel: u8,
    sec: Security,
) -> Vec<u8> {
    let (privacy, sec_ies) = security(sec);
    let caps: u16 = if privacy { 0x0010 } else { 0x0000 };
    let mut f = mgmt_header(subtype, addr1, bssid, bssid);
    f.extend_from_slice(&[0u8; 8]); // timestamp
    f.extend_from_slice(&100u16.to_le_bytes()); // beacon interval
    f.extend_from_slice(&caps.to_le_bytes());
    f.extend(ssid_ie(ssid));
    f.extend(ds_ie(channel));
    f.extend(sec_ies);
    f
}

/// A probe request (subtype 4) from `station` for `ssid` (empty: wildcard probe).
pub fn probe_request(station: [u8; 6], ssid: &[u8]) -> Vec<u8> {
    let mut f = mgmt_header(4, BROADCAST, station, BROADCAST);
    f.extend(ssid_ie(ssid));
    f
}

/// A data frame (subtype 0) between `src` and `dst` with `bssid`, in the `to_ds = from_ds = 0`
/// form (direct station-to-station or IBSS). The payload is a short non-IP LLC header, so the
/// frame carries no flow and the decoder reports it directly.
pub fn data_frame(dst: [u8; 6], src: [u8; 6], bssid: [u8; 6]) -> Vec<u8> {
    // Frame control: version 0, type 2 (data), subtype 0, no To/From DS flags.
    let mut v = vec![0x02 << 2, 0x00];
    v.extend_from_slice(&[0x00, 0x00]); // duration
    v.extend_from_slice(&dst); // addr1 = DA
    v.extend_from_slice(&src); // addr2 = SA
    v.extend_from_slice(&bssid); // addr3 = BSSID
    v.extend_from_slice(&[0x00, 0x00]); // sequence control
    v.extend_from_slice(&[0x00, 0x00, 0x03]); // LLC (not SNAP, no EtherType): no IP layer
    v
}

/// Counts of the rows the showcase produces, by sub-tab.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WifiShowcaseCounts {
    pub access_points: u64,
    pub probe_requests: u64,
    pub broadcast: u64,
    pub client_links: u64,
}

impl Scenario {
    fn wifi(&mut self, frame: Vec<u8>) {
        self.push_link(LINKTYPE_IEEE802_11, frame);
    }
}

/// Appends a representative Wi-Fi inventory: four access points (open, WEP, WPA2, WPA3), probe
/// responses, probe requests (named and wildcard), broadcast frames and direct station links.
/// Returns the number of distinct rows of each sub-tab.
pub fn wifi_showcase(sc: &mut Scenario) -> WifiShowcaseCounts {
    use macs::*;

    // Four access points, each beaconing several times.
    let aps: [([u8; 6], &[u8], u8, Security); 4] = [
        (AP_CISCO, b"Corp-Secure", 36, Security::Wpa3),
        (AP_INTEL, b"HomeNet", 6, Security::Wpa2),
        (AP_RASPBERRY, b"Cafe-Guest", 11, Security::Open),
        (AP_VBOX, b"OldRouter", 1, Security::Wep),
    ];
    for round in 0..3 {
        for (bssid, ssid, channel, sec) in aps {
            sc.wifi(beacon(bssid, ssid, channel, sec));
            sc.advance(102_400_000); // one beacon interval (~102.4 ms)
            let _ = round;
        }
    }
    // A probe response completing an active scan.
    sc.wifi(probe_response(AP_CISCO, STA_LAPTOP, b"Corp-Secure", 36, Security::Wpa3));

    // Probe requests: named searches and a wildcard scan.
    let probes: [([u8; 6], &[u8]); 4] = [
        (STA_LAPTOP, b"Corp-Secure"),
        (STA_PHONE, b"HomeNet"),
        (STA_PHONE, b""), // wildcard
        (STA_TABLET, b"Cafe-Guest"),
    ];
    for (station, ssid) in probes {
        sc.wifi(probe_request(station, ssid));
        sc.advance(20_000_000);
    }
    // Repeat one probe to exercise the counter.
    sc.wifi(probe_request(STA_PHONE, b"HomeNet"));

    // A broadcast data frame from a station (beacons already count as broadcast senders).
    sc.wifi(data_frame(BROADCAST, STA_TABLET, AP_INTEL));

    // Direct station-to-station frames (IBSS), both directions.
    for _ in 0..2 {
        sc.wifi(data_frame(STA_PHONE, STA_LAPTOP, IBSS));
        sc.wifi(data_frame(STA_LAPTOP, STA_PHONE, IBSS));
    }

    WifiShowcaseCounts {
        access_points: 4,
        // (laptop, Corp-Secure), (phone, HomeNet), (phone, ""), (tablet, Cafe-Guest).
        probe_requests: 4,
        // Beacon senders (4 BSSIDs) and probe-request senders (3 stations); the tablet also sends
        // the broadcast data frame but is already counted.
        broadcast: 7,
        // (laptop -> phone) and (phone -> laptop).
        client_links: 2,
    }
}
