//! Synthetic IEEE 802.11 traffic for the Wi-Fi view and the dissection tests: beacons and probe
//! responses (access points with an SSID, a channel and an announced encryption), probe requests
//! (clients searching for a network), broadcast frames and direct station-to-station data frames.
//!
//! Frames are built by hand, either plain 802.11 (`LINKTYPE_IEEE802_11`) or behind a radiotap
//! pseudo-header as a monitor-mode capture writes them (`LINKTYPE_IEEE802_11_RADIOTAP`, with the
//! Flags and Channel fields), see [`WifiLink`]. Addresses reuse
//! real IEEE assignment prefixes (made-up device parts); SSIDs and devices are invented. No
//! EAPOL, key material or handshake is produced: the view is an inventory only (`docs/specs/wifi.md`).

use crate::scenario::Scenario;

/// `LINKTYPE_IEEE802_11` (IEEE 802.11 without a radiotap pseudo-header).
pub const LINKTYPE_IEEE802_11: u32 = 105;
/// `LINKTYPE_IEEE802_11_RADIOTAP` (radiotap pseudo-header, then the 802.11 frame).
pub const LINKTYPE_IEEE802_11_RADIOTAP: u32 = 127;

/// Link layer of the generated frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WifiLink {
    /// Plain IEEE 802.11 frames ([`LINKTYPE_IEEE802_11`]).
    #[default]
    Plain,
    /// Radiotap pseudo-header with the Flags and Channel fields ([`LINKTYPE_IEEE802_11_RADIOTAP`]).
    Radiotap,
}

impl WifiLink {
    /// Link type of the capture interface.
    pub const fn linktype(self) -> u32 {
        match self {
            Self::Plain => LINKTYPE_IEEE802_11,
            Self::Radiotap => LINKTYPE_IEEE802_11_RADIOTAP,
        }
    }
}

/// Centre frequency (MHz) of an IEEE 802.11 channel: 2.4 GHz band for 1..=14, 5 GHz above.
pub const fn channel_mhz(channel: u8) -> u16 {
    match channel {
        14 => 2484,
        1..=13 => 2407 + 5 * channel as u16,
        _ => 5000 + 5 * channel as u16,
    }
}

/// Radiotap header (version 0, Flags and Channel present, no FCS) in front of `frame`, as received
/// on `freq_mhz`.
pub fn radiotap(frame: &[u8], freq_mhz: u16) -> Vec<u8> {
    // Present bitmap: Flags (bit 1) and Channel (bit 3).
    const PRESENT: u32 = 0x0000_000a;
    // Channel flags: 2 GHz or 5 GHz spectrum, OFDM.
    let band: u16 = if freq_mhz < 3000 { 0x0080 } else { 0x0100 };
    let mut v = Vec::with_capacity(14 + frame.len());
    v.extend_from_slice(&[0x00, 0x00]); // version, pad
    v.extend_from_slice(&14u16.to_le_bytes()); // header length
    v.extend_from_slice(&PRESENT.to_le_bytes());
    v.push(0x00); // Flags: no FCS
    v.push(0x00); // padding: Channel is aligned on 2 bytes
    v.extend_from_slice(&freq_mhz.to_le_bytes());
    v.extend_from_slice(&(band | 0x0040).to_le_bytes());
    v.extend_from_slice(frame);
    v
}

/// Broadcast receiver address.
const BROADCAST: [u8; 6] = [0xff; 6];

/// Announced encryption of an access point in the showcase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Open,
    Wep,
    /// WPA: vendor-specific element (OUI `00:50:F2`, type 1), TKIP.
    Wpa,
    Wpa2,
    Wpa3,
}

/// BSSIDs and stations of the showcase (prefixes of real IEEE assignments).
pub mod macs {
    /// MA-L `00:00:0c` (Cisco Systems): enterprise access point.
    pub const AP_CISCO: [u8; 6] = [0x00, 0x00, 0x0c, 0xa1, 0xb2, 0xc3];
    /// MA-L `b8:27:eb` (Raspberry Pi Foundation): a hotspot running on a Pi.
    pub const AP_RASPBERRY: [u8; 6] = [0xb8, 0x27, 0xeb, 0x44, 0x55, 0x66];
    /// MA-L `00:1b:21` (Intel): an old home router.
    pub const AP_INTEL: [u8; 6] = [0x00, 0x1b, 0x21, 0x10, 0x20, 0x30];
    /// MA-L `08:00:27` (PCS/VirtualBox): a guest access point.
    pub const AP_VBOX: [u8; 6] = [0x08, 0x00, 0x27, 0xaa, 0xbb, 0xcc];
    /// MA-L `f0:9f:c2` (Ubiquiti): a legacy WPA access point.
    pub const AP_UBIQUITI: [u8; 6] = [0xf0, 0x9f, 0xc2, 0x0d, 0x0e, 0x0f];
    /// MA-L `00:1b:21` (Intel): an access point hiding its SSID in its beacons.
    pub const AP_HIDDEN: [u8; 6] = [0x00, 0x1b, 0x21, 0x40, 0x50, 0x60];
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

/// A WPA vendor-specific element (id 221, OUI `00:50:F2` type 1) with TKIP and PSK.
fn wpa_ie() -> Vec<u8> {
    let mut body = vec![0x00, 0x50, 0xf2, 0x01];
    body.extend_from_slice(&1u16.to_le_bytes()); // version
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 0x02]); // group cipher TKIP
    body.extend_from_slice(&1u16.to_le_bytes()); // pairwise count
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 0x02]); // pairwise TKIP
    body.extend_from_slice(&1u16.to_le_bytes()); // AKM count
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 0x02]); // PSK
    element(221, &body)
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
        Security::Wpa => (true, wpa_ie()),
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

/// An unprotected data frame (subtype 0, `to_ds = from_ds = 0`) from `src` to `dst` with `bssid`,
/// carrying the IP packet `ip` behind an LLC/SNAP header (Ethertype `0x0800` or `0x86dd`): the
/// decoder reaches the IP layer, so the frame goes to the flow shard of its IP pair.
pub fn ip_data_frame(dst: [u8; 6], src: [u8; 6], bssid: [u8; 6], ip: &[u8]) -> Vec<u8> {
    let ethertype: [u8; 2] = match ip.first().map(|b| b >> 4) {
        Some(6) => [0x86, 0xdd],
        _ => [0x08, 0x00],
    };
    let mut v = vec![0x02 << 2, 0x00]; // frame control: data, no To/From DS, not protected
    v.extend_from_slice(&[0x00, 0x00]); // duration
    v.extend_from_slice(&dst); // addr1 = DA
    v.extend_from_slice(&src); // addr2 = SA
    v.extend_from_slice(&bssid); // addr3 = BSSID
    v.extend_from_slice(&[0x00, 0x00]); // sequence control
    v.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00]); // LLC/SNAP, OUI 00:00:00
    v.extend_from_slice(&ethertype);
    v.extend_from_slice(ip);
    v
}

/// Frames added by [`wifi_ip_data_on`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WifiIpData {
    /// Unicast frames from [`macs::STA_LAPTOP`] to [`macs::STA_PHONE`].
    pub unicast: u64,
    /// Broadcast frames from [`macs::STA_TABLET`].
    pub broadcast: u64,
}

/// Appends unprotected IPv4 data frames between stations (IBSS, LLC/SNAP): UDP datagrams from the
/// laptop to the phone and UDP broadcasts from the tablet, each on a different IP pair so that
/// they spread over the flow shards. They add to rows of the showcase (the laptop to phone link,
/// the tablet broadcast sender) without creating new ones. Kept out of [`wifi_showcase_on`] so the
/// demo carries no IP traffic on its 802.11 interface.
pub fn wifi_ip_data_on(sc: &mut Scenario, link: WifiLink) -> WifiIpData {
    use crate::Host;
    use crate::craft::udp_frame;
    use macs::{IBSS, STA_LAPTOP, STA_PHONE, STA_TABLET};

    /// Ethernet header length of the frames built by [`udp_frame`] (no VLAN).
    const ETHERNET_HEADER: usize = 14;
    const FRAMES: u8 = 8;
    let mut air = Air { sc, link };
    let ip = |frame: Vec<u8>| frame.get(ETHERNET_HEADER..).unwrap_or_default().to_vec();
    for i in 0..FRAMES {
        let laptop = Host::v4(STA_LAPTOP, [10, 0, 0, 10 + i]);
        let phone = Host::v4(STA_PHONE, [10, 0, 0, 100 + i]);
        let packet = ip(udp_frame(
            &laptop,
            &phone,
            40_000 + u16::from(i),
            9,
            b"wifi",
        ));
        air.frame(6, ip_data_frame(STA_PHONE, STA_LAPTOP, IBSS, &packet));
        air.advance(1_000_000);

        let tablet = Host::v4(STA_TABLET, [10, 0, 1, 20 + i]);
        let all = Host::broadcast_v4([10, 0, 1, 255]);
        let packet = ip(udp_frame(&tablet, &all, 41_000 + u16::from(i), 9, b"wifi"));
        air.frame(6, ip_data_frame(BROADCAST, STA_TABLET, IBSS, &packet));
        air.advance(1_000_000);
    }
    WifiIpData {
        unicast: u64::from(FRAMES),
        broadcast: u64::from(FRAMES),
    }
}

/// Counts of the rows the showcase produces, by sub-tab.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WifiShowcaseCounts {
    pub access_points: u64,
    pub probe_requests: u64,
    pub broadcast: u64,
    pub client_links: u64,
}

/// Appends 802.11 frames to a scenario on one link layer.
struct Air<'a> {
    sc: &'a mut Scenario,
    link: WifiLink,
}

impl Air<'_> {
    /// One frame received on `channel`.
    fn frame(&mut self, channel: u8, frame: Vec<u8>) {
        let data = match self.link {
            WifiLink::Plain => frame,
            WifiLink::Radiotap => radiotap(&frame, channel_mhz(channel)),
        };
        self.sc.push_link(self.link.linktype(), data);
    }

    fn advance(&mut self, ns: i64) {
        self.sc.advance(ns);
    }
}

/// [`wifi_showcase_on`] with plain 802.11 frames.
pub fn wifi_showcase(sc: &mut Scenario) -> WifiShowcaseCounts {
    wifi_showcase_on(sc, WifiLink::Plain)
}

/// Appends a representative Wi-Fi inventory on `link`: four access points (open, WEP, WPA2,
/// WPA3), probe responses, probe requests (named and wildcard), broadcast frames and direct
/// station links. Returns the number of distinct rows of each sub-tab.
pub fn wifi_showcase_on(sc: &mut Scenario, link: WifiLink) -> WifiShowcaseCounts {
    use macs::{
        AP_CISCO, AP_HIDDEN, AP_INTEL, AP_RASPBERRY, AP_UBIQUITI, AP_VBOX, IBSS, STA_LAPTOP,
        STA_PHONE, STA_TABLET,
    };

    /// Channel the client frames are heard on.
    const CLIENT_CHANNEL: u8 = 6;
    let mut air = Air { sc, link };

    // Six access points, each beaconing several times (one hides its SSID).
    let aps: [([u8; 6], &[u8], u8, Security); 6] = [
        (AP_CISCO, b"Corp-Secure", 36, Security::Wpa3),
        (AP_INTEL, b"HomeNet", 6, Security::Wpa2),
        (AP_RASPBERRY, b"Cafe-Guest", 11, Security::Open),
        (AP_VBOX, b"OldRouter", 1, Security::Wep),
        (AP_UBIQUITI, b"Warehouse-Legacy", 11, Security::Wpa),
        (AP_HIDDEN, b"", 44, Security::Wpa2),
    ];
    for _ in 0..3 {
        for (bssid, ssid, channel, sec) in aps {
            air.frame(channel, beacon(bssid, ssid, channel, sec));
            air.advance(17_066_666); // six beacons per interval (~102.4 ms)
        }
    }
    // Probe responses completing active scans (the hidden network answers with its name).
    air.frame(
        36,
        probe_response(AP_CISCO, STA_LAPTOP, b"Corp-Secure", 36, Security::Wpa3),
    );
    air.frame(
        44,
        probe_response(AP_HIDDEN, STA_LAPTOP, b"Lab-Hidden", 44, Security::Wpa2),
    );

    // Probe requests: named searches and a wildcard scan.
    let probes: [([u8; 6], &[u8]); 4] = [
        (STA_LAPTOP, b"Corp-Secure"),
        (STA_PHONE, b"HomeNet"),
        (STA_PHONE, b""), // wildcard
        (STA_TABLET, b"Cafe-Guest"),
    ];
    for (station, ssid) in probes {
        air.frame(CLIENT_CHANNEL, probe_request(station, ssid));
        air.advance(20_000_000);
    }
    // Repeat one probe to exercise the counter.
    air.frame(CLIENT_CHANNEL, probe_request(STA_PHONE, b"HomeNet"));

    // A broadcast data frame from a station (beacons already count as broadcast senders).
    air.frame(CLIENT_CHANNEL, data_frame(BROADCAST, STA_TABLET, AP_INTEL));

    // Direct station-to-station frames (IBSS), both directions.
    for _ in 0..2 {
        air.frame(CLIENT_CHANNEL, data_frame(STA_PHONE, STA_LAPTOP, IBSS));
        air.frame(CLIENT_CHANNEL, data_frame(STA_LAPTOP, STA_PHONE, IBSS));
    }

    WifiShowcaseCounts {
        access_points: 6,
        // (laptop, Corp-Secure), (phone, HomeNet), (phone, ""), (tablet, Cafe-Guest).
        probe_requests: 4,
        // Beacon senders (6 BSSIDs) and probe-request senders (3 stations); the tablet also sends
        // the broadcast data frame but is already counted.
        broadcast: 9,
        // (laptop -> phone) and (phone -> laptop).
        client_links: 2,
    }
}
