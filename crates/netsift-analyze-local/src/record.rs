//! Records of the local network group, assembled into `Record::Local` by the registry.

/// One record of an analyzer of the local network group.
#[derive(Debug, Clone, PartialEq)]
pub enum LocalRecord {
    // --- registration point: one variant per analyzer, sorted alphabetically ---
    /// One ARP packet (`arp` analyzer).
    Arp(crate::arp::ArpMessage),
    /// `ethernet`: link-layer addresses, pairs, EtherTypes and VLANs (additive deltas).
    Ethernet(crate::ethernet::EthernetRecord),
    /// One SSDP datagram on UDP 1900 (`ssdp` analyzer).
    Ssdp(Box<crate::ssdp::SsdpRecord>),
    /// `wifi`: 802.11 inventory (access points, probe requests, broadcast, client links).
    Wifi(Box<crate::wifi::WifiRecord>),
}
