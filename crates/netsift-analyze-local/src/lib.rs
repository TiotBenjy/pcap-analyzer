//! Analyzers of the local network group (ADR-034): link layer and discovery protocols.
//!
//! - [`arp`]: ARP messages (requests, replies, gratuitous ARP, probes, unsolicited replies);
//! - [`ethernet`]: MAC addresses, pairs, EtherTypes and VLANs of the link layer;
//! - [`oui`]: MAC address vendors (embedded IEEE listings) and address classes;
//! - [`ssdp`]: SSDP announcements, searches and answers (`UPnP` devices);
//! - [`wifi`]: IEEE 802.11 inventory (access points, probe requests, broadcast, client links).
//!
//! Every analyzer emits [`LocalRecord`]s and is built from [`LocalConfig`]; the registry
//! (`netsift-analyze`) lifts them into the application-wide record type.

// Captures are hostile input: no panic paths in library code (tests exempted by clippy.toml).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod arp;
pub mod ethernet;
pub mod oui;
pub mod record;
pub mod ssdp;
pub mod wifi;

use netsift_analyze_core::analyzer;
#[cfg(test)]
use netsift_analyze_core::testutil;

pub use record::LocalRecord;

/// Settings of the analyzers of the group: one field per analyzer that has settings, sorted.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct LocalConfig {
    pub ethernet: ethernet::EthernetConfig,
    pub wifi: wifi::WifiConfig,
}

impl LocalConfig {
    /// Prepares one import by `shards` shards (see `AnalyzerConfig::for_import`): each analyzer
    /// whose bounds are shared between shards takes its share (registration point: one line per
    /// analyzer, sorted, calling the `for_import` of its settings); none so far.
    pub fn for_import(&mut self, _shards: usize) {}
}
