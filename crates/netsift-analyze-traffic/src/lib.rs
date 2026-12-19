//! Analyzers of the traffic group (ADR-034): aggregations across protocols.
//!
//! - [`core`]: the built-in `core` analyzer (traffic time series, hosts, flows);
//! - [`connections`]: conversations between hosts and traffic per host;
//! - [`content`]: UDP services recognized by content (SIP, SNMP) off their ports;
//! - [`credentials`]: FTP, mail (SMTP AUTH, POP3, IMAP), LDAP simple bind and SNMP community
//!   credentials (the other protocols emit theirs from their own analyzers);
//! - [`ports`]: open ports (SYN-ACK, UDP replies) with services detected by content;
//! - [`servers`]: DHCP, NTP and Kerberos servers (the Servers view derives the other roles).
//!
//! Every analyzer emits [`TrafficRecord`]s and is built from [`TrafficConfig`]; the registry
//! (`netsift-analyze`) lifts them into the application-wide record type.

// Captures are hostile input: no panic paths in library code (tests exempted by clippy.toml).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod connections;
pub mod content;
pub mod core;
pub mod credentials;
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzz;
pub mod ports;
pub mod record;
pub mod servers;

#[cfg(test)]
use netsift_analyze_core::testutil;
use netsift_analyze_core::{analyzer, classify, geo, services};

pub use record::{FlowSummary, HostSeen, TrafficRecord, TrafficSample};

/// Settings of the analyzers of the group: one field per analyzer that has settings, sorted.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct TrafficConfig {
    pub connections: connections::ConnectionsConfig,
    pub core: core::CoreConfig,
    pub ports: ports::PortsConfig,
    pub servers: servers::ServersConfig,
}

impl TrafficConfig {
    /// Prepares one import by `shards` shards (see `AnalyzerConfig::for_import`): each analyzer
    /// whose bounds are shared between shards takes its share (registration point: one line per
    /// analyzer, sorted, calling the `for_import` of its settings); none so far.
    pub fn for_import(&mut self, _shards: usize) {}
}
