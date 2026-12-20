//! Analyzers of the web group (ADR-034): name resolution, HTTP and TLS.
//!
//! - [`dns`]: DNS, mDNS, LLMNR and NBNS transactions;
//! - [`http`]: HTTP/1.x transactions, headers, bodies, extracted images and credentials;
//! - [`tls`]: TLS handshakes (SNI, ALPN, JA3/JA4, certificates).
//!
//! Every analyzer emits [`WebRecord`]s and is built from [`WebConfig`]; the registry
//! (`netsift-analyze`) lifts them into the application-wide record type.

// Captures are hostile input: no panic paths in library code (tests exempted by clippy.toml).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod dns;
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzz;
pub mod http;
pub mod record;
pub mod tls;

use netsift_analyze_core::analyzer;

pub use record::WebRecord;

/// Settings of the analyzers of the group: one field per analyzer that has settings, sorted.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct WebConfig {
    pub dns: dns::DnsConfig,
    pub http: http::HttpConfig,
    pub tls: tls::TlsConfig,
}

impl WebConfig {
    /// Prepares one import by `shards` shards (see `AnalyzerConfig::for_import`): each analyzer
    /// whose bounds are shared between shards takes its share (registration point: one line per
    /// analyzer, sorted).
    pub fn for_import(&mut self, shards: usize) {
        self.http.for_import(shards);
        self.tls.for_import(shards);
    }
}
