//! Registry of the analyzers and the API the engine sees (ADR-034).
//!
//! The analyzers live in group crates, compiled in parallel and independently:
//! `netsift-analyze-core` (trait, classification, shared parsers and bounds),
//! `netsift-analyze-local`, `-web`, `-files`, `-messaging` and `-traffic`. This crate assembles
//! them and re-exports their modules under the paths the engine and `fuzz/` use:
//!
//! - [`Analyzer`]: the frozen trait every protocol analyzer implements (one instance per flow
//!   shard, no shared mutable state), generic over the record type of its group; the engine
//!   runs `Analyzer<Record>`s;
//! - [`Record`]: what analyzers emit through a [`RecordSink`], one variant per group wrapping
//!   the group's record enum; the engine translates records into store rows;
//! - [`Registry`]: the list of built-in analyzers, instantiated once per shard
//!   (registration point: one line per analyzer), with their settings ([`AnalyzerConfig`], one
//!   field per group);
//! - the analyzer modules of every group, one re-export line each (registration point), and
//!   the shared ones: [`classify`], [`credential`], [`services`].
//!
//! [`geo`] (address categories, countries) is re-exported for the engine, which loads the
//! country database shared by every shard ([`AnalyzerConfig::geo`]).
//!
//! The flow layer and the decoder are re-exported ([`flow`], [`dissect`]) so that the engine
//! and analyzers use exactly the types of the trait signatures.

// Captures are hostile input: no panic paths in library code (tests exempted by clippy.toml).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzz;
pub mod record;
pub mod registry;

pub use netsift_analyze_core::{
    Analyzer, AnalyzerId, AppProto, BlobRef, Credential, RecordSink, SecretState, analyzer,
    classify, credential, detect, geo, lift, services,
};
pub use netsift_dissect as dissect;
pub use netsift_flow as flow;
pub use record::Record;
pub use registry::{AnalyzerConfig, Factory, Registry, factory};

// --- group crates: one line per group (record enum, settings, shared types), sorted ---
pub use netsift_analyze_files::{
    AnnouncementKind, FilesConfig, FilesRecord, NtlmPhase, Signing, SmbAnnounce, SmbFile,
    SmbFileDirection, SmbFileStatus, SmbProtocol, SmbRecord, SmbSession,
};
pub use netsift_analyze_local::{LocalConfig, LocalRecord};
pub use netsift_analyze_messaging::{MessagingConfig, MessagingRecord};
pub use netsift_analyze_traffic::{
    FlowSummary, HostSeen, TrafficConfig, TrafficRecord, TrafficSample,
};
pub use netsift_analyze_web::{WebConfig, WebRecord};

// --- analyzer modules: registration point, one line per module, sorted ---
pub use netsift_analyze_files::ftp;
pub use netsift_analyze_files::smb;
pub use netsift_analyze_local::arp;
pub use netsift_analyze_local::ethernet;
pub use netsift_analyze_local::oui;
pub use netsift_analyze_local::ssdp;
pub use netsift_analyze_local::wifi;
pub use netsift_analyze_messaging::ibm_mq;
pub use netsift_analyze_messaging::mqtt;
pub use netsift_analyze_messaging::mqtt_sn;
pub use netsift_analyze_messaging::sip;
pub use netsift_analyze_messaging::telnet;
pub use netsift_analyze_traffic::connections;
pub use netsift_analyze_traffic::core;
pub use netsift_analyze_traffic::credentials;
pub use netsift_analyze_traffic::ports;
pub use netsift_analyze_traffic::servers;
pub use netsift_analyze_web::dns;
pub use netsift_analyze_web::http;
pub use netsift_analyze_web::tls;

// Paths kept from before the split (ADR-034).
pub use netsift_analyze_files::smb::{SmbAnalyzer, SmbConfig};
pub use netsift_analyze_traffic::core::CoreConfig;
pub use netsift_analyze_traffic::credentials::CredentialsAnalyzer;

/// Crate name, used by smoke tests and diagnostics.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(super::CRATE_NAME, "netsift-analyze");
    }
}
