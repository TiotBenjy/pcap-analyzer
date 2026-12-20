//! Entry points of the cargo-fuzz targets (`fuzz/`, feature `fuzzing`, never enabled by the
//! application). They reach parsers that are private to their module without widening the
//! public API: each function runs parsers on arbitrary bytes and drops what they return. Each
//! lives in the crate of its parser (ADR-034) and is re-exported here, the path used by `fuzz/`.
//!
//! The analyzers themselves are fuzzed through their public [`crate::Analyzer`] interface; only
//! the pure parsers below need this door.

// --- one line per entry point, sorted ---
pub use netsift_analyze_core::fuzz::credential_text;
pub use netsift_analyze_core::fuzz::gss;
pub use netsift_analyze_core::fuzz::ntlmssp;
pub use netsift_analyze_files::fuzz::connection_input as smb_connection_input;
pub use netsift_analyze_files::fuzz::smb;
pub use netsift_analyze_traffic::fuzz::snmp;
pub use netsift_analyze_web::fuzz::http_auth;
