//! The `sip` analyzer: SIP messages over UDP, TCP and WebSocket (`netsift_dissect::sip`), the
//! media they announce in SDP, the user agents of known SIP scanners, and the Digest and Bearer
//! authorizations of requests (emitted as [`MessagingRecord::Credential`](crate::MessagingRecord::Credential)).
//!
//! - [`analyzer`]: the [`Analyzer`](crate::Analyzer) implementation, one record per message;
//! - [`rtp`]: RTP runs per SSRC, for the exact byte counts of each call;
//! - [`scanner`]: user agents of SIP scanning tools;
//! - `ws`: SIP over WebSocket (RFC 7118).
//!
//! Dialogs and calls (messages grouped by Call-ID, which cross flows and shards) are built by the
//! store at the end of the import (`netsift_store::sip`).

mod analyzer;
pub mod rtp;
pub mod scanner;
mod ws;

pub use analyzer::{SIP_PORT, SipAnalyzer, SipBearer, SipConfig, SipRecord, SipTransport};
pub use rtp::SipRtpRun;

#[cfg(test)]
mod tests;
