//! Records of the web group, assembled into `Record::Web` by the registry.

pub use netsift_analyze_core::credential::{Credential, SecretState};

/// One record of an analyzer of the web group.
///
/// [`Credential`] is not boxed, as in the application-wide `Record` before ADR-034: the other
/// groups and `Record` itself are as large, and credentials are rare.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum WebRecord {
    // --- registration point: one variant per record type, sorted alphabetically ---
    /// HTTP Basic, form and NTLM credentials (`http` analyzer), see [`Credential`].
    Credential(Credential),
    /// A DNS, mDNS, LLMNR or NBNS transaction (`dns` analyzer).
    Dns(Box<crate::dns::DnsTransaction>),
    /// An HTTP request and its response (`http` analyzer), boxed: much larger than the others.
    Http(Box<crate::http::HttpTransaction>),
    /// One TLS session (`tls` analyzer).
    Tls(Box<crate::tls::TlsSession>),
    /// Handshakes a shard did not follow for lack of room (`tls` analyzer).
    TlsUnfollowed(u64),
}
