//! Foundation of the analyzers (ADR-034): what every group crate of analyzers shares.
//!
//! - [`analyzer`]: the [`Analyzer`] trait, generic over the record type of a group, the
//!   [`RecordSink`] it emits into, and [`lift`], which turns an analyzer of a group into an
//!   analyzer of the application-wide record type (done by the registry, `netsift-analyze`);
//! - [`bounds`]: memory bounds shared between shards (ADR-023);
//! - [`bytes`]: bounds-checked readers of binary protocols;
//! - [`classify`]: application protocol labels ([`AppProto`]) from flows and well-known ports;
//! - [`credential`]: the [`Credential`] record every protocol emits, and the helpers of the
//!   emitters;
//! - [`detect`]: protocols recognized by content on any port (FTP, SMTP, POP3, IMAP, SIP, LDAP)
//!   and the upgrade of a text protocol to TLS (`STARTTLS`), ADR-056;
//! - [`gss`]: GSS-API tokens of SASL exchanges (NTLMSSP, Kerberos service of an `AP-REQ`) in
//!   LDAP and the mail protocols;
//! - [`ntlmssp`]: NTLMSSP messages and their hashcat lines (SMB, HTTP);
//! - [`services`]: IANA service names of ports (embedded registry);
//! - [`sniff`]: MIME types of extracted contents, from their magic numbers (HTTP, FTP);
//! - `testutil` (feature `test-util`): runs synthetic packets through a flow table into one
//!   analyzer, for the tests of the group crates.
//!
//! [`geo`] (address categories, countries) is re-exported for the analyzers that use it.
//!
//! Group crates depend on this crate only, never on one another: a protocol shared by two
//! groups (NTLM in SMB and HTTP, credentials everywhere) lives here.

// Captures are hostile input: no panic paths in library code (tests exempted by clippy.toml).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod analyzer;
pub mod bounds;
pub mod bytes;
pub mod classify;
pub mod credential;
pub mod detect;
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzz;
pub mod gss;
pub mod ntlmssp;
pub mod services;
pub mod sniff;
#[cfg(any(test, feature = "test-util"))]
pub mod testutil;

pub use analyzer::{Analyzer, AnalyzerId, BlobRef, RecordSink, lift};
pub use classify::AppProto;
pub use credential::{Credential, SecretState};
pub use netsift_geo as geo;
