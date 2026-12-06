//! Analyzers of the file transfer group (ADR-034): SMB and FTP, with the files they carry.
//!
//! - [`ftp`]: FTP control sessions (transcripts), data connections and transferred files;
//! - [`smb`]: NetBIOS browser announcements, SMB negotiation and NTLMSSP, files read and written
//!   over SMB2/3.
//!
//! Every analyzer emits [`FilesRecord`]s and is built from [`FilesConfig`]; the registry
//! (`netsift-analyze`) lifts them into the application-wide record type.

// Captures are hostile input: no panic paths in library code (tests exempted by clippy.toml).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod ftp;
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzz;
pub mod record;
pub mod smb;

use netsift_analyze_core::analyzer;

pub use record::{
    AnnouncementKind, FilesRecord, NtlmPhase, Signing, SmbAnnounce, SmbFile, SmbFileDirection,
    SmbFileStatus, SmbProtocol, SmbRecord, SmbSession,
};

/// Settings of the analyzers of the group: one field per analyzer that has settings, sorted.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct FilesConfig {
    pub ftp: ftp::FtpConfig,
    pub smb: smb::SmbConfig,
}

impl FilesConfig {
    /// Prepares one import by `shards` shards (see `AnalyzerConfig::for_import`): each analyzer
    /// whose bounds are shared between shards takes its share (registration point: one line per
    /// analyzer, sorted).
    pub fn for_import(&mut self, shards: usize) {
        self.ftp.for_import(shards);
        self.smb.for_import(shards);
    }
}
