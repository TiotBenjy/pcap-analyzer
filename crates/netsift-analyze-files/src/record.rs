//! Records of the file transfer group, assembled into `Record::Files` by the registry.

use std::net::IpAddr;

use netsift_flow::{Endpoint, FlowId};

pub use netsift_analyze_core::credential::{Credential, SecretState};

/// One record of an analyzer of the file transfer group.
#[derive(Debug, Clone, PartialEq)]
pub enum FilesRecord {
    // --- registration point: one variant per record type, sorted alphabetically ---
    /// NTLM authentications seen by the `smb` analyzer, see [`Credential`].
    Credential(Credential),
    /// `ftp`: transcript line, transfer or control session.
    Ftp(crate::ftp::FtpRecord),
    /// SMB / NetBIOS browser announcement or SMB session (negotiation + NTLM auth metadata).
    Smb(SmbRecord),
}

/// A record of the `smb` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmbRecord {
    /// NetBIOS browser announcement (UDP 138, `\MAILSLOT\BROWSE`).
    Announce(SmbAnnounce),
    /// SMB session over TCP (139/445): negotiation and NTLM authentication metadata.
    Session(SmbSession),
}

/// Browser announcement kind (MS-BRWS 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnouncementKind {
    Host,
    LocalMaster,
    Domain,
}

impl AnnouncementKind {
    /// Stable label stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::LocalMaster => "local_master",
            Self::Domain => "domain",
        }
    }
}

/// A NetBIOS browser announcement (`smb_announces`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbAnnounce {
    pub ts: i64,
    /// Address that sent the announcement.
    pub src_ip: IpAddr,
    pub kind: AnnouncementKind,
    /// Announced server (NetBIOS computer) name.
    pub server_name: String,
    /// NetBIOS destination the announcement was addressed to (workgroup/domain, suffix text).
    pub dst_name: String,
    /// Announced OS major/minor version.
    pub os_major: u8,
    pub os_minor: u8,
    /// Human-readable OS label derived from the version (donut of the SMB view).
    pub os_label: String,
    /// `SV_TYPE_*` server-role bit field.
    pub server_type: u32,
    pub comment: String,
}

/// SMB dialect family of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmbProtocol {
    Smb1,
    Smb2,
}

impl SmbProtocol {
    /// Stable label stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smb1 => "smb1",
            Self::Smb2 => "smb2",
        }
    }
}

/// Message signing posture negotiated by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signing {
    /// Signing not offered.
    Disabled,
    /// Signing enabled but not required.
    Enabled,
    /// Signing required.
    Required,
    /// Not observed.
    Unknown,
}

impl Signing {
    /// Stable label stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Enabled => "enabled",
            Self::Required => "required",
            Self::Unknown => "unknown",
        }
    }
}

/// Highest NTLMSSP message reached in a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtlmPhase {
    Negotiate,
    Challenge,
    Authenticate,
}

impl NtlmPhase {
    /// Stable label stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Negotiate => "negotiate",
            Self::Challenge => "challenge",
            Self::Authenticate => "authenticate",
        }
    }
}

/// One SMB session over TCP (`smb_sessions`), merged by flow id. Non-secret metadata only; the
/// NTLM secret material is emitted separately as a [`Credential`] (Credentials tab).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbSession {
    pub flow_id: FlowId,
    pub client: Endpoint,
    pub server: Endpoint,
    pub first_ts: i64,
    pub last_ts: i64,
    pub protocol: SmbProtocol,
    /// Negotiated dialect label (`SMB 2.1`, `SMB 3.1.1`, `NT LM 0.12`...), when seen.
    pub dialect: Option<String>,
    pub signing: Signing,
    /// Server GUID advertised in the SMB2 negotiate response.
    pub server_guid: Option<[u8; 16]>,
    /// NTLM account domain (from AUTHENTICATE), when an NTLM exchange was seen.
    pub domain: Option<String>,
    pub account: Option<String>,
    pub workstation: Option<String>,
    pub ntlm_phase: Option<NtlmPhase>,
}
