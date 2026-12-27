//! Credentials, the one record shape every protocol analyzer emits for authentication material
//! (`Credential` variant of each group's record enum), and the helpers shared by the emitters.
//! Generic by design so the Credentials tab only has to aggregate (`credentials` table).
//! Sensitive: never logged, masked in the UI (see `docs/specs/credentials.md`).
//!
//! - [`json`]: secrets of JSON bodies masked before storage, and their fields.
//! - [`jwt`]: non-secret claims of a JSON Web Token (bearer tokens).
//! - [`markup`]: secrets of XML, GraphQL and free text bodies masked before storage.
//! - [`text`]: bounded line splitting, bounded strings, base64.
//! - [`token`]: tokens sent where a user name is expected.
//! - [`uri`]: secrets of URIs and parameter lists masked before storage.

pub mod json;
pub mod jwt;
pub mod markup;
pub mod text;
pub mod token;
pub mod uri;

use std::fmt;

use netsift_flow::{Endpoint, FlowId, FlowKey};

/// Most credentials emitted for one flow (a brute-force session stays bounded).
pub const MAX_PER_FLOW: usize = 128;

/// A credential with the common fields of a flow and no secret yet.
pub fn base_credential(
    protocol: &'static str,
    kind: &'static str,
    id: FlowId,
    key: &FlowKey,
    ts: i64,
    state: SecretState,
) -> Credential {
    Credential {
        source_protocol: protocol,
        kind,
        flow_id: Some(id),
        client: Some(key.client),
        server: Some(key.server),
        ts,
        username: None,
        domain: None,
        workstation: None,
        secret_state: state,
        secret: None,
        hashcat_mode: None,
        hashcat_line: None,
        details: Vec::new(),
    }
}

/// How much of a credential's secret the capture exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretState {
    /// The secret itself is in the capture (clear text).
    Plaintext,
    /// Not the secret, but material from which it can be recovered offline (NTLM hashes...).
    Recoverable,
    /// Only non-secret metadata was observed.
    MetadataOnly,
}

impl SecretState {
    /// Stable label (`docs/specs/credentials.md`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Recoverable => "recoverable",
            Self::MetadataOnly => "metadata-only",
        }
    }
}

/// A credential (or offline-recoverable material) seen in the capture.
///
/// Stored in the `credentials` table (ADR-019), folded per identical credential (same protocol,
/// type, client, server, identity and secret). The SMB view keeps its own non-secret metadata in
/// `smb_sessions`.
///
/// Sensitive fields (`secret`, `hashcat_line`) are never logged: [`fmt::Debug`] redacts them.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    /// Emitting protocol, lower case (`smb`, `http`, `ftp`, `smtp`, `pop3`, `imap`, `ldap`,
    /// `snmp`, `sip`, `mqtt`).
    pub source_protocol: &'static str,
    /// Credential type, lower case: `ntlmv1`, `ntlmv2`, `ntlm` (no crackable line), `http-basic`,
    /// `http-form`, `ftp`, `mail`, `ldap`, `snmp`, `sip-digest`, `mqtt`.
    pub kind: &'static str,
    /// Flow the credential belongs to, when it comes from a tracked flow.
    pub flow_id: Option<FlowId>,
    pub client: Option<Endpoint>,
    pub server: Option<Endpoint>,
    pub ts: i64,
    /// User name (account), when observed.
    pub username: Option<String>,
    /// Domain or realm, when observed.
    pub domain: Option<String>,
    /// Workstation / host name, when observed.
    pub workstation: Option<String>,
    pub secret_state: SecretState,
    /// The secret itself, for `plaintext` credentials (never for NTLM). Masked in the UI.
    pub secret: Option<String>,
    /// hashcat mode number for offline recovery, when applicable (5500 `NetNTLMv1`, 5600 v2,
    /// 16400 CRAM-MD5).
    pub hashcat_mode: Option<u32>,
    /// Ready-to-crack hashcat line, for `recoverable` credentials. Masked in the UI.
    pub hashcat_line: Option<String>,
    /// Extra non-secret context as ordered key/value pairs (SMB dialect, server challenge, SASL
    /// mechanism, `result` = `accepted` / `rejected`...).
    pub details: Vec<(String, String)>,
}

impl fmt::Debug for Credential {
    /// Redacts `secret` and `hashcat_line` so a credential can never leak through logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redact = |o: &Option<String>| o.as_ref().map(|_| "<redacted>");
        f.debug_struct("Credential")
            .field("source_protocol", &self.source_protocol)
            .field("kind", &self.kind)
            .field("flow_id", &self.flow_id)
            .field("client", &self.client)
            .field("server", &self.server)
            .field("ts", &self.ts)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("workstation", &self.workstation)
            .field("secret_state", &self.secret_state)
            .field("secret", &redact(&self.secret))
            .field("hashcat_mode", &self.hashcat_mode)
            .field("hashcat_line", &redact(&self.hashcat_line))
            .field("details", &self.details)
            .finish()
    }
}
