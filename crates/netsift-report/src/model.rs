//! The report model: everything a report says, read from the session, independent from the output
//! format and from the language (texts are keys, translated by [`crate::i18n`] when the document is
//! composed). The HTML renderer of P5.18 and the PDF renderer of P5.19 start from the same model,
//! through the same document tree ([`crate::doc`]).
//!
//! Every list is bounded (top N, at most [`MAX_EVIDENCE`] proofs per finding...): the size of the
//! model does not grow with the session. Texts that come from the capture are kept as read (never
//! escaped here): the renderers escape them.

use serde::Serialize;

use crate::options::{Lang, ReportKind, Section};

/// Proofs kept per finding (the total count is kept besides).
pub const MAX_EVIDENCE: usize = 10;
/// Rows of a top list.
pub const TOP_N: usize = 10;
/// Source files listed (the others are counted).
pub const MAX_FILES: usize = 25;
/// Anomalies listed (the others are counted by kind).
pub const MAX_ANOMALIES: usize = 20;
/// Credentials listed.
pub const MAX_CREDENTIALS: usize = 50;
/// Points of the traffic chart.
pub const SERIES_POINTS: u32 = 120;
/// Longest text kept from the capture, in characters (longer values end with an ellipsis).
pub const MAX_TEXT: usize = 160;
/// Longest secret printed with `show_credentials`, in characters: a whole `NetNTLMv2` line fits.
pub const MAX_SECRET: usize = 4096;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub kind: ReportKind,
    pub lang: Lang,
    /// Application and version that wrote the report.
    pub generator: String,
    pub generated_at_ns: i64,
    pub session: SessionMeta,
    pub period: Period,
    /// Sections present, in document order.
    pub sections: Vec<Section>,
    pub show_credentials: bool,
    pub volume: Volume,
    /// Bytes over time and per protocol (`None` when the time series is empty).
    pub traffic: Option<TrafficData>,
    /// Findings of the risk rules, most severe first (always computed: the summary lists them).
    pub findings: Vec<Finding>,
    /// Figures of the "What was observed" part of the summary (always computed).
    pub observed: Observed,
    pub sources: Option<Sources>,
    pub hosts: Option<HostsData>,
    /// Protocol sections (web, files, messaging, local) selected, in document order.
    pub modules: Vec<ModuleData>,
    pub indicators: Option<Indicators>,
    pub credentials: Option<CredentialsData>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionMeta {
    pub id: String,
    pub name: String,
    /// `ready` or `incomplete` (an interrupted import: the report says so).
    pub state: String,
    /// Names of the source files or folders (never their full path), at most [`MAX_FILES`].
    pub sources: Vec<String>,
}

/// Period of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Period {
    /// First and last packet of the session.
    pub session_first_ns: Option<i64>,
    pub session_last_ns: Option<i64>,
    /// Range asked for, `[from, to)`; `None`: the whole session.
    pub range_from_ns: Option<i64>,
    pub range_to_ns: Option<i64>,
}

impl Period {
    /// First and last instants covered by the report (the range clipped to the session).
    pub fn bounds(&self) -> Option<(i64, i64)> {
        let (first, last) = self.session_first_ns.zip(self.session_last_ns)?;
        match self.range_from_ns.zip(self.range_to_ns) {
            None => Some((first, last)),
            Some((from, to)) => {
                let a = first.max(from);
                let b = last.min(to.saturating_sub(1));
                (a <= b).then_some((a, b))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Volume {
    pub packets: u64,
    /// On-wire bytes.
    pub bytes: u64,
    /// Flows active in the period.
    pub flows: u64,
    /// Hosts active in the period.
    pub hosts: u64,
    /// Of which with a public address.
    pub public_hosts: u64,
    /// Whole session: source files and anomalies are not filtered by the range (ADR-030).
    pub chunks: u64,
    pub anomalies: u64,
}

/// A label and a count (bytes, occurrences...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Count {
    pub label: String,
    pub value: u64,
}

impl Count {
    pub fn new(label: impl Into<String>, value: u64) -> Self {
        Self {
            label: label.into(),
            value,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrafficData {
    /// Start of the first bucket and width of every bucket, seconds.
    pub start_s: i64,
    pub step_s: i64,
    /// Bytes per bucket, at most [`SERIES_POINTS`].
    pub bytes: Vec<u64>,
    /// Bytes per protocol label (`dns`, `http`...), largest first, the tail folded into `other`.
    pub protocols: Vec<Count>,
    /// Bytes per bucket of the [`SERIES_PROTOCOLS`] largest protocols, largest first, the others
    /// folded into `other` (same buckets as `bytes`, whose values they sum to).
    pub series: Vec<ProtocolSeries>,
}

/// Protocols of the traffic chart before `other`.
pub const SERIES_PROTOCOLS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtocolSeries {
    /// Protocol label, or `other`.
    pub label: String,
    pub bytes: Vec<u64>,
}

/// A few figures across the protocols, for a reader who does not read the tables.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Observed {
    /// Distinct names asked to DNS servers.
    pub dns_names: u64,
    /// Distinct server names reached (TLS server names and HTTP hosts).
    pub server_names: u64,
    pub documents: u64,
    pub document_bytes: u64,
    pub credentials: u64,
    pub plaintext_credentials: u64,
    /// Modules analyzed with at least one figure above zero in the period, and their main count.
    pub modules: Vec<(Module, u64)>,
}

// ---------------------------------------------------------------------------------------------
// Findings

/// Severity of a finding, most severe first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Identifier of a risk rule ([`crate::rules`]); stable, written in the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleId {
    CleartextCredentials,
    CrackableHashes,
    CleartextRemoteAccess,
    ObsoleteTls,
    WeakCipher,
    CertificateIssues,
    PortScan,
    SipScanner,
    UnusualPort,
    MqttNoAuth,
    MqttSnPublic,
    IbmMqSystemChannel,
    MisleadingDocument,
    Smb1,
    SmbExecutableWrite,
    ArpConflict,
}

impl RuleId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CleartextCredentials => "cleartext-credentials",
            Self::CrackableHashes => "crackable-hashes",
            Self::CleartextRemoteAccess => "cleartext-remote-access",
            Self::ObsoleteTls => "obsolete-tls",
            Self::WeakCipher => "weak-cipher",
            Self::CertificateIssues => "certificate-issues",
            Self::PortScan => "port-scan",
            Self::SipScanner => "sip-scanner",
            Self::UnusualPort => "unusual-port",
            Self::MqttNoAuth => "mqtt-no-auth",
            Self::MqttSnPublic => "mqtt-sn-public",
            Self::IbmMqSystemChannel => "ibm-mq-system-channel",
            Self::MisleadingDocument => "misleading-document",
            Self::Smb1 => "smb1",
            Self::SmbExecutableWrite => "smb-executable-write",
            Self::ArpConflict => "arp-conflict",
        }
    }
}

/// What a rule found: how many items matched and the first [`MAX_EVIDENCE`] of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule: RuleId,
    pub severity: Severity,
    /// Items that matched (flows, sessions, objects, sources...), all of them.
    pub total: u64,
    /// Items among them whose secret is an access token (rule `cleartext-credentials`; 0 for the
    /// other rules): the finding then says so and recommends revoking the tokens.
    #[serde(skip_serializing_if = "is_zero")]
    pub tokens: u64,
    pub evidence: Vec<Evidence>,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "signature of serde's skip_serializing_if"
)]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// One proof: where to look in the capture (frame, flow) and what was seen.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Evidence {
    /// Global frame number of a packet (the first one is 0, as in the application).
    pub frame: Option<u64>,
    /// Flow id: the frame number of the first packet of the flow (ADR-022).
    pub flow: Option<u64>,
    pub ts_ns: Option<i64>,
    /// Client or source, `ip` or `ip:port`.
    pub source: Option<String>,
    /// Server or target.
    pub target: Option<String>,
    pub facts: Vec<Fact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fact {
    pub key: FactKey,
    pub value: String,
}

/// Name of a detail of a proof (translated by [`crate::i18n`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FactKey {
    Protocol,
    Kind,
    User,
    Version,
    Cipher,
    ServerName,
    Issues,
    Attempts,
    Hosts,
    Ports,
    Tool,
    Service,
    Port,
    ClientId,
    Channel,
    QueueManager,
    File,
    Format,
    DeclaredType,
    Mac,
    Dialect,
    Login,
    Share,
}

// ---------------------------------------------------------------------------------------------
// Sources

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sources {
    pub chunks: u64,
    /// Chunks read by the import (`ok`, `truncated`).
    pub chunks_read: u64,
    /// Size of the source files on disk.
    pub file_bytes: u64,
    /// Chunks per status (`ok`, `truncated`, `duplicate`, `ignored`).
    pub statuses: Vec<Count>,
    pub link_types: Vec<u32>,
    /// False when the packets were not read in timestamp order (`netsift_store::query::read_in_time_order`).
    pub read_in_time_order: bool,
    pub files: Vec<ChunkLine>,
    /// Anomalies per kind, whole session.
    pub anomalies: Vec<Count>,
    /// First anomalies in time order.
    pub anomaly_examples: Vec<AnomalyLine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChunkLine {
    pub seq: Option<i64>,
    /// File name only.
    pub name: String,
    pub format: Option<String>,
    /// Codec detected from the content (`none`, `gzip`, `zstd`, `lz4`), `compressed` for a
    /// compressed chunk of a session imported before the codec was recorded whose name gave none,
    /// absent when the file was not read.
    pub codec: Option<String>,
    pub status: String,
    pub packets: u64,
    pub file_size: u64,
    pub first_ns: Option<i64>,
    pub last_ns: Option<i64>,
    /// Hex SHA-256 of the first 64 KiB, recorded at import.
    pub head_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnomalyLine {
    pub kind: String,
    pub ts_ns: Option<i64>,
    /// Name of the file concerned.
    pub file: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Traffic

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostsData {
    /// Active hosts per address category (`private`, `public`...).
    pub categories: Vec<Count>,
    /// Active public hosts per country (ISO code).
    pub countries: Vec<Count>,
    pub top_hosts: Vec<HostLine>,
    pub conversations: Vec<ConversationLine>,
    pub flows: Vec<FlowLine>,
    /// Flows per application protocol.
    pub app_protocols: Vec<Count>,
    /// Flows per server port (TCP and UDP together, port 0 left out), [`TOP_N`] most used.
    pub server_ports: Vec<Count>,
    pub servers: Vec<ServerLine>,
    pub open_ports: Vec<PortLine>,
    /// Open ports in the period (all of them; `open_ports` lists the first).
    pub open_port_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostLine {
    pub ip: String,
    pub name: Option<String>,
    pub country: Option<String>,
    pub category: Option<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConversationLine {
    pub client: String,
    pub server: String,
    pub bytes: u64,
    pub packets: u64,
    pub flows: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlowLine {
    pub id: u64,
    pub transport: String,
    pub client: String,
    pub server: String,
    pub app_proto: Option<String>,
    pub bytes: u64,
    pub packets: u64,
    pub first_ns: i64,
    pub last_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServerLine {
    pub role: String,
    pub ip: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortLine {
    pub ip: String,
    pub transport: String,
    pub port: u16,
    pub service: Option<String>,
    pub detected: Option<String>,
    pub banner: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Protocol sections

/// A protocol section of the technical report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Module {
    Dns,
    Http,
    Tls,
    Smb,
    SmbFiles,
    Ftp,
    Documents,
    Mqtt,
    MqttSn,
    IbmMq,
    Sip,
    Telnet,
    Arp,
    Ethernet,
    Ssdp,
}

impl Module {
    /// Section of the report the module belongs to (the groups of tabs of ADR-033).
    pub fn section(self) -> Section {
        match self {
            Self::Dns | Self::Http | Self::Tls => Section::Web,
            Self::Smb | Self::SmbFiles | Self::Ftp | Self::Documents => Section::Files,
            Self::Mqtt | Self::MqttSn | Self::IbmMq | Self::Sip | Self::Telnet => {
                Section::Messaging
            }
            Self::Arp | Self::Ethernet | Self::Ssdp => Section::Local,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleData {
    pub module: Module,
    /// False when the session predates the analyzer (its tables were added after the import,
    /// ADR-013): the report says "not analyzed" rather than "nothing seen".
    pub analyzed: bool,
    pub metrics: Vec<Metric>,
    pub lists: Vec<TopList>,
}

impl ModuleData {
    /// True when at least one figure is not zero: a module can have seen something without its
    /// main item (MQTT over TLS only, SMB host announcements without sessions...).
    pub fn seen(&self) -> bool {
        self.metrics.iter().any(|m| m.value > 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Metric {
    pub key: MetricKey,
    pub value: u64,
}

/// Name of a figure of a protocol section (translated by [`crate::i18n`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKey {
    DnsMessages,
    DnsNames,
    DnsErrors,
    DnsUnanswered,
    HttpTransactions,
    HttpHosts,
    HttpClientErrors,
    HttpServerErrors,
    TlsSessions,
    TlsServerNames,
    TlsObsolete,
    TlsWeakCiphers,
    TlsCertificateIssues,
    SmbSessions,
    SmbAccounts,
    SmbUnsigned,
    SmbAnnouncements,
    SmbFiles,
    SmbFilesRead,
    SmbFilesWritten,
    SmbFilesStored,
    SmbFilesIncomplete,
    SmbFileBytes,
    SmbEncryptedSessions,
    FtpSessions,
    FtpLogins,
    FtpDownloads,
    FtpUploads,
    DocumentObjects,
    DocumentBytes,
    DocumentMismatches,
    MqttConnections,
    MqttBrokers,
    MqttAnonymous,
    MqttTopics,
    MqttWebSocket,
    MqttTlsSessions,
    MqttSnSessions,
    MqttSnGateways,
    MqttSnClients,
    MqttSnPublished,
    MqttSnRejected,
    MqttSnConnectionless,
    IbmMqConnections,
    IbmMqQueueManagers,
    IbmMqSystemChannels,
    IbmMqRejected,
    IbmMqMessages,
    IbmMqTlsSessions,
    SipMessages,
    SipDialogs,
    SipScannerMessages,
    TelnetSessions,
    TelnetLogins,
    ArpMessages,
    ArpBindings,
    ArpConflicts,
    EthernetMacs,
    EthernetVendors,
    EthernetVlans,
    SsdpMessages,
    SsdpDevices,
}

impl MetricKey {
    /// True for a size in bytes (formatted as such), false for a count.
    pub fn is_bytes(self) -> bool {
        matches!(self, Self::DocumentBytes | Self::SmbFileBytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TopList {
    pub key: ListKey,
    pub rows: Vec<Count>,
}

/// Name of a top list of a protocol section (translated by [`crate::i18n`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKey {
    DnsNames,
    DnsServers,
    DnsCodes,
    HttpHosts,
    HttpUserAgents,
    HttpStatus,
    TlsVersions,
    TlsServerNames,
    SmbDialects,
    SmbServers,
    SmbFileShares,
    SmbFilePaths,
    FtpServers,
    FtpFiles,
    DocumentFormats,
    DocumentSources,
    MqttBrokers,
    MqttTopics,
    MqttTlsBrokers,
    MqttSnGateways,
    MqttSnTopics,
    IbmMqChannels,
    IbmMqQueueManagers,
    IbmMqQueues,
    SipUserAgents,
    SipMethods,
    TelnetServers,
    ArpSenders,
    EthernetVendors,
    SsdpServers,
}

// ---------------------------------------------------------------------------------------------
// Indicators and credentials

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Indicators {
    /// Public addresses by bytes exchanged.
    pub public_ips: Vec<IpIndicator>,
    /// Names asked to DNS servers, by queries.
    pub dns_names: Vec<Count>,
    /// Server names of TLS handshakes, by sessions.
    pub server_names: Vec<Count>,
    /// HTTP `Host` values, by transactions.
    pub http_hosts: Vec<Count>,
    /// TLS client fingerprints, by sessions.
    pub ja3: Vec<Count>,
    pub ja4: Vec<Count>,
    pub certificates: Vec<CertificateLine>,
    /// Extracted files (documents and transfers), largest first.
    pub files: Vec<FileLine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IpIndicator {
    pub ip: String,
    pub country: Option<String>,
    pub name: Option<String>,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertificateLine {
    pub sha256: String,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_after_ns: Option<i64>,
    pub sessions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileLine {
    pub sha256: String,
    pub name: Option<String>,
    pub format: Option<String>,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialsData {
    pub total: u64,
    pub plaintext: u64,
    pub recoverable: u64,
    pub by_protocol: Vec<Count>,
    pub items: Vec<CredentialLine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialLine {
    pub protocol: String,
    pub kind: String,
    /// `plaintext`, `recoverable` or `metadata-only`.
    pub state: String,
    pub client: Option<String>,
    pub server: Option<String>,
    pub username: Option<String>,
    pub domain: Option<String>,
    /// What the secret is: its label, and whether the report may print it.
    pub secret_kind: SecretKind,
    /// True when a secret was captured (plain text or recovery line).
    pub has_secret: bool,
    /// The secret itself, only when the report was asked with `show_credentials`, and only for a
    /// printable kind ([`SecretKind::printable`]).
    pub secret: Option<String>,
    pub flow: Option<u64>,
    pub first_ns: i64,
    pub seen: u64,
}

/// What the secret of a credential is ([`crate::collect::credentials`] tells them apart, from a
/// fixed list of the types the analyzers emit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretKind {
    /// A password typed by someone (FTP, HTTP Basic, forms, mail, LDAP, MQTT, Telnet...), or the
    /// recovery line of one (NTLM): printed with `show_credentials`.
    Password,
    /// An access token (SIP bearer, OAuth token response, token sent as an MQTT user name): never
    /// printed, even with `show_credentials`. Whoever holds it is authenticated until it expires,
    /// and revoking it needs no copy of it (ADR-070).
    Token,
    /// Another shared secret (SNMP community string): printed with `show_credentials`.
    Other,
    /// A type the report does not know (an analyzer newer than its list): never printed, so that
    /// a new kind of token is not printed by default.
    Unknown,
}

impl SecretKind {
    /// Code written by the credentials query.
    pub fn from_code(code: &str) -> Self {
        match code {
            "password" => Self::Password,
            "token" => Self::Token,
            "other" => Self::Other,
            _ => Self::Unknown,
        }
    }

    pub fn as_code(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Token => "token",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }

    /// Whether `show_credentials` prints a secret of this kind.
    pub fn printable(self) -> bool {
        matches!(self, Self::Password | Self::Other)
    }
}

// ---------------------------------------------------------------------------------------------
// Bounded text

/// `s` cut to [`MAX_TEXT`] characters (an ellipsis marks the cut).
pub fn bounded(s: &str) -> String {
    bounded_to(s, MAX_TEXT)
}

pub fn bounded_to(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s.to_owned(),
        Some((i, _)) => {
            let mut out = s.get(..i).unwrap_or_default().to_owned();
            out.push('\u{2026}');
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_cuts_on_characters() {
        assert_eq!(bounded_to("abc", 3), "abc");
        assert_eq!(bounded_to("abcd", 3), "abc\u{2026}");
        assert_eq!(bounded_to("éàüé", 2), "éà\u{2026}");
    }

    #[test]
    fn period_bounds_clip_the_range() {
        let p = Period {
            session_first_ns: Some(10),
            session_last_ns: Some(100),
            range_from_ns: Some(50),
            range_to_ns: Some(1000),
        };
        assert_eq!(p.bounds(), Some((50, 100)));
        let disjoint = Period {
            range_from_ns: Some(200),
            range_to_ns: Some(300),
            ..p
        };
        assert_eq!(disjoint.bounds(), None);
        let whole = Period {
            range_from_ns: None,
            range_to_ns: None,
            ..p
        };
        assert_eq!(whole.bounds(), Some((10, 100)));
    }
}
