//! Rows written by the batched writer: the core rows and the enum of every record.
//!
//! [`StoreRecord`] has one variant per table family. `netsift-engine` translates the analyzers'
//! `Record` enum into it. Each row type lives in the crate of its group of tabs
//! (`netsift-store-<group>`) with its [`WriteRecord`] implementation (table name and insert); an
//! analyzer that adds tables (migration `NNNN_<name>.sql` in `netsift-store-core`) adds **one
//! line** in the sorted zone of [`store_records!`] (ADR-036). Merge rules of the core tables:
//! [`netsift_store_core::records`].

use netsift_store_core::Connection;
pub use netsift_store_core::records::*;

/// Declares [`StoreRecord`] and its [`WriteRecord`] implementation from its variants: one line
/// per variant, each writing its row with the row's own implementation.
macro_rules! store_records {
    ($($(#[$doc:meta])* $variant:ident($row:ty),)*) => {
        /// One row (or one upsert) for the writer.
        #[derive(Debug, Clone, PartialEq)]
        #[non_exhaustive]
        pub enum StoreRecord {
            $($(#[$doc])* $variant($row),)*
        }

        impl WriteRecord for StoreRecord {
            fn kind(&self) -> &'static str {
                match self {
                    $(Self::$variant(r) => WriteRecord::kind(r),)*
                }
            }

            fn insert(&self, conn: &Connection) -> netsift_store_core::Result<()> {
                match self {
                    $(Self::$variant(r) => WriteRecord::insert(r, conn),)*
                }
            }
        }
    };
}

store_records! {
    // --- core ---
    /// Upsert of a `meta` key (last value wins; single producer).
    Meta(MetaRow),
    /// Upsert of a chunk by `id` (the whole row is replaced; single producer).
    Chunk(ChunkRow),
    /// New anomaly.
    Anomaly(AnomalyRow),
    /// Additive upsert of a `(bucket_s, proto)` counter.
    Timeseries(TimeseriesRow),
    /// Commutative merging upsert of a host by IP.
    Host(HostRow),
    /// Commutative merging upsert of a flow by `id`.
    Flow(FlowRow),
    // --- analyzers: one variant per table family, sorted alphabetically ---
    /// New ARP message, folded into its binding (`arp_*`, see [`crate::arp`]).
    Arp(Box<crate::arp::ArpRow>),
    /// Additive upsert of a conversation by (client, server) (`connections`).
    Conversation(crate::connections::ConversationRow),
    /// Commutative merging upsert of a credential by fingerprint (`credentials`), boxed: wide.
    Credential(Box<crate::credentials::CredentialRow>),
    /// New DNS transaction (`dns_messages`, see [`crate::dns`]).
    Dns(Box<crate::dns::DnsRow>),
    /// Additive upsert of an address, pair, EtherType or VLAN stack (`ethernet`).
    Ethernet(crate::ethernet::EthernetRow),
    /// New FTP session, transcript line or transfer (`ftp_*`, see [`crate::ftp`]), boxed: wide.
    Ftp(Box<crate::ftp::FtpRow>),
    /// Additive upsert of the traffic of a host (`connections`).
    HostTraffic(crate::connections::HostTrafficRow),
    /// New HTTP transaction with its headers (`http_*`), boxed: much larger than the others.
    Http(Box<crate::http::HttpRow>),
    /// New IBM MQ connection, operation or object aggregate (`mq_*`), boxed: wide.
    IbmMq(Box<crate::ibm_mq::IbmMqRow>),
    /// New MQTT connection, packet, topic aggregate or subscription (`mqtt_*`), boxed: wide.
    Mqtt(Box<crate::mqtt::MqttRow>),
    /// New MQTT-SN session, message, topic table entry, subscription, topic or discovery
    /// aggregate (`mqttsn_*`), boxed: wide.
    MqttSn(Box<crate::mqtt_sn::MqttSnRow>),
    /// Commutative merging upsert of an open port (`ports`).
    OpenPort(crate::ports::OpenPortRow),
    /// DHCP message, NTP response or KDC reply (`servers`, see [`crate::servers`]).
    Server(crate::servers::ServerRow),
    /// New SIP message (`sip_messages`; dialogs are built by the step `sip`).
    Sip(Box<crate::sip::SipRow>),
    /// New run of RTP packets of a UDP flow (`sip_rtp_runs`, exact counts of each call).
    SipRtp(crate::sip::SipRtpRunRow),
    // The SMB rows are boxed: they are wide (many optional text fields) and would otherwise
    // dominate the size of every `StoreRecord` (and of the writer's messages).
    /// New NetBIOS browser announcement (`smb_announces`).
    SmbAnnounce(Box<crate::smb::SmbAnnounceRow>),
    /// One direction of a file read or written over SMB2/3 (`smb_files`).
    SmbFile(Box<crate::smb::SmbFileRow>),
    /// Commutative merging upsert of an SMB session by flow id (`smb_sessions`).
    SmbSession(Box<crate::smb::SmbSessionRow>),
    /// New SSDP datagram, folded into its device (`ssdp_messages`, `ssdp_devices`).
    Ssdp(Box<crate::ssdp::SsdpRow>),
    /// One Telnet connection with its transcript (`telnet_sessions`), boxed: wide.
    Telnet(Box<crate::telnet::TelnetRow>),
    /// One TLS session with its hellos and certificates (`tls_*` tables).
    Tls(Box<crate::tls::TlsSessionRow>),
    /// Handshakes a shard did not follow, added to `meta` (see [`crate::tls::META_UNFOLLOWED`]).
    TlsUnfollowed(crate::tls::TlsUnfollowedRow),
    /// Additive upsert of a Wi-Fi access point, probe request, broadcast sender or client link
    /// (`wifi_*`, see [`crate::wifi`]).
    Wifi(Box<crate::wifi::WifiRow>),
}

impl StoreRecord {
    /// Stable name of the record type, key of [`crate::WriterStats::rows`].
    pub fn kind(&self) -> &'static str {
        WriteRecord::kind(self)
    }
}
