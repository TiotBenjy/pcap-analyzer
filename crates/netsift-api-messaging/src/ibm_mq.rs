//! IBM MQ view routes (`docs/specs/ibm-mq.md`): statistics, connections and their transcript,
//! queue managers, queues, messages, signals and TLS sessions.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/ibm-mq/stats` | [`IbmMqStats`] |
//! | GET | `/sessions/{id}/ibm-mq/connections` | [`Page`]`<`[`MqConnectionInfo`]`>` |
//! | GET | `/sessions/{id}/ibm-mq/connections/{flow}` | [`MqConnectionDetail`] |
//! | GET | `/sessions/{id}/ibm-mq/connections/{flow}/operations` | [`Page`]`<`[`MqOperationInfo`]`>` |
//! | GET | `/sessions/{id}/ibm-mq/queue-managers` | [`Page`]`<`[`MqQueueManagerInfo`]`>` |
//! | GET | `/sessions/{id}/ibm-mq/queues` | [`Page`]`<`[`MqQueueInfo`]`>` |
//! | GET | `/sessions/{id}/ibm-mq/messages` | [`Page`]`<`[`MqOperationInfo`]`>` |
//! | GET | `/sessions/{id}/ibm-mq/signals` | `Vec<`[`MqSignal`]`>` |
//! | GET | `/sessions/{id}/ibm-mq/tls` | [`Page`]`<`[`MqTlsSessionInfo`]`>` |
//!
//! Time range (ADR-030): connections, queue managers, queues and signals are folded rows that
//! overlap the range (counters of whole rows); operations, messages and TLS sessions are point
//! records. The detail of a connection is not filtered and is the only route that carries a
//! password, masked by the UI. The labels of codes (reason, call, types, platform) are those
//! stored at import (ADR-033: no table here). Message excerpts are rendered as hexadecimal and
//! escaped text, never interpreted.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::contract::Page;
use netsift_api_core::endpoint::{AddressCategory, Endpoint};
use netsift_api_core::extract::ApiQuery;
use netsift_api_core::range::ApiRange;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking, convert};
use netsift_store_core::PageRequest;
use netsift_store_messaging::ibm_mq::{
    self as mq, ConnectionEntry, ConnectionFilter, GroupFilter, LoginFilter, MessageFilter,
    OperationEntry, OperationFilter, QueueEntry, QueueFilter, QueueManagerEntry, Signal, TlsEntry,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Longest accepted search text or exact filter value, in bytes.
const MAX_FILTER_LEN: usize = 1024;
/// IANA port of IBM MQ (`ibm-mqseries`).
const MQ_PORT: u16 = 1414;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/sessions/{id}/ibm-mq/stats", get(stats))
        .route("/sessions/{id}/ibm-mq/connections", get(connections))
        .route("/sessions/{id}/ibm-mq/connections/{flow}", get(connection))
        .route(
            "/sessions/{id}/ibm-mq/connections/{flow}/operations",
            get(operations),
        )
        .route("/sessions/{id}/ibm-mq/queue-managers", get(queue_managers))
        .route("/sessions/{id}/ibm-mq/queues", get(queues))
        .route("/sessions/{id}/ibm-mq/messages", get(messages))
        .route("/sessions/{id}/ibm-mq/signals", get(signals))
        .route("/sessions/{id}/ibm-mq/tls", get(tls))
}

// ---- enums -------------------------------------------------------------------------------------

/// What a connection carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum IbmMqKind {
    /// MQI calls (client channel).
    Client,
    /// Transmission queue headers (message channel).
    Message,
    Unknown,
}

impl IbmMqKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Message => "message",
            Self::Unknown => "unknown",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "client" => Self::Client,
            "message" => Self::Message,
            _ => Self::Unknown,
        }
    }
}

/// Result of the MQCONN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum IbmMqLogin {
    Accepted,
    Rejected,
}

/// Result filter of the connection list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum LoginQuery {
    Accepted,
    Rejected,
    None,
}

/// How a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum IbmMqEnd {
    /// An MQDISC was seen.
    Disc,
    Close,
    Reset,
    Timeout,
    Capture,
}

impl IbmMqEnd {
    fn parse(s: &str) -> Self {
        match s {
            "disc" => Self::Disc,
            "close" => Self::Close,
            "reset" => Self::Reset,
            "timeout" => Self::Timeout,
            _ => Self::Capture,
        }
    }
}

/// Direction of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum IbmMqMsgDir {
    Put,
    Get,
    /// Message channel (transmission queue header).
    Transmit,
}

impl IbmMqMsgDir {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Get => "get",
            Self::Transmit => "transmit",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "put" => Some(Self::Put),
            "get" => Some(Self::Get),
            "transmit" => Some(Self::Transmit),
            _ => None,
        }
    }
}

/// Where the object of an operation comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum IbmMqObjectSource {
    /// The object descriptor of the call, or the transmission queue header.
    Mqod,
    /// A handle opened in the capture.
    Handle,
    /// A handle opened before the capture.
    Unresolved,
}

impl IbmMqObjectSource {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "mqod" => Some(Self::Mqod),
            "handle" => Some(Self::Handle),
            "unresolved" => Some(Self::Unresolved),
            _ => None,
        }
    }
}

/// A signal of the spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum IbmMqSignalKind {
    CleartextPassword,
    SystemChannel,
    AdminChannel,
    PrivilegedUser,
    PublicQmgr,
    AuthFailures,
}

impl IbmMqSignalKind {
    const fn of(s: Signal) -> Self {
        match s {
            Signal::CleartextPassword => Self::CleartextPassword,
            Signal::SystemChannel => Self::SystemChannel,
            Signal::AdminChannel => Self::AdminChannel,
            Signal::PrivilegedUser => Self::PrivilegedUser,
            Signal::PublicQmgr => Self::PublicQmgr,
            Signal::AuthFailures => Self::AuthFailures,
        }
    }

    const fn signal(self) -> Signal {
        match self {
            Self::CleartextPassword => Signal::CleartextPassword,
            Self::SystemChannel => Signal::SystemChannel,
            Self::AdminChannel => Signal::AdminChannel,
            Self::PrivilegedUser => Signal::PrivilegedUser,
            Self::PublicQmgr => Signal::PublicQmgr,
            Self::AuthFailures => Signal::AuthFailures,
        }
    }
}

// ---- excerpts ----------------------------------------------------------------------------------

/// An excerpt of a message, rendered on the server: hexadecimal, and the text decoded at import
/// with the message's CCSID (control and invisible characters escaped). Displayed as text only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqExcerpt {
    /// Full length of the message (`null` when unknown).
    pub len: Option<u64>,
    /// Bytes of the excerpt (at most 512).
    pub excerpt_len: u32,
    /// The excerpt is shorter than the message.
    pub truncated: bool,
    /// Lower-case hexadecimal of the excerpt.
    pub hex: String,
    /// The excerpt as text (`\x01`, `\u{202e}` for control, invisible and bidirectional
    /// formatting characters), `null` for binary data.
    pub text: Option<String>,
}

/// Invisible or bidirectional formatting characters, escaped in the rendered text.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// The text with control (but tab and line feed; CR LF as a line end), invisible and
/// bidirectional formatting characters escaped.
pub(crate) fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\t' | '\n' => out.push(c),
            '\r' if chars.peek() == Some(&'\n') => {}
            c if c.is_control() || is_invisible(c) => {
                let code = u32::from(c);
                if code < 0x80 {
                    let _ = write!(out, "\\x{code:02x}");
                } else {
                    let _ = write!(out, "\\u{{{code:04x}}}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn excerpt(bytes: &[u8], len: Option<u64>, text: Option<&str>) -> MqExcerpt {
    let kept = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    MqExcerpt {
        len,
        excerpt_len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        truncated: len.is_some_and(|l| kept < l),
        hex: hex(bytes),
        text: text.map(escape_text),
    }
}

// ---- DTOs --------------------------------------------------------------------------------------

/// One IBM MQ connection (list row), without its password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqConnectionInfo {
    /// Flow id (key of the list and of the detail route).
    pub flow_id: i64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
    pub client: Endpoint,
    pub client_port: u16,
    /// The queue manager.
    pub server: Endpoint,
    pub server_port: u16,
    pub kind: IbmMqKind,
    /// Found by its initial data on another port than 1414.
    pub by_initial_data: bool,
    /// Picked up in the middle: no initial data.
    pub partial: bool,
    pub channel: Option<String>,
    /// Queue manager answered by the server, else requested by the client.
    pub qmgr: Option<String>,
    pub user: Option<String>,
    pub has_password: bool,
    pub appl_name: Option<String>,
    /// `null` without MQCONN reply.
    pub login: Option<IbmMqLogin>,
    pub conn_rc: Option<u32>,
    /// Stored label of `conn_rc` (`NOT_AUTHORIZED`), `null` when unknown.
    pub conn_rc_name: Option<String>,
    pub puts: u64,
    pub gets: u64,
    pub put_bytes: u64,
    pub get_bytes: u64,
    pub calls: u64,
    pub failed_calls: u64,
    pub end: IbmMqEnd,
    pub signals: Vec<IbmMqSignalKind>,
}

fn connection_info(e: &ConnectionEntry) -> MqConnectionInfo {
    MqConnectionInfo {
        flow_id: e.flow_id,
        first_ts_us: convert::us(e.first_ts),
        last_ts_us: convert::us(e.last_ts),
        client: Endpoint::new(e.client_ip, e.client.clone()),
        client_port: e.client_port,
        server: Endpoint::new(e.server_ip, e.server.clone()),
        server_port: e.server_port,
        kind: IbmMqKind::parse(&e.kind),
        by_initial_data: e.detected_by == "initial-data",
        partial: e.partial,
        channel: e.channel.clone(),
        qmgr: e.qmgr.clone().or_else(|| e.qmgr_requested.clone()),
        user: e.long_user_id.clone().or_else(|| e.user_id.clone()),
        has_password: e.has_password,
        appl_name: e.appl_name.clone(),
        login: match e.login.as_deref() {
            Some("accepted") => Some(IbmMqLogin::Accepted),
            Some("rejected") => Some(IbmMqLogin::Rejected),
            _ => None,
        },
        conn_rc: e.conn_rc,
        conn_rc_name: e.conn_rc_name.clone(),
        puts: e.puts,
        gets: e.gets,
        put_bytes: e.put_bytes,
        get_bytes: e.get_bytes,
        calls: e.calls,
        failed_calls: e.failed_calls,
        end: IbmMqEnd::parse(&e.end_kind),
        signals: e.signals.iter().map(|s| IbmMqSignalKind::of(*s)).collect(),
    }
}

/// Segments of one undocumented type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqSegmentCount {
    pub segment_type: u8,
    pub count: u64,
}

/// Activity of one object on a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqConnectionObject {
    /// `null`: the other objects (beyond the bound).
    pub name: Option<String>,
    pub qmgr: String,
    pub object_type: Option<i32>,
    pub opens: u64,
    pub puts: u64,
    pub gets: u64,
    pub put_bytes: u64,
    pub get_bytes: u64,
    pub failures: u64,
}

/// `GET /ibm-mq/connections/{flow}`: the connection with its negotiation, identity and password.
/// `Debug` hides the password.
#[derive(Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqConnectionDetail {
    pub connection: MqConnectionInfo,
    pub qmgr_requested: Option<String>,
    pub qmgr_answered: Option<String>,
    pub fap_level: Option<u8>,
    pub client_product: Option<String>,
    pub client_version: Option<String>,
    pub server_product: Option<String>,
    pub server_version: Option<String>,
    pub max_trans_size: Option<u32>,
    pub max_msg_size: Option<u32>,
    pub heartbeat: Option<u32>,
    pub sharecnv: Option<u32>,
    pub negotiation_error: Option<String>,
    /// `big` or `little`.
    pub byte_order: Option<String>,
    pub encoding: Option<u32>,
    pub ccsid: Option<u16>,
    pub user_id: Option<String>,
    pub long_user_id: Option<String>,
    /// Password of the user ID data. Sensitive: masked by the UI.
    pub password: Option<String>,
    pub password_len: Option<u32>,
    pub appl_type: Option<i32>,
    /// Stored label of `appl_type` (`JAVA`).
    pub appl_type_name: Option<String>,
    /// Deduced platform code (`unix`, `windows`, `zos`, `ibmi`, `ebcdic`, `java`...).
    pub platform: Option<String>,
    pub csp_auth_type: Option<i32>,
    pub conn_ts_us: Option<i64>,
    pub conn_cc: Option<u32>,
    pub conversations: u32,
    pub other_segments: Vec<MqSegmentCount>,
    pub bytes_c2s: u64,
    pub bytes_s2c: u64,
    pub stored_operations: u32,
    pub operations_truncated: bool,
    pub malformed: u32,
    pub gaps: u32,
    pub objects: Vec<MqConnectionObject>,
    /// Alternate users named by the object descriptors of the connection.
    pub alt_users: Vec<String>,
}

impl std::fmt::Debug for MqConnectionDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MqConnectionDetail")
            .field("connection", &self.connection)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

pub(crate) fn detail_info(d: mq::ConnectionDetail) -> MqConnectionDetail {
    let e = &d.entry;
    MqConnectionDetail {
        connection: connection_info(e),
        qmgr_requested: e.qmgr_requested.clone(),
        qmgr_answered: e.qmgr.clone(),
        fap_level: e.fap_level,
        client_product: e.client_product.clone(),
        client_version: e.client_version.clone(),
        server_product: e.server_product.clone(),
        server_version: e.server_version.clone(),
        max_trans_size: e.max_trans_size,
        max_msg_size: e.max_msg_size,
        heartbeat: e.heartbeat,
        sharecnv: e.sharecnv,
        negotiation_error: e.negotiation_error.clone(),
        byte_order: e.byte_order.clone(),
        encoding: e.encoding,
        ccsid: e.ccsid,
        user_id: e.user_id.clone(),
        long_user_id: e.long_user_id.clone(),
        password: d.password.clone(),
        password_len: e.password_len,
        appl_type: e.appl_type,
        appl_type_name: e.appl_type_name.clone(),
        platform: e.platform.clone(),
        csp_auth_type: e.csp_auth_type,
        conn_ts_us: e.conn_ts.map(convert::us),
        conn_cc: e.conn_cc,
        conversations: e.conversations,
        other_segments: e
            .other_segments
            .iter()
            .map(|&(segment_type, count)| MqSegmentCount {
                segment_type,
                count,
            })
            .collect(),
        bytes_c2s: e.bytes_c2s,
        bytes_s2c: e.bytes_s2c,
        stored_operations: e.stored_operations,
        operations_truncated: e.operations_truncated,
        malformed: e.malformed,
        gaps: e.gaps,
        objects: d
            .objects
            .into_iter()
            .map(|o| MqConnectionObject {
                name: o.name,
                qmgr: o.qmgr,
                object_type: o.object_type,
                opens: o.opens,
                puts: o.puts,
                gets: o.gets,
                put_bytes: o.put_bytes,
                get_bytes: o.get_bytes,
                failures: o.failures,
            })
            .collect(),
        alt_users: d.alt_users,
    }
}

/// Connection of a message (messages list).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqOperationPeer {
    pub client: Endpoint,
    pub server: Endpoint,
    pub server_port: u16,
    pub channel: Option<String>,
    pub appl_name: Option<String>,
}

/// Message descriptor of a message operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqMessageInfo {
    pub dir: IbmMqMsgDir,
    /// Excerpt and lengths.
    pub data: MqExcerpt,
    /// The length comes from the length field before the data (else: bytes after the
    /// transmission queue header in its segment).
    pub len_known: bool,
    /// Message bytes captured (first segment and continuation).
    pub seen: Option<u64>,
    pub format: Option<String>,
    pub msg_type: Option<i32>,
    pub persistence: Option<i32>,
    pub priority: Option<i32>,
    pub expiry: Option<i32>,
    pub ccsid: Option<i32>,
    pub encoding: Option<i32>,
    pub msg_id: Option<String>,
    pub correl_id: Option<String>,
    pub reply_to_q: Option<String>,
    pub reply_to_qmgr: Option<String>,
    pub user: Option<String>,
    pub put_appl_name: Option<String>,
    pub put_appl_type_name: Option<String>,
    /// `YYYY-MM-DD HH:MM:SS.hh` (GMT).
    pub put_datetime: Option<String>,
    pub remote_q: Option<String>,
    pub remote_qmgr: Option<String>,
}

/// One stored operation (transcript line or message).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqOperationInfo {
    pub id: i64,
    pub flow_id: i64,
    pub seq: u32,
    pub conversation: u32,
    pub ts_us: i64,
    pub reply_ts_us: Option<i64>,
    /// Segment type of the request.
    pub call: u8,
    /// Stored name (`MQPUT`), `null` for a transmitted message.
    pub call_name: Option<String>,
    pub hobj: Option<u32>,
    pub object_name: Option<String>,
    pub object_qmgr: Option<String>,
    pub object_type_name: Option<String>,
    pub object_source: Option<IbmMqObjectSource>,
    pub alt_user: Option<String>,
    pub cc: Option<u32>,
    pub rc: Option<u32>,
    pub rc_name: Option<String>,
    pub options: Option<i32>,
    pub message: Option<MqMessageInfo>,
    /// Messages list only.
    pub peer: Option<MqOperationPeer>,
}

fn operation_info(o: OperationEntry) -> MqOperationInfo {
    let message = o
        .msg_dir
        .as_deref()
        .and_then(IbmMqMsgDir::parse)
        .map(|dir| MqMessageInfo {
            dir,
            data: excerpt(
                o.excerpt.as_deref().unwrap_or_default(),
                o.msg_len,
                o.excerpt_text.as_deref(),
            ),
            len_known: o.msg_len_known,
            seen: o.msg_seen,
            format: o.msg_format.clone(),
            msg_type: o.msg_type,
            persistence: o.persistence,
            priority: o.priority,
            expiry: o.expiry,
            ccsid: o.msg_ccsid,
            encoding: o.msg_encoding,
            msg_id: o.msg_id.clone(),
            correl_id: o.correl_id.clone(),
            reply_to_q: o.reply_to_q.clone(),
            reply_to_qmgr: o.reply_to_qmgr.clone(),
            user: o.md_user.clone(),
            put_appl_name: o.put_appl_name.clone(),
            put_appl_type_name: o.put_appl_type_name.clone(),
            put_datetime: o.put_datetime.clone(),
            remote_q: o.remote_q.clone(),
            remote_qmgr: o.remote_qmgr.clone(),
        });
    MqOperationInfo {
        id: o.id,
        flow_id: o.flow_id,
        seq: o.seq,
        conversation: o.conversation,
        ts_us: convert::us(o.ts),
        reply_ts_us: o.reply_ts.map(convert::us),
        call: o.call,
        call_name: o.call_name,
        hobj: o.hobj,
        object_name: o.object_name,
        object_qmgr: o.object_qmgr,
        object_type_name: o.object_type_name,
        object_source: o
            .object_source
            .as_deref()
            .and_then(IbmMqObjectSource::parse),
        alt_user: o.alt_user,
        cc: o.cc,
        rc: o.rc,
        rc_name: o.rc_name,
        options: o.options,
        message,
        peer: o.peer.map(|p| MqOperationPeer {
            client: Endpoint::new(p.client_ip, p.client),
            server: Endpoint::new(p.server_ip, p.server),
            server_port: p.server_port,
            channel: p.channel,
            appl_name: p.appl_name,
        }),
    }
}

/// Connections of one queue manager endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqQueueManagerInfo {
    pub server: Endpoint,
    pub port: u16,
    /// Empty when no initial data named it.
    pub qmgr: String,
    pub public: bool,
    /// Versions announced by the queue manager.
    pub versions: Vec<String>,
    /// At most 8.
    pub channels: Vec<String>,
    pub channel_count: u64,
    pub clients: u64,
    pub connections: u64,
    pub rejected: u64,
    pub messages: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

fn queue_manager_info(q: QueueManagerEntry) -> MqQueueManagerInfo {
    let server = Endpoint::new(q.ip, q.info);
    MqQueueManagerInfo {
        public: server.category == AddressCategory::Public,
        server,
        port: q.port,
        qmgr: q.qmgr,
        versions: q.versions,
        channels: q.channels,
        channel_count: q.channel_count,
        clients: q.clients,
        connections: q.connections,
        rejected: q.rejected,
        messages: q.messages,
        first_ts_us: convert::us(q.first_ts),
        last_ts_us: convert::us(q.last_ts),
    }
}

/// A message format and its count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqFormatCount {
    pub format: String,
    pub count: u64,
}

/// One object of one queue manager, over its connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqQueueInfo {
    pub qmgr: String,
    pub name: String,
    pub object_type: Option<i32>,
    pub connections: u64,
    /// At most 4.
    pub applications: Vec<String>,
    pub opens: u64,
    pub puts: u64,
    pub gets: u64,
    pub put_bytes: u64,
    pub get_bytes: u64,
    pub failures: u64,
    pub formats: Vec<MqFormatCount>,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

fn queue_info(q: QueueEntry) -> MqQueueInfo {
    MqQueueInfo {
        qmgr: q.qmgr,
        name: q.name,
        object_type: q.object_type,
        connections: q.connections,
        applications: q.applications,
        opens: q.opens,
        puts: q.puts,
        gets: q.gets,
        put_bytes: q.put_bytes,
        get_bytes: q.get_bytes,
        failures: q.failures,
        formats: q
            .formats
            .into_iter()
            .map(|(format, count)| MqFormatCount { format, count })
            .collect(),
        first_ts_us: convert::us(q.first_ts),
        last_ts_us: convert::us(q.last_ts),
    }
}

/// Why a TLS session is in the view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum IbmMqTlsReason {
    /// Server port 1414.
    Port,
    /// Channel announced by the server name.
    Sni,
}

/// First plaintext alert of a TLS session (same fields as `TlsAlertInfo` of the TLS view).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqTlsAlert {
    pub level: u8,
    pub description: u8,
    /// `client` or `server`.
    pub from: String,
}

/// A TLS session to port 1414 or announcing an IBM MQ channel. Carries the fields of a row of
/// `/tls/sessions` under their names (the UI shows its detail with the component of the TLS
/// view), plus the endpoints, the channel and the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqTlsSessionInfo {
    /// Session id (string: may exceed 2^53; detail: `/tls/sessions/{id}`), ADR-064.
    pub id: String,
    /// Flow of the session (string: may exceed 2^53).
    pub flow_id: String,
    pub ts_us: i64,
    pub client: Endpoint,
    pub client_ip: String,
    pub client_port: u16,
    pub server: Endpoint,
    pub server_ip: String,
    pub server_port: u16,
    pub sni: Option<String>,
    /// Channel decoded from the server name at import.
    pub channel: Option<String>,
    pub reason: IbmMqTlsReason,
    pub offered_version: Option<u16>,
    pub version: Option<u16>,
    pub cipher_suite: Option<u16>,
    pub cipher_name: Option<String>,
    pub cipher_weak: Option<String>,
    pub alpn_offered: Vec<String>,
    pub alpn: Option<String>,
    pub ja3: Option<String>,
    pub ja3_hash: Option<String>,
    pub ja4: Option<String>,
    pub resumed: bool,
    /// `complete` or `partial`.
    pub outcome: String,
    pub alert: Option<MqTlsAlert>,
    /// `present`, `encrypted` or `none`.
    pub cert_status: String,
    pub cert_count: u32,
    pub leaf_sha256: Option<String>,
    pub leaf_subject_cn: Option<String>,
    /// `expired`, `not_yet_valid`, `self_signed`, `weak_key`.
    pub cert_issues: Vec<String>,
}

/// Names of the bits of `tls_sessions.cert_issues` (the stored contract written by the TLS
/// analyzer: `netsift_store_web::tls::cert_issue`, not a dependency of this crate).
pub(crate) fn issue_names(bits: u32) -> Vec<String> {
    [
        (1, "expired"),
        (2, "not_yet_valid"),
        (4, "self_signed"),
        (8, "weak_key"),
    ]
    .into_iter()
    .filter(|(bit, _)| bits & bit != 0)
    .map(|(_, name)| name.to_owned())
    .collect()
}

fn tls_info(t: TlsEntry) -> MqTlsSessionInfo {
    MqTlsSessionInfo {
        id: t.id.to_string(),
        flow_id: t.flow_id.to_string(),
        ts_us: convert::us(t.ts),
        reason: if t.server_port == MQ_PORT {
            IbmMqTlsReason::Port
        } else {
            IbmMqTlsReason::Sni
        },
        client_ip: t.client_ip.to_string(),
        server_ip: t.server_ip.to_string(),
        client: Endpoint::new(t.client_ip, t.client),
        client_port: t.client_port,
        server: Endpoint::new(t.server_ip, t.server),
        server_port: t.server_port,
        sni: t.sni,
        channel: t.mq_channel,
        offered_version: t.offered_version,
        version: t.version,
        cipher_suite: t.cipher_suite,
        cipher_name: t.cipher_name,
        cipher_weak: t.cipher_weak,
        alpn_offered: t.alpn_offered,
        alpn: t.alpn,
        ja3: t.ja3,
        ja3_hash: t.ja3_hash,
        ja4: t.ja4,
        resumed: t.resumed,
        outcome: t.outcome,
        alert: t.alert.map(|(level, description, from)| MqTlsAlert {
            level,
            description,
            from,
        }),
        cert_status: t.cert_status,
        cert_count: t.cert_count,
        leaf_sha256: t.leaf_sha256,
        leaf_subject_cn: t.leaf_cn,
        cert_issues: issue_names(t.cert_issues),
    }
}

/// A reason code and its operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqReasonCount {
    pub rc: u32,
    /// Stored label (`NOT_AUTHORIZED`), `null` when unknown.
    pub name: Option<String>,
    pub count: u64,
}

/// Connections of one signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqSignalCount {
    pub kind: IbmMqSignalKind,
    pub connections: u64,
}

/// `GET /ibm-mq/stats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct IbmMqStats {
    /// Connections in clear text.
    pub connections: u64,
    pub client_connections: u64,
    pub message_connections: u64,
    pub queue_managers: u64,
    pub channels: u64,
    pub clients: u64,
    pub queues: u64,
    pub messages_put: u64,
    pub messages_get: u64,
    pub messages_transmit: u64,
    pub message_bytes: u64,
    pub accepted: u64,
    pub rejected: u64,
    /// MQCONN without reply.
    pub no_answer: u64,
    /// IBM MQ connections detected but not followed (bound reached during the import), over the
    /// whole session; a minimum.
    pub unfollowed: u64,
    /// TLS sessions of the view.
    pub encrypted: u64,
    /// Most frequent reason codes of the operations (at most 10).
    pub reasons: Vec<MqReasonCount>,
    /// Signals with at least one connection.
    pub signals: Vec<MqSignalCount>,
    /// Queue managers named by the objects (filter of the queue list), whole session.
    pub object_qmgrs: Vec<String>,
}

/// One row of a signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqSignalItem {
    pub client: Option<Endpoint>,
    pub server: Endpoint,
    pub server_port: u16,
    pub qmgr: String,
    pub channel: Option<String>,
    pub user: Option<String>,
    pub connections: u64,
}

/// `GET /ibm-mq/signals`: one entry per signal present, with its rows (at most 50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqSignal {
    pub kind: IbmMqSignalKind,
    pub connections: u64,
    pub items: Vec<MqSignalItem>,
}

// ---- queries -----------------------------------------------------------------------------------

/// A text filter: trimmed, `None` when empty, 400 when too long.
fn text(name: &str, v: Option<String>) -> Result<Option<String>, ApiError> {
    match v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(s) if s.len() > MAX_FILTER_LEN => {
            Err(ApiError::BadRequest(format!("{name}: too long")))
        }
        other => Ok(other),
    }
}

/// An exact value (not trimmed), 400 when too long.
fn exact(name: &str, v: Option<String>) -> Result<Option<String>, ApiError> {
    match v {
        Some(s) if s.len() > MAX_FILTER_LEN => {
            Err(ApiError::BadRequest(format!("{name}: too long")))
        }
        other => Ok(other),
    }
}

fn server_filter(ip: Option<IpAddr>, port: Option<u16>) -> Result<Option<(IpAddr, u16)>, ApiError> {
    match (ip, port) {
        (None, None) => Ok(None),
        (Some(ip), Some(port)) => Ok(Some((ip, port))),
        _ => Err(ApiError::BadRequest(
            "server and server_port go together".to_owned(),
        )),
    }
}

fn page_request(limit: Option<u32>, cursor: Option<String>) -> PageRequest {
    PageRequest {
        limit: limit.unwrap_or(0),
        cursor,
    }
}

#[derive(Debug, Default, Deserialize)]
struct ConnectionsQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    q: Option<String>,
    kind: Option<IbmMqKind>,
    login: Option<LoginQuery>,
    qmgr: Option<String>,
    server: Option<IpAddr>,
    server_port: Option<u16>,
    channel: Option<String>,
    user: Option<String>,
    signal: Option<IbmMqSignalKind>,
    flow: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
struct OperationsQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    /// Segment type of the request (`0x81`...: 129...).
    call: Option<u8>,
}

#[derive(Debug, Default, Deserialize)]
struct GroupQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    q: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct QueuesQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    q: Option<String>,
    qmgr: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct MessagesQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    q: Option<String>,
    queue: Option<String>,
    qmgr: Option<String>,
    dir: Option<IbmMqMsgDir>,
    user: Option<String>,
    flow: Option<i64>,
}

// ---- handlers ----------------------------------------------------------------------------------

async fn stats(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiRange(range): ApiRange,
) -> Result<Json<IbmMqStats>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let conn = session.conn();
        let r = mq::stats(conn, range)?;
        let mut signals = Vec::new();
        for signal in Signal::ALL {
            let filter = ConnectionFilter {
                signal: Some(signal),
                range,
                ..ConnectionFilter::default()
            };
            let n = mq::count_connections(conn, &filter)?;
            if n > 0 {
                signals.push(MqSignalCount {
                    kind: IbmMqSignalKind::of(signal),
                    connections: n,
                });
            }
        }
        Ok(IbmMqStats {
            connections: r.connections,
            client_connections: r.client_connections,
            message_connections: r.message_connections,
            queue_managers: r.queue_managers,
            channels: r.channels,
            clients: r.clients,
            queues: r.queues,
            messages_put: r.messages_put,
            messages_get: r.messages_get,
            messages_transmit: r.messages_transmit,
            message_bytes: r.message_bytes,
            accepted: r.accepted,
            rejected: r.rejected,
            no_answer: r.no_answer,
            unfollowed: r.unfollowed,
            encrypted: r.encrypted,
            reasons: r
                .reasons
                .into_iter()
                .map(|(rc, name, count)| MqReasonCount { rc, name, count })
                .collect(),
            signals,
            object_qmgrs: mq::object_qmgrs(conn)?,
        })
    })
    .await
    .map(Json)
}

async fn connections(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<ConnectionsQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqConnectionInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let mut filter = ConnectionFilter {
        q: text("q", query.q)?,
        kind: query.kind.map(IbmMqKind::as_str),
        login: query.login.map(|l| match l {
            LoginQuery::Accepted => LoginFilter::Accepted,
            LoginQuery::Rejected => LoginFilter::Rejected,
            LoginQuery::None => LoginFilter::None,
        }),
        qmgr: exact("qmgr", query.qmgr)?,
        server: server_filter(query.server, query.server_port)?,
        channel: exact("channel", query.channel)?,
        user: exact("user", query.user)?,
        signal: query.signal.map(IbmMqSignalKind::signal),
        flow: query.flow,
        range: None,
    };
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        filter.range = range.resolve(&session)?;
        let conn = session.conn();
        let page = mq::connections_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.iter().map(connection_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(mq::count_connections(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn connection(
    State(state): State<Arc<AppState>>,
    UrlPath((id, flow)): UrlPath<(String, String)>,
) -> Result<Json<MqConnectionDetail>, ApiError> {
    let id = parse_id(&id)?;
    let flow: i64 = flow.parse().map_err(|_| ApiError::NotFound)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let d = mq::connection_detail(session.conn(), flow)?.ok_or(ApiError::NotFound)?;
        Ok(detail_info(d))
    })
    .await
    .map(Json)
}

async fn operations(
    State(state): State<Arc<AppState>>,
    UrlPath((id, flow)): UrlPath<(String, String)>,
    ApiQuery(query): ApiQuery<OperationsQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqOperationInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let flow: i64 = flow.parse().map_err(|_| ApiError::NotFound)?;
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = OperationFilter {
            call: query.call,
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = mq::operations_page(conn, flow, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(operation_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(mq::count_operations(conn, flow, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn queue_managers(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<GroupQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqQueueManagerInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let mut filter = GroupFilter {
        q: text("q", query.q)?,
        range: None,
    };
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        filter.range = range.resolve(&session)?;
        let conn = session.conn();
        let page = mq::queue_managers_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(queue_manager_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(mq::count_queue_managers(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn queues(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<QueuesQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqQueueInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let mut filter = QueueFilter {
        q: text("q", query.q)?,
        qmgr: exact("qmgr", query.qmgr)?,
        range: None,
    };
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        filter.range = range.resolve(&session)?;
        let conn = session.conn();
        let (page, total) = mq::queues_page_counted(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(queue_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(total),
        })
    })
    .await
    .map(Json)
}

async fn messages(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<MessagesQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqOperationInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let mut filter = MessageFilter {
        q: text("q", query.q)?,
        queue: exact("queue", query.queue)?,
        qmgr: exact("qmgr", query.qmgr)?,
        dir: query.dir.map(IbmMqMsgDir::as_str),
        user: exact("user", query.user)?,
        flow: query.flow,
        range: None,
    };
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        filter.range = range.resolve(&session)?;
        let conn = session.conn();
        let page = mq::messages_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(operation_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(mq::count_messages(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn signals(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiRange(range): ApiRange,
) -> Result<Json<Vec<MqSignal>>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let groups = mq::signals(session.conn(), range)?;
        Ok(groups
            .into_iter()
            .map(|g| MqSignal {
                kind: IbmMqSignalKind::of(g.signal),
                connections: g.connections,
                items: g
                    .items
                    .into_iter()
                    .map(|i| {
                        let (ip, port, info) = i.server;
                        MqSignalItem {
                            client: i.client.map(|(ip, info)| Endpoint::new(ip, info)),
                            server: Endpoint::new(ip, info),
                            server_port: port,
                            qmgr: i.qmgr,
                            channel: i.channel,
                            user: i.user,
                            connections: i.connections,
                        }
                    })
                    .collect(),
            })
            .collect())
    })
    .await
    .map(Json)
}

async fn tls(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<GroupQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqTlsSessionInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let q = text("q", query.q)?;
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let conn = session.conn();
        let page = mq::tls_page(conn, q.as_deref(), range, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(tls_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(mq::count_tls(conn, q.as_deref(), range)?),
        })
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod tests;
