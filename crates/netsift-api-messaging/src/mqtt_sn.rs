//! MQTT-SN sub-tab routes of the MQTT view (`docs/specs/mqtt-sn.md`): statistics, sessions and
//! their transcript, clients, gateways, discovery, topics, messages and signals.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/mqtt/sn/stats` | [`MqttSnStats`] |
//! | GET | `/sessions/{id}/mqtt/sn/sessions` | [`Page`]`<`[`MqttSnSessionInfo`]`>` |
//! | GET | `/sessions/{id}/mqtt/sn/sessions/{sid}` | [`MqttSnSessionDetail`] |
//! | GET | `/sessions/{id}/mqtt/sn/sessions/{sid}/messages` | [`Page`]`<`[`MqttSnMessageInfo`]`>` |
//! | GET | `/sessions/{id}/mqtt/sn/clients` | [`Page`]`<`[`MqttSnClientInfo`]`>` |
//! | GET | `/sessions/{id}/mqtt/sn/gateways` | [`Page`]`<`[`MqttSnGatewayInfo`]`>` |
//! | GET | `/sessions/{id}/mqtt/sn/discovery` | [`Page`]`<`[`MqttSnDiscoveryInfo`]`>` |
//! | GET | `/sessions/{id}/mqtt/sn/topics` | [`Page`]`<`[`MqttSnTopicInfo`]`>` |
//! | GET | `/sessions/{id}/mqtt/sn/messages` | [`Page`]`<`[`MqttSnMessageInfo`]`>` |
//! | GET | `/sessions/{id}/mqtt/sn/signals` | `Vec<`[`MqttSnSignal`]`>` |
//!
//! Time range (ADR-030): sessions, clients, gateways, discovery, topics and signals are folded
//! rows that overlap the range (counters of the whole row); messages are point records. The
//! detail of a session is not filtered. MQTT-SN 1.2 carries no credentials. Payloads are
//! rendered by the function of the MQTT routes ([`MqttPayload`]), never interpreted.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::contract::Page;
use netsift_api_core::endpoint::Endpoint;
use netsift_api_core::extract::ApiQuery;
use netsift_api_core::range::ApiRange;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking, convert};
use netsift_store_core::PageRequest;
use netsift_store_messaging::mqtt_sn::{
    self as store, ClientEntry, ClientKey, DiscoveryEntry, DiscoveryFilter, GatewayEntry,
    GroupFilter, MessageEntry, MessageFilter, ResultFilter, SessionEntry, SessionFilter, Signal,
    TopicEntry, TopicFilter, TopicKind, TranscriptFilter,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::mqtt::{MAX_FILTER_LEN, MqttPayload, payload};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/sessions/{id}/mqtt/sn/stats", get(stats))
        .route("/sessions/{id}/mqtt/sn/sessions", get(sessions))
        .route("/sessions/{id}/mqtt/sn/sessions/{sid}", get(session))
        .route(
            "/sessions/{id}/mqtt/sn/sessions/{sid}/messages",
            get(transcript),
        )
        .route("/sessions/{id}/mqtt/sn/clients", get(clients))
        .route("/sessions/{id}/mqtt/sn/gateways", get(gateways))
        .route("/sessions/{id}/mqtt/sn/discovery", get(discovery))
        .route("/sessions/{id}/mqtt/sn/topics", get(topics))
        .route("/sessions/{id}/mqtt/sn/messages", get(messages))
        .route("/sessions/{id}/mqtt/sn/signals", get(signals))
}

// ---- enums -------------------------------------------------------------------------------------

/// How a session started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum MqttSnKind {
    Connected,
    /// Picked up in the middle.
    Partial,
    /// `QoS` -1 PUBLISH only.
    Connectionless,
}

impl MqttSnKind {
    fn parse(s: &str) -> Self {
        match s {
            "connected" => Self::Connected,
            "connectionless" => Self::Connectionless,
            _ => Self::Partial,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Partial => "partial",
            Self::Connectionless => "connectionless",
        }
    }
}

/// Result filter of the session list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ResultQuery {
    Accepted,
    Rejected,
    None,
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum MqttSnEnd {
    /// DISCONNECT without duration from the client.
    Disconnect,
    /// DISCONNECT from the gateway.
    Gateway,
    /// A new CONNECT of the same client.
    Reconnect,
    /// Asleep, its sleep deadline passed before the end of the capture.
    Asleep,
    /// Silent past its deadline.
    Timeout,
    /// Still live at the end of the capture.
    Capture,
}

impl MqttSnEnd {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "disconnect" => Self::Disconnect,
            "gateway" => Self::Gateway,
            "reconnect" => Self::Reconnect,
            "asleep" => Self::Asleep,
            "timeout" => Self::Timeout,
            "capture" => Self::Capture,
            _ => return None,
        })
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnect => "disconnect",
            Self::Gateway => "gateway",
            Self::Reconnect => "reconnect",
            Self::Asleep => "asleep",
            Self::Timeout => "timeout",
            Self::Capture => "capture",
        }
    }
}

/// Sleep state of a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum MqttSnState {
    Active,
    Asleep,
    Awake,
}

impl MqttSnState {
    fn parse(s: &str) -> Self {
        match s {
            "asleep" => Self::Asleep,
            "awake" => Self::Awake,
            _ => Self::Active,
        }
    }
}

/// Sender of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum MqttSnDir {
    /// Client to gateway.
    Client,
    /// Gateway to client.
    Gateway,
}

impl MqttSnDir {
    fn parse(s: &str) -> Self {
        if s == "g" {
            Self::Gateway
        } else {
            Self::Client
        }
    }

    const fn tag(self) -> &'static str {
        match self {
            Self::Client => "c",
            Self::Gateway => "g",
        }
    }
}

/// How the topic of a message is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum MqttSnTopicType {
    /// A registered topic id.
    Normal,
    Predefined,
    /// A short topic name (two characters).
    Short,
    /// A topic name or filter.
    Name,
}

impl MqttSnTopicType {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "normal" => Self::Normal,
            "predefined" => Self::Predefined,
            "short" => Self::Short,
            "name" => Self::Name,
            _ => return None,
        })
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Predefined => "predefined",
            Self::Short => "short",
            Self::Name => "name",
        }
    }
}

/// Where the name of a topic comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum MqttSnTopicSource {
    Client,
    Gateway,
    Suback,
    Inherited,
    Predefined,
    Short,
    Name,
    Unresolved,
}

impl MqttSnTopicSource {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "client" => Self::Client,
            "gateway" => Self::Gateway,
            "suback" => Self::Suback,
            "inherited" => Self::Inherited,
            "predefined" => Self::Predefined,
            "short" => Self::Short,
            "name" => Self::Name,
            "unresolved" => Self::Unresolved,
            _ => return None,
        })
    }
}

/// Acknowledgement of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum MqttSnAckState {
    /// `QoS` 0 and -1: nothing expected.
    None,
    Acked,
    /// PUBREC without PUBCOMP.
    Received,
    Missing,
    /// Return code not zero.
    Rejected,
}

impl MqttSnAckState {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "none" => Self::None,
            "acked" => Self::Acked,
            "received" => Self::Received,
            "missing" => Self::Missing,
            "rejected" => Self::Rejected,
            _ => return None,
        })
    }
}

/// Message type (specification names, lower case).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum MqttSnMsgType {
    Advertise,
    Searchgw,
    Gwinfo,
    Connect,
    Connack,
    Willtopicreq,
    Willtopic,
    Willmsgreq,
    Willmsg,
    Register,
    Regack,
    Publish,
    Puback,
    Pubcomp,
    Pubrec,
    Pubrel,
    Subscribe,
    Suback,
    Unsubscribe,
    Unsuback,
    Pingreq,
    Pingresp,
    Disconnect,
    Willtopicupd,
    Willtopicresp,
    Willmsgupd,
    Willmsgresp,
}

impl MqttSnMsgType {
    const ALL: [(Self, u8); 27] = [
        (Self::Advertise, 0x00),
        (Self::Searchgw, 0x01),
        (Self::Gwinfo, 0x02),
        (Self::Connect, 0x04),
        (Self::Connack, 0x05),
        (Self::Willtopicreq, 0x06),
        (Self::Willtopic, 0x07),
        (Self::Willmsgreq, 0x08),
        (Self::Willmsg, 0x09),
        (Self::Register, 0x0A),
        (Self::Regack, 0x0B),
        (Self::Publish, 0x0C),
        (Self::Puback, 0x0D),
        (Self::Pubcomp, 0x0E),
        (Self::Pubrec, 0x0F),
        (Self::Pubrel, 0x10),
        (Self::Subscribe, 0x12),
        (Self::Suback, 0x13),
        (Self::Unsubscribe, 0x14),
        (Self::Unsuback, 0x15),
        (Self::Pingreq, 0x16),
        (Self::Pingresp, 0x17),
        (Self::Disconnect, 0x18),
        (Self::Willtopicupd, 0x1A),
        (Self::Willtopicresp, 0x1B),
        (Self::Willmsgupd, 0x1C),
        (Self::Willmsgresp, 0x1D),
    ];

    fn of_code(code: u8) -> Option<Self> {
        Self::ALL.iter().find(|(_, c)| *c == code).map(|(t, _)| *t)
    }

    fn code(self) -> u8 {
        Self::ALL
            .iter()
            .find(|(t, _)| *t == self)
            .map_or(0xFF, |(_, c)| *c)
    }
}

/// A signal (`docs/specs/mqtt-sn.md`, « Signalements »).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum MqttSnSignalKind {
    PublicGateway,
    ExposedGateway,
    Connectionless,
    GatewayIdConflict,
    Wildcard,
}

impl MqttSnSignalKind {
    fn of(s: Signal) -> Self {
        match s {
            Signal::PublicGateway => Self::PublicGateway,
            Signal::ExposedGateway => Self::ExposedGateway,
            Signal::Connectionless => Self::Connectionless,
            Signal::GatewayIdConflict => Self::GatewayIdConflict,
            Signal::Wildcard => Self::Wildcard,
        }
    }

    const fn signal(self) -> Signal {
        match self {
            Self::PublicGateway => Signal::PublicGateway,
            Self::ExposedGateway => Signal::ExposedGateway,
            Self::Connectionless => Signal::Connectionless,
            Self::GatewayIdConflict => Signal::GatewayIdConflict,
            Self::Wildcard => Signal::Wildcard,
        }
    }
}

/// Kind filter of the topic list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum TopicKindQuery {
    Registered,
    Short,
    Predefined,
    Unresolved,
}

// ---- DTOs --------------------------------------------------------------------------------------

/// Counters of one signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnSignalCount {
    pub kind: MqttSnSignalKind,
    /// Gateways (`public-gateway`), addresses (`gateway-id-conflict`), else sessions.
    pub count: u64,
}

/// `GET /mqtt/sn/stats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnStats {
    pub sessions: u64,
    pub connected: u64,
    pub partial: u64,
    pub connectionless: u64,
    pub clients: u64,
    /// Clients behind a forwarder (address and wireless node).
    pub forwarded_clients: u64,
    /// Gateways with a session.
    pub gateways: u64,
    /// Gateways announcing themselves (ADVERTISE, GWINFO).
    pub gateways_announced: u64,
    pub public_gateways: u64,
    /// Sessions asleep at their end.
    pub asleep: u64,
    pub sleeps: u64,
    pub wakeups: u64,
    pub publish_c2g: u64,
    pub publish_g2c: u64,
    pub qos_m1: u64,
    pub payload_bytes: u64,
    pub registered: u64,
    pub topics: u64,
    pub unresolved: u64,
    pub rejections: u64,
    pub advertise: u64,
    pub searchgw: u64,
    pub gwinfo: u64,
    /// Sessions not followed (at least; whole session, even under a range).
    pub unfollowed: u64,
    pub signals: Vec<MqttSnSignalCount>,
}

/// One MQTT-SN session (list row).
#[allow(clippy::struct_excessive_bools)] // Independent facts about one session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnSessionInfo {
    /// Key of the list and of the detail route.
    pub id: i64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
    pub client: Endpoint,
    pub client_port: u16,
    pub gateway: Endpoint,
    pub gateway_port: u16,
    /// Wireless node behind a forwarder (hexadecimal).
    pub node_id: Option<String>,
    pub kind: MqttSnKind,
    pub client_id: Option<String>,
    pub clean_session: Option<bool>,
    pub keep_alive: Option<u16>,
    pub connack_code: Option<u8>,
    pub last_state: MqttSnState,
    pub end: MqttSnEnd,
    pub end_ts_us: Option<i64>,
    pub expires_ts_us: i64,
    pub sleeps: u32,
    pub wakeups: u32,
    pub port_changes: u32,
    pub flows: u32,
    pub publish_c2g: u64,
    pub publish_g2c: u64,
    pub qos_m1: u64,
    pub payload_bytes_c2g: u64,
    pub payload_bytes_g2c: u64,
    pub registered: u32,
    pub unresolved: u64,
    pub subscribe_count: u32,
    pub rejections: u32,
    pub pings: u64,
    pub stored_messages: u32,
    pub messages_truncated: bool,
    pub malformed: u32,
    pub protocol_errors: u32,
    pub signals: Vec<MqttSnSignalKind>,
    /// Key of its client in `/mqtt/sn/clients`.
    pub client_key: String,
}

fn client_key_of(client_id: Option<&str>, ip: IpAddr, node: Option<&str>) -> String {
    match client_id.filter(|c| !c.is_empty()) {
        Some(id) => ClientKey::Id(id.to_owned()),
        None => ClientKey::Addr(ip, node.map(str::to_owned)),
    }
    .to_key()
}

fn session_info(e: &SessionEntry, conflicts: &[IpAddr]) -> MqttSnSessionInfo {
    let client = Endpoint::new(e.client_ip, e.client.clone());
    let gateway = Endpoint::new(e.gateway_ip, e.gateway.clone());
    let public = |c: &Option<String>| c.as_deref() == Some("public");
    let mut signals = Vec::new();
    if public(&e.gateway.category) {
        signals.push(MqttSnSignalKind::PublicGateway);
    } else if public(&e.client.category) {
        signals.push(MqttSnSignalKind::ExposedGateway);
    }
    if e.kind == "connectionless" {
        signals.push(MqttSnSignalKind::Connectionless);
    }
    if conflicts.contains(&e.gateway_ip) {
        signals.push(MqttSnSignalKind::GatewayIdConflict);
    }
    if e.wildcard {
        signals.push(MqttSnSignalKind::Wildcard);
    }
    MqttSnSessionInfo {
        id: e.id,
        first_ts_us: convert::us(e.first_ts),
        last_ts_us: convert::us(e.last_ts),
        client,
        client_port: e.client_port,
        gateway,
        gateway_port: e.gateway_port,
        node_id: e.node_id.clone(),
        kind: MqttSnKind::parse(&e.kind),
        client_id: e.client_id.clone(),
        clean_session: e.clean_session,
        keep_alive: e.keep_alive,
        connack_code: e.connack_code,
        last_state: MqttSnState::parse(&e.last_state),
        // Unresolved only on a session the step did not see yet: still open.
        end: e
            .end_kind
            .as_deref()
            .and_then(MqttSnEnd::parse)
            .unwrap_or(MqttSnEnd::Capture),
        end_ts_us: e.end_ts.map(convert::us),
        expires_ts_us: convert::us(e.expires_ts),
        sleeps: e.sleeps,
        wakeups: e.wakeups,
        port_changes: e.port_changes,
        flows: e.flows,
        publish_c2g: e.publish_c2g,
        publish_g2c: e.publish_g2c,
        qos_m1: e.qos_m1,
        payload_bytes_c2g: e.payload_bytes_c2g,
        payload_bytes_g2c: e.payload_bytes_g2c,
        registered: e.registered,
        unresolved: e.unresolved,
        subscribe_count: e.subscribe_count,
        rejections: e.rejections,
        pings: e.pings,
        stored_messages: e.stored_messages,
        messages_truncated: e.messages_truncated,
        malformed: e.malformed,
        protocol_errors: e.protocol_errors,
        signals,
        client_key: client_key_of(e.client_id.as_deref(), e.client_ip, e.node_id.as_deref()),
    }
}

/// The will of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnWill {
    pub topic: Option<String>,
    pub qos: Option<i8>,
    pub retain: Option<bool>,
    pub payload: Option<MqttPayload>,
    /// WILLTOPICUPD and WILLMSGUPD.
    pub updates: u32,
}

/// One entry of the topic table of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnRegistration {
    pub topic_id: u16,
    pub topic: String,
    pub source: MqttSnTopicSource,
    pub ts_us: i64,
    pub return_code: Option<u8>,
}

/// One subscription of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnSubscriptionInfo {
    pub ts_us: i64,
    pub topic_type: MqttSnTopicType,
    pub filter: Option<String>,
    pub topic_id: Option<u16>,
    pub qos: i8,
    pub granted_qos: Option<i8>,
    pub granted_topic_id: Option<u16>,
    pub return_code: Option<u8>,
    pub wildcard: bool,
    pub unsubscribed_ts_us: Option<i64>,
}

/// PUBLISH of one topic in one direction of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnSessionTopic {
    /// `null`: the other topics, beyond the bound.
    pub topic_type: Option<MqttSnTopicType>,
    pub topic_id: Option<u16>,
    pub topic: Option<String>,
    pub dir: MqttSnDir,
    pub messages: u64,
    pub payload_bytes: u64,
    pub buffered: u64,
}

/// One sleep cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnSleepCycle {
    pub start_ts_us: i64,
    pub duration_s: u16,
    pub wake_ts_us: Option<i64>,
    pub delivered: u64,
}

/// `GET /mqtt/sn/sessions/{sid}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnSessionDetail {
    pub session: MqttSnSessionInfo,
    pub connack_ts_us: Option<i64>,
    pub will: Option<MqttSnWill>,
    pub sleep_max_s: Option<u16>,
    pub last_sleep_s: Option<u16>,
    pub last_ping_ts_us: Option<i64>,
    pub datagrams_c2g: u64,
    pub datagrams_g2c: u64,
    pub bytes_c2g: u64,
    pub bytes_g2c: u64,
    pub state_dropped: u32,
    /// Session whose topic table this one took (CONNECT without clean session).
    pub inherited_from: Option<i64>,
    /// Topic ids taken from it (listed in `registry` as `inherited`).
    pub inherited_topics: u32,
    /// At most 100.
    pub cycles: Vec<MqttSnSleepCycle>,
    pub registry: Vec<MqttSnRegistration>,
    /// Registered ids published without a registration seen.
    pub unknown_ids: Vec<u16>,
    pub subscriptions: Vec<MqttSnSubscriptionInfo>,
    /// The 50 topics with the most messages.
    pub topics: Vec<MqttSnSessionTopic>,
}

/// Session of a message (messages list).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnMessagePeer {
    pub client_id: Option<String>,
    pub client: Endpoint,
    pub node_id: Option<String>,
    pub gateway: Endpoint,
    pub gateway_port: u16,
    pub client_key: String,
}

/// One stored message.
#[allow(clippy::struct_excessive_bools)] // Independent facts about one message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnMessageInfo {
    pub id: i64,
    pub session_id: i64,
    pub seq: u32,
    pub ts_us: i64,
    pub dir: MqttSnDir,
    /// `null` for an unreadable datagram of a reserved type.
    pub msg_type: Option<MqttSnMsgType>,
    pub code: u8,
    pub qos: Option<i8>,
    pub retain: bool,
    pub dup: bool,
    pub topic_type: Option<MqttSnTopicType>,
    pub topic_id: Option<u16>,
    pub topic: Option<String>,
    pub topic_source: Option<MqttSnTopicSource>,
    pub msg_id: Option<u16>,
    pub return_code: Option<u8>,
    /// Keep alive of a CONNECT, sleep of a DISCONNECT (seconds).
    pub duration: Option<u16>,
    /// Client identifier of a CONNECT or of a waking PINGREQ.
    pub client_id: Option<String>,
    pub size: u64,
    pub payload: Option<MqttPayload>,
    pub ack_state: Option<MqttSnAckState>,
    pub ack_code: Option<u8>,
    pub ack_delay_us: Option<i64>,
    /// Delivered by the gateway at a wake-up.
    pub buffered: bool,
    pub malformed: bool,
    pub peer: Option<MqttSnMessagePeer>,
}

fn message_info(m: MessageEntry) -> MqttSnMessageInfo {
    let rendered = match (&m.payload, m.payload_len) {
        (Some(bytes), Some(len)) => Some(payload(bytes, len, None)),
        _ => None,
    };
    let peer = m.peer.map(|p| MqttSnMessagePeer {
        client_key: client_key_of(p.client_id.as_deref(), p.client_ip, p.node_id.as_deref()),
        client_id: p.client_id,
        client: Endpoint::new(p.client_ip, p.client),
        node_id: p.node_id,
        gateway: Endpoint::new(p.gateway_ip, p.gateway),
        gateway_port: p.gateway_port,
    });
    MqttSnMessageInfo {
        id: m.id,
        session_id: m.session_id,
        seq: m.seq,
        ts_us: convert::us(m.ts),
        dir: MqttSnDir::parse(&m.dir),
        msg_type: MqttSnMsgType::of_code(m.mtype),
        code: m.mtype,
        qos: m.qos,
        retain: m.retain,
        dup: m.dup,
        topic_type: m.topic_type.as_deref().and_then(MqttSnTopicType::parse),
        topic_id: m.topic_id,
        topic: m.topic,
        topic_source: m.topic_source.as_deref().and_then(MqttSnTopicSource::parse),
        msg_id: m.msg_id,
        return_code: m.return_code,
        duration: m.duration,
        client_id: m.client_id,
        size: m.size,
        payload: rendered,
        ack_state: m.ack_state.as_deref().and_then(MqttSnAckState::parse),
        ack_code: m.ack_code,
        ack_delay_us: m.ack_ns.map(convert::us),
        buffered: m.buffered,
        malformed: m.malformed,
        peer,
    }
}

/// Sessions of one client.
#[allow(clippy::struct_excessive_bools)] // Independent facts about one client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnClientInfo {
    /// `id:<client id>`, `ip:<address>` or `ip:<address>/<node>`.
    pub key: String,
    pub client_id: Option<String>,
    pub addresses: Vec<Endpoint>,
    pub address_count: u64,
    pub nodes: Vec<String>,
    pub node_count: u64,
    pub gateways: Vec<MqttSnGatewayRef>,
    pub gateway_count: u64,
    pub sessions: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub sleeps: u64,
    pub publish_c2g: u64,
    pub publish_g2c: u64,
    pub topics_published: u64,
    pub subscriptions: u64,
    pub signals: Vec<MqttSnSignalKind>,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

/// A gateway endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnGatewayRef {
    pub ip: String,
    pub port: u16,
}

fn client_info(c: ClientEntry) -> MqttSnClientInfo {
    let mut signals = Vec::new();
    if c.public_gateway {
        signals.push(MqttSnSignalKind::PublicGateway);
    }
    if c.connectionless {
        signals.push(MqttSnSignalKind::Connectionless);
    }
    if c.wildcard {
        signals.push(MqttSnSignalKind::Wildcard);
    }
    MqttSnClientInfo {
        key: c.key,
        client_id: c.client_id,
        addresses: c
            .addresses
            .into_iter()
            .map(|(ip, info)| Endpoint::new(ip, info))
            .collect(),
        address_count: c.address_count,
        nodes: c.nodes,
        node_count: c.node_count,
        gateways: c
            .gateways
            .into_iter()
            .map(|(ip, port)| MqttSnGatewayRef {
                ip: ip.to_string(),
                port,
            })
            .collect(),
        gateway_count: c.gateway_count,
        sessions: c.sessions,
        accepted: c.accepted,
        rejected: c.rejected,
        sleeps: c.sleeps,
        publish_c2g: c.publish_c2g,
        publish_g2c: c.publish_g2c,
        topics_published: c.topics_published,
        subscriptions: c.subscriptions,
        signals,
        first_ts_us: convert::us(c.first_ts),
        last_ts_us: convert::us(c.last_ts),
    }
}

/// One gateway.
#[allow(clippy::struct_excessive_bools)] // Independent facts about one gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnGatewayInfo {
    pub gateway: Endpoint,
    pub port: u16,
    pub public: bool,
    pub exposed: bool,
    pub gw_ids: Vec<u8>,
    pub id_conflict: bool,
    pub advertise: u64,
    pub advertise_duration: Option<u16>,
    pub gwinfo: u64,
    pub searchgw: u64,
    pub sessions: u64,
    pub clients: u64,
    pub forwarders: u64,
    pub messages: u64,
    /// The address is also an MQTT client (relays to a captured broker).
    pub mqtt_client: bool,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

fn gateway_info(g: GatewayEntry) -> MqttSnGatewayInfo {
    MqttSnGatewayInfo {
        gateway: Endpoint::new(g.ip, g.info),
        port: g.port,
        public: g.public,
        exposed: g.exposed,
        gw_ids: g.gw_ids,
        id_conflict: g.id_conflict,
        advertise: g.advertise,
        advertise_duration: g.advertise_duration,
        gwinfo: g.gwinfo,
        searchgw: g.searchgw,
        sessions: g.sessions,
        clients: g.clients,
        forwarders: g.forwarders,
        messages: g.messages,
        mqtt_client: g.mqtt_client,
        first_ts_us: convert::us(g.first_ts),
        last_ts_us: convert::us(g.last_ts),
    }
}

/// One discovery aggregate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnDiscoveryInfo {
    pub flow_id: i64,
    /// `advertise`, `searchgw` or `gwinfo`.
    pub msg_type: MqttSnMsgType,
    pub src: Endpoint,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub broadcast: bool,
    pub gw_id: Option<u8>,
    pub duration: Option<u16>,
    pub radius: Option<u8>,
    pub gw_add: Option<String>,
    pub messages: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

fn discovery_info(d: DiscoveryEntry) -> MqttSnDiscoveryInfo {
    MqttSnDiscoveryInfo {
        flow_id: d.flow_id,
        msg_type: MqttSnMsgType::of_code(d.mtype).unwrap_or(MqttSnMsgType::Advertise),
        src: Endpoint::new(d.src_ip, d.src),
        src_port: d.src_port,
        dst_ip: d.dst_ip.to_string(),
        dst_port: d.dst_port,
        broadcast: d.broadcast,
        gw_id: d.gw_id,
        duration: d.duration,
        radius: d.radius,
        gw_add: d.gw_add,
        messages: d.messages,
        first_ts_us: convert::us(d.first_ts),
        last_ts_us: convert::us(d.last_ts),
    }
}

/// One topic over its sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnTopicInfo {
    pub topic_type: MqttSnTopicType,
    /// Resolved or short name; `null` for a predefined or unresolved id.
    pub topic: Option<String>,
    pub topic_id: Option<u16>,
    pub messages_c2g: u64,
    pub messages_g2c: u64,
    pub qos_m1: u64,
    pub sessions: u64,
    pub clients: u64,
    pub payload_bytes: u64,
    pub last_ts_us: i64,
    /// The same name is in the MQTT topic tree.
    pub in_mqtt_tree: bool,
}

fn topic_info(t: TopicEntry) -> MqttSnTopicInfo {
    MqttSnTopicInfo {
        topic_type: MqttSnTopicType::parse(&t.topic_type).unwrap_or(MqttSnTopicType::Normal),
        topic: t.topic,
        topic_id: t.topic_id,
        messages_c2g: t.messages_c2g,
        messages_g2c: t.messages_g2c,
        qos_m1: t.qos_m1,
        sessions: t.sessions,
        clients: t.clients,
        payload_bytes: t.payload_bytes,
        last_ts_us: convert::us(t.last_ts),
        in_mqtt_tree: t.in_mqtt_tree,
    }
}

/// One row of a signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnSignalItem {
    pub client: Option<Endpoint>,
    pub gateway: Option<Endpoint>,
    pub gateway_port: Option<u16>,
    pub gw_id: Option<u8>,
    pub filter: Option<String>,
    pub sessions: u64,
}

/// `GET /mqtt/sn/signals`: one entry per signal present, with its rows (at most 50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttSnSignal {
    pub kind: MqttSnSignalKind,
    pub count: u64,
    pub items: Vec<MqttSnSignalItem>,
}

// ---- queries -----------------------------------------------------------------------------------

fn text(name: &str, v: Option<String>) -> Result<Option<String>, ApiError> {
    match v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(s) if s.len() > MAX_FILTER_LEN => {
            Err(ApiError::BadRequest(format!("{name}: too long")))
        }
        other => Ok(other),
    }
}

fn exact(name: &str, v: Option<String>) -> Result<Option<String>, ApiError> {
    match v {
        Some(s) if s.len() > MAX_FILTER_LEN => {
            Err(ApiError::BadRequest(format!("{name}: too long")))
        }
        other => Ok(other),
    }
}

fn client_key(v: Option<String>) -> Result<Option<ClientKey>, ApiError> {
    match exact("client", v)? {
        None => Ok(None),
        Some(s) => ClientKey::parse(&s).map(Some).ok_or_else(|| {
            ApiError::BadRequest(
                "client: expected id:<id>, ip:<address> or ip:<address>/<node>".to_owned(),
            )
        }),
    }
}

fn gateway_filter(
    ip: Option<IpAddr>,
    port: Option<u16>,
) -> Result<Option<(IpAddr, u16)>, ApiError> {
    match (ip, port) {
        (None, None) => Ok(None),
        (Some(ip), Some(port)) => Ok(Some((ip, port))),
        _ => Err(ApiError::BadRequest(
            "gateway and gateway_port go together".to_owned(),
        )),
    }
}

fn qos_filter(q: Option<i8>) -> Result<Option<i8>, ApiError> {
    match q {
        Some(q) if !(-1..=2).contains(&q) => Err(ApiError::BadRequest(
            "qos: expected -1, 0, 1 or 2".to_owned(),
        )),
        other => Ok(other),
    }
}

fn page_request(limit: Option<u32>, cursor: Option<String>) -> PageRequest {
    PageRequest {
        limit: limit.unwrap_or(0),
        cursor,
    }
}

#[derive(Debug, Default, Deserialize)]
struct SessionsQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    q: Option<String>,
    kind: Option<MqttSnKind>,
    result: Option<ResultQuery>,
    end: Option<MqttSnEnd>,
    gateway: Option<IpAddr>,
    gateway_port: Option<u16>,
    client: Option<String>,
    signal: Option<MqttSnSignalKind>,
    session: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
struct TranscriptQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    #[serde(rename = "type")]
    mtype: Option<MqttSnMsgType>,
}

#[derive(Debug, Default, Deserialize)]
struct GroupQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    q: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct DiscoveryQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    gateway: Option<IpAddr>,
    gateway_port: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
struct TopicsQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    q: Option<String>,
    #[serde(rename = "type")]
    kind: Option<TopicKindQuery>,
}

#[derive(Debug, Default, Deserialize)]
struct MessagesQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    q: Option<String>,
    topic: Option<String>,
    topic_type: Option<MqttSnTopicType>,
    topic_id: Option<u16>,
    dir: Option<MqttSnDir>,
    qos: Option<i8>,
    session: Option<i64>,
    client: Option<String>,
    gateway: Option<IpAddr>,
    gateway_port: Option<u16>,
}

// ---- handlers ----------------------------------------------------------------------------------

async fn stats(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiRange(range): ApiRange,
) -> Result<Json<MqttSnStats>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let conn = session.conn();
        let r = store::stats(conn, range)?;
        let mut signals = Vec::new();
        for signal in Signal::ALL {
            let n = store::signal_count(conn, signal, range)?;
            if n > 0 {
                signals.push(MqttSnSignalCount {
                    kind: MqttSnSignalKind::of(signal),
                    count: n,
                });
            }
        }
        Ok(MqttSnStats {
            sessions: r.sessions,
            connected: r.connected,
            partial: r.partial,
            connectionless: r.connectionless,
            clients: r.clients,
            forwarded_clients: r.forwarded_clients,
            gateways: r.gateways,
            gateways_announced: r.gateways_announced,
            public_gateways: r.public_gateways,
            asleep: r.asleep,
            sleeps: r.sleeps,
            wakeups: r.wakeups,
            publish_c2g: r.publish_c2g,
            publish_g2c: r.publish_g2c,
            qos_m1: r.qos_m1,
            payload_bytes: r.payload_bytes,
            registered: r.registered,
            topics: r.topics,
            unresolved: r.unresolved,
            rejections: r.rejections,
            advertise: r.advertise,
            searchgw: r.searchgw,
            gwinfo: r.gwinfo,
            unfollowed: r.unfollowed,
            signals,
        })
    })
    .await
    .map(Json)
}

async fn sessions(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<SessionsQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqttSnSessionInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let mut filter = SessionFilter {
        q: text("q", query.q)?,
        kind: query.kind.map(MqttSnKind::as_str),
        result: query.result.map(|r| match r {
            ResultQuery::Accepted => ResultFilter::Accepted,
            ResultQuery::Rejected => ResultFilter::Rejected,
            ResultQuery::None => ResultFilter::None,
        }),
        end: query.end.map(MqttSnEnd::as_str),
        gateway: gateway_filter(query.gateway, query.gateway_port)?,
        client: client_key(query.client)?,
        signal: query.signal.map(MqttSnSignalKind::signal),
        session: query.session,
        range: None,
    };
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        filter.range = range.resolve(&session)?;
        let conn = session.conn();
        let page = store::sessions_page(conn, &filter, &request)?;
        let conflicts = store::conflict_addresses(conn)?;
        Ok(Page {
            items: page
                .items
                .iter()
                .map(|e| session_info(e, &conflicts))
                .collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(store::count_sessions(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn session(
    State(state): State<Arc<AppState>>,
    UrlPath((id, sid)): UrlPath<(String, String)>,
) -> Result<Json<MqttSnSessionDetail>, ApiError> {
    let id = parse_id(&id)?;
    let sid: i64 = sid.parse().map_err(|_| ApiError::NotFound)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let conn = session.conn();
        let d = store::session_detail(conn, sid)?.ok_or(ApiError::NotFound)?;
        let conflicts = store::conflict_addresses(conn)?;
        let e = &d.entry;
        let will =
            (e.will_topic.is_some() || e.will_payload.is_some() || e.will_updates > 0).then(|| {
                MqttSnWill {
                    topic: e.will_topic.clone(),
                    qos: e.will_qos,
                    retain: e.will_retain,
                    payload: match (&e.will_payload, e.will_payload_len) {
                        (Some(b), Some(len)) => Some(payload(b, len, None)),
                        _ => None,
                    },
                    updates: e.will_updates,
                }
            });
        Ok(MqttSnSessionDetail {
            session: session_info(e, &conflicts),
            connack_ts_us: e.connack_ts.map(convert::us),
            will,
            sleep_max_s: e.sleep_max_s,
            last_sleep_s: e.last_sleep_s,
            last_ping_ts_us: e.last_ping_ts.map(convert::us),
            datagrams_c2g: e.datagrams_c2g,
            datagrams_g2c: e.datagrams_g2c,
            bytes_c2g: e.bytes_c2g,
            bytes_g2c: e.bytes_g2c,
            state_dropped: e.state_dropped,
            inherited_from: e.inherited_from,
            inherited_topics: e.inherited_topics,
            cycles: d
                .cycles
                .iter()
                .map(|c| MqttSnSleepCycle {
                    start_ts_us: convert::us(c.start_ts),
                    duration_s: c.duration_s,
                    wake_ts_us: c.wake_ts.map(convert::us),
                    delivered: c.delivered,
                })
                .collect(),
            registry: d
                .registry
                .iter()
                .map(|r| MqttSnRegistration {
                    topic_id: r.topic_id,
                    topic: r.topic.clone(),
                    source: MqttSnTopicSource::parse(&r.source)
                        .unwrap_or(MqttSnTopicSource::Client),
                    ts_us: convert::us(r.ts),
                    return_code: r.return_code,
                })
                .collect(),
            unknown_ids: d.unknown_ids.clone(),
            subscriptions: d
                .subscriptions
                .iter()
                .map(|s| MqttSnSubscriptionInfo {
                    ts_us: convert::us(s.ts),
                    topic_type: MqttSnTopicType::parse(&s.topic_type)
                        .unwrap_or(MqttSnTopicType::Name),
                    filter: s.filter.clone(),
                    topic_id: s.topic_id,
                    qos: s.qos,
                    granted_qos: s.granted_qos,
                    granted_topic_id: s.granted_topic_id,
                    return_code: s.return_code,
                    wildcard: s.wildcard,
                    unsubscribed_ts_us: s.unsubscribed_ts.map(convert::us),
                })
                .collect(),
            topics: d
                .topics
                .iter()
                .map(|t| MqttSnSessionTopic {
                    topic_type: t.topic_type.as_deref().and_then(MqttSnTopicType::parse),
                    topic_id: t.topic_id,
                    topic: t.topic.clone(),
                    dir: MqttSnDir::parse(&t.dir),
                    messages: t.messages,
                    payload_bytes: t.payload_bytes,
                    buffered: t.buffered,
                })
                .collect(),
        })
    })
    .await
    .map(Json)
}

async fn transcript(
    State(state): State<Arc<AppState>>,
    UrlPath((id, sid)): UrlPath<(String, String)>,
    ApiQuery(query): ApiQuery<TranscriptQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqttSnMessageInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let sid: i64 = sid.parse().map_err(|_| ApiError::NotFound)?;
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = TranscriptFilter {
            mtype: query.mtype.map(MqttSnMsgType::code),
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = store::transcript_page(conn, sid, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(message_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(store::count_transcript(conn, sid, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn clients(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<GroupQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqttSnClientInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let q = text("q", query.q)?;
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = GroupFilter {
            q,
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = store::clients_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(client_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(store::count_clients(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn gateways(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<GroupQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqttSnGatewayInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let q = text("q", query.q)?;
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = GroupFilter {
            q,
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = store::gateways_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(gateway_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(store::count_gateways(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn discovery(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<DiscoveryQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqttSnDiscoveryInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let gateway = gateway_filter(query.gateway, query.gateway_port)?;
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = DiscoveryFilter {
            gateway,
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = store::discovery_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(discovery_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(store::count_discovery(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn topics(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<TopicsQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqttSnTopicInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let q = text("q", query.q)?;
    let kind = query.kind.map(|k| match k {
        TopicKindQuery::Registered => TopicKind::Registered,
        TopicKindQuery::Short => TopicKind::Short,
        TopicKindQuery::Predefined => TopicKind::Predefined,
        TopicKindQuery::Unresolved => TopicKind::Unresolved,
    });
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = TopicFilter {
            q,
            kind,
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = store::topics_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(topic_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(store::count_topics(conn, &filter)?),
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
) -> Result<Json<Page<MqttSnMessageInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let mut filter = MessageFilter {
        q: text("q", query.q)?,
        topic: exact("topic", query.topic)?,
        topic_type: query.topic_type.map(MqttSnTopicType::as_str),
        topic_id: query.topic_id,
        dir: query.dir.map(MqttSnDir::tag),
        qos: qos_filter(query.qos)?,
        session: query.session,
        client: client_key(query.client)?,
        gateway: gateway_filter(query.gateway, query.gateway_port)?,
        range: None,
    };
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        filter.range = range.resolve(&session)?;
        let conn = session.conn();
        let page = store::messages_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(message_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(store::count_messages(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn signals(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiRange(range): ApiRange,
) -> Result<Json<Vec<MqttSnSignal>>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let groups = store::signals(session.conn(), range)?;
        Ok(groups
            .into_iter()
            .map(|g| MqttSnSignal {
                kind: MqttSnSignalKind::of(g.signal),
                count: g.count,
                items: g
                    .items
                    .into_iter()
                    .map(|i| {
                        let (gateway, gateway_port) = match i.gateway {
                            Some((ip, port, info)) => (Some(Endpoint::new(ip, info)), Some(port)),
                            None => (None, None),
                        };
                        MqttSnSignalItem {
                            client: i.client.map(|(ip, info)| Endpoint::new(ip, info)),
                            gateway,
                            gateway_port,
                            gw_id: i.gw_id,
                            filter: i.filter,
                            sessions: i.sessions,
                        }
                    })
                    .collect(),
            })
            .collect())
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod tests;
