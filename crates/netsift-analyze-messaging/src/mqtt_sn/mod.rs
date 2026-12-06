//! The `mqtt_sn` analyzer (`docs/specs/mqtt-sn.md`): MQTT-SN 1.2 over UDP, one message per
//! datagram (`on_packet`).
//!
//! - **Detection**: on UDP 1883 and 1884 (either side) a flow is kept at its first datagram that
//!   decodes exactly, and dropped after [`PROBE_FAILURES`] that do not (`not_mqtt_sn`). On any
//!   other port the first datagram decides, for good: a strict CONNECT
//!   ([`netsift_dissect::mqtt_sn::is_strict_connect`]), a datagram of a live session of the same
//!   key (a new UDP flow resuming a session after the expiry of the previous one), or a PINGREQ
//!   that wakes a live sleeping session of its client identifier from another client port.
//! - **Sessions** ([`session`]): one client seen by one gateway, from its CONNECT to its end. A
//!   session outlives its UDP flow (60 s without packet): it is kept by the shard, keyed by
//!   (client, gateway, wireless node). [`netsift_flow::shard_hash`] puts an unordered address
//!   pair on one shard whatever the ports, so nothing is shared between shards (ADR-038).
//! - **Deadlines**: after each message a session gets `expires_ts`; it is live for a message at
//!   `t` if and only if `t <= expires_ts`, whether the shard still holds it or not. The topic
//!   table of a finished session is inherited by a CONNECT without clean session of the same
//!   client identifier, same addresses and same gateway, when the last message of that session
//!   is at most [`INHERIT_WINDOW_NS`] older. Both rules depend on timestamps only: the result is
//!   the same on any shard count and chunking.
//! - **Discovery**: ADVERTISE, SEARCHGW and GWINFO are aggregated per UDP flow and per (type,
//!   gateway id), never put in a session.
//!
//! MQTT-SN 1.2 carries no credentials: no [`crate::Credential`] is emitted.

pub(crate) mod session;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;

use netsift_analyze_core::bounds::shard_share;
use netsift_dissect::Decoded;
use netsift_dissect::mqtt_sn::{self as wire, Body, MsgType};
use netsift_flow::{Endpoint, FlowCtx, FlowId, PacketCtx};

use crate::MessagingConfig;
use crate::analyzer::{Analyzer, AnalyzerId, RecordSink};
use crate::record::MessagingRecord;
use session::{Session, SessionKey, Shared, Triple};

/// MQTT-SN port shared with MQTT (IANA `mqtt`, TCP and UDP).
pub const PORT: u16 = 1883;
/// Port of the MQTT-SN gateway of RSMB and its derivatives.
pub const GATEWAY_PORT: u16 = 1884;
/// Undecodable datagrams after which a flow of port 1883 or 1884 is dropped.
pub const PROBE_FAILURES: u8 = 4;
/// Window of the topic table inheritance (CONNECT without clean session), packet time.
pub const INHERIT_WINDOW_NS: i64 = 3_600 * NS_PER_SEC;
/// Discovery aggregates per flow, beyond which one bucket per type.
pub const MAX_DISCOVERY: usize = 16;
/// Session keys remembered as not followed (so that one is counted once).
const MAX_UNFOLLOWED_KEYS: usize = 4096;
/// Packet time between two sweeps of the expired sessions.
const SWEEP_NS: i64 = 30 * NS_PER_SEC;

pub(crate) const NS_PER_SEC: i64 = 1_000_000_000;

/// Settings of the `mqtt_sn` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnConfig {
    /// Sessions followed at a time (live, plus the topic tables of finished sessions kept for
    /// the inheritance window); new ones are not followed beyond (counted). One instance applies
    /// it as is; the engine gives each shard its share (at least 16).
    pub max_sessions: usize,
    /// Bytes of the state of the sessions: fixed part (about 1 KiB each), topic tables,
    /// subscriptions, will, messages waiting for their acknowledgement, topic aggregates.
    pub max_state_bytes: usize,
}

impl Default for MqttSnConfig {
    fn default() -> Self {
        Self {
            max_sessions: 65_536,
            max_state_bytes: 32 * 1024 * 1024,
        }
    }
}

const MIN_SESSIONS: usize = 16;
const MIN_BUDGET_BYTES: usize = 1024 * 1024;

impl MqttSnConfig {
    /// Prepares one import by `shards` shards: the bounds are global, each shard gets its share.
    pub fn for_import(&mut self, shards: usize) {
        self.max_sessions = shard_share(self.max_sessions, shards, MIN_SESSIONS);
        self.max_state_bytes = shard_share(self.max_state_bytes, shards, MIN_BUDGET_BYTES);
    }
}

/// Sender of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Dir {
    /// Client to gateway.
    Client,
    /// Gateway to client.
    Gateway,
}

impl Dir {
    /// Stored tag (`c`, `g`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "c",
            Self::Gateway => "g",
        }
    }

    pub(crate) const fn other(self) -> Self {
        match self {
            Self::Client => Self::Gateway,
            Self::Gateway => Self::Client,
        }
    }
}

/// How a session started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionKind {
    /// Opened by a CONNECT.
    Connected,
    /// Picked up in the middle (CONNECT not captured).
    Partial,
    /// Only `QoS` -1 PUBLISH, without connection.
    Connectionless,
}

impl SessionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Partial => "partial",
            Self::Connectionless => "connectionless",
        }
    }
}

/// Sleep state of a client (section 6.14 of the specification).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SleepState {
    Active,
    Asleep,
    Awake,
}

impl SleepState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Asleep => "asleep",
            Self::Awake => "awake",
        }
    }
}

/// End of a session written by the analyzer (the others are resolved by the step `mqttsn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndKind {
    /// DISCONNECT without duration from the client.
    Disconnect,
    /// DISCONNECT from the gateway, not answering the client.
    Gateway,
    /// A new CONNECT of the same key while the session was live.
    Reconnect,
}

impl EndKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnect => "disconnect",
            Self::Gateway => "gateway",
            Self::Reconnect => "reconnect",
        }
    }
}

/// How the topic of a message is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TopicType {
    /// Registered topic id.
    Normal,
    Predefined,
    Short,
    /// A topic name or filter (REGISTER, SUBSCRIBE, will topic).
    Name,
}

impl TopicType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Predefined => "predefined",
            Self::Short => "short",
            Self::Name => "name",
        }
    }
}

/// Where the name of a topic comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopicSource {
    /// REGISTER of the client, accepted by the gateway.
    Client,
    /// REGISTER of the gateway.
    Gateway,
    /// SUBACK of a subscription to a name without wildcard.
    Suback,
    /// Table of the previous session of the client (CONNECT without clean session).
    Inherited,
    Predefined,
    Short,
    Name,
    /// A registered id unknown to the session.
    Unresolved,
}

impl TopicSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Gateway => "gateway",
            Self::Suback => "suback",
            Self::Inherited => "inherited",
            Self::Predefined => "predefined",
            Self::Short => "short",
            Self::Name => "name",
            Self::Unresolved => "unresolved",
        }
    }
}

/// Acknowledgement of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AckState {
    /// `QoS` 0 and -1: nothing expected.
    None,
    Acked,
    /// PUBREC without PUBCOMP.
    Received,
    Missing,
    /// Return code not zero.
    Rejected,
}

impl AckState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Acked => "acked",
            Self::Received => "received",
            Self::Missing => "missing",
            Self::Rejected => "rejected",
        }
    }
}

/// One MQTT-SN session, at its end.
#[allow(clippy::struct_excessive_bools)] // Independent facts about one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnSession {
    /// Frame of the message that opened it (ADR-022).
    pub id: i64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub client: Endpoint,
    pub gateway: Endpoint,
    /// Wireless node behind a forwarder (at most 64 bytes).
    pub node_id: Option<Vec<u8>>,
    pub kind: SessionKind,
    pub client_id: Option<String>,
    pub clean_session: Option<bool>,
    pub keep_alive: Option<u16>,
    pub will_topic: Option<String>,
    pub will_qos: Option<i8>,
    pub will_retain: Option<bool>,
    pub will_payload_len: Option<u64>,
    pub will_payload: Option<Vec<u8>>,
    pub will_updates: u32,
    pub connack_ts: Option<i64>,
    pub connack_code: Option<u8>,
    pub last_state: SleepState,
    /// Deadline after the last message.
    pub expires_ts: i64,
    /// `None`: resolved by the end-of-import step against the end of the capture.
    pub end_kind: Option<EndKind>,
    pub end_ts: Option<i64>,
    pub sleeps: u32,
    pub sleep_max_s: Option<u16>,
    pub last_sleep_s: Option<u16>,
    pub wakeups: u32,
    pub port_changes: u32,
    /// Session whose topic table a CONNECT without clean session took (ADR-038).
    pub inherited_from: Option<i64>,
    /// Topic ids taken from it.
    pub inherited_topics: u32,
    pub pings: u64,
    pub last_ping_ts: Option<i64>,
    /// UDP flows the session went through.
    pub flows: u32,
    pub datagrams_c2g: u64,
    pub datagrams_g2c: u64,
    pub bytes_c2g: u64,
    pub bytes_g2c: u64,
    pub publish_c2g: u64,
    pub publish_g2c: u64,
    pub qos_m1: u64,
    pub payload_bytes_c2g: u64,
    pub payload_bytes_g2c: u64,
    /// Topic ids registered (client, gateway, SUBACK; inherited ones not counted).
    pub registered: u32,
    /// PUBLISH on a registered id unknown to the session.
    pub unresolved: u64,
    pub subscribe_count: u32,
    /// Refusals (non-zero return codes).
    pub rejections: u32,
    pub stored_messages: u32,
    pub messages_truncated: bool,
    pub malformed: u32,
    pub protocol_errors: u32,
    /// Topics, subscriptions or pending messages not kept for lack of state budget.
    pub state_dropped: u32,
}

/// One stored message of a session (every type except PINGREQ without client id and
/// PINGRESP; acknowledgements merged into their message).
#[allow(clippy::struct_excessive_bools)] // Independent facts about one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnMessage {
    pub session_id: i64,
    pub seq: u32,
    pub ts: i64,
    pub frame: u64,
    pub dir: Dir,
    /// Message type code (the code of the header for an unreadable datagram, 255 when none).
    pub mtype: u8,
    pub qos: Option<i8>,
    pub retain: bool,
    pub dup: bool,
    pub topic_type: Option<TopicType>,
    pub topic_id: Option<u16>,
    pub topic: Option<String>,
    pub topic_source: Option<TopicSource>,
    pub msg_id: Option<u16>,
    pub return_code: Option<u8>,
    /// Keep alive of a CONNECT, sleep duration of a DISCONNECT, duration of an ADVERTISE.
    pub duration: Option<u16>,
    /// Client identifier of a waking PINGREQ.
    pub client_id: Option<String>,
    /// Whole message, header included.
    pub size: u32,
    pub payload_len: Option<u64>,
    /// At most 512 first bytes of the payload (PUBLISH, will message).
    pub payload: Option<Vec<u8>>,
    pub ack_state: Option<AckState>,
    pub ack_code: Option<u8>,
    pub ack_ns: Option<i64>,
    /// Sent by the gateway while the client was awake (buffered messages).
    pub buffered: bool,
    pub malformed: bool,
}

/// One entry of the topic table of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnRegistration {
    pub session_id: i64,
    pub topic_id: u16,
    pub topic: String,
    /// `client`, `gateway`, `suback`, `inherited`.
    pub source: TopicSource,
    pub ts: i64,
    pub return_code: Option<u8>,
}

/// One SUBSCRIBE of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnSubscription {
    pub session_id: i64,
    /// `seq` of the SUBSCRIBE.
    pub seq: u32,
    pub ts: i64,
    pub topic_type: TopicType,
    /// Topic name or filter (`Name`), or the two characters of a short name.
    pub filter: Option<String>,
    /// Predefined id, or the short name as an id.
    pub topic_id: Option<u16>,
    pub qos: i8,
    pub granted_qos: Option<i8>,
    pub granted_topic_id: Option<u16>,
    pub return_code: Option<u8>,
    /// `#` or `+/#`: every message of the gateway.
    pub wildcard: bool,
    pub unsubscribed_ts: Option<i64>,
}

/// PUBLISH of one topic in one direction of a session (every PUBLISH, stored or not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnTopicStat {
    pub session_id: i64,
    pub dir: Dir,
    /// `None`: the bucket of the topics beyond the bound.
    pub topic_type: Option<TopicType>,
    pub topic_id: Option<u16>,
    /// Resolved name or short name; `None` for predefined and unresolved ids.
    pub topic: Option<String>,
    pub messages: u64,
    pub payload_bytes: u64,
    pub qos_m1: u64,
    pub qos0: u64,
    pub qos1: u64,
    pub qos2: u64,
    pub retained: u64,
    pub buffered: u64,
    pub max_payload: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// ADVERTISE, SEARCHGW or GWINFO of one UDP flow, per (type, gateway id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnDiscovery {
    pub flow_id: FlowId,
    /// 0 ADVERTISE, 1 SEARCHGW, 2 GWINFO.
    pub mtype: u8,
    pub src: Endpoint,
    pub dst: Endpoint,
    pub broadcast: bool,
    /// `None` for SEARCHGW, and for the bucket of the ids beyond the bound.
    pub gw_id: Option<u8>,
    /// Last announced duration (ADVERTISE).
    pub duration: Option<u16>,
    /// Last radius (SEARCHGW).
    pub radius: Option<u8>,
    /// Last gateway address of a GWINFO sent by a client (`ip:port`, else hexadecimal).
    pub gw_add: Option<String>,
    pub messages: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Counters of one shard, emitted once at its end when not all zero; the shards' counts add up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MqttSnCounts {
    /// Sessions detected but not followed (session maximum or state budget reached).
    pub unfollowed: u64,
    /// Flows of port 1883 or 1884 dropped after undecodable datagrams.
    pub not_mqtt_sn: u64,
    /// Session messages sent to a broadcast or multicast address.
    pub broadcast_errors: u64,
}

/// A record of the `mqtt_sn` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttSnRecord {
    Session(Box<MqttSnSession>),
    Message(Box<MqttSnMessage>),
    Registration(MqttSnRegistration),
    Subscription(MqttSnSubscription),
    Topic(MqttSnTopicStat),
    Discovery(MqttSnDiscovery),
    Counts(MqttSnCounts),
}

/// A topic table: registered ids and their names.
type Table = Vec<(u16, String)>;

/// One discovery aggregate being built.
#[derive(Debug, Clone)]
struct DiscAgg {
    key: (u8, Option<u8>),
    row: MqttSnDiscovery,
}

/// State of a UDP flow.
#[derive(Debug)]
enum FlowState {
    /// Port 1883 or 1884, no exact datagram yet: the undecodable ones so far.
    Probe(u8),
    /// MQTT-SN; the gateway side of the flow (`None`: decided on a broadcast datagram).
    Mqtt(Option<Endpoint>),
    Ignored,
}

#[derive(Debug)]
struct Flow {
    state: FlowState,
    discovery: Vec<DiscAgg>,
}

/// The `mqtt_sn` analyzer (one instance per shard). `Debug` shows counts only.
pub struct MqttSnAnalyzer {
    config: MqttSnConfig,
    flows: HashMap<FlowId, Flow>,
    sessions: HashMap<SessionKey, Session>,
    /// Live sessions with a client identifier, by (client address, gateway, client id): the
    /// candidates of a wake-up from another port and of the inheritance, without a scan.
    by_triple: HashMap<Triple, Vec<SessionKey>>,
    /// Topic tables of finished sessions, the latest per (client address, gateway, client id).
    retained: HashMap<Triple, session::Retained>,
    shared: Shared,
    unfollowed_keys: HashSet<SessionKey>,
    counts: MqttSnCounts,
    next_sweep: i64,
}

impl fmt::Debug for MqttSnAnalyzer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqttSnAnalyzer")
            .field("flows", &self.flows.len())
            .field("sessions", &self.sessions.len())
            .field("retained", &self.retained.len())
            .finish_non_exhaustive()
    }
}

/// The destination is a broadcast or multicast address (IP, or the link-layer group bit).
fn is_broadcast(pkt: &Decoded<'_>, dst: IpAddr) -> bool {
    let ip = match dst {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    };
    ip || pkt
        .link
        .dst_mac
        .is_some_and(|m| m.0.first().is_some_and(|b| b & 1 == 1))
}

const fn is_port(port: u16) -> bool {
    port == PORT || port == GATEWAY_PORT
}

const fn is_discovery(t: MsgType) -> bool {
    matches!(t, MsgType::Advertise | MsgType::Searchgw | MsgType::Gwinfo)
}

/// Text of a GWINFO gateway address: `ip:port` (or the address alone), else hexadecimal.
fn gw_add_text(a: &wire::GwAddress) -> String {
    match a.ip() {
        Some((ip @ IpAddr::V6(_), Some(port))) => format!("[{ip}]:{port}"),
        Some((ip, Some(port))) => format!("{ip}:{port}"),
        Some((ip, None)) => ip.to_string(),
        None => a.bytes.iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        }),
    }
}

/// One datagram of a decided flow, with what the session code needs.
pub(crate) struct Datagram<'a> {
    pub ts: i64,
    pub frame: u64,
    pub flow: FlowId,
    pub dir: Dir,
    pub client: Endpoint,
    pub gateway: Endpoint,
    pub size: u64,
    pub raw: &'a [u8],
}

impl MqttSnAnalyzer {
    pub const ID: AnalyzerId = AnalyzerId("mqtt_sn");

    pub fn new(config: &MessagingConfig) -> Self {
        Self {
            config: config.mqtt_sn.clone(),
            flows: HashMap::new(),
            sessions: HashMap::new(),
            by_triple: HashMap::new(),
            retained: HashMap::new(),
            shared: Shared::new(&config.mqtt_sn),
            unfollowed_keys: HashSet::new(),
            counts: MqttSnCounts::default(),
            next_sweep: i64::MIN,
        }
    }

    /// The session of `key` is live for a message at `ts`.
    fn live(&self, key: &SessionKey, ts: i64) -> bool {
        self.sessions.get(key).is_some_and(|s| s.live_at(ts))
    }

    /// A live sleeping session of `client_id` between these addresses and to this gateway,
    /// from another client port (wake-up after a NAT or port change).
    fn sleeping_elsewhere(
        &self,
        client: Endpoint,
        gateway: Endpoint,
        node: Option<&[u8]>,
        client_id: &str,
        ts: i64,
    ) -> Option<SessionKey> {
        let triple = Triple {
            client_ip: client.ip,
            gateway,
            client_id: session::clean_text(client_id),
        };
        let mut found: Option<(&SessionKey, i64)> = None;
        for k in self.by_triple.get(&triple).into_iter().flatten() {
            let Some(s) = self.sessions.get(k) else {
                continue;
            };
            if k.client.port != client.port
                && k.node.as_deref() == node
                && s.live_at(ts)
                && s.asleep()
                && found.is_none_or(|(_, id)| s.id() > id)
            {
                found = Some((k, s.id()));
            }
        }
        found.map(|(k, _)| k.clone())
    }

    /// The triple of a session with a client identifier.
    fn triple_of(key: &SessionKey, s: &Session) -> Option<Triple> {
        s.client_id().map(|id| Triple {
            client_ip: key.client.ip,
            gateway: key.gateway,
            client_id: id.to_owned(),
        })
    }

    /// Removes the session of `key` from the map and from the index.
    fn take_session(&mut self, key: &SessionKey) -> Option<Session> {
        let s = self.sessions.remove(key)?;
        if let Some(triple) = Self::triple_of(key, &s)
            && let Some(keys) = self.by_triple.get_mut(&triple)
        {
            keys.retain(|k| k != key);
            if keys.is_empty() {
                self.by_triple.remove(&triple);
            }
        }
        Some(s)
    }

    /// Puts a session under `key`, in the map and in the index.
    fn put_session(&mut self, key: SessionKey, s: Session) {
        if let Some(triple) = Self::triple_of(&key, &s) {
            self.by_triple.entry(triple).or_default().push(key.clone());
        }
        self.sessions.insert(key, s);
    }

    /// Decision on the first datagram of a flow of another port.
    fn decide_other_port(
        &self,
        ctx: &PacketCtx,
        src: Endpoint,
        dst: Endpoint,
        raw: &[u8],
    ) -> Option<Endpoint> {
        if wire::is_strict_connect(raw) {
            return Some(dst);
        }
        let Ok(dg) = wire::parse_datagram(raw) else {
            return None;
        };
        if !dg.exact() {
            return None;
        }
        let node = dg.forwarder.as_ref().map(|f| f.node_id.clone());
        let as_client = SessionKey {
            client: src,
            gateway: dst,
            node: node.clone(),
        };
        if self.live(&as_client, ctx.ts_ns) {
            return Some(dst);
        }
        let as_gateway = SessionKey {
            client: dst,
            gateway: src,
            node: node.clone(),
        };
        if self.live(&as_gateway, ctx.ts_ns) {
            return Some(src);
        }
        if let Body::Pingreq {
            client_id: Some(id),
        } = &dg.message.body
            && self
                .sleeping_elsewhere(src, dst, node.as_deref(), &id.value, ctx.ts_ns)
                .is_some()
        {
            return Some(dst);
        }
        None
    }

    /// Ends the sessions expired at `now` and drops the retained tables out of the window.
    fn sweep(&mut self, now: i64, out: &mut dyn RecordSink<MessagingRecord>) {
        if now < self.next_sweep {
            return;
        }
        self.next_sweep = now.saturating_add(SWEEP_NS);
        let mut expired: Vec<SessionKey> = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.live_at(now))
            .map(|(k, _)| k.clone())
            .collect();
        expired.sort_by_key(|k| self.sessions.get(k).map_or(0, Session::id));
        for key in expired {
            self.end_session(&key, None, out);
        }
        let before = self.retained.len();
        let shared = &mut self.shared;
        self.retained.retain(|_, r| {
            let keep = r.last_ts.saturating_add(INHERIT_WINDOW_NS) >= now;
            if !keep {
                shared.release_retained(r);
            }
            keep
        });
        debug_assert!(self.retained.len() <= before);
    }

    /// Removes the session of `key`, emits it, and keeps its topic table for the inheritance.
    fn end_session(
        &mut self,
        key: &SessionKey,
        end: Option<(EndKind, i64)>,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let Some(session) = self.take_session(key) else {
            return;
        };
        let retained = session.finish(end, &mut self.shared, out);
        if let Some((triple, r)) = retained {
            let newer = self
                .retained
                .get(&triple)
                .is_none_or(|old| (r.last_ts, r.id) > (old.last_ts, old.id));
            if newer {
                if let Some(old) = self.retained.insert(triple, r) {
                    self.shared.release_retained(&old);
                }
            } else {
                self.shared.release_retained(&r);
            }
        }
    }

    /// The topic table a CONNECT without clean session inherits: the latest session of
    /// `triple` (live, or finished and retained) whose last message is in the window.
    /// Returns the id of that session with its table.
    fn inheritance(&self, triple: &Triple, ts: i64) -> Option<(i64, Table)> {
        let floor = ts.saturating_sub(INHERIT_WINDOW_NS);
        let mut best: Option<((i64, i64), Table)> = None;
        for k in self.by_triple.get(triple).into_iter().flatten() {
            if let Some(s) = self.sessions.get(k)
                && s.last_ts() >= floor
                && best
                    .as_ref()
                    .is_none_or(|(o, _)| (s.last_ts(), s.id()) > *o)
            {
                best = Some(((s.last_ts(), s.id()), s.topic_table()));
            }
        }
        if let Some(r) = self.retained.get(triple)
            && r.last_ts >= floor
            && best.as_ref().is_none_or(|(o, _)| (r.last_ts, r.id) > *o)
        {
            best = Some(((r.last_ts, r.id), r.table()));
        }
        best.map(|((_, id), t)| (id, t))
    }

    /// Opens a session for `key`, or counts it as not followed.
    /// `client_id`: the (cleaned) identifier of the CONNECT that opens it.
    fn open(
        &mut self,
        key: &SessionKey,
        id: i64,
        ts: i64,
        kind: SessionKind,
        client_id: Option<String>,
    ) -> bool {
        let base = session::BASE_COST;
        if self.shared.sessions >= self.config.max_sessions || !self.shared.charge(base) {
            // A minimum: counted once per key remembered; past the bound of the remembered keys,
            // the others are not counted (never counted twice).
            if self.unfollowed_keys.len() < MAX_UNFOLLOWED_KEYS
                && self.unfollowed_keys.insert(key.clone())
            {
                self.counts.unfollowed = self.counts.unfollowed.saturating_add(1);
            }
            return false;
        }
        self.shared.sessions = self.shared.sessions.saturating_add(1);
        let mut s = Session::new(id, key.clone(), ts, kind);
        s.set_client_id(client_id);
        self.put_session(key.clone(), s);
        true
    }

    /// A message (or an unreadable datagram) of a session.
    #[allow(clippy::too_many_lines)] // Session lookup and opening rules of the spec.
    fn session_datagram(&mut self, d: &Datagram<'_>, out: &mut dyn RecordSink<MessagingRecord>) {
        let parsed = wire::parse_datagram(d.raw);
        let node = match &parsed {
            Ok(dg) => dg.forwarder.as_ref().map(|f| f.node_id.clone()),
            Err(e) => e.forwarder.as_ref().map(|f| f.node_id.clone()),
        };
        let key = SessionKey {
            client: d.client,
            gateway: d.gateway,
            node,
        };
        // A session past its deadline is over, whether the sweep saw it or not.
        if self.sessions.get(&key).is_some_and(|s| !s.live_at(d.ts)) {
            self.end_session(&key, None, out);
        }
        let Ok(dg) = parsed else {
            if let Some(s) = self.sessions.get_mut(&key) {
                s.unreadable(d, &mut self.shared, out);
            }
            return;
        };
        let msg = &dg.message;
        // A closing session only takes the DISCONNECT of the gateway answering it.
        if let Some(s) = self.sessions.get(&key)
            && s.closing()
            && !(d.dir == Dir::Gateway && msg.msg_type == MsgType::Disconnect)
        {
            self.end_session(&key, None, out);
        }
        let live = self.sessions.contains_key(&key);
        match (&msg.body, d.dir) {
            (Body::Connect(c), Dir::Client) => {
                if live {
                    self.end_session(&key, Some((EndKind::Reconnect, d.ts)), out);
                }
                let id = i64::try_from(d.frame).unwrap_or(i64::MAX);
                let client_id = session::clean_text(&c.client_id.value);
                // The candidates before this session joins them.
                let inherited = if c.flags.clean_session() {
                    None
                } else {
                    let triple = Triple {
                        client_ip: d.client.ip,
                        gateway: d.gateway,
                        client_id: client_id.clone(),
                    };
                    self.inheritance(&triple, d.ts)
                };
                if !self.open(&key, id, d.ts, SessionKind::Connected, Some(client_id)) {
                    return;
                }
                if let (Some((from, table)), Some(s)) = (inherited, self.sessions.get_mut(&key)) {
                    s.inherit(from, table, &mut self.shared);
                }
            }
            (
                Body::Pingreq {
                    client_id: Some(id),
                },
                Dir::Client,
            ) if !live => {
                let found = self.sleeping_elsewhere(
                    d.client,
                    d.gateway,
                    key.node.as_deref(),
                    &id.value,
                    d.ts,
                );
                if let Some(old) = found
                    && let Some(mut s) = self.take_session(&old)
                {
                    s.rekey(key.clone());
                    self.put_session(key.clone(), s);
                } else {
                    let id = i64::try_from(d.frame).unwrap_or(i64::MAX);
                    if !self.open(&key, id, d.ts, SessionKind::Partial, None) {
                        return;
                    }
                }
            }
            _ if !live => {
                let connectionless =
                    matches!(&msg.body, Body::Publish(p) if p.flags.qos() == wire::Qos::MinusOne);
                let kind = if connectionless {
                    SessionKind::Connectionless
                } else {
                    SessionKind::Partial
                };
                let id = i64::try_from(d.frame).unwrap_or(i64::MAX);
                if !self.open(&key, id, d.ts, kind, None) {
                    return;
                }
            }
            _ => {}
        }
        let Some(s) = self.sessions.get_mut(&key) else {
            return;
        };
        let protocol_error = msg.protocol_error
            || dg.trailing > 0
            || match msg.msg_type.sender() {
                wire::Sender::Client => d.dir != Dir::Client,
                wire::Sender::Gateway => d.dir != Dir::Gateway,
                wire::Sender::Either => false,
            };
        let end = s.handle(d, msg, protocol_error, &mut self.shared, out);
        if let Some(end) = end {
            self.end_session(&key, Some((end, d.ts)), out);
        }
    }

    /// ADVERTISE, SEARCHGW or GWINFO: the discovery aggregate of the flow.
    fn discovery(
        flow: &mut Flow,
        id: FlowId,
        ts: i64,
        src: Endpoint,
        dst: Endpoint,
        broadcast: bool,
        body: &Body,
    ) {
        let (mtype, gw_id, duration, radius, gw_add) = match body {
            Body::Advertise { gw_id, duration } => (0u8, Some(*gw_id), Some(*duration), None, None),
            Body::Searchgw { radius } => (1, None, None, Some(*radius), None),
            Body::Gwinfo { gw_id, gw_add } => (
                2,
                Some(*gw_id),
                None,
                None,
                gw_add.as_ref().map(gw_add_text),
            ),
            _ => return,
        };
        let mut key = (mtype, gw_id);
        if !flow.discovery.iter().any(|a| a.key == key) && flow.discovery.len() >= MAX_DISCOVERY {
            key = (mtype, None);
        }
        if let Some(a) = flow.discovery.iter_mut().find(|a| a.key == key) {
            let r = &mut a.row;
            r.messages = r.messages.saturating_add(1);
            r.last_ts = r.last_ts.max(ts);
            r.broadcast |= broadcast;
            if duration.is_some() {
                r.duration = duration;
            }
            if radius.is_some() {
                r.radius = radius;
            }
            if gw_add.is_some() {
                r.gw_add = gw_add;
            }
            return;
        }
        flow.discovery.push(DiscAgg {
            key,
            row: MqttSnDiscovery {
                flow_id: id,
                mtype,
                src,
                dst,
                broadcast,
                gw_id: key.1,
                duration,
                radius,
                gw_add,
                messages: 1,
                first_ts: ts,
                last_ts: ts,
            },
        });
    }

    fn end_flow(&mut self, flow: Flow, out: &mut dyn RecordSink<MessagingRecord>) {
        if let FlowState::Probe(failures) = flow.state
            && failures > 0
        {
            self.counts.not_mqtt_sn = self.counts.not_mqtt_sn.saturating_add(1);
        }
        for a in flow.discovery {
            out.emit(MessagingRecord::MqttSn(MqttSnRecord::Discovery(a.row)));
        }
    }
}

impl Analyzer<MessagingRecord> for MqttSnAnalyzer {
    fn id(&self) -> AnalyzerId {
        Self::ID
    }

    #[allow(clippy::too_many_lines)] // Flow decision, discovery, then the session.
    fn on_packet(
        &mut self,
        ctx: &PacketCtx,
        pkt: &Decoded<'_>,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let (Some(udp), Some(ip), Some(pf)) = (pkt.udp(), pkt.ip(), ctx.flow) else {
            return;
        };
        let raw = pkt.payload;
        if raw.is_empty() {
            return;
        }
        self.sweep(ctx.ts_ns, out);
        let src = Endpoint {
            ip: ip.src,
            port: udp.src_port,
        };
        let dst = Endpoint {
            ip: ip.dst,
            port: udp.dst_port,
        };
        let broadcast = is_broadcast(pkt, ip.dst);
        if !self.flows.contains_key(&pf.id) {
            let state = if is_port(pf.key.client.port) || is_port(pf.key.server.port) {
                FlowState::Probe(0)
            } else if broadcast {
                FlowState::Ignored
            } else {
                match self.decide_other_port(ctx, src, dst, raw) {
                    Some(gw) => FlowState::Mqtt(Some(gw)),
                    None => FlowState::Ignored,
                }
            };
            self.flows.insert(
                pf.id,
                Flow {
                    state,
                    discovery: Vec::new(),
                },
            );
        }
        let Some(flow) = self.flows.get_mut(&pf.id) else {
            return;
        };
        if let FlowState::Probe(failures) = flow.state {
            let exact = wire::parse_datagram(raw).is_ok_and(|d| d.exact());
            if !exact {
                let failures = failures.saturating_add(1);
                if failures >= PROBE_FAILURES {
                    flow.state = FlowState::Ignored;
                    self.counts.not_mqtt_sn = self.counts.not_mqtt_sn.saturating_add(1);
                } else {
                    flow.state = FlowState::Probe(failures);
                }
                return;
            }
            // The gateway is the side of the port (the destination of the first datagram when
            // both are).
            let key = pf.key;
            let gateway = if broadcast {
                None
            } else if is_port(key.server.port) {
                Some(key.server)
            } else {
                Some(key.client)
            };
            flow.state = FlowState::Mqtt(gateway);
        }
        let FlowState::Mqtt(gateway) = flow.state else {
            return;
        };
        // Discovery messages, in any flow.
        if let Ok(dg) = wire::parse_datagram(raw)
            && is_discovery(dg.message.msg_type)
        {
            Self::discovery(
                flow,
                pf.id,
                ctx.ts_ns,
                src,
                dst,
                broadcast,
                &dg.message.body,
            );
            return;
        }
        if broadcast {
            self.counts.broadcast_errors = self.counts.broadcast_errors.saturating_add(1);
            return;
        }
        // A flow decided on a broadcast datagram, now unicast: the side of the port.
        let gateway = gateway.unwrap_or(if is_port(dst.port) { dst } else { src });
        let (dir, client) = if src == gateway {
            (Dir::Gateway, dst)
        } else {
            (Dir::Client, src)
        };
        let d = Datagram {
            ts: ctx.ts_ns,
            frame: ctx.frame,
            flow: pf.id,
            dir,
            client,
            gateway,
            size: u64::try_from(raw.len()).unwrap_or(u64::MAX),
            raw,
        };
        self.session_datagram(&d, out);
    }

    fn on_flow_end(&mut self, ctx: &FlowCtx, out: &mut dyn RecordSink<MessagingRecord>) {
        if let Some(flow) = self.flows.remove(&ctx.id) {
            self.end_flow(flow, out);
        }
    }

    fn finish(&mut self, out: &mut dyn RecordSink<MessagingRecord>) {
        let mut flows: Vec<(FlowId, Flow)> = self.flows.drain().collect();
        flows.sort_unstable_by_key(|(id, _)| *id);
        for (_, flow) in flows {
            self.end_flow(flow, out);
        }
        let mut keys: Vec<(i64, SessionKey)> = self
            .sessions
            .iter()
            .map(|(k, s)| (s.id(), k.clone()))
            .collect();
        keys.sort_unstable_by_key(|(id, _)| *id);
        for (_, key) in keys {
            self.end_session(&key, None, out);
        }
        self.retained.clear();
        self.by_triple.clear();
        if self.counts != MqttSnCounts::default() {
            out.emit(MessagingRecord::MqttSn(MqttSnRecord::Counts(self.counts)));
            self.counts = MqttSnCounts::default();
        }
    }
}

#[cfg(test)]
mod tests;
