//! The `ibm_mq` analyzer (`docs/specs/ibm-mq.md`): IBM MQ channels over TCP, decoded within what
//! is publicly documented ([`netsift_dissect::ibm_mq`]).
//!
//! - **Detection**: on port 1414 (either side) the first data of each side must start with a
//!   valid transmission segment header and two segments must follow each other (or the client's
//!   first segment is a strict initial data, or one valid segment fills the probe); a connection
//!   whose first segment is not an initial data is `partial`. On any other port only a strict initial data as the first data of the
//!   client ([`netsift_dissect::ibm_mq::starts_initial_data`]); the decision is final.
//! - [`conn`]: the connection engine: framing of the segments (bounded buffers, skip past the
//!   decoded prefix, resynchronization), conversations, request / reply pairing, object handles,
//!   messages (continued over later segments, assumption 6 of the spec), credentials.
//!
//! Records: one [`MqConnection`] per connection (at its end), its operations ([`MqOperation`],
//! at most [`conn::MAX_STORED`]), its object aggregates ([`MqObjectStat`]), and a
//! [`crate::Credential`] for user ID data or security parameters. The labels of the codes
//! (reason, call, application and object types, platform) are taken here from the parser's
//! tables and stored: the API does not depend on the parser (ADR-033). A TCP connection always
//! reaches the same shard: nothing is shared between shards except the bounds of
//! [`IbmMqConfig`]. Never log a decoded segment nor a record: they hold user names, passwords and
//! message excerpts.

pub(crate) mod conn;

use std::collections::HashMap;
use std::fmt;

use netsift_analyze_core::bounds::shard_share;
use netsift_dissect::ibm_mq::{self as wire, Detect, HeaderStatus};
use netsift_flow::{Direction, Endpoint, FlowCtx, FlowId, FlowKey, StreamCtx};

use crate::MessagingConfig;
use crate::analyzer::{Analyzer, AnalyzerId, RecordSink};
use crate::record::MessagingRecord;
use conn::{Conn, Shared};
pub use conn::{MAX_CONVERSATIONS, MAX_OBJECTS, MAX_PENDING, MAX_STORED};

/// IBM MQ port (IANA `ibm-mqseries`).
pub const PORT: u16 = wire::PORT;
/// Bytes buffered per connection while deciding whether it is IBM MQ.
const PROBE_BYTES: usize = 4096;
/// Segments looked at before giving up on a connection of port 1414.
const PROBE_SEGMENTS: usize = 8;
/// Client segments accumulated for an initial data on another port.
const PROBE_ID_SEGMENTS: usize = 4;

/// Settings of the `ibm_mq` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IbmMqConfig {
    /// Connections followed at a time; new ones are not followed beyond (counted in
    /// [`IbmMqRecord::Unfollowed`]). One instance applies it as is; the engine gives each shard
    /// its share (at least 16).
    pub max_connections: usize,
    /// Bytes of the state of the connections followed: fixed part, object handles and
    /// aggregates, requests waiting for their reply (past it, a new connection is not followed,
    /// a new object goes to the "other objects" bucket, a request is stored without reply).
    pub max_state_bytes: usize,
    /// Bytes of segment buffers beyond their first 4 KiB; past it, a segment is decoded from a
    /// shorter prefix.
    pub max_buffer_bytes: usize,
    /// Bytes buffered by the connections being probed; past it, new data is not probed.
    pub max_probe_bytes: usize,
}

impl Default for IbmMqConfig {
    fn default() -> Self {
        Self {
            max_connections: 65_536,
            max_state_bytes: 64 * 1024 * 1024,
            max_buffer_bytes: 64 * 1024 * 1024,
            max_probe_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Smallest per-shard number of connections followed at a time.
const MIN_CONNECTIONS: usize = 16;
/// Smallest share of the memory budgets per shard (a few busy connections).
const MIN_BUDGET_BYTES: usize = 1024 * 1024;

impl IbmMqConfig {
    /// Prepares one import by `shards` shards (see `AnalyzerConfig::for_import`): the followed
    /// connections and their memory budgets are global and each shard gets its share.
    pub fn for_import(&mut self, shards: usize) {
        self.max_connections = shard_share(self.max_connections, shards, MIN_CONNECTIONS);
        self.max_state_bytes = shard_share(self.max_state_bytes, shards, MIN_BUDGET_BYTES);
        self.max_buffer_bytes = shard_share(self.max_buffer_bytes, shards, MIN_BUDGET_BYTES);
        self.max_probe_bytes = shard_share(self.max_probe_bytes, shards, MIN_BUDGET_BYTES);
    }
}

/// What a connection carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnKind {
    /// MQI calls (client channel).
    Client,
    /// Transmission queue headers (message channel between queue managers).
    Message,
    /// Neither seen (negotiation only, undocumented segments).
    Unknown,
}

impl ConnKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Message => "message",
            Self::Unknown => "unknown",
        }
    }
}

/// How a connection was recognized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetectedBy {
    /// Port 1414.
    Port,
    /// Strict initial data on another port.
    InitialData,
}

impl DetectedBy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Port => "port",
            Self::InitialData => "initial-data",
        }
    }
}

/// Result of the first MQCONN reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Login {
    Accepted,
    Rejected,
}

impl Login {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
        }
    }
}

/// How a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndKind {
    /// An MQDISC was seen.
    Disc,
    /// TCP closed without MQDISC.
    Close,
    Reset,
    /// Idle past the flow timeout, or evicted.
    Timeout,
    /// Still open at the end of the capture.
    Capture,
}

impl EndKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disc => "disc",
            Self::Close => "close",
            Self::Reset => "reset",
            Self::Timeout => "timeout",
            Self::Capture => "capture",
        }
    }
}

/// Where the object of an operation comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectSource {
    /// The object descriptor of the call (MQOPEN, MQPUT1) or the transmission queue header.
    Mqod,
    /// An object handle returned by an MQOPEN of the capture.
    Handle,
    /// An object handle opened before the capture.
    Unresolved,
}

impl ObjectSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mqod => "mqod",
            Self::Handle => "handle",
            Self::Unresolved => "unresolved",
        }
    }
}

/// Direction of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MsgDir {
    /// MQPUT or MQPUT1 by the application.
    Put,
    /// Returned by an MQGET.
    Get,
    /// Sent on a message channel (transmission queue header).
    Transmit,
}

impl MsgDir {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Get => "get",
            Self::Transmit => "transmit",
        }
    }
}

/// Platform deduced from the application type, the encoding and the character set (a hint,
/// never a fact). Stored as its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Platform {
    Unix,
    Windows,
    Zos,
    IbmI,
    /// EBCDIC without anything else: z/OS or IBM i.
    Ebcdic,
    Java,
    NonStop,
    OpenVms,
}

impl Platform {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unix => "unix",
            Self::Windows => "windows",
            Self::Zos => "zos",
            Self::IbmI => "ibmi",
            Self::Ebcdic => "ebcdic",
            Self::Java => "java",
            Self::NonStop => "nonstop",
            Self::OpenVms => "openvms",
        }
    }

    /// From the `MQAT_*` application type, then the `MQENC_*` encoding (S/390 floats) and the
    /// character set of the segments.
    pub fn deduce(
        appl_type: Option<i32>,
        encoding: Option<u32>,
        ccsid: Option<u16>,
    ) -> Option<Self> {
        let name = appl_type.and_then(wire::appl_type_name);
        let by_type = match name {
            Some("UNIX") => Some(Self::Unix),
            Some("WINDOWS" | "WINDOWS_NT") => Some(Self::Windows),
            Some(
                "ZOS" | "CICS" | "IMS" | "BATCH" | "RRS_BATCH" | "CICS_BRIDGE" | "IMS_BRIDGE"
                | "CHANNEL_INITIATOR" | "WLM" | "XCF",
            ) => Some(Self::Zos),
            Some("OS400") => Some(Self::IbmI),
            Some("NSK") => Some(Self::NonStop),
            Some("VMS") => Some(Self::OpenVms),
            _ => None,
        };
        if by_type.is_some() {
            return by_type;
        }
        // MQENC_FLOAT_S390 (0x300).
        if encoding.is_some_and(|e| e & 0xf00 == 0x300) {
            return Some(Self::Zos);
        }
        if ccsid.is_some_and(|c| wire::Charset::from_ccsid(c) == wire::Charset::Ebcdic) {
            return Some(Self::Ebcdic);
        }
        (name == Some("JAVA")).then_some(Self::Java)
    }
}

/// One stored operation: a request and its reply (or one without the other), or a message of a
/// message channel.
#[derive(Clone, PartialEq, Eq)]
pub struct MqOperation {
    pub flow_id: FlowId,
    /// Order of arrival in the connection (of the request, else of the reply).
    pub seq: u32,
    /// Conversation (`TSHM`; 0 for `TSH ` and beyond [`MAX_CONVERSATIONS`]).
    pub conversation: u32,
    pub request_id: Option<u32>,
    /// Time of the request, else of the reply.
    pub ts: i64,
    pub reply_ts: Option<i64>,
    /// Segment type of the request (`0x81`...), or of the segment of a transmitted message.
    pub call: u8,
    /// `MQCONN`, `MQPUT`...; `None` for a transmitted message.
    pub call_name: Option<&'static str>,
    pub hobj: Option<u32>,
    pub object_name: Option<String>,
    pub object_qmgr: Option<String>,
    pub object_type: Option<i32>,
    pub object_type_name: Option<&'static str>,
    pub object_source: Option<ObjectSource>,
    pub alt_user: Option<String>,
    pub cc: Option<u32>,
    pub rc: Option<u32>,
    pub rc_name: Option<&'static str>,
    pub msg_dir: Option<MsgDir>,
    /// Message length: from the length field (`msg_len_known`), else the bytes after the
    /// transmission queue header in its segment.
    pub msg_len: Option<u64>,
    pub msg_len_known: bool,
    /// Bytes of message data captured (first segment and continuation).
    pub msg_seen: Option<u64>,
    pub msg_format: Option<String>,
    pub msg_type: Option<i32>,
    pub persistence: Option<i32>,
    pub priority: Option<i32>,
    pub expiry: Option<i32>,
    pub msg_ccsid: Option<i32>,
    pub msg_encoding: Option<i32>,
    /// Lowercase hexadecimal.
    pub msg_id: Option<String>,
    pub correl_id: Option<String>,
    pub reply_to_q: Option<String>,
    pub reply_to_qmgr: Option<String>,
    /// `UserIdentifier` of the message descriptor (an identity, not a credential).
    pub md_user: Option<String>,
    pub put_appl_name: Option<String>,
    pub put_appl_type: Option<i32>,
    pub put_appl_type_name: Option<&'static str>,
    /// `YYYY-MM-DD HH:MM:SS.hh` (GMT) when the descriptor's date and time are digits.
    pub put_datetime: Option<String>,
    pub remote_q: Option<String>,
    pub remote_qmgr: Option<String>,
    /// At most [`wire::MAX_EXCERPT`] first bytes of the message.
    pub excerpt: Option<Vec<u8>>,
    /// The excerpt as text, decoded with the message's CCSID; `None` when it is not text.
    pub excerpt_text: Option<String>,
    /// `MQPMO_*` or `MQGMO_*` options.
    pub options: Option<i32>,
}

impl fmt::Debug for MqOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqOperation")
            .field("flow_id", &self.flow_id)
            .field("seq", &self.seq)
            .field("conversation", &self.conversation)
            .field("call", &self.call_name)
            .field("object_name", &self.object_name)
            .field("object_source", &self.object_source)
            .field("cc", &self.cc)
            .field("rc", &self.rc)
            .field("msg_dir", &self.msg_dir)
            .field("msg_len", &self.msg_len)
            .finish_non_exhaustive()
    }
}

/// Activity of one object (queue, topic...) of one queue manager on one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqObjectStat {
    pub flow_id: FlowId,
    /// Empty: the bucket of the objects beyond [`MAX_OBJECTS`] (or the state budget).
    pub object_name: String,
    pub object_qmgr: String,
    pub object_type: Option<i32>,
    /// Application of the connection (MQCONN), else of the first message descriptor: the
    /// applications of a queue are read without joining the connections.
    pub appl_name: Option<String>,
    pub opens: u64,
    pub puts: u64,
    pub gets: u64,
    pub put_bytes: u64,
    pub get_bytes: u64,
    pub failures: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    /// Message formats with their count, by format (at most 8).
    pub formats: Vec<(String, u64)>,
}

/// One IBM MQ connection, at its end. `Debug` hides the password.
#[derive(Clone, PartialEq, Eq)]
pub struct MqConnection {
    pub flow_id: FlowId,
    pub client: Endpoint,
    pub server: Endpoint,
    pub first_ts: i64,
    pub last_ts: i64,
    pub kind: ConnKind,
    pub detected_by: DetectedBy,
    /// Picked up in the middle: the first segment is not an initial data.
    pub partial: bool,
    pub channel: Option<String>,
    /// Queue manager of the client's initial data.
    pub qmgr_requested: Option<String>,
    /// Queue manager of the server's initial data.
    pub qmgr: Option<String>,
    pub fap_level: Option<u8>,
    pub client_product: Option<String>,
    pub client_version: Option<String>,
    pub server_product: Option<String>,
    pub server_version: Option<String>,
    pub max_trans_size: Option<u32>,
    pub max_msg_size: Option<u32>,
    pub heartbeat: Option<u32>,
    pub sharecnv: Option<u32>,
    /// Error flags of the initial data (`0x..`), when not zero.
    pub negotiation_error: Option<String>,
    /// `big` or `little`, from the first segment header.
    pub byte_order: Option<&'static str>,
    pub encoding: Option<u32>,
    pub ccsid: Option<u16>,
    pub user_id: Option<String>,
    pub long_user_id: Option<String>,
    pub has_password: bool,
    /// Password of the user ID data (text, else `hex:` and its hexadecimal). Sensitive.
    pub password: Option<String>,
    pub password_len: Option<u32>,
    pub appl_name: Option<String>,
    pub appl_type: Option<i32>,
    pub appl_type_name: Option<&'static str>,
    pub platform: Option<Platform>,
    /// `MQCSP_AUTH_*` of the MQCONNX security parameters.
    pub csp_auth_type: Option<i32>,
    pub conn_ts: Option<i64>,
    pub conn_cc: Option<u32>,
    pub conn_rc: Option<u32>,
    pub conn_rc_name: Option<&'static str>,
    pub login: Option<Login>,
    pub conversations: u32,
    pub calls: u64,
    pub puts: u64,
    pub gets: u64,
    pub put_bytes: u64,
    pub get_bytes: u64,
    pub failed_calls: u64,
    /// Segments of undocumented types by type code.
    pub other_segments: Vec<(u8, u64)>,
    pub bytes_c2s: u64,
    pub bytes_s2c: u64,
    pub stored_operations: u32,
    pub operations_truncated: bool,
    pub malformed: u32,
    pub gaps: u32,
    pub end_kind: EndKind,
}

impl fmt::Debug for MqConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqConnection")
            .field("flow_id", &self.flow_id)
            .field("client", &self.client)
            .field("server", &self.server)
            .field("kind", &self.kind)
            .field("channel", &self.channel)
            .field("qmgr", &self.qmgr)
            .field("user_id", &self.user_id)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("login", &self.login)
            .field("end_kind", &self.end_kind)
            .finish_non_exhaustive()
    }
}

/// A record of the `ibm_mq` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IbmMqRecord {
    Connection(Box<MqConnection>),
    Operation(Box<MqOperation>),
    Object(MqObjectStat),
    /// IBM MQ connections detected by a shard but not followed (connection maximum or state
    /// budget reached), emitted once at its end when not zero; the shards' counts add up.
    Unfollowed(u64),
}

/// State of a TCP flow.
#[derive(Debug)]
enum Flow {
    Probe(Probe),
    Mq {
        conn: Box<Conn>,
        /// The flow key's client is the queue manager.
        swapped: bool,
    },
    Ignored,
}

/// Contiguous data of one direction in a probe, replayed in order once the connection is
/// decided.
#[derive(Debug, Clone, Copy)]
struct Run {
    dir: Direction,
    ctx: StreamCtx,
    start: usize,
    end: usize,
}

/// Data of a flow not decided yet. `Debug` gives the sizes of the data, never its bytes.
#[derive(Default)]
struct Probe {
    /// `ToServer`, then `ToClient`.
    data: [Vec<u8>; 2],
    runs: Vec<Run>,
    segments: usize,
    /// Bytes charged to the probe budget of the shard: data and [`RUN_COST`] per run.
    charged: usize,
}

impl fmt::Debug for Probe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [to_server, to_client] = &self.data;
        f.debug_struct("Probe")
            .field(
                "data",
                &format_args!("<{} + {} bytes>", to_server.len(), to_client.len()),
            )
            .field("runs", &self.runs)
            .field("segments", &self.segments)
            .field("charged", &self.charged)
            .finish()
    }
}

/// Bytes charged for one run of a probe besides its data.
const RUN_COST: usize = 128;

const fn side_index(dir: Direction) -> usize {
    match dir {
        Direction::ToServer => 0,
        Direction::ToClient => 1,
    }
}

/// Outcome of the probe of a connection.
enum Decision {
    Wait,
    Ignore,
    Mq {
        swapped: bool,
        detected_by: DetectedBy,
    },
}

/// Valid segment headers chained at the start of `buf` (each starting where the previous one
/// ends), `None` when one is invalid.
fn chained_headers(buf: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while let Some(rest) = buf.get(pos..) {
        if rest.is_empty() {
            break;
        }
        match wire::segment_header(rest) {
            HeaderStatus::Incomplete => break,
            HeaderStatus::Invalid => return None,
            HeaderStatus::Valid(h) => {
                count = count.saturating_add(1);
                pos = pos.saturating_add(usize::try_from(h.length).unwrap_or(usize::MAX));
            }
        }
    }
    Some(count)
}

impl Probe {
    fn side(&self, dir: Direction) -> &[u8] {
        self.data
            .get(side_index(dir))
            .map_or(&[][..], Vec::as_slice)
    }

    fn data_len(&self) -> usize {
        self.data
            .iter()
            .map(Vec::len)
            .fold(0, usize::saturating_add)
    }

    /// Appends one segment; returns the bytes charged.
    fn push(&mut self, dir: Direction, ctx: &StreamCtx, data: &[u8]) -> usize {
        let d = side_index(dir);
        let start = self.data.get(d).map_or(0, Vec::len);
        let end = start.saturating_add(data.len());
        let mut cost = data.len();
        match self.runs.last_mut() {
            Some(last) if last.dir == dir && ctx.gap_before == 0 && last.end == start => {
                last.end = end;
            }
            _ => {
                self.runs.push(Run {
                    dir,
                    ctx: *ctx,
                    start,
                    end,
                });
                cost = cost.saturating_add(RUN_COST);
            }
        }
        if let Some(buf) = self.data.get_mut(d) {
            buf.extend_from_slice(data);
        }
        self.segments = self.segments.saturating_add(1);
        self.charged = self.charged.saturating_add(cost);
        cost
    }

    fn decide(&self, key: &FlowKey) -> Decision {
        let port_server = key.server.port == PORT;
        let port_client = key.client.port == PORT;
        let to_server = self.side(Direction::ToServer);
        let full = self.data_len() >= PROBE_BYTES;
        if !port_server && !port_client {
            // Any other port: the first data comes from the client and is a strict initial data.
            if self.runs.iter().any(|r| r.dir == Direction::ToClient) {
                return Decision::Ignore;
            }
            return match wire::starts_initial_data(to_server) {
                Detect::Yes => Decision::Mq {
                    swapped: false,
                    detected_by: DetectedBy::InitialData,
                },
                Detect::No => Decision::Ignore,
                Detect::Incomplete if self.segments >= PROBE_ID_SEGMENTS || full => {
                    Decision::Ignore
                }
                Detect::Incomplete => Decision::Wait,
            };
        }
        // Port 1414: the queue manager is the side of the port (the server when both are).
        let swapped = !port_server;
        let (client_dir, server_dir) = if swapped {
            (Direction::ToClient, Direction::ToServer)
        } else {
            (Direction::ToServer, Direction::ToClient)
        };
        let decided = Decision::Mq {
            swapped,
            detected_by: DetectedBy::Port,
        };
        let client = self.side(client_dir);
        let Some(from_client) = chained_headers(client) else {
            return Decision::Ignore;
        };
        let Some(from_server) = chained_headers(self.side(server_dir)) else {
            return Decision::Ignore;
        };
        if from_client.saturating_add(from_server) >= 2
            || wire::starts_initial_data(client) == Detect::Yes
        {
            return decided;
        }
        if self.segments >= PROBE_SEGMENTS || full {
            // A first segment larger than the probe (a big message of a connection picked up in
            // the middle): its valid header is enough on port 1414.
            if from_client.saturating_add(from_server) >= 1 {
                decided
            } else {
                Decision::Ignore
            }
        } else {
            Decision::Wait
        }
    }
}

/// The `ibm_mq` analyzer (one instance per shard). `Debug` shows counts only.
pub struct IbmMqAnalyzer {
    config: IbmMqConfig,
    flows: HashMap<FlowId, Flow>,
    /// Connections being followed.
    active: usize,
    /// Bytes held by the probes of the shard (at most [`IbmMqConfig::max_probe_bytes`]).
    probe_bytes: usize,
    shared: Shared,
    unfollowed: u64,
}

impl fmt::Debug for IbmMqAnalyzer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IbmMqAnalyzer")
            .field("flows", &self.flows.len())
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

/// Sender of the data of `dir`: true for the client (application or sending queue manager).
fn from_client(dir: Direction, swapped: bool) -> bool {
    (dir == Direction::ToServer) != swapped
}

impl IbmMqAnalyzer {
    pub const ID: AnalyzerId = AnalyzerId("ibm_mq");

    pub fn new(config: &MessagingConfig) -> Self {
        Self {
            config: config.ibm_mq.clone(),
            flows: HashMap::new(),
            active: 0,
            probe_bytes: 0,
            shared: Shared::new(&config.ibm_mq),
            unfollowed: 0,
        }
    }

    #[allow(clippy::too_many_arguments)] // The probe replayed into a new connection.
    fn start(
        &mut self,
        id: FlowId,
        key: FlowKey,
        probe: &Probe,
        swapped: bool,
        detected_by: DetectedBy,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let (client, server) = if swapped {
            (key.server, key.client)
        } else {
            (key.client, key.server)
        };
        let first_ts = probe.runs.first().map_or(0, |r| r.ctx.ts_ns);
        let mut conn = Box::new(Conn::new(id, client, server, detected_by, first_ts));
        if self.active >= self.config.max_connections || !conn.charge_base(&mut self.shared) {
            self.unfollowed = self.unfollowed.saturating_add(1);
            self.flows.insert(id, Flow::Ignored);
            return;
        }
        for run in &probe.runs {
            let data = probe
                .side(run.dir)
                .get(run.start..run.end)
                .unwrap_or_default();
            conn.feed(
                from_client(run.dir, swapped),
                data,
                run.ctx.ts_ns,
                run.ctx.gap_before,
                &mut self.shared,
                out,
            );
        }
        self.active = self.active.saturating_add(1);
        self.flows.insert(id, Flow::Mq { conn, swapped });
    }

    fn end(
        &mut self,
        conn: Box<Conn>,
        ctx: Option<(&FlowCtx, bool)>,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        self.active = self.active.saturating_sub(1);
        conn.finish(ctx, &mut self.shared, out);
    }
}

impl Analyzer<MessagingRecord> for IbmMqAnalyzer {
    fn id(&self) -> AnalyzerId {
        Self::ID
    }

    fn on_stream(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        if ctx.key.proto != 6 || data.is_empty() {
            return;
        }
        let flow = self.flows.entry(ctx.id).or_insert_with(|| {
            let port = ctx.key.server.port == PORT || ctx.key.client.port == PORT;
            // Cheap first test off port 1414: a segment starts with `T`, sent by the client.
            if !port && (dir != Direction::ToServer || data.first() != Some(&b'T')) {
                Flow::Ignored
            } else {
                Flow::Probe(Probe::default())
            }
        });
        match flow {
            Flow::Ignored => {}
            Flow::Mq { conn, swapped } => {
                let client = from_client(dir, *swapped);
                conn.feed(
                    client,
                    data,
                    ctx.ts_ns,
                    ctx.gap_before,
                    &mut self.shared,
                    out,
                );
            }
            Flow::Probe(probe) => {
                let room = PROBE_BYTES.saturating_sub(probe.data_len());
                let kept = data.get(..data.len().min(room)).unwrap_or_default();
                let worst = kept.len().saturating_add(RUN_COST);
                let over = self.probe_bytes.saturating_add(worst) > self.config.max_probe_bytes;
                if over || (ctx.gap_before > 0 && !probe.runs.is_empty()) {
                    self.probe_bytes = self.probe_bytes.saturating_sub(probe.charged);
                    *flow = Flow::Ignored;
                    return;
                }
                let cost = probe.push(dir, ctx, kept);
                self.probe_bytes = self.probe_bytes.saturating_add(cost);
                let decision = probe.decide(&ctx.key);
                let release = match decision {
                    Decision::Wait if kept.len() == data.len() => 0,
                    _ => probe.charged,
                };
                self.probe_bytes = self.probe_bytes.saturating_sub(release);
                match decision {
                    Decision::Wait => {
                        if kept.len() < data.len() {
                            *flow = Flow::Ignored;
                        }
                    }
                    Decision::Ignore => *flow = Flow::Ignored,
                    Decision::Mq {
                        swapped,
                        detected_by,
                    } => {
                        let Flow::Probe(probe) = std::mem::replace(flow, Flow::Ignored) else {
                            return;
                        };
                        let truncated = kept.len() < data.len();
                        self.start(ctx.id, ctx.key, &probe, swapped, detected_by, out);
                        if truncated
                            && let Some(Flow::Mq { conn, swapped }) = self.flows.get_mut(&ctx.id)
                        {
                            let rest = data.get(kept.len()..).unwrap_or_default();
                            let client = from_client(dir, *swapped);
                            conn.feed(client, rest, ctx.ts_ns, 0, &mut self.shared, out);
                        }
                    }
                }
            }
        }
    }

    fn on_flow_end(&mut self, ctx: &FlowCtx, out: &mut dyn RecordSink<MessagingRecord>) {
        match self.flows.remove(&ctx.id) {
            Some(Flow::Mq { conn, swapped }) => self.end(conn, Some((ctx, swapped)), out),
            Some(Flow::Probe(probe)) => {
                self.probe_bytes = self.probe_bytes.saturating_sub(probe.charged);
            }
            Some(Flow::Ignored) | None => {}
        }
    }

    fn finish(&mut self, out: &mut dyn RecordSink<MessagingRecord>) {
        let mut left: Vec<(FlowId, Flow)> = self.flows.drain().collect();
        left.sort_unstable_by_key(|(id, _)| *id);
        for (_, flow) in left {
            if let Flow::Mq { conn, .. } = flow {
                self.end(conn, None, out);
            }
        }
        if self.unfollowed > 0 {
            out.emit(MessagingRecord::IbmMq(IbmMqRecord::Unfollowed(
                self.unfollowed,
            )));
            self.unfollowed = 0;
        }
    }
}

#[cfg(test)]
mod tests;
