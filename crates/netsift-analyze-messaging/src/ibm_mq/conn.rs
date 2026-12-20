//! Connection engine of the `ibm_mq` analyzer: framing of the transmission segments of both
//! directions, then conversations, request / reply pairing, object handles, messages, object
//! aggregates and credentials. Every structure is bounded (`MAX_*`, budgets of [`Shared`]).

use std::collections::{BTreeMap, HashMap};

use netsift_dissect::ibm_mq::{
    self as wire, Body, CallDetail, CallDir, Charset, HeaderForm, HeaderStatus, InitialData,
    MessageData, MessageDesc, MqiCall, ObjectDesc, SegmentHeader, SegmentType, TransmissionHeader,
    UserIdData,
};
use netsift_flow::{EndReason, Endpoint, FlowCtx, FlowId, TcpState};

use super::{
    ConnKind, DetectedBy, EndKind, IbmMqConfig, IbmMqRecord, Login, MqConnection, MqObjectStat,
    MqOperation, MsgDir, ObjectSource, Platform,
};
use crate::analyzer::RecordSink;
use crate::record::{Credential, MessagingRecord, SecretState};

/// Operations stored per connection; the next ones are only counted.
pub const MAX_STORED: u32 = 10_000;
/// Objects aggregated per connection; the next ones go to the "other objects" bucket.
pub const MAX_OBJECTS: usize = 4096;
/// Requests waiting for their reply per connection; past it, a request is stored without reply.
pub const MAX_PENDING: usize = 1024;
/// Conversations per connection; the next ones are grouped in conversation 0.
pub const MAX_CONVERSATIONS: usize = 64;
/// Object handles per conversation.
pub const MAX_HANDLES: usize = 1024;
/// Message formats kept per object.
const MAX_FORMATS: usize = 8;
/// Resynchronization attempts of one direction before it is given up.
const MAX_RESYNC: u32 = 64;
/// Bytes of a segment buffer not charged to the buffer budget.
const FREE_BUFFER: usize = 4096;
/// State charged per connection (fixed part).
const BASE_COST: usize = 2048;
/// State charged per object handle.
const HANDLE_COST: usize = 192;
/// State charged per object aggregate.
const OBJECT_COST: usize = 384;
/// State charged per request waiting for its reply (operation with its excerpt).
const PENDING_COST: usize = 1536;

/// State shared by the connections of one shard (its share of the global bounds of
/// [`IbmMqConfig`]).
#[derive(Debug)]
pub(crate) struct Shared {
    /// Bytes still allowed for the state of the connections followed.
    state_budget: usize,
    /// Bytes still allowed for segment buffers beyond [`FREE_BUFFER`].
    buffer_budget: usize,
    /// Most bytes of a segment held in a buffer at once (tests).
    #[cfg(test)]
    pub(crate) peak_buffer: usize,
}

impl Shared {
    pub(crate) fn new(config: &IbmMqConfig) -> Self {
        Self {
            state_budget: config.max_state_bytes,
            buffer_budget: config.max_buffer_bytes,
            #[cfg(test)]
            peak_buffer: 0,
        }
    }

    fn charge(&mut self, cost: usize) -> bool {
        if self.state_budget >= cost {
            self.state_budget = self.state_budget.saturating_sub(cost);
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(crate) fn budgets(&self) -> (usize, usize) {
        (self.state_budget, self.buffer_budget)
    }
}

/// Framing state of one direction.
#[derive(Debug, Clone, Copy)]
enum Framing {
    /// Reading a segment header into the buffer.
    Header,
    /// Reading the decoded prefix of a segment (`keep` data bytes), then `skip` more.
    Body {
        h: SegmentHeader,
        keep: usize,
        skip: usize,
        /// Buffer bytes charged to the buffer budget.
        charged: usize,
    },
    /// Bytes of the current segment past its decoded prefix.
    Skip(usize),
    /// Lost: waiting for a TCP segment that starts with a segment header.
    Resync,
    /// Given up after [`MAX_RESYNC`] attempts.
    Dead,
}

/// What a message continued over later segments updates.
#[derive(Debug, Clone)]
enum ContTarget {
    /// The request waiting for its reply (MQPUT, MQPUT1).
    Pending,
    /// A complete operation held until its message ends (MQGET reply).
    Held(Box<MqOperation>, bool),
}

/// A message longer than its segment (assumption 6 of the spec): the next segments of the same
/// type, conversation and request carry the rest.
#[derive(Debug, Clone)]
struct Cont {
    conversation: u32,
    request_id: Option<u32>,
    code: u8,
    call: MqiCall,
    remaining: u64,
    target: ContTarget,
}

impl Cont {
    /// True when the segment `h` continues this message: same call, request and conversation.
    fn continued_by(&self, h: &SegmentHeader) -> bool {
        self.code == h.segment_type.code()
            && self.request_id == h.request_id
            && (h.form == HeaderForm::Tsh
                || h.conversation_id.unwrap_or(0) == self.conversation
                || self.conversation == 0)
    }
}

/// One direction of a connection. `Debug` gives the size of the buffer, never its bytes (they may
/// hold an MQCSP password or message data).
struct Side {
    buf: Vec<u8>,
    framing: Framing,
    tries: u32,
    cont: Option<Cont>,
}

impl std::fmt::Debug for Side {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Side")
            .field("buf", &format_args!("<{} bytes>", self.buf.len()))
            .field("framing", &self.framing)
            .field("tries", &self.tries)
            .field("cont", &self.cont)
            .finish()
    }
}

impl Side {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            framing: Framing::Header,
            tries: 0,
            cont: None,
        }
    }
}

/// An object as named by an MQOD.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObjRef {
    name: String,
    qmgr: String,
    otype: Option<i32>,
}

#[derive(Debug, Default)]
struct Conversation {
    handles: HashMap<u32, ObjRef>,
}

/// A request waiting for its reply.
#[derive(Debug)]
struct Pending {
    conversation: u32,
    request_id: Option<u32>,
    call: MqiCall,
    op: Box<MqOperation>,
    /// The object descriptor of an MQOPEN request.
    open: Option<ObjRef>,
}

#[derive(Debug, Default, Clone)]
struct ObjAgg {
    otype: Option<i32>,
    opens: u64,
    puts: u64,
    gets: u64,
    put_bytes: u64,
    get_bytes: u64,
    failures: u64,
    first_ts: i64,
    last_ts: i64,
    seen: bool,
    formats: Vec<(String, u64)>,
}

impl ObjAgg {
    fn touch(&mut self, ts: i64) {
        if !self.seen {
            self.first_ts = ts;
            self.last_ts = ts;
            self.seen = true;
        }
        self.first_ts = self.first_ts.min(ts);
        self.last_ts = self.last_ts.max(ts);
    }

    fn format(&mut self, format: &str) {
        if format.is_empty() {
            return;
        }
        if let Some(f) = self.formats.iter_mut().find(|(n, _)| n == format) {
            f.1 = f.1.saturating_add(1);
        } else if self.formats.len() < MAX_FORMATS {
            self.formats.push((format.to_owned(), 1));
        }
    }
}

/// What an operation does to the object aggregates.
#[derive(Debug, Clone, Copy)]
enum ObjEvent<'a> {
    Open,
    Put(u64, &'a str),
    Get(u64, &'a str),
    Failure,
}

/// One IBM MQ connection being followed.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // Independent facts about one connection.
pub(crate) struct Conn {
    row: Box<MqConnection>,
    /// Client side, then server side.
    sides: [Side; 2],
    convs: BTreeMap<u32, Conversation>,
    pending: Vec<Pending>,
    objects: BTreeMap<(String, String), ObjAgg>,
    other_objects: ObjAgg,
    other_segments: BTreeMap<u8, u64>,
    /// Next operation sequence number.
    seq: u32,
    /// Queue manager named by the first MQCONN.
    mqconn_qmgr: Option<String>,
    /// Application type of the first message descriptor (platform hint).
    md_appl_type: Option<i32>,
    /// Application name of the first message descriptor (objects of a connection without MQCONN).
    md_appl_name: Option<String>,
    /// A segment was processed (the first one decides `partial`).
    started: bool,
    calls_seen: bool,
    transmit_seen: bool,
    disc_seen: bool,
    /// Credentials held until the MQCONN reply (or the end).
    credentials: Vec<Credential>,
    credentials_sent: bool,
    /// State bytes charged to the shard.
    charged: usize,
}

/// Lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    wire::hex(bytes)
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

/// Text of a message excerpt decoded with the message's CCSID: UTF-8 or printable ASCII as is
/// (tab, line feed and carriage return allowed), EBCDIC by its invariant characters; `None` when
/// a byte is not such a character (binary data).
pub(crate) fn excerpt_text(bytes: &[u8], ccsid: Option<i32>, truncated: bool) -> Option<String> {
    let ccsid = ccsid.and_then(|c| u16::try_from(c).ok()).unwrap_or(0);
    let cs = Charset::from_ccsid(ccsid);
    if cs == Charset::Ebcdic {
        return bytes
            .iter()
            .map(|&b| match b {
                0x05 => Some('\t'),
                0x15 | 0x25 => Some('\n'),
                0x0d => Some('\r'),
                _ => cs.char_of(b),
            })
            .collect();
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        // A character cut by the end of the excerpt.
        Err(e) if truncated && e.error_len().is_none() => {
            std::str::from_utf8(bytes.get(..e.valid_up_to())?).ok()?
        }
        Err(_) => return None,
    };
    let controls = text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'));
    (!controls).then(|| text.to_owned())
}

/// `YYYY-MM-DD HH:MM:SS.hh` of the `PutDate` (`YYYYMMDD`) and `PutTime` (`HHMMSSTH`) of a
/// message descriptor, when they are digits.
pub(crate) fn put_datetime(date: &str, time: &str) -> Option<String> {
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if date.len() != 8 || time.len() != 8 || !digits(date) || !digits(time) {
        return None;
    }
    let d = |r: std::ops::Range<usize>| date.get(r).unwrap_or_default();
    let t = |r: std::ops::Range<usize>| time.get(r).unwrap_or_default();
    Some(format!(
        "{}-{}-{} {}:{}:{}.{}",
        d(0..4),
        d(4..6),
        d(6..8),
        t(0..2),
        t(2..4),
        t(4..6),
        t(6..8)
    ))
}

/// Calls whose request names an object by its handle.
const fn uses_handle(call: MqiCall) -> bool {
    matches!(
        call,
        MqiCall::Close | MqiCall::Get | MqiCall::Put | MqiCall::Inq | MqiCall::Set
    )
}

impl Conn {
    pub(crate) fn new(
        id: FlowId,
        client: Endpoint,
        server: Endpoint,
        detected_by: DetectedBy,
        first_ts: i64,
    ) -> Self {
        Self {
            row: Box::new(MqConnection {
                flow_id: id,
                client,
                server,
                first_ts,
                last_ts: first_ts,
                kind: ConnKind::Unknown,
                detected_by,
                partial: false,
                channel: None,
                qmgr_requested: None,
                qmgr: None,
                fap_level: None,
                client_product: None,
                client_version: None,
                server_product: None,
                server_version: None,
                max_trans_size: None,
                max_msg_size: None,
                heartbeat: None,
                sharecnv: None,
                negotiation_error: None,
                byte_order: None,
                encoding: None,
                ccsid: None,
                user_id: None,
                long_user_id: None,
                has_password: false,
                password: None,
                password_len: None,
                appl_name: None,
                appl_type: None,
                appl_type_name: None,
                platform: None,
                csp_auth_type: None,
                conn_ts: None,
                conn_cc: None,
                conn_rc: None,
                conn_rc_name: None,
                login: None,
                conversations: 0,
                calls: 0,
                puts: 0,
                gets: 0,
                put_bytes: 0,
                get_bytes: 0,
                failed_calls: 0,
                other_segments: Vec::new(),
                bytes_c2s: 0,
                bytes_s2c: 0,
                stored_operations: 0,
                operations_truncated: false,
                malformed: 0,
                gaps: 0,
                end_kind: EndKind::Capture,
            }),
            sides: [Side::new(), Side::new()],
            convs: BTreeMap::new(),
            pending: Vec::new(),
            objects: BTreeMap::new(),
            other_objects: ObjAgg::default(),
            other_segments: BTreeMap::new(),
            seq: 0,
            mqconn_qmgr: None,
            md_appl_type: None,
            md_appl_name: None,
            started: false,
            calls_seen: false,
            transmit_seen: false,
            disc_seen: false,
            credentials: Vec::new(),
            credentials_sent: false,
            charged: 0,
        }
    }

    /// Charges the fixed state of the connection; false when the budget is exhausted.
    pub(crate) fn charge_base(&mut self, shared: &mut Shared) -> bool {
        if shared.charge(BASE_COST) {
            self.charged = self.charged.saturating_add(BASE_COST);
            true
        } else {
            false
        }
    }

    fn charge(&mut self, shared: &mut Shared, cost: usize) -> bool {
        if shared.charge(cost) {
            self.charged = self.charged.saturating_add(cost);
            true
        } else {
            false
        }
    }

    // ---- framing ---------------------------------------------------------------------------

    /// In-order data of one direction (`client`: sent by the client).
    #[allow(clippy::too_many_lines)] // One arm per framing state.
    pub(crate) fn feed(
        &mut self,
        client: bool,
        data: &[u8],
        ts: i64,
        gap: u64,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        self.row.first_ts = self.row.first_ts.min(ts);
        self.row.last_ts = self.row.last_ts.max(ts);
        let i = usize::from(!client);
        if gap > 0 {
            self.row.gaps = self.row.gaps.saturating_add(1);
            self.on_gap(i, gap, shared, out);
        }
        let mut pos = 0usize;
        while pos < data.len() {
            let rest = data.get(pos..).unwrap_or_default();
            let Some(side) = self.sides.get_mut(i) else {
                return;
            };
            match side.framing {
                Framing::Dead => return,
                Framing::Resync => {
                    if pos > 0 {
                        return;
                    }
                    if resync_point(rest) {
                        side.framing = Framing::Header;
                        side.tries = 0;
                    } else {
                        side.tries = side.tries.saturating_add(1);
                        if side.tries >= MAX_RESYNC {
                            side.framing = Framing::Dead;
                        }
                        return;
                    }
                }
                Framing::Skip(n) => {
                    let take = n.min(rest.len());
                    pos = pos.saturating_add(take);
                    let left = n.saturating_sub(take);
                    side.framing = if left == 0 {
                        Framing::Header
                    } else {
                        Framing::Skip(left)
                    };
                }
                Framing::Header => {
                    let need = if side.buf.get(..4) == Some(b"TSHM".as_slice()) {
                        wire::TSHM_LEN
                    } else {
                        wire::TSH_LEN
                    };
                    let take = need.saturating_sub(side.buf.len()).min(rest.len());
                    side.buf
                        .extend_from_slice(rest.get(..take).unwrap_or_default());
                    pos = pos.saturating_add(take);
                    match wire::segment_header(&side.buf) {
                        HeaderStatus::Incomplete => {}
                        HeaderStatus::Invalid => {
                            side.buf.clear();
                            side.framing = Framing::Resync;
                            self.row.malformed = self.row.malformed.saturating_add(1);
                            self.abandon_cont(i, out);
                            return;
                        }
                        HeaderStatus::Valid(h) => {
                            if side.buf.len() < h.header_len() {
                                continue;
                            }
                            let data_len = h.data_len();
                            // A continuation segment is only counted (its length is in its
                            // header): its data is skipped, never buffered.
                            let cont = side.cont.as_ref().is_some_and(|c| c.continued_by(&h));
                            let mut keep = if cont {
                                0
                            } else {
                                data_len.min(wire::MAX_PREFIX)
                            };
                            let mut charged = 0usize;
                            let total = h.header_len().saturating_add(keep);
                            if total > FREE_BUFFER {
                                let extra = total.saturating_sub(FREE_BUFFER);
                                if shared.buffer_budget >= extra {
                                    shared.buffer_budget =
                                        shared.buffer_budget.saturating_sub(extra);
                                    charged = extra;
                                } else {
                                    keep = FREE_BUFFER.saturating_sub(h.header_len());
                                }
                            }
                            side.framing = Framing::Body {
                                h,
                                keep,
                                skip: data_len.saturating_sub(keep),
                                charged,
                            };
                            if keep == 0 {
                                self.complete(i, client, ts, shared, out);
                            }
                        }
                    }
                }
                Framing::Body { h, keep, .. } => {
                    let target = h.header_len().saturating_add(keep);
                    let take = target.saturating_sub(side.buf.len()).min(rest.len());
                    side.buf
                        .extend_from_slice(rest.get(..take).unwrap_or_default());
                    pos = pos.saturating_add(take);
                    #[cfg(test)]
                    {
                        shared.peak_buffer = shared.peak_buffer.max(side.buf.len());
                    }
                    if side.buf.len() >= target {
                        self.complete(i, client, ts, shared, out);
                    }
                }
            }
        }
    }

    /// The decoded prefix of the current segment of side `i` is complete.
    fn complete(
        &mut self,
        i: usize,
        client: bool,
        ts: i64,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let Some(side) = self.sides.get_mut(i) else {
            return;
        };
        let Framing::Body {
            h, skip, charged, ..
        } = side.framing
        else {
            return;
        };
        shared.buffer_budget = shared.buffer_budget.saturating_add(charged);
        side.framing = if skip > 0 {
            Framing::Skip(skip)
        } else {
            Framing::Header
        };
        let buf = std::mem::take(&mut side.buf);
        let data = buf.get(h.header_len()..).unwrap_or_default();
        self.on_segment(i, client, &h, data, ts, shared, out);
        if let Some(side) = self.sides.get_mut(i) {
            side.buf = buf;
            side.buf.clear();
        }
    }

    /// Bytes known to be missing before the next data of side `i`.
    fn on_gap(
        &mut self,
        i: usize,
        gap: u64,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        self.abandon_cont(i, out);
        let Some(side) = self.sides.get_mut(i) else {
            return;
        };
        let gap = usize::try_from(gap).unwrap_or(usize::MAX);
        side.framing = match side.framing {
            Framing::Skip(n) if gap <= n => match n.saturating_sub(gap) {
                0 => Framing::Header,
                left => Framing::Skip(left),
            },
            Framing::Body {
                h,
                keep,
                skip,
                charged,
            } => {
                // The segment is lost; still in step when the gap ends inside it.
                shared.buffer_budget = shared.buffer_budget.saturating_add(charged);
                let read = side.buf.len().saturating_sub(h.header_len());
                let left = keep.saturating_sub(read).saturating_add(skip);
                if gap <= left {
                    match left.saturating_sub(gap) {
                        0 => Framing::Header,
                        n => Framing::Skip(n),
                    }
                } else {
                    Framing::Resync
                }
            }
            Framing::Dead => Framing::Dead,
            _ => Framing::Resync,
        };
        side.buf.clear();
    }

    // ---- segments --------------------------------------------------------------------------

    /// Conversation of a segment: its `TSHM` identifier (at most [`MAX_CONVERSATIONS`], the
    /// next ones grouped in 0), 0 for `TSH `.
    fn conversation(&mut self, h: &SegmentHeader) -> u32 {
        let id = match h.conversation_id {
            Some(c) if self.convs.contains_key(&c) || self.convs.len() < MAX_CONVERSATIONS => c,
            _ => 0,
        };
        self.convs.entry(id).or_default();
        id
    }

    #[allow(clippy::too_many_arguments)] // One decoded segment and where it goes.
    fn on_segment(
        &mut self,
        i: usize,
        client: bool,
        h: &SegmentHeader,
        data: &[u8],
        ts: i64,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        if !self.started {
            self.started = true;
            self.row.partial = h.segment_type != SegmentType::InitialData;
        }
        if self.row.byte_order.is_none() {
            self.row.byte_order = Some(match h.byte_order {
                wire::ByteOrder::Big => "big",
                wire::ByteOrder::Little => "little",
            });
            self.row.encoding = Some(h.encoding);
            self.row.ccsid = Some(h.ccsid);
        }
        if self.continuation(i, h, ts, out) {
            return;
        }
        let body = wire::decode_body(h, data);
        match (h.segment_type, body) {
            (SegmentType::InitialData, Body::InitialData(id)) => self.initial_data(client, &id),
            (SegmentType::UserId, Body::UserId(u)) => self.user_id(&u, ts),
            (SegmentType::Call(_, _), Body::Call(call)) => {
                self.calls_seen = true;
                self.call(i, h, call, ts, shared, out);
            }
            (SegmentType::Other(_), Body::Transmission(x)) => {
                self.transmit_seen = true;
                self.transmit(h, &x, data, ts, shared, out);
            }
            (SegmentType::Other(code), _) => {
                let n = self.other_segments.entry(code).or_insert(0);
                *n = n.saturating_add(1);
            }
            _ => self.row.malformed = self.row.malformed.saturating_add(1),
        }
    }

    /// Continuation of a message on side `i`: true when the segment was consumed as such.
    fn continuation(
        &mut self,
        i: usize,
        h: &SegmentHeader,
        ts: i64,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> bool {
        let Some(side) = self.sides.get_mut(i) else {
            return false;
        };
        let Some(cont) = side.cont.as_mut() else {
            return false;
        };
        if !cont.continued_by(h) {
            self.abandon_cont(i, out);
            return false;
        }
        let len = u64::try_from(h.data_len()).unwrap_or(u64::MAX);
        let n = len.min(cont.remaining);
        cont.remaining = cont.remaining.saturating_sub(n);
        let done = cont.remaining == 0;
        match &mut cont.target {
            ContTarget::Held(op, _) => {
                op.msg_seen = Some(op.msg_seen.unwrap_or(0).saturating_add(n));
            }
            ContTarget::Pending => {
                let (conv, req, call) = (cont.conversation, cont.request_id, cont.call);
                if let Some(p) = self
                    .pending
                    .iter_mut()
                    .rev()
                    .find(|p| p.conversation == conv && p.request_id == req && p.call == call)
                {
                    p.op.msg_seen = Some(p.op.msg_seen.unwrap_or(0).saturating_add(n));
                }
            }
        }
        self.row.last_ts = self.row.last_ts.max(ts);
        if done {
            self.abandon_cont(i, out);
        }
        true
    }

    /// Ends the continuation of side `i` (complete or interrupted), emitting a held operation.
    fn abandon_cont(&mut self, i: usize, out: &mut dyn RecordSink<MessagingRecord>) {
        let cont = self.sides.get_mut(i).and_then(|s| s.cont.take());
        if let Some(Cont {
            target: ContTarget::Held(op, stored),
            ..
        }) = cont
            && stored
        {
            out.emit(MessagingRecord::IbmMq(IbmMqRecord::Operation(op)));
        }
    }

    fn initial_data(&mut self, client: bool, id: &InitialData) {
        let r = &mut self.row;
        if r.channel.is_none() {
            r.channel = id.channel.as_deref().and_then(non_empty);
        }
        let product = id.product_id.as_deref().and_then(non_empty);
        let version = id.product_version();
        if client {
            r.qmgr_requested = id.queue_manager.as_deref().and_then(non_empty);
            r.client_product = product;
            r.client_version = version;
        } else {
            r.qmgr = id.queue_manager.as_deref().and_then(non_empty);
            r.server_product = product;
            r.server_version = version;
        }
        // The server's answer is the negotiated value; the client's until then.
        if !client || r.fap_level.is_none() {
            r.fap_level = Some(id.fap_level);
            r.max_trans_size = id.max_trans_size.or(r.max_trans_size);
            r.max_msg_size = id.max_msg_size.or(r.max_msg_size);
            r.heartbeat = id.heartbeat.or(r.heartbeat);
            r.sharecnv = id.conversations_per_socket.or(r.sharecnv);
        }
        let err = [id.ini_err_flags1, id.ini_err_flags2]
            .into_iter()
            .flatten()
            .find(|&f| f != 0);
        if let Some(f) = err {
            r.negotiation_error = Some(format!("0x{f:02x}"));
        }
    }

    fn credential(&self, kind: &'static str, ts: i64) -> Credential {
        let r = &self.row;
        let mut details = Vec::new();
        if let Some(ch) = &r.channel {
            details.push(("channel".to_owned(), ch.clone()));
        }
        if let Some(q) = r.qmgr.as_ref().or(r.qmgr_requested.as_ref()) {
            details.push(("queue_manager".to_owned(), q.clone()));
        }
        Credential {
            source_protocol: "ibm-mq",
            kind,
            flow_id: Some(r.flow_id),
            client: Some(r.client),
            server: Some(r.server),
            ts,
            username: None,
            domain: None,
            workstation: None,
            secret_state: SecretState::MetadataOnly,
            secret: None,
            hashcat_mode: None,
            hashcat_line: None,
            details,
        }
    }

    fn user_id(&mut self, u: &UserIdData, ts: i64) {
        let user = u.user().to_owned();
        let r = &mut self.row;
        r.user_id = non_empty(&u.user_id);
        r.long_user_id = u.long_user_id.as_deref().and_then(non_empty);
        if let Some(p) = &u.password {
            r.has_password = true;
            r.password_len = u32::try_from(p.bytes.len()).ok();
            r.password = Some(
                p.text
                    .clone()
                    .unwrap_or_else(|| format!("hex:{}", hex(&p.bytes))),
            );
        }
        if self.credentials_sent || (user.is_empty() && u.password.is_none()) {
            return;
        }
        let mut cred = self.credential("ibm-mq", ts);
        cred.username = non_empty(&user);
        match u.password.as_ref() {
            Some(p) if p.text.is_some() => {
                cred.secret_state = SecretState::Plaintext;
                cred.secret.clone_from(&p.text);
            }
            Some(p) => cred
                .details
                .push(("password_length".to_owned(), p.bytes.len().to_string())),
            None => {}
        }
        self.credentials.retain(|c| c.kind != "ibm-mq");
        self.credentials.push(cred);
    }

    /// Object of an operation and its queue manager (the connection's when the descriptor
    /// leaves it blank).
    fn obj_ref(&self, od: &ObjectDesc) -> ObjRef {
        let qmgr = if od.object_qmgr.is_empty() {
            self.row
                .qmgr
                .clone()
                .or_else(|| self.row.qmgr_requested.clone())
                .or_else(|| self.mqconn_qmgr.clone())
                .unwrap_or_default()
        } else {
            od.object_qmgr.clone()
        };
        ObjRef {
            name: od.object_name.clone(),
            qmgr,
            otype: Some(od.object_type),
        }
    }

    fn new_op(
        &mut self,
        conversation: u32,
        request_id: Option<u32>,
        ts: i64,
        call: MqiCall,
    ) -> Box<MqOperation> {
        let seq = self.seq;
        self.seq = self.seq.saturating_add(1);
        self.row.calls = self.row.calls.saturating_add(1);
        Box::new(MqOperation {
            flow_id: self.row.flow_id,
            seq,
            conversation,
            request_id,
            ts,
            reply_ts: None,
            call: call.request_code(),
            call_name: Some(call.name()),
            hobj: None,
            object_name: None,
            object_qmgr: None,
            object_type: None,
            object_type_name: None,
            object_source: None,
            alt_user: None,
            cc: None,
            rc: None,
            rc_name: None,
            msg_dir: None,
            msg_len: None,
            msg_len_known: false,
            msg_seen: None,
            msg_format: None,
            msg_type: None,
            persistence: None,
            priority: None,
            expiry: None,
            msg_ccsid: None,
            msg_encoding: None,
            msg_id: None,
            correl_id: None,
            reply_to_q: None,
            reply_to_qmgr: None,
            md_user: None,
            put_appl_name: None,
            put_appl_type: None,
            put_appl_type_name: None,
            put_datetime: None,
            remote_q: None,
            remote_qmgr: None,
            excerpt: None,
            excerpt_text: None,
            options: None,
        })
    }

    /// Sets the object of `op`.
    fn set_object(op: &mut MqOperation, obj: &ObjRef, source: ObjectSource) {
        op.object_name = Some(obj.name.clone());
        op.object_qmgr = Some(obj.qmgr.clone());
        op.object_type = obj.otype;
        op.object_type_name = obj.otype.and_then(wire::object_type_name);
        op.object_source = Some(source);
    }

    /// Message descriptor fields of `op`.
    fn set_md(&mut self, op: &mut MqOperation, md: &MessageDesc) {
        op.msg_format = non_empty(&md.format);
        op.msg_type = Some(md.msg_type);
        op.persistence = Some(md.persistence);
        op.priority = Some(md.priority);
        op.expiry = Some(md.expiry);
        op.msg_ccsid = Some(md.ccsid);
        op.msg_encoding = Some(md.encoding);
        op.msg_id = Some(hex(&md.msg_id.0));
        op.correl_id = Some(hex(&md.correl_id.0));
        op.reply_to_q = non_empty(&md.reply_to_q);
        op.reply_to_qmgr = non_empty(&md.reply_to_qmgr);
        op.md_user = non_empty(&md.user_identifier);
        op.put_appl_name = non_empty(&md.put_appl_name);
        op.put_appl_type = Some(md.put_appl_type);
        op.put_appl_type_name = wire::appl_type_name(md.put_appl_type);
        op.put_datetime = put_datetime(&md.put_date, &md.put_time);
        if self.md_appl_type.is_none() && md.put_appl_type > 0 {
            self.md_appl_type = Some(md.put_appl_type);
        }
        if self.md_appl_name.is_none() {
            self.md_appl_name = non_empty(&md.put_appl_name);
        }
    }

    /// Message data of `op`; returns the bytes still to come in later segments.
    fn set_message(op: &mut MqOperation, dir: MsgDir, m: &MessageData) -> u64 {
        let declared = u64::from(m.declared_len);
        let in_segment = u64::try_from(m.in_segment).unwrap_or(u64::MAX);
        op.msg_dir = Some(dir);
        op.msg_len = Some(declared);
        op.msg_len_known = true;
        op.msg_seen = Some(in_segment.min(declared));
        let truncated = u64::try_from(m.excerpt.len()).unwrap_or(u64::MAX) < declared;
        op.excerpt_text = excerpt_text(&m.excerpt, op.msg_ccsid, truncated);
        op.excerpt = Some(m.excerpt.clone());
        declared.saturating_sub(in_segment)
    }

    /// Updates the aggregate of `obj`.
    fn object_event(
        &mut self,
        obj: Option<&ObjRef>,
        ts: i64,
        event: ObjEvent<'_>,
        shared: &mut Shared,
    ) {
        let Some(obj) = obj else {
            return;
        };
        let key = (obj.qmgr.clone(), obj.name.clone());
        let known = self.objects.contains_key(&key);
        let agg = if known {
            self.objects.get_mut(&key)
        } else if self.objects.len() < MAX_OBJECTS && self.charge(shared, OBJECT_COST) {
            Some(self.objects.entry(key).or_default())
        } else {
            None
        };
        let agg = match agg {
            Some(a) => a,
            None => &mut self.other_objects,
        };
        agg.touch(ts);
        if agg.otype.is_none() {
            agg.otype = obj.otype;
        }
        match event {
            ObjEvent::Open => agg.opens = agg.opens.saturating_add(1),
            ObjEvent::Put(bytes, format) => {
                agg.puts = agg.puts.saturating_add(1);
                agg.put_bytes = agg.put_bytes.saturating_add(bytes);
                agg.format(format);
            }
            ObjEvent::Get(bytes, format) => {
                agg.gets = agg.gets.saturating_add(1);
                agg.get_bytes = agg.get_bytes.saturating_add(bytes);
                agg.format(format);
            }
            ObjEvent::Failure => agg.failures = agg.failures.saturating_add(1),
        }
    }

    fn emit_op(&mut self, op: Box<MqOperation>, out: &mut dyn RecordSink<MessagingRecord>) {
        if op.seq < MAX_STORED {
            self.row.stored_operations = self.row.stored_operations.saturating_add(1);
            out.emit(MessagingRecord::IbmMq(IbmMqRecord::Operation(op)));
        } else {
            self.row.operations_truncated = true;
        }
    }

    fn op_object(op: &MqOperation) -> Option<ObjRef> {
        Some(ObjRef {
            name: op.object_name.clone()?,
            qmgr: op.object_qmgr.clone().unwrap_or_default(),
            otype: op.object_type,
        })
    }

    #[allow(clippy::too_many_lines)] // One arm per decoded call.
    fn call(
        &mut self,
        i: usize,
        h: &SegmentHeader,
        call: wire::Call,
        ts: i64,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let conversation = self.conversation(h);
        let request_id = h.request_id;
        match call.dir {
            CallDir::Request => {
                let mut op = self.new_op(conversation, request_id, ts, call.call);
                let mut open = None;
                if let Some(api) = call.api
                    && uses_handle(call.call)
                {
                    op.hobj = Some(api.hobj);
                    let found = self
                        .convs
                        .get(&conversation)
                        .and_then(|c| c.handles.get(&api.hobj))
                        .cloned();
                    match found {
                        Some(obj) => Self::set_object(&mut op, &obj, ObjectSource::Handle),
                        None => op.object_source = Some(ObjectSource::Unresolved),
                    }
                }
                let mut cont = None;
                match call.detail {
                    CallDetail::Conn(ci) => {
                        let r = &mut self.row;
                        if r.appl_name.is_none() && r.appl_type.is_none() {
                            r.appl_name = non_empty(&ci.appl_name);
                            r.appl_type = Some(ci.appl_type);
                            r.appl_type_name = wire::appl_type_name(ci.appl_type);
                        }
                        if self.mqconn_qmgr.is_none() {
                            self.mqconn_qmgr = non_empty(&ci.queue_manager);
                        }
                        if let Some(csp) = ci.csp {
                            self.row.csp_auth_type = Some(csp.auth_type);
                            if matches!(csp.auth_type, 1 | 2)
                                && !self.credentials_sent
                                && !self.credentials.iter().any(|c| c.kind == "ibm-mq-csp")
                            {
                                let mut cred = self.credential("ibm-mq-csp", ts);
                                let auth = if csp.auth_type == 1 {
                                    "user-password"
                                } else {
                                    "token"
                                };
                                cred.details.push(("auth_type".to_owned(), auth.to_owned()));
                                self.credentials.push(cred);
                            }
                        }
                    }
                    CallDetail::Open(od) => {
                        let obj = self.obj_ref(&od);
                        Self::set_object(&mut op, &obj, ObjectSource::Mqod);
                        op.alt_user = non_empty(&od.alternate_user_id);
                        open = Some(obj);
                    }
                    CallDetail::Put {
                        od,
                        md,
                        pmo,
                        message,
                    } => {
                        if let Some(od) = od {
                            let obj = self.obj_ref(&od);
                            Self::set_object(&mut op, &obj, ObjectSource::Mqod);
                            op.alt_user = non_empty(&od.alternate_user_id);
                        }
                        self.set_md(&mut op, &md);
                        op.options = pmo.map(|p| p.options);
                        let (len, more) = if let Some(m) = &message {
                            let more = Self::set_message(&mut op, MsgDir::Put, m);
                            (u64::from(m.declared_len), more)
                        } else {
                            op.msg_dir = Some(MsgDir::Put);
                            (0, 0)
                        };
                        self.row.puts = self.row.puts.saturating_add(1);
                        self.row.put_bytes = self.row.put_bytes.saturating_add(len);
                        let obj = Self::op_object(&op);
                        let format = md.format.clone();
                        self.object_event(obj.as_ref(), ts, ObjEvent::Put(len, &format), shared);
                        if more > 0 {
                            cont = Some(Cont {
                                conversation,
                                request_id,
                                code: h.segment_type.code(),
                                call: call.call,
                                remaining: more,
                                target: ContTarget::Pending,
                            });
                        }
                    }
                    CallDetail::Get { gmo, .. } => op.options = gmo.map(|g| g.options),
                    CallDetail::None => {}
                }
                if self.pending.len() < MAX_PENDING && self.charge(shared, PENDING_COST) {
                    self.pending.push(Pending {
                        conversation,
                        request_id,
                        call: call.call,
                        op,
                        open,
                    });
                } else {
                    // No room to wait for the reply: stored as is.
                    self.emit_op(op, out);
                }
                if let Some(c) = cont
                    && let Some(side) = self.sides.get_mut(i)
                {
                    side.cont = Some(c);
                }
            }
            CallDir::Reply => {
                let found = self.pending.iter().position(|p| {
                    p.conversation == conversation
                        && p.call == call.call
                        && (h.form == HeaderForm::Tsh || p.request_id == request_id)
                });
                let (mut op, open) = match found {
                    Some(at) => {
                        let p = self.pending.remove(at);
                        shared.state_budget = shared.state_budget.saturating_add(PENDING_COST);
                        self.charged = self.charged.saturating_sub(PENDING_COST);
                        (p.op, p.open)
                    }
                    None => (self.new_op(conversation, request_id, ts, call.call), None),
                };
                op.reply_ts = Some(ts);
                let mut failed = false;
                if let Some(api) = call.api {
                    op.cc = Some(api.comp_code);
                    op.rc = Some(api.reason);
                    op.rc_name = wire::reason_name(api.reason);
                    failed = api.comp_code >= 2;
                }
                if failed {
                    self.row.failed_calls = self.row.failed_calls.saturating_add(1);
                    let obj = Self::op_object(&op);
                    self.object_event(obj.as_ref(), ts, ObjEvent::Failure, shared);
                }
                let mut hold = None;
                match call.call {
                    MqiCall::Conn => self.conn_reply(&op, ts, out),
                    MqiCall::Disc => self.disc_seen = true,
                    MqiCall::Open => {
                        let open = open.or_else(|| match &call.detail {
                            CallDetail::Open(od) => Some(self.obj_ref(od)),
                            _ => None,
                        });
                        if op.object_name.is_none()
                            && let Some(obj) = &open
                        {
                            Self::set_object(&mut op, obj, ObjectSource::Mqod);
                        }
                        if let (Some(api), false) = (call.api, failed) {
                            op.hobj = Some(api.hobj);
                            if let Some(obj) = open {
                                self.object_event(Some(&obj), ts, ObjEvent::Open, shared);
                                self.register_handle(conversation, api.hobj, obj, shared);
                            }
                        }
                    }
                    MqiCall::Close if !failed => {
                        if let (Some(hobj), Some(c)) = (op.hobj, self.convs.get_mut(&conversation))
                            && c.handles.remove(&hobj).is_some()
                        {
                            shared.state_budget = shared.state_budget.saturating_add(HANDLE_COST);
                            self.charged = self.charged.saturating_sub(HANDLE_COST);
                        }
                    }
                    MqiCall::Get => {
                        if let (
                            false,
                            CallDetail::Get {
                                md,
                                message: Some(m),
                                ..
                            },
                        ) = (failed, &call.detail)
                        {
                            self.set_md(&mut op, md);
                            let more = Self::set_message(&mut op, MsgDir::Get, m);
                            let len = u64::from(m.declared_len);
                            self.row.gets = self.row.gets.saturating_add(1);
                            self.row.get_bytes = self.row.get_bytes.saturating_add(len);
                            let obj = Self::op_object(&op);
                            let format = md.format.clone();
                            self.object_event(
                                obj.as_ref(),
                                ts,
                                ObjEvent::Get(len, &format),
                                shared,
                            );
                            if more > 0 {
                                hold = Some((more, h.segment_type.code()));
                            }
                        }
                    }
                    _ => {}
                }
                match hold {
                    Some((remaining, code)) => {
                        let stored = op.seq < MAX_STORED;
                        if stored {
                            self.row.stored_operations =
                                self.row.stored_operations.saturating_add(1);
                        } else {
                            self.row.operations_truncated = true;
                        }
                        self.abandon_cont(i, out);
                        if let Some(side) = self.sides.get_mut(i) {
                            side.cont = Some(Cont {
                                conversation,
                                request_id,
                                code,
                                call: call.call,
                                remaining,
                                target: ContTarget::Held(op, stored),
                            });
                        }
                    }
                    None => self.emit_op(op, out),
                }
            }
        }
    }

    fn register_handle(&mut self, conversation: u32, hobj: u32, obj: ObjRef, shared: &mut Shared) {
        let room = self
            .convs
            .get(&conversation)
            .is_some_and(|c| c.handles.contains_key(&hobj) || c.handles.len() < MAX_HANDLES);
        if !room {
            return;
        }
        let known = self
            .convs
            .get(&conversation)
            .is_some_and(|c| c.handles.contains_key(&hobj));
        if !known && !self.charge(shared, HANDLE_COST) {
            return;
        }
        if let Some(c) = self.convs.get_mut(&conversation) {
            c.handles.insert(hobj, obj);
        }
    }

    /// The first MQCONN reply: result of the connection and of its credentials.
    fn conn_reply(&mut self, op: &MqOperation, ts: i64, out: &mut dyn RecordSink<MessagingRecord>) {
        if self.row.conn_ts.is_some() {
            return;
        }
        let r = &mut self.row;
        r.conn_ts = Some(ts);
        r.conn_cc = op.cc;
        r.conn_rc = op.rc;
        r.conn_rc_name = op.rc_name;
        r.login = op.cc.map(|cc| {
            if cc >= 2 {
                Login::Rejected
            } else {
                Login::Accepted
            }
        });
        self.send_credentials(out);
    }

    /// Emits the held credentials (once), with the result of the MQCONN when known.
    fn send_credentials(&mut self, out: &mut dyn RecordSink<MessagingRecord>) {
        if self.credentials_sent {
            return;
        }
        let r = &self.row;
        let mut extra: Vec<(String, String)> = Vec::new();
        if let Some(a) = &r.appl_name {
            extra.push(("application".to_owned(), a.clone()));
        }
        if let Some(t) = r.appl_type_name {
            extra.push(("application_type".to_owned(), t.to_owned()));
        }
        if let Some(login) = r.login {
            extra.push(("result".to_owned(), login.as_str().to_owned()));
        }
        if let Some(rc) = r.conn_rc.filter(|&rc| rc != 0) {
            let reason = r
                .conn_rc_name
                .map_or_else(|| rc.to_string(), |n| format!("{rc} {n}"));
            extra.push(("reason".to_owned(), reason));
        }
        for cred in &mut self.credentials {
            // Channel and queue manager may be known only now.
            if !cred.details.iter().any(|(k, _)| k == "channel")
                && let Some(ch) = &r.channel
            {
                cred.details.insert(0, ("channel".to_owned(), ch.clone()));
            }
            cred.details.extend(extra.iter().cloned());
        }
        self.credentials_sent = true;
        for cred in std::mem::take(&mut self.credentials) {
            out.emit(MessagingRecord::Credential(cred));
        }
    }

    fn transmit(
        &mut self,
        h: &SegmentHeader,
        x: &TransmissionHeader,
        data: &[u8],
        ts: i64,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let seq = self.seq;
        self.seq = self.seq.saturating_add(1);
        let after = x.offset.saturating_add(wire::MQXQH_LEN);
        let len = u64::try_from(h.data_len().saturating_sub(after)).unwrap_or(u64::MAX);
        let mut op = Box::new(MqOperation {
            flow_id: self.row.flow_id,
            seq,
            conversation: h.conversation_id.unwrap_or(0),
            request_id: h.request_id,
            ts,
            reply_ts: None,
            call: h.segment_type.code(),
            call_name: None,
            hobj: None,
            object_name: None,
            object_qmgr: None,
            object_type: None,
            object_type_name: None,
            object_source: None,
            alt_user: None,
            cc: None,
            rc: None,
            rc_name: None,
            msg_dir: Some(MsgDir::Transmit),
            msg_len: Some(len),
            msg_len_known: false,
            msg_seen: Some(len),
            msg_format: None,
            msg_type: None,
            persistence: None,
            priority: None,
            expiry: None,
            msg_ccsid: None,
            msg_encoding: None,
            msg_id: None,
            correl_id: None,
            reply_to_q: None,
            reply_to_qmgr: None,
            md_user: None,
            put_appl_name: None,
            put_appl_type: None,
            put_appl_type_name: None,
            put_datetime: None,
            remote_q: non_empty(&x.remote_q_name),
            remote_qmgr: non_empty(&x.remote_qmgr_name),
            excerpt: None,
            excerpt_text: None,
            options: None,
        });
        let obj = ObjRef {
            name: x.remote_q_name.clone(),
            qmgr: x.remote_qmgr_name.clone(),
            otype: Some(1),
        };
        Self::set_object(&mut op, &obj, ObjectSource::Mqod);
        if let Some(md) = &x.md {
            self.set_md(&mut op, md);
        }
        let excerpt: Vec<u8> = data
            .get(after..)
            .unwrap_or_default()
            .iter()
            .take(wire::MAX_EXCERPT)
            .copied()
            .collect();
        let truncated = u64::try_from(excerpt.len()).unwrap_or(u64::MAX) < len;
        op.excerpt_text = excerpt_text(&excerpt, op.msg_ccsid, truncated);
        op.excerpt = Some(excerpt);
        self.row.puts = self.row.puts.saturating_add(1);
        self.row.put_bytes = self.row.put_bytes.saturating_add(len);
        let format = op.msg_format.clone().unwrap_or_default();
        self.object_event(Some(&obj), ts, ObjEvent::Put(len, &format), shared);
        self.emit_op(op, out);
    }

    // ---- end -------------------------------------------------------------------------------

    pub(crate) fn finish(
        mut self,
        ctx: Option<(&FlowCtx, bool)>,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        for i in 0..2 {
            self.abandon_cont(i, out);
            if let Some(side) = self.sides.get_mut(i)
                && let Framing::Body { charged, .. } = side.framing
            {
                shared.buffer_budget = shared.buffer_budget.saturating_add(charged);
                side.framing = Framing::Dead;
            }
        }
        for p in std::mem::take(&mut self.pending) {
            self.emit_op(p.op, out);
        }
        shared.state_budget = shared.state_budget.saturating_add(self.charged);
        self.charged = 0;
        self.send_credentials(out);
        let flow_id = self.row.flow_id;
        let appl_name = self
            .row
            .appl_name
            .clone()
            .or_else(|| self.md_appl_name.clone());
        let objects = std::mem::take(&mut self.objects);
        let other = std::mem::take(&mut self.other_objects);
        let rows = objects
            .into_iter()
            .chain(other.seen.then(|| ((String::new(), String::new()), other)));
        for ((qmgr, name), a) in rows {
            out.emit(MessagingRecord::IbmMq(IbmMqRecord::Object(MqObjectStat {
                flow_id,
                object_name: name,
                object_qmgr: qmgr,
                object_type: a.otype,
                appl_name: appl_name.clone(),
                opens: a.opens,
                puts: a.puts,
                gets: a.gets,
                put_bytes: a.put_bytes,
                get_bytes: a.get_bytes,
                failures: a.failures,
                first_ts: a.first_ts,
                last_ts: a.last_ts,
                formats: a.formats,
            })));
        }
        let r = &mut self.row;
        if let Some((ctx, swapped)) = ctx {
            r.first_ts = r.first_ts.min(ctx.first_ts_ns);
            r.last_ts = r.last_ts.max(ctx.last_ts_ns);
            let (c2s, s2c) = if swapped {
                (ctx.to_client.bytes, ctx.to_server.bytes)
            } else {
                (ctx.to_server.bytes, ctx.to_client.bytes)
            };
            r.bytes_c2s = c2s;
            r.bytes_s2c = s2c;
        }
        r.kind = if self.calls_seen {
            ConnKind::Client
        } else if self.transmit_seen {
            ConnKind::Message
        } else {
            ConnKind::Unknown
        };
        r.conversations = u32::try_from(self.convs.len()).unwrap_or(u32::MAX);
        r.other_segments = self.other_segments.into_iter().collect();
        r.platform = Platform::deduce(r.appl_type.or(self.md_appl_type), r.encoding, r.ccsid);
        r.end_kind = if self.disc_seen {
            EndKind::Disc
        } else {
            match ctx.map(|(c, _)| (c.tcp_state, c.end)) {
                Some((Some(TcpState::Reset), _)) => EndKind::Reset,
                Some((_, EndReason::Timeout | EndReason::Evicted)) => EndKind::Timeout,
                Some((Some(TcpState::Closed | TcpState::Closing), _) | (_, EndReason::Closed)) => {
                    EndKind::Close
                }
                _ => EndKind::Capture,
            }
        };
        out.emit(MessagingRecord::IbmMq(IbmMqRecord::Connection(self.row)));
    }
}

/// True when `data` (the start of a TCP segment) starts with a segment header followed by
/// another one, or ends with its segment.
fn resync_point(data: &[u8]) -> bool {
    let HeaderStatus::Valid(h) = wire::segment_header(data) else {
        return false;
    };
    let len = usize::try_from(h.length).unwrap_or(usize::MAX);
    match data.get(len..) {
        None | Some([]) => true,
        Some(next) => !matches!(wire::segment_header(next), HeaderStatus::Invalid),
    }
}

#[cfg(test)]
mod debug_tests {
    use super::Side;

    #[test]
    fn side_debug_never_prints_buffered_bytes() {
        let mut side = Side::new();
        side.buf.extend_from_slice(b"\x00mq-fixture-password\x00");
        let shown = format!("{side:?}");
        assert!(shown.contains("<21 bytes>"), "{shown}");
        assert!(!shown.contains("109, 113"), "{shown}");
        assert!(!shown.contains("mq-fixture"), "{shown}");
    }
}
