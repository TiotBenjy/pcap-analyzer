//! MQTT over WebSocket (`docs/specs/mqtt.md`, ADR-044): the `mqtt` analyzer recognizes the
//! opening handshake itself (a TCP connection whose first client data is `GET `), decodes the
//! frames of both directions ([`netsift_dissect::websocket`]) and gives the payloads of the
//! binary messages to the connection engine ([`Conn`]), which sees one byte stream per direction
//! whatever the framing (section 6 of the MQTT specifications: a packet may be cut between
//! frames, a frame may hold several packets).
//!
//! A connection is MQTT when the `101` answer chooses the subprotocol `mqtt` or `mqttv3.1`, or
//! chooses none while the request offered one of them; otherwise when the first binary payload
//! of the client is a valid and exact CONNECT (detection rule 2), its frames being kept until
//! then (bounded by the probe budget). Text messages are counted in `protocol_errors` and
//! ignored. With `permessage-deflate` negotiated, the connection is marked `ws_compressed` and the
//! binary payloads of a direction stop going to MQTT at its first compressed message (its bytes
//! are not inflated; its control frames, close included, are still read).
//! An invalid frame stops the decoding of both directions. After a reassembly hole, the direction
//! is resynchronized at the first frame boundary of its next [`MAX_RESYNC`] segments: the first
//! offset from which the segment is a whole number of valid frames starting a message
//! ([`wsw::resync_offset`]). A new decoder starts there, and the MQTT engine resynchronizes its
//! own packets from that payload; past [`MAX_RESYNC`] segments, the direction stops.

use netsift_dissect::mqtt::starts_connect;
use netsift_dissect::websocket::{
    self as wsw, CHUNK, Decoder, Event, Head, Opcode, UpgradeRequest, UpgradeResponse,
};
use netsift_flow::{Direction, FlowCtx, StreamCtx};

use super::conn::Conn;
use super::{Dir, Flow, MqttAnalyzer, PROBE_BYTES, Transport};
use crate::analyzer::RecordSink;
use crate::record::MessagingRecord;

/// Subprotocols of MQTT over WebSocket (`mqtt`: 3.1.1 and 5.0; `mqttv3.1`: 3.1).
const SUBPROTOCOLS: [&str; 2] = ["mqtt", "mqttv3.1"];
/// Client data frames looked at for a first CONNECT on a WebSocket without MQTT subprotocol.
const PROBE_FRAMES: u64 = 16;
/// Server frames tolerated before the client's first CONNECT on a WebSocket without MQTT
/// subprotocol.
const PROBE_SERVER_FRAMES: u64 = 16;
/// Share of the probe budget that the heads of WebSocket openings may take (one quarter): HTTP
/// requests cut between segments never starve the MQTT probes of other ports.
pub(super) const HEAD_SHARE: usize = 4;
/// Segments of a direction tried for a frame boundary after a hole, before it stops.
const MAX_RESYNC: u8 = 64;
/// State of a WebSocket connection followed, beyond the engine's own: the flow state, its two
/// decoders and the scratch buffer where client payloads are unmasked.
pub(super) const WS_COST: usize = std::mem::size_of::<WsFlow>() + CHUNK;

/// True for a subprotocol of MQTT (tokens are case-sensitive in RFC 6455; compared without case
/// as brokers do).
fn is_mqtt(protocol: &str) -> bool {
    SUBPROTOCOLS
        .iter()
        .any(|p| p.eq_ignore_ascii_case(protocol))
}

/// Where a WebSocket connection is.
#[derive(Debug)]
enum Stage {
    /// Reading the client's Upgrade request.
    Request,
    /// Reading the server's answer.
    Response(Box<UpgradeRequest>),
    /// Frames of a WebSocket without MQTT subprotocol, until its first client CONNECT decides.
    Detect,
    /// Following an MQTT connection.
    Mqtt(Box<Conn>),
}

/// Binary payload of one direction kept while detecting, replayed in order once decided.
#[derive(Debug, Clone, Copy)]
struct Run {
    role: Dir,
    ts: i64,
    start: usize,
    end: usize,
}

/// A TCP connection that started with `GET `: handshake, then frames. `Debug` shows its stage.
#[derive(Debug)]
pub(super) struct WsFlow {
    stage: Stage,
    /// Head bytes of the direction being read (request, then answer), at most `MAX_HEAD`.
    head: Vec<u8>,
    /// Client bytes sent after the request, before the answer.
    early: Vec<u8>,
    early_ts: i64,
    first_ts: i64,
    path: String,
    host: Option<String>,
    subprotocol: Option<String>,
    compressed: bool,
    /// Client (`Dir::Client`), then server.
    decoders: [Decoder; 2],
    /// Direction no longer decoded (invalid frame, hole not resynchronized).
    stopped: [bool; 2],
    /// Direction looking for a frame boundary after a hole: segments tried so far.
    resync: [Option<u8>; 2],
    /// Direction resynchronized and not yet confirmed by a whole binary message: an invalid frame
    /// means a wrong boundary, and resumes the search instead of stopping the connection.
    resynced: [bool; 2],
    /// Direction whose binary payloads are no longer given to MQTT (a compressed message was
    /// seen: the byte stream has a hole); its control frames are still read.
    deflated: [bool; 2],
    /// Detection: binary payloads of each direction and the order of their runs.
    data: [Vec<u8>; 2],
    runs: Vec<Run>,
    /// Detection: payload beyond [`PROBE_BYTES`] not kept.
    overflow: bool,
    /// Detection: facts given to the connection once it starts.
    close_code: Option<u16>,
    text_messages: u32,
    /// Bytes charged to the probe budget of the shard.
    charged: usize,
    /// Part of `charged` held by the heads (request, answer) and the client bytes before the
    /// answer: at most [`HEAD_SHARE`] of the probe budget for all the flows of the shard.
    head_charged: usize,
}

impl WsFlow {
    pub(super) fn new(first_ts: i64) -> Self {
        Self {
            stage: Stage::Request,
            head: Vec::new(),
            early: Vec::new(),
            early_ts: first_ts,
            first_ts,
            path: String::new(),
            host: None,
            subprotocol: None,
            compressed: false,
            decoders: [Decoder::default(), Decoder::default()],
            stopped: [false, false],
            resync: [None, None],
            resynced: [false, false],
            deflated: [false, false],
            data: [Vec::new(), Vec::new()],
            runs: Vec::new(),
            overflow: false,
            close_code: None,
            text_messages: 0,
            charged: 0,
            head_charged: 0,
        }
    }

    /// An invalid frame of direction `d` before a whole binary message since its resynchronization:
    /// the boundary found was wrong, the search goes on.
    fn wrong_boundary(&mut self, d: usize) {
        if let Some(decoder) = self.decoders.get_mut(d) {
            *decoder = Decoder::new(self.compressed);
        }
        if let Some(r) = self.resync.get_mut(d) {
            *r = Some(1);
        }
        if let Some(r) = self.resynced.get_mut(d) {
            *r = false;
        }
    }

    fn buffered(&self) -> usize {
        [&self.head, &self.early, &self.data[0], &self.data[1]]
            .iter()
            .map(|v| v.len())
            .fold(0, usize::saturating_add)
    }
}

/// Outcome of a segment.
enum Keep {
    Yes,
    /// Not MQTT over WebSocket (or not followed): the flow is ignored from now on.
    No,
}

impl MqttAnalyzer {
    /// Data of a flow that started with `GET `.
    pub(super) fn ws_stream(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let Some(Flow::Ws(mut w)) = self.flows.remove(&ctx.id) else {
            return;
        };
        let keep = self.ws_feed(&mut w, ctx, dir, data, out);
        let keep = match keep {
            Keep::Yes => self.ws_settle(&mut w),
            Keep::No => Keep::No,
        };
        match keep {
            Keep::Yes => {
                self.flows.insert(ctx.id, Flow::Ws(w));
            }
            Keep::No => {
                self.ws_release(&mut w);
                // A connection already followed is kept until the end of its flow.
                let flow = if matches!(w.stage, Stage::Mqtt(_)) {
                    Flow::Ws(w)
                } else {
                    Flow::Ignored
                };
                self.flows.insert(ctx.id, flow);
            }
        }
    }

    /// Brings the probe charge of the flow to what it buffers; `No` when the probe budget of the
    /// shard does not have it.
    fn ws_settle(&mut self, w: &mut WsFlow) -> Keep {
        let heading = matches!(w.stage, Stage::Request | Stage::Response(_));
        let head_held = if heading {
            w.head.len().saturating_add(w.early.len())
        } else {
            0
        };
        if head_held > w.head_charged {
            let more = head_held.saturating_sub(w.head_charged);
            if self.ws_head_bytes.saturating_add(more) > self.config.max_probe_bytes / HEAD_SHARE {
                return Keep::No;
            }
            self.ws_head_bytes = self.ws_head_bytes.saturating_add(more);
        } else {
            self.ws_head_bytes = self
                .ws_head_bytes
                .saturating_sub(w.head_charged.saturating_sub(head_held));
        }
        w.head_charged = head_held;
        let held = w.buffered();
        if held > w.charged {
            let more = held.saturating_sub(w.charged);
            if self.probe_bytes.saturating_add(more) > self.config.max_probe_bytes
                && !matches!(w.stage, Stage::Mqtt(_))
            {
                return Keep::No;
            }
            self.probe_bytes = self.probe_bytes.saturating_add(more);
        } else {
            self.probe_bytes = self
                .probe_bytes
                .saturating_sub(w.charged.saturating_sub(held));
        }
        w.charged = held;
        Keep::Yes
    }

    fn ws_feed(
        &mut self,
        w: &mut WsFlow,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> Keep {
        let role = if dir == Direction::ToServer {
            Dir::Client
        } else {
            Dir::Broker
        };
        if ctx.gap_before > 0 {
            let Stage::Mqtt(conn) = &mut w.stage else {
                return Keep::No;
            };
            let d = role.index();
            if w.stopped.get(d).copied().unwrap_or(true) {
                return Keep::Yes;
            }
            conn.transport_gap();
            if let Some(r) = w.resync.get_mut(d) {
                r.get_or_insert(0);
            }
        }
        match &w.stage {
            Stage::Request => {
                if role != Dir::Client {
                    return Keep::No;
                }
                match read_head(&mut w.head, data, wsw::request_head) {
                    Read::Invalid => Keep::No,
                    Read::Wait => Keep::Yes,
                    Read::Complete(req, rest) => {
                        // Client bytes after the request are kept whole or the flow is dropped:
                        // a cut would feed the frame decoder a broken stream.
                        if !req.websocket || rest.bytes().len() > PROBE_BYTES {
                            return Keep::No;
                        }
                        w.early = rest.into_vec();
                        w.early_ts = ctx.ts_ns;
                        w.stage = Stage::Response(Box::new(req));
                        Keep::Yes
                    }
                }
            }
            Stage::Response(_) if role == Dir::Client => {
                if w.early.len().saturating_add(data.len()) > PROBE_BYTES {
                    return Keep::No;
                }
                if w.early.is_empty() {
                    w.early_ts = ctx.ts_ns;
                }
                w.early.extend_from_slice(data);
                Keep::Yes
            }
            Stage::Response(_) => match read_head(&mut w.head, data, wsw::response_head) {
                Read::Invalid => Keep::No,
                Read::Wait => Keep::Yes,
                Read::Complete(resp, rest) => self.ws_answer(w, ctx, &resp, rest.bytes(), out),
            },
            Stage::Detect => self.ws_frames(w, ctx, role, data, ctx.ts_ns, out),
            Stage::Mqtt(_) => {
                let resyncing = w.resync.get(role.index()).copied().flatten().is_some();
                if !resyncing || w.stopped.get(role.index()).copied().unwrap_or(true) {
                    return self.ws_frames(w, ctx, role, data, ctx.ts_ns, out);
                }
                match self.ws_resync(w, role, data) {
                    Some(at) => {
                        let rest = data.get(at..).unwrap_or_default();
                        self.ws_frames(w, ctx, role, rest, ctx.ts_ns, out)
                    }
                    None => Keep::Yes,
                }
            }
        }
    }

    /// The server answered the Upgrade request: decides from the subprotocol, then decodes the
    /// client frames sent before the answer and the server frames after it (`rest`).
    fn ws_answer(
        &mut self,
        w: &mut WsFlow,
        ctx: &StreamCtx,
        resp: &UpgradeResponse,
        rest: &[u8],
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> Keep {
        if !resp.accepted() {
            return Keep::No;
        }
        let Stage::Response(req) = std::mem::replace(&mut w.stage, Stage::Detect) else {
            return Keep::No;
        };
        let offered = req.protocols.iter().any(|p| is_mqtt(p));
        let decided = match resp.protocol.as_deref() {
            Some(p) => is_mqtt(p),
            None => offered,
        };
        w.compressed = resp.deflate();
        w.decoders = [Decoder::new(w.compressed), Decoder::new(w.compressed)];
        let req = *req;
        w.path = req.path;
        w.host = req.host;
        w.subprotocol.clone_from(&resp.protocol);
        if decided && matches!(self.ws_start(w, ctx, out), Keep::No) {
            return Keep::No;
        }
        let early = std::mem::take(&mut w.early);
        let early_ts = w.early_ts;
        if matches!(
            self.ws_frames(w, ctx, Dir::Client, &early, early_ts, out),
            Keep::No
        ) {
            return Keep::No;
        }
        self.ws_frames(w, ctx, Dir::Broker, rest, ctx.ts_ns, out)
    }

    /// Starts following the connection; `No` at the connection maximum or when the state
    /// budget is spent (counted as not followed).
    fn ws_start(
        &mut self,
        w: &mut WsFlow,
        ctx: &StreamCtx,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> Keep {
        let key = ctx.key;
        let mut conn = Box::new(Conn::new(
            ctx.id,
            key.client,
            key.server,
            Transport::Ws,
            w.first_ts,
        ));
        if self.active >= self.config.max_connections
            || !conn.charge_base(&mut self.shared)
            || !conn.charge_fixed(&mut self.shared, WS_COST)
        {
            // `finish` gives back what was charged.
            conn.discard(&mut self.shared);
            self.unfollowed = self.unfollowed.saturating_add(1);
            return Keep::No;
        }
        conn.set_websocket(
            &w.path,
            w.host.as_deref(),
            w.subprotocol.as_deref(),
            w.compressed,
            &mut self.shared,
        );
        conn.ws_close(w.close_code);
        for _ in 0..w.text_messages {
            conn.protocol_error();
        }
        let runs = std::mem::take(&mut w.runs);
        let data = std::mem::take(&mut w.data);
        for run in runs {
            let bytes = data
                .get(run.role.index())
                .and_then(|d| d.get(run.start..run.end))
                .unwrap_or_default();
            conn.feed(run.role, bytes, run.ts, 0, &mut self.shared, out);
        }
        self.active = self.active.saturating_add(1);
        w.stage = Stage::Mqtt(conn);
        Keep::Yes
    }

    /// Looks for a frame boundary in `data`, the next bytes of `role` after a hole: its offset,
    /// the decoder of the direction and its MQTT packets started again there; `None` while there
    /// is none (the direction stops after [`MAX_RESYNC`] segments).
    fn ws_resync(&mut self, w: &mut WsFlow, role: Dir, data: &[u8]) -> Option<usize> {
        let d = role.index();
        let tries = w.resync.get(d).copied().flatten()?;
        let Stage::Mqtt(conn) = &mut w.stage else {
            return None;
        };
        let Some(at) = wsw::resync_offset(data, role == Dir::Client, w.compressed) else {
            let tries = tries.saturating_add(1);
            if tries >= MAX_RESYNC {
                if let Some(s) = w.stopped.get_mut(d) {
                    *s = true;
                }
                w.resync.get_mut(d).map(Option::take);
            } else if let Some(r) = w.resync.get_mut(d) {
                *r = Some(tries);
            }
            return None;
        };
        conn.restart(role, &mut self.shared);
        if let Some(decoder) = w.decoders.get_mut(d) {
            *decoder = Decoder::new(w.compressed);
        }
        w.resync.get_mut(d).map(Option::take);
        if let Some(r) = w.resynced.get_mut(d) {
            *r = true;
        }
        Some(at)
    }

    /// Decodes frames of `role`; in detection, decides once the client's binary payload holds a
    /// CONNECT (or cannot).
    fn ws_frames(
        &mut self,
        w: &mut WsFlow,
        ctx: &StreamCtx,
        role: Dir,
        data: &[u8],
        ts: i64,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> Keep {
        let d = role.index();
        if data.is_empty() || w.stopped.get(d).copied().unwrap_or(true) {
            return Keep::Yes;
        }
        let mut deflated = w.deflated.get(d).copied().unwrap_or(true);
        let mut resynced = w.resynced.get(d).copied().unwrap_or(false);
        let mut fatal = false;
        let shared = &mut self.shared;
        let WsFlow {
            stage,
            decoders,
            data: kept,
            runs,
            overflow,
            close_code,
            text_messages,
            ..
        } = &mut *w;
        let Some(decoder) = decoders.get_mut(d) else {
            return Keep::Yes;
        };
        decoder.feed(data, &mut |event| {
            if fatal {
                return;
            }
            match event {
                Event::Data {
                    kind: Opcode::Binary,
                    compressed: false,
                    bytes,
                } if !deflated => match stage {
                    Stage::Mqtt(conn) => conn.feed(role, bytes, ts, 0, shared, out),
                    _ => push_run(kept, runs, overflow, role, ts, bytes),
                },
                Event::Data {
                    compressed: true, ..
                } => deflated = true,
                Event::MessageEnd {
                    kind: Opcode::Binary,
                    ..
                } => resynced = false,
                Event::MessageEnd {
                    kind: Opcode::Text, ..
                } => match stage {
                    Stage::Mqtt(conn) => conn.protocol_error(),
                    _ => *text_messages = text_messages.saturating_add(1),
                },
                Event::Close { code, .. } => match stage {
                    Stage::Mqtt(conn) => conn.ws_close(code),
                    _ => {
                        if close_code.is_none() {
                            *close_code = code;
                        }
                    }
                },
                Event::Error(_) => {
                    if let Stage::Mqtt(conn) = stage
                        && !resynced
                    {
                        conn.protocol_error();
                    }
                    fatal = true;
                }
                Event::Data { .. } | Event::MessageEnd { .. } | Event::Ping(_) | Event::Pong(_) => {
                }
            }
        });
        let client_frames = w.decoders.first().map_or(0, Decoder::frames);
        let server_frames = w.decoders.get(1).map_or(0, Decoder::frames);
        if fatal && resynced {
            w.wrong_boundary(d);
            return Keep::Yes;
        }
        if let Some(r) = w.resynced.get_mut(d) {
            *r = resynced;
        }
        if fatal {
            w.stopped = [true, true];
        } else if let Some(s) = w.deflated.get_mut(d) {
            *s = deflated;
        }
        if !matches!(w.stage, Stage::Detect) {
            return Keep::Yes;
        }
        if fatal {
            return Keep::No;
        }
        // Detection on the client's binary payload.
        let client = w.data.first().map_or(&[][..], Vec::as_slice);
        match starts_connect(client) {
            Some(true) => self.ws_start(w, ctx, out),
            Some(false) => Keep::No,
            None if w.overflow
                || client_frames >= PROBE_FRAMES
                || server_frames >= PROBE_SERVER_FRAMES
                || w.deflated.first().copied().unwrap_or(true) =>
            {
                Keep::No
            }
            None => Keep::Yes,
        }
    }

    /// Gives back the probe charges of a flow (dropped, decided, or ended).
    fn ws_release(&mut self, w: &mut WsFlow) {
        self.probe_bytes = self.probe_bytes.saturating_sub(w.charged);
        self.ws_head_bytes = self.ws_head_bytes.saturating_sub(w.head_charged);
        w.charged = 0;
        w.head_charged = 0;
    }

    /// End of a flow that started with `GET `.
    pub(super) fn ws_end(
        &mut self,
        w: Box<WsFlow>,
        ctx: Option<&FlowCtx>,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let mut w = w;
        self.ws_release(&mut w);
        if let Stage::Mqtt(conn) = w.stage {
            self.end(conn, ctx.map(|c| (c, false)), out);
        }
    }
}

/// Outcome of a head read across segments (shared with SIP over WebSocket).
pub(crate) enum Read<'a, T> {
    Wait,
    Invalid,
    /// The head, and the bytes that follow it in what was read.
    Complete(T, Rest<'a>),
}

/// Bytes after a head: borrowed from the segment when it held the whole head (no copy), else
/// gathered from the kept head bytes and the segment.
pub(crate) enum Rest<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl Rest<'_> {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            Self::Owned(v) => v,
        }
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Borrowed(b) => b.to_vec(),
            Self::Owned(v) => v,
        }
    }
}

/// Reads a head from the bytes kept in `head` (at most `MAX_HEAD`) followed by `data`, parsed
/// in place when `data` holds it whole (the usual case: no copy).
pub(crate) fn read_head<'a, T>(
    head: &mut Vec<u8>,
    data: &'a [u8],
    parse: fn(&[u8]) -> Head<T>,
) -> Read<'a, T> {
    let room = wsw::MAX_HEAD.saturating_sub(head.len()).min(data.len());
    if head.is_empty() {
        return match parse(data) {
            Head::Invalid => Read::Invalid,
            Head::Complete(h, len) => {
                Read::Complete(h, Rest::Borrowed(data.get(len..).unwrap_or_default()))
            }
            Head::Incomplete => {
                head.extend_from_slice(data.get(..room).unwrap_or_default());
                Read::Wait
            }
        };
    }
    head.extend_from_slice(data.get(..room).unwrap_or_default());
    match parse(head) {
        Head::Invalid => Read::Invalid,
        Head::Incomplete => Read::Wait,
        Head::Complete(h, len) => {
            // What follows the head: the rest of `head`, then the part of `data` beyond `room`.
            let mut rest = head.get(len..).unwrap_or_default().to_vec();
            rest.extend_from_slice(data.get(room..).unwrap_or_default());
            *head = Vec::new();
            Read::Complete(h, Rest::Owned(rest))
        }
    }
}

/// Keeps a binary payload of a connection being detected (at most [`PROBE_BYTES`] in all).
fn push_run(
    kept: &mut [Vec<u8>; 2],
    runs: &mut Vec<Run>,
    overflow: &mut bool,
    role: Dir,
    ts: i64,
    bytes: &[u8],
) {
    let total = kept.iter().map(Vec::len).fold(0, usize::saturating_add);
    if total.saturating_add(bytes.len()) > PROBE_BYTES {
        *overflow = true;
        return;
    }
    let Some(buf) = kept.get_mut(role.index()) else {
        return;
    };
    let start = buf.len();
    buf.extend_from_slice(bytes);
    let end = buf.len();
    match runs.last_mut() {
        Some(last) if last.role == role && last.end == start => last.end = end,
        _ => runs.push(Run {
            role,
            ts,
            start,
            end,
        }),
    }
}
