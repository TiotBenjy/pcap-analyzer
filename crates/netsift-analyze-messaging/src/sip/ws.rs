//! SIP over WebSocket (RFC 7118, `docs/specs/sip.md`, ADR-067): the `sip` analyzer recognizes the
//! opening handshake itself, as `mqtt` does (ADR-044), on any port: a TCP connection whose client
//! data starts with `GET ` is read as an HTTP/1.1 Upgrade request ([`netsift_dissect::websocket`]).
//! It is SIP when the request offers the subprotocol `sip` and the `101` answer chooses it (or
//! chooses none: some servers omit it). Then each WebSocket message, text or binary, is one SIP
//! message (RFC 7118 section 5.2), parsed like a datagram and recorded with the transport `ws`.
//!
//! Frames are decoded incrementally (masked client frames, fragmented messages, control frames
//! between fragments). A message is kept up to [`sip::MAX_MESSAGE`] bytes: a longer one is
//! skipped, as is a compressed one (`permessage-deflate` is not inflated). An invalid frame stops
//! the direction. After a reassembly hole, the direction drops its partial message and looks for
//! the next frame boundary in its next [`MAX_RESYNC`] segments ([`wsw::resync_offset`]); a new
//! decoder starts there.
//!
//! Memory (ADR-023): the heads, the client bytes sent before the answer and the partial messages
//! of the connections of a shard are charged to [`SipConfig::max_ws_bytes`](super::SipConfig);
//! beyond, a new connection is not followed and a message being gathered is skipped.
//! WSS (SIP over WebSocket over TLS) is not decrypted: its TLS session appears in the TLS view.

use netsift_dissect::sip;
use netsift_dissect::websocket::{self as wsw, Decoder, Event, Opcode};
use netsift_flow::{Direction, StreamCtx};

use super::analyzer::{SipAnalyzer, SipTransport, emit_record, record};
use crate::analyzer::RecordSink;
use crate::mqtt::ws::{Read, read_head};
use crate::record::MessagingRecord;

/// The WebSocket subprotocol of SIP (RFC 7118 section 4, IANA registry).
pub const SUBPROTOCOL: &str = "sip";
/// Client bytes kept between the request and the answer.
const MAX_EARLY: usize = 64 * 1024;
/// Segments of a direction tried for a frame boundary after a hole, before it stops.
const MAX_RESYNC: u8 = 64;

/// Where a connection is.
#[derive(Debug)]
enum Stage {
    Request,
    Response,
    Frames,
}

/// One TCP connection that started with `GET `. `Debug` shows its stage, never its bytes.
pub(super) struct SipWs {
    stage: Stage,
    /// Head bytes of the direction being read (request, then answer).
    head: Vec<u8>,
    /// Client bytes sent after the request, before the answer.
    early: Vec<u8>,
    early_ts: i64,
    compressed: bool,
    /// Client (`ToServer`), then server.
    decoders: [Decoder; 2],
    stopped: [bool; 2],
    /// Direction looking for a frame boundary after a hole: segments tried so far.
    resync: [Option<u8>; 2],
    /// Payload of the message being gathered, per direction.
    message: [Vec<u8>; 2],
    /// The message being gathered is skipped (too large, compressed, budget spent).
    skip: [bool; 2],
    /// Bytes charged to the shard budget.
    charged: usize,
}

impl std::fmt::Debug for SipWs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SipWs")
            .field("stage", &self.stage)
            .field("charged", &self.charged)
            .finish_non_exhaustive()
    }
}

/// State of a connection in the analyzer's table.
#[derive(Debug)]
pub(super) enum WsFlow {
    Ws(Box<SipWs>),
    /// Not SIP over WebSocket.
    Ignored,
}

/// True when the subprotocol is `sip` (tokens compared without case, as servers do).
fn is_sip(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case(SUBPROTOCOL)
}

const fn index(dir: Direction) -> usize {
    match dir {
        Direction::ToServer => 0,
        Direction::ToClient => 1,
    }
}

impl SipWs {
    fn new(ts: i64) -> Self {
        Self {
            stage: Stage::Request,
            head: Vec::new(),
            early: Vec::new(),
            early_ts: ts,
            compressed: false,
            decoders: [Decoder::default(), Decoder::default()],
            stopped: [false, false],
            resync: [None, None],
            message: [Vec::new(), Vec::new()],
            skip: [false, false],
            charged: 0,
        }
    }

    fn held(&self) -> usize {
        [&self.head, &self.early, &self.message[0], &self.message[1]]
            .iter()
            .map(|v| v.capacity())
            .fold(0, usize::saturating_add)
    }
}

/// Outcome of a segment.
enum Keep {
    Yes,
    No,
}

impl SipAnalyzer {
    /// True when `data`, the first client data of a TCP connection seen by `sip`, opens a
    /// WebSocket (the connection then goes to [`Self::ws_stream`]).
    pub(super) fn ws_start(&mut self, ctx: &StreamCtx, dir: Direction, data: &[u8]) -> bool {
        if dir != Direction::ToServer || ctx.gap_before > 0 || !data.starts_with(b"GET ") {
            return false;
        }
        self.ws
            .insert(ctx.id, WsFlow::Ws(Box::new(SipWs::new(ctx.ts_ns))));
        true
    }

    /// Data of a connection that started with `GET `.
    pub(super) fn ws_stream(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        // An ignored connection stays so until its end: its next requests (HTTP keep-alive)
        // never start another handshake reading.
        if !matches!(self.ws.get(&ctx.id), Some(WsFlow::Ws(_))) {
            return;
        }
        let Some(WsFlow::Ws(mut w)) = self.ws.remove(&ctx.id) else {
            return;
        };
        let keep = match self.ws_feed(&mut w, ctx, dir, data, out) {
            Keep::Yes => self.ws_settle(&mut w),
            Keep::No => Keep::No,
        };
        match keep {
            Keep::Yes => {
                self.ws.insert(ctx.id, WsFlow::Ws(w));
            }
            Keep::No => {
                self.ws_release(&mut w);
                self.ws.insert(ctx.id, WsFlow::Ignored);
            }
        }
    }

    /// Brings the charge of the connection to what it holds; `No` when a connection not yet
    /// decided does not fit in the budget (a decided one drops its partial messages instead).
    fn ws_settle(&mut self, w: &mut SipWs) -> Keep {
        let mut held = w.held();
        if held > w.charged {
            let more = held.saturating_sub(w.charged);
            if self.ws_bytes.saturating_add(more) > self.config.max_ws_bytes {
                if !matches!(w.stage, Stage::Frames) {
                    return Keep::No;
                }
                for d in 0..2 {
                    if let (Some(m), Some(s)) = (w.message.get_mut(d), w.skip.get_mut(d))
                        && !m.is_empty()
                    {
                        *m = Vec::new();
                        *s = true;
                    }
                }
                held = w.held();
            }
        }
        self.ws_bytes = self.ws_bytes.saturating_sub(w.charged).saturating_add(held);
        w.charged = held;
        Keep::Yes
    }

    /// Gives back the charge of a connection (dropped, ignored or ended).
    pub(super) fn ws_release(&mut self, w: &mut SipWs) {
        self.ws_bytes = self.ws_bytes.saturating_sub(w.charged);
        w.charged = 0;
    }

    fn ws_feed(
        &mut self,
        w: &mut SipWs,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> Keep {
        let d = index(dir);
        if ctx.gap_before > 0 {
            if !matches!(w.stage, Stage::Frames) {
                return Keep::No;
            }
            if w.stopped.get(d).copied().unwrap_or(true) {
                return Keep::Yes;
            }
            if let Some(r) = w.resync.get_mut(d) {
                r.get_or_insert(0);
            }
            if let (Some(m), Some(s)) = (w.message.get_mut(d), w.skip.get_mut(d)) {
                *m = Vec::new();
                *s = false;
            }
        }
        match &w.stage {
            Stage::Request => {
                if dir != Direction::ToServer {
                    return Keep::No;
                }
                match read_head(&mut w.head, data, wsw::request_head) {
                    Read::Invalid => Keep::No,
                    Read::Wait => Keep::Yes,
                    Read::Complete(req, rest) => {
                        if !req.websocket
                            || !req.protocols.iter().any(|p| is_sip(p))
                            || rest.bytes().len() > MAX_EARLY
                        {
                            return Keep::No;
                        }
                        w.early = rest.into_vec();
                        w.early_ts = ctx.ts_ns;
                        w.stage = Stage::Response;
                        Keep::Yes
                    }
                }
            }
            Stage::Response if dir == Direction::ToServer => {
                if w.early.len().saturating_add(data.len()) > MAX_EARLY {
                    return Keep::No;
                }
                if w.early.is_empty() {
                    w.early_ts = ctx.ts_ns;
                }
                w.early.extend_from_slice(data);
                Keep::Yes
            }
            Stage::Response => match read_head(&mut w.head, data, wsw::response_head) {
                Read::Invalid => Keep::No,
                Read::Wait => Keep::Yes,
                Read::Complete(resp, rest) => {
                    // The server must choose `sip` (RFC 7118 section 4); one that chooses none
                    // after a request that offered it is taken at its word too.
                    if !resp.accepted() || resp.protocol.as_deref().is_some_and(|p| !is_sip(p)) {
                        return Keep::No;
                    }
                    w.compressed = resp.deflate();
                    w.decoders = [Decoder::new(w.compressed), Decoder::new(w.compressed)];
                    w.stage = Stage::Frames;
                    let early = std::mem::take(&mut w.early);
                    let early_ts = w.early_ts;
                    self.ws_frames(w, ctx, Direction::ToServer, &early, early_ts, out);
                    self.ws_frames(w, ctx, Direction::ToClient, rest.bytes(), ctx.ts_ns, out);
                    Keep::Yes
                }
            },
            Stage::Frames => {
                let resyncing = w.resync.get(d).copied().flatten();
                match resyncing {
                    Some(tries) if !w.stopped.get(d).copied().unwrap_or(true) => {
                        let masked = dir == Direction::ToServer;
                        if let Some(at) = wsw::resync_offset(data, masked, w.compressed) {
                            if let Some(dec) = w.decoders.get_mut(d) {
                                *dec = Decoder::new(w.compressed);
                            }
                            w.resync.get_mut(d).map(Option::take);
                            let rest = data.get(at..).unwrap_or_default();
                            self.ws_frames(w, ctx, dir, rest, ctx.ts_ns, out);
                        } else {
                            let tries = tries.saturating_add(1);
                            if tries >= MAX_RESYNC {
                                if let Some(s) = w.stopped.get_mut(d) {
                                    *s = true;
                                }
                                w.resync.get_mut(d).map(Option::take);
                            } else if let Some(r) = w.resync.get_mut(d) {
                                *r = Some(tries);
                            }
                        }
                    }
                    _ => self.ws_frames(w, ctx, dir, data, ctx.ts_ns, out),
                }
                Keep::Yes
            }
        }
    }

    /// Decodes frames of one direction; every complete message is parsed as SIP and emitted.
    fn ws_frames(
        &mut self,
        w: &mut SipWs,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        ts: i64,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let d = index(dir);
        if data.is_empty() || w.stopped.get(d).copied().unwrap_or(true) {
            return;
        }
        let (src, dst) = match dir {
            Direction::ToServer => (ctx.key.client, ctx.key.server),
            Direction::ToClient => (ctx.key.server, ctx.key.client),
        };
        let budget_left = self.config.max_ws_bytes.saturating_sub(self.ws_bytes);
        let credentials = &mut self.flows.entry(ctx.id).or_default().credentials;
        let SipWs {
            decoders,
            message,
            skip,
            ..
        } = w;
        let (Some(decoder), Some(buf), Some(skipping)) =
            (decoders.get_mut(d), message.get_mut(d), skip.get_mut(d))
        else {
            return;
        };
        let start_len = buf.len();
        let mut fatal = false;
        decoder.feed(data, &mut |event| match event {
            Event::Data {
                kind: Opcode::Text | Opcode::Binary,
                compressed,
                bytes,
            } => {
                let grown = buf.len().saturating_add(bytes.len());
                if compressed
                    || grown > sip::MAX_MESSAGE
                    || grown.saturating_sub(start_len) > budget_left
                {
                    *buf = Vec::new();
                    *skipping = true;
                } else if !*skipping {
                    buf.extend_from_slice(bytes);
                }
            }
            Event::MessageEnd { .. } => {
                if !*skipping && let Some(m) = sip::parse(buf) {
                    let r = record(ts, src, dst, SipTransport::Ws, Some(ctx.id), m);
                    emit_record(r, credentials, out);
                }
                buf.clear();
                *skipping = false;
            }
            Event::Error(_) => fatal = true,
            Event::Data { .. } | Event::Ping(_) | Event::Pong(_) | Event::Close { .. } => {}
        });
        if fatal {
            if let Some(s) = w.stopped.get_mut(d) {
                *s = true;
            }
            if let Some(m) = w.message.get_mut(d) {
                *m = Vec::new();
            }
        } else if w.message.get(d).is_some_and(Vec::is_empty)
            && let Some(m) = w.message.get_mut(d)
        {
            // A message emitted: give its buffer back rather than keep its peak capacity.
            if m.capacity() > wsw::CHUNK {
                *m = Vec::new();
            }
        }
    }
}
