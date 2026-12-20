//! The `sip` analyzer: every SIP message on UDP or TCP port 5060 becomes one [`SipRecord`].
//! On a flow whose ports identify nothing, SIP is recognized by content (ADR-056): a datagram
//! that is a complete message with every mandatory header ([`sip::parse_strict`]), or a TCP
//! connection whose first message is one ([`netsift_analyze_core::detect`], the segments before
//! the decision are replayed).
//!
//! - UDP: one datagram is one message (RFC 3261 section 18.1.1).
//! - TCP: the reassembled stream of each direction is framed by `Content-Length`
//!   ([`sip::message_len`]), with a buffer of at most [`sip::MAX_MESSAGE`] bytes per direction. A
//!   direction is abandoned after a gap, a content that is not SIP or a message too large.
//!
//! Per-flow state (TCP buffers, credential counters) is dropped at the end of the flow, so memory
//! is bounded by the active flows. SIP over TLS (5061) is not decrypted.

use std::collections::HashMap;
use std::fmt;

use netsift_analyze_core::classify::{AppProto, flow_app_proto};
use netsift_analyze_core::detect::{SniffTable, Sniffed, UdpTries};
use netsift_dissect::Decoded;
use netsift_dissect::sip::{self, SipMessage};
use netsift_flow::{Direction, Endpoint, FlowCtx, FlowId, PacketCtx, StreamCtx};

use super::scanner;
use crate::MessagingConfig;
use crate::analyzer::{Analyzer, AnalyzerId, RecordSink};
use crate::record::{Credential, MessagingRecord, SecretState};
use netsift_analyze_core::credential::MAX_PER_FLOW;

/// SIP port (RFC 3261 section 19.1.2).
pub const SIP_PORT: u16 = 5060;

/// Transport of a SIP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SipTransport {
    Udp,
    Tcp,
}

impl SipTransport {
    /// Stable label stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

/// One SIP message (`sip_messages`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipRecord {
    pub ts: i64,
    pub src: Endpoint,
    pub dst: Endpoint,
    pub transport: SipTransport,
    /// Flow of the message, when it belongs to a tracked flow.
    pub flow_id: Option<FlowId>,
    pub message: SipMessage,
    /// Scanning tool named by the user agent ([`scanner::tool`]).
    pub scanner: Option<&'static str>,
}

/// Most bytes buffered per direction of a TCP flow: one message of at most `MAX_MESSAGE` plus
/// the next piece of data.
const BUFFER_LIMIT: usize = sip::MAX_MESSAGE.saturating_mul(2);

/// Messages cut from a buffer before they are emitted: what is held in memory at once, whatever
/// the amount of data delivered.
pub(super) const FRAME_BATCH: usize = 64;

/// Cuts at most [`FRAME_BATCH`] complete messages of `side.buf` from `*pos` (keep-alive line ends
/// skipped), moving `*pos` past them; the caller drains the consumed bytes once. Abandons the
/// direction on a framing error.
fn frame(side: &mut DirBuf, pos: &mut usize) -> Vec<SipMessage> {
    let mut out = Vec::new();
    while out.len() < FRAME_BATCH {
        let rest = side.buf.get(*pos..).unwrap_or_default();
        *pos = pos.saturating_add(sip::keepalive_len(rest));
        let rest = side.buf.get(*pos..).unwrap_or_default();
        if rest.is_empty() {
            break;
        }
        match sip::message_len(rest) {
            Ok(Some(n)) if n > 0 => {
                if let Some(m) = rest.get(..n).and_then(sip::parse) {
                    out.push(m);
                }
                *pos = pos.saturating_add(n);
            }
            Ok(_) => break,
            Err(_) => {
                side.dead = true;
                side.buf = Vec::new();
                *pos = 0;
                break;
            }
        }
    }
    out
}

/// Emits the record of one message and, for a request with a Digest authorization, its
/// credential, counted in `credentials` (at most [`MAX_PER_FLOW`] per flow).
fn emit_record(
    record: SipRecord,
    credentials: &mut usize,
    out: &mut dyn RecordSink<MessagingRecord>,
) {
    if let Some(cred) = credential(&record) {
        *credentials = credentials.saturating_add(1);
        if *credentials <= MAX_PER_FLOW {
            out.emit(MessagingRecord::Credential(cred));
        }
    }
    out.emit(MessagingRecord::Sip(Box::new(record)));
}

/// Reassembly state of one direction of a TCP flow.
#[derive(Default)]
struct DirBuf {
    buf: Vec<u8>,
    /// Abandoned: gap, content that is not SIP, or message too large.
    dead: bool,
}

/// State of one flow: TCP buffers (both directions) and credentials emitted.
#[derive(Default)]
struct FlowState {
    to_server: DirBuf,
    to_client: DirBuf,
    credentials: usize,
}

/// See the module documentation. `Debug` shows counts only: buffers may hold credentials.
#[derive(Default)]
pub struct SipAnalyzer {
    flows: HashMap<FlowId, FlowState>,
    /// TCP connections whose ports identify nothing, recognized by content.
    sniffers: SniffTable,
    /// UDP flows whose ports identify nothing: their first datagrams are tried as SIP.
    udp: UdpTries,
    /// Most messages held before being emitted (tests: bounded by [`FRAME_BATCH`]).
    #[cfg(test)]
    pub(super) peak_pending: usize,
}

impl fmt::Debug for SipAnalyzer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SipAnalyzer")
            .field("flows", &self.flows.len())
            .finish_non_exhaustive()
    }
}

impl SipAnalyzer {
    pub const ID: AnalyzerId = AnalyzerId("sip");

    pub fn new(_config: &MessagingConfig) -> Self {
        Self {
            sniffers: SniffTable::replaying(),
            ..Self::default()
        }
    }

    /// Frames and emits the messages of one direction of a SIP connection.
    fn stream(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let (src, dst) = match dir {
            Direction::ToServer => (ctx.key.client, ctx.key.server),
            Direction::ToClient => (ctx.key.server, ctx.key.client),
        };
        let state = self.flows.entry(ctx.id).or_default();
        let (side, credentials) = match dir {
            Direction::ToServer => (&mut state.to_server, &mut state.credentials),
            Direction::ToClient => (&mut state.to_client, &mut state.credentials),
        };
        if side.dead {
            return;
        }
        if ctx.gap_before > 0 {
            side.dead = true;
            side.buf = Vec::new();
            return;
        }
        // Data is taken in pieces so that the buffer never exceeds BUFFER_LIMIT, whatever the
        // amount delivered at once (up to the reassembly buffer of the flow); the messages of each
        // piece are emitted by batches of FRAME_BATCH, so few are ever held at once.
        let mut rest = data;
        while !rest.is_empty() && !side.dead {
            let room = BUFFER_LIMIT.saturating_sub(side.buf.len());
            if room == 0 {
                side.dead = true;
                side.buf = Vec::new();
                break;
            }
            let (piece, next) = rest.split_at(room.min(rest.len()));
            rest = next;
            side.buf.extend_from_slice(piece);
            let mut pos = 0;
            loop {
                let batch = frame(side, &mut pos);
                let full = batch.len() == FRAME_BATCH;
                #[cfg(test)]
                {
                    self.peak_pending = self.peak_pending.max(batch.len());
                }
                for m in batch {
                    let r = record(ctx.ts_ns, src, dst, SipTransport::Tcp, Some(ctx.id), m);
                    emit_record(r, credentials, out);
                }
                if !full || side.dead {
                    break;
                }
            }
            if !side.dead {
                side.buf.drain(..pos.min(side.buf.len()));
            }
        }
    }
}

fn record(
    ts: i64,
    src: Endpoint,
    dst: Endpoint,
    transport: SipTransport,
    flow_id: Option<FlowId>,
    message: SipMessage,
) -> SipRecord {
    let scanner = message.software().and_then(scanner::tool);
    SipRecord {
        ts,
        src,
        dst,
        transport,
        flow_id,
        message,
        scanner,
    }
}

/// `sip-digest` credential of a request carrying `Authorization` / `Proxy-Authorization:
/// Digest` with a user name: identity and context only (`metadata-only`).
fn credential(r: &SipRecord) -> Option<Credential> {
    let auth = r.message.auth.as_ref().filter(|_| r.message.is_request())?;
    let username = auth.username.clone()?;
    let mut details = Vec::new();
    if let Some(m) = r.message.method() {
        details.push(("method".to_owned(), m.to_owned()));
    }
    for (key, value) in [
        ("uri", &auth.uri),
        ("algorithm", &auth.algorithm),
        ("qop", &auth.qop),
    ] {
        if let Some(v) = value {
            details.push((key.to_owned(), v.clone()));
        }
    }
    details.push(("header".to_owned(), auth.header.as_str().to_owned()));
    Some(Credential {
        source_protocol: "sip",
        kind: "sip-digest",
        flow_id: r.flow_id,
        client: Some(r.src),
        server: Some(r.dst),
        ts: r.ts,
        username: Some(username),
        domain: auth.realm.clone(),
        workstation: None,
        secret_state: SecretState::MetadataOnly,
        secret: None,
        hashcat_mode: None,
        hashcat_line: None,
        details,
    })
}

impl Analyzer<MessagingRecord> for SipAnalyzer {
    fn id(&self) -> AnalyzerId {
        Self::ID
    }

    fn on_packet(
        &mut self,
        ctx: &PacketCtx,
        pkt: &Decoded<'_>,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let Some(udp) = pkt.udp() else { return };
        let on_port = udp.src_port == SIP_PORT || udp.dst_port == SIP_PORT;
        // Off port 5060: only on a flow that no other port identifies, and strictly.
        if !on_port && ctx.flow.is_none_or(|f| flow_app_proto(&f.key).is_some()) {
            return;
        }
        let Some(ip) = pkt.ip() else { return };
        let parsed = match (on_port, ctx.flow) {
            (true, _) => sip::parse(pkt.payload),
            // A SIP message starts with a method or `SIP/2.0`: other datagrams (RTP...) are
            // dismissed on their first byte, and a flow on its first few datagrams.
            (false, Some(flow)) => {
                let payload = pkt.payload;
                self.udp.check(flow.id, || {
                    payload
                        .first()
                        .is_some_and(u8::is_ascii_uppercase)
                        .then(|| sip::parse_strict(payload))
                        .flatten()
                })
            }
            (false, None) => None,
        };
        let Some(message) = parsed else {
            return;
        };
        let src = Endpoint {
            ip: ip.src,
            port: udp.src_port,
        };
        let dst = Endpoint {
            ip: ip.dst,
            port: udp.dst_port,
        };
        let flow = ctx.flow.map(|f| f.id);
        let record = record(ctx.ts_ns, src, dst, SipTransport::Udp, flow, message);
        match flow {
            Some(id) => {
                let state = self.flows.entry(id).or_default();
                emit_record(record, &mut state.credentials, out);
            }
            None => emit_record(record, &mut 0, out),
        }
    }

    fn on_stream(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        if ctx.key.client.port == SIP_PORT || ctx.key.server.port == SIP_PORT {
            self.stream(ctx, dir, data, out);
            return;
        }
        match self.sniffers.push(ctx, dir, data) {
            Sniffed::Decided { verdict, replay } if verdict.proto == AppProto::Sip => {
                for (seg_ctx, seg_dir, seg_data) in replay.segments() {
                    self.stream(&seg_ctx, seg_dir, seg_data, out);
                }
                self.stream(ctx, dir, data, out);
            }
            Sniffed::Known(verdict) if verdict.proto == AppProto::Sip => {
                self.stream(ctx, dir, data, out);
            }
            _ => {}
        }
    }

    fn on_flow_end(&mut self, ctx: &FlowCtx, _out: &mut dyn RecordSink<MessagingRecord>) {
        self.flows.remove(&ctx.id);
        self.udp.remove(ctx.id);
        self.sniffers.remove(ctx.id);
    }

    fn finish(&mut self, _out: &mut dyn RecordSink<MessagingRecord>) {
        self.sniffers.clear();
        self.udp.clear();
    }
}
