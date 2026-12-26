//! The `smb` analyzer: NetBIOS browser announcements (UDP 138) and SMB1/2/3 sessions over TCP
//! (139/445), including NTLMSSP challenge/response pairing and the files read and written over
//! SMB2/3 ([`super::files`]).
//!
//! One instance per flow shard. Captures are hostile input, so the NetBIOS session service
//! framing is bounded:
//! - a PDU up to [`SmbConfig::max_pdu`] is buffered whole and parsed (its compound messages
//!   included); a larger one (`READ` response or `WRITE` request of up to several MiB) is read as
//!   a stream: each of its messages is buffered up to `max_pdu`, and a larger message only up to
//!   its first [`LARGE_HEAD`] bytes, enough to locate its data, which then goes straight to the
//!   file it belongs to without being buffered here;
//! - buffered bytes across all flows of the shard stay under [`SmbConfig::max_total_buffer`];
//! - a keep-alive or an unexpected byte resynchronizes on the next `00 .. .. .. (fe|ff|fd)SMB`;
//! - the challenge is paired with its response by SMB2 `SessionId` and consumed on use, so one
//!   credential is emitted per AUTHENTICATE, not per flow;
//! - SMB3 encrypted messages (transform header) are counted, never decrypted.

use std::collections::HashMap;
use std::sync::Arc;

use netsift_analyze_core::bounds::shard_share;
use netsift_dissect::Decoded;
use netsift_dissect::smb2::{self, DataSpan};
use netsift_flow::{Direction, Endpoint, FlowCtx, FlowId, PacketCtx, StreamCtx};

use super::browser;
use super::bytes::to_hex;
use super::files::{Ctx, Files, Target};
use super::message::{
    self, NBSS_POSITIVE_RESPONSE, NBSS_SESSION_KEEPALIVE, NBSS_SESSION_MESSAGE, SmbEvent,
};
use super::ntlmssp::{self, NtlmAuth, NtlmMessage};
use super::os;
use crate::FilesConfig;
use crate::analyzer::{Analyzer, AnalyzerId, RecordSink};
use crate::ftp::RetentionBudget;
use crate::record::{
    Credential, FilesRecord, NtlmPhase, SecretState, Signing, SmbAnnounce, SmbProtocol, SmbRecord,
    SmbSession,
};

/// NetBIOS datagram service port (browser announcements).
const NETBIOS_DGM_PORT: u16 = 138;
/// SMB over TCP: NetBIOS session service and direct SMB.
const SMB_PORTS: [u16; 2] = [139, 445];
/// Largest number of outstanding challenges kept per flow (bounds adversarial memory). A real
/// client authenticates one session at a time, so a handful is plenty.
const MAX_PENDING_CHALLENGES: usize = 8;
/// Bytes of a large message buffered to find its data (`READ` response: 80 + padding, `WRITE`
/// request: 112): a data offset beyond is not followed.
pub const LARGE_HEAD: usize = 512;
/// Bytes kept between two segments while looking for a PDU start (a start is 8 bytes long).
const REALIGN_TAIL: usize = 7;
/// Smallest per-shard number of open files followed.
const MIN_OPEN_FILES: usize = 16;

/// Settings of the `smb` analyzer.
#[derive(Debug, Clone)]
pub struct SmbConfig {
    /// Largest PDU (and message of a larger PDU) buffered and parsed whole; larger ones are read
    /// as a stream (see the module documentation).
    pub max_pdu: usize,
    /// Maximum SMB flows tracked at once per shard.
    pub max_flows: usize,
    /// Byte budget for framing buffers across all flows of the shard.
    pub max_total_buffer: usize,
    /// File data held in memory at a time, all shards together (128 MiB). Past it, files are
    /// counted without content (`memory`).
    pub max_retained_bytes: usize,
    /// Largest file stored as an object (64 MiB, `docs/ARCHITECTURE.md`).
    pub object_max_bytes: usize,
    /// Open files followed at a time; one instance applies it as is, the engine gives each shard
    /// its share (at least 16).
    pub max_open_files: usize,
    /// Budget of [`Self::max_retained_bytes`] shared by the shards.
    pub budget: Arc<RetentionBudget>,
}

impl Default for SmbConfig {
    fn default() -> Self {
        let max_retained_bytes = 128 * 1024 * 1024;
        Self {
            max_pdu: 64 * 1024,
            max_flows: 100_000,
            max_total_buffer: 16 * 1024 * 1024,
            max_retained_bytes,
            object_max_bytes: 64 * 1024 * 1024,
            max_open_files: 4096,
            budget: Arc::new(RetentionBudget::new(max_retained_bytes)),
        }
    }
}

impl SmbConfig {
    /// Prepares one import by `shards` shards (see `AnalyzerConfig::for_import`): a fresh data
    /// budget shared by the shards (ADR-023, ADR-042), and each shard's share of the open files.
    pub fn for_import(&mut self, shards: usize) {
        self.budget = Arc::new(RetentionBudget::new(self.max_retained_bytes));
        self.max_open_files = shard_share(self.max_open_files, shards, MIN_OPEN_FILES);
    }
}

/// Where a direction of a flow stands in its stream of PDUs.
#[derive(Debug, Default, Clone, Copy)]
enum Mode {
    /// At a PDU boundary (`buf` holds the start of the next PDU).
    #[default]
    Pdu,
    /// Discarding `skip` bytes, then `rest` more bytes of the current large PDU remain.
    Skip { skip: u64, rest: u64 },
    /// At a message boundary inside a large PDU: `rest` bytes of it remain beyond `buf`.
    Large { rest: u64 },
    /// Streaming the data of a large message to `target`: `done` bytes given, `left` to come,
    /// then `after` bytes to skip, then `rest` bytes of the PDU remain.
    Data {
        target: Target,
        done: u64,
        left: u64,
        after: u64,
        rest: u64,
    },
}

/// Framing state of one direction of a flow.
#[derive(Debug, Default)]
struct DirBuf {
    buf: Vec<u8>,
    mode: Mode,
    /// The stream desynchronized (gap, overflow, bad framing): realign before parsing.
    resync: bool,
}

/// What a direction's framing hands over.
trait PduSink {
    /// A whole PDU of at most `max_pdu` bytes (after its NBSS header).
    fn pdu(&mut self, pdu: &[u8]);
    /// A larger PDU starts.
    fn large_start(&mut self);
    /// A whole message of a large PDU.
    fn message(&mut self, msg: &[u8]);
    /// The first bytes of a message too large to buffer: where its data is and where it goes.
    fn large(&mut self, head: &[u8]) -> Option<(DataSpan, Target)>;
    /// Data of a large message, `at` bytes after its start.
    fn data(&mut self, target: &Target, at: u64, bytes: &[u8]);
}

/// Shared framing limits.
#[derive(Clone, Copy)]
struct Limits {
    max_pdu: usize,
    budget: usize,
}

impl DirBuf {
    /// Moves bytes of `input` into `buf` until it holds `want`; false when more are needed (or
    /// the shard's buffer budget is spent: the direction then resynchronizes).
    fn fill(
        &mut self,
        input: &mut &[u8],
        want: usize,
        rest: Option<&mut u64>,
        buffered: &mut usize,
        limits: Limits,
    ) -> bool {
        let need = want.saturating_sub(self.buf.len());
        let n = need.min(input.len());
        if n > 0 {
            if buffered.saturating_add(n) > limits.budget {
                self.reset(buffered);
                *input = &[];
                return false;
            }
            let (head, tail) = input.split_at(n);
            self.buf.extend_from_slice(head);
            *buffered = buffered.saturating_add(n);
            *input = tail;
            if let Some(rest) = rest {
                *rest = rest.saturating_sub(n as u64);
            }
        }
        self.buf.len() >= want
    }

    /// Drops what is buffered and realigns on the next PDU.
    fn reset(&mut self, buffered: &mut usize) {
        *buffered = buffered.saturating_sub(self.buf.len());
        self.buf = Vec::new();
        self.mode = Mode::Pdu;
        self.resync = true;
    }

    fn drain(&mut self, n: usize, buffered: &mut usize) {
        let n = n.min(self.buf.len());
        self.buf.drain(..n);
        *buffered = buffered.saturating_sub(n);
        if self.buf.is_empty() {
            self.buf = Vec::new();
        }
    }

    /// Feeds stream bytes (`gap` bytes missing before them).
    fn feed(
        &mut self,
        data: &[u8],
        gap: u64,
        buffered: &mut usize,
        limits: Limits,
        sink: &mut dyn PduSink,
    ) {
        if gap != 0 {
            self.reset(buffered);
        }
        self.run(data, buffered, limits, sink);
    }

    /// Looks for the next `00 .. .. .. (fe|ff|fd)SMB` in what is buffered (at most a short tail)
    /// followed by `input`, in place: true once aligned (the start is at the front of `buf`, or
    /// of `input` with `buf` empty), false when `input` is used up first (its last 7 bytes are
    /// kept for the next segment). Linear in the input, without copying it.
    fn realign(&mut self, input: &mut &[u8], buffered: &mut usize) -> bool {
        // A start that begins in the buffered tail and ends in `input`.
        if !self.buf.is_empty() {
            let mut joint = [0u8; 2 * REALIGN_TAIL + 1];
            let head = self.buf.len().min(REALIGN_TAIL);
            let take = input.len().min(REALIGN_TAIL);
            let tail = self.buf.get(self.buf.len() - head..).unwrap_or_default();
            let mut n = 0;
            for (slot, b) in joint
                .iter_mut()
                .zip(tail.iter().chain(input.iter().take(take)))
            {
                *slot = *b;
                n += 1;
            }
            if let Some(i) = frame_start(joint.get(..n).unwrap_or_default()).filter(|i| *i < head) {
                let drop = self.buf.len() - head + i;
                self.drain(drop, buffered);
                self.resync = false;
                return true;
            }
        }
        if let Some(k) = frame_start(input) {
            self.drain(self.buf.len(), buffered);
            *input = input.get(k..).unwrap_or_default();
            self.resync = false;
            return true;
        }
        // Keep the last bytes of the buffer and the input: a start may be cut between segments.
        let keep_input = input.len().min(REALIGN_TAIL);
        let keep_buf = (REALIGN_TAIL - keep_input).min(self.buf.len());
        self.drain(self.buf.len() - keep_buf, buffered);
        let tail = input.get(input.len() - keep_input..).unwrap_or_default();
        self.buf.extend_from_slice(tail);
        *buffered = buffered.saturating_add(tail.len());
        *input = &[];
        false
    }

    fn run(&mut self, data: &[u8], buffered: &mut usize, limits: Limits, sink: &mut dyn PduSink) {
        let mut input = data;
        loop {
            let more = match self.mode {
                Mode::Skip { skip, rest } => self.skip(&mut input, skip, rest),
                Mode::Data {
                    target,
                    done,
                    left,
                    after,
                    rest,
                } => {
                    let n = usize::try_from(left.min(input.len() as u64)).unwrap_or(0);
                    let (bytes, tail) = input.split_at(n.min(input.len()));
                    if !bytes.is_empty() {
                        sink.data(&target, done, bytes);
                    }
                    input = tail;
                    let n = n as u64;
                    if left > n {
                        self.mode = Mode::Data {
                            target,
                            done: done + n,
                            left: left - n,
                            after,
                            rest,
                        };
                        false
                    } else {
                        self.mode = Mode::Skip { skip: after, rest };
                        true
                    }
                }
                Mode::Pdu => self.pdu(&mut input, buffered, limits, sink),
                Mode::Large { rest } => self.large(&mut input, rest, buffered, limits, sink),
            };
            if !more {
                return;
            }
        }
    }

    /// Discards `skip` bytes; false when the input is exhausted first.
    fn skip(&mut self, input: &mut &[u8], skip: u64, rest: u64) -> bool {
        let n = skip.min(input.len() as u64);
        *input = input
            .get(usize::try_from(n).unwrap_or(0)..)
            .unwrap_or_default();
        if skip > n {
            self.mode = Mode::Skip {
                skip: skip - n,
                rest,
            };
            return false;
        }
        self.mode = if rest > 0 {
            Mode::Large { rest }
        } else {
            Mode::Pdu
        };
        true
    }

    /// At a PDU boundary: a whole small PDU, or the start of a large one.
    fn pdu(
        &mut self,
        input: &mut &[u8],
        buffered: &mut usize,
        limits: Limits,
        sink: &mut dyn PduSink,
    ) -> bool {
        if self.resync && !self.realign(input, buffered) {
            return false;
        }
        if !self.fill(input, 4, None, buffered, limits) {
            return false;
        }
        let Some((nbss_type, len, total)) = message::nbss_header(&self.buf) else {
            return false;
        };
        match nbss_type {
            NBSS_SESSION_KEEPALIVE | NBSS_POSITIVE_RESPONSE => {
                self.drain(4, buffered);
                self.mode = Mode::Skip {
                    skip: len as u64,
                    rest: 0,
                };
                return true;
            }
            NBSS_SESSION_MESSAGE => {}
            _ => {
                // Look for the next start from the byte after this one.
                self.drain(1, buffered);
                self.resync = true;
                return true;
            }
        }
        if total <= limits.max_pdu {
            if !self.fill(input, total, None, buffered, limits) {
                return false;
            }
            if let Some(pdu) = self.buf.get(4..total) {
                sink.pdu(pdu);
            }
            self.drain(total, buffered);
        } else {
            // After a realignment, a few bytes of the body may already be buffered.
            let held = self.buf.len().saturating_sub(4) as u64;
            self.drain(4, buffered);
            sink.large_start();
            self.mode = Mode::Large {
                rest: (len as u64).saturating_sub(held),
            };
        }
        true
    }

    /// Fills `buf` to `want` bytes of the current large PDU (`rest`: what remains of it beyond
    /// `buf`); false when more input is needed or the buffer budget is spent.
    fn fill_large(
        &mut self,
        input: &mut &[u8],
        want: usize,
        rest: &mut u64,
        buffered: &mut usize,
        limits: Limits,
    ) -> bool {
        let got = self.fill(input, want, Some(rest), buffered, limits);
        if matches!(self.mode, Mode::Pdu) {
            return false; // Over budget: reset.
        }
        self.mode = Mode::Large { rest: *rest };
        got
    }

    /// At a message boundary inside a large PDU.
    fn large(
        &mut self,
        input: &mut &[u8],
        mut rest: u64,
        buffered: &mut usize,
        limits: Limits,
        sink: &mut dyn PduSink,
    ) -> bool {
        let avail = (self.buf.len() as u64).saturating_add(rest);
        if avail == 0 {
            self.mode = Mode::Pdu;
            return true;
        }
        if avail < smb2::HEADER_LEN as u64 {
            self.drain(self.buf.len(), buffered);
            self.mode = Mode::Skip {
                skip: rest,
                rest: 0,
            };
            return true;
        }
        if !self.fill_large(input, smb2::HEADER_LEN, &mut rest, buffered, limits) {
            return false;
        }
        let Some(h) = smb2::header(&self.buf) else {
            // Not an SMB2 message (an encrypted PDU, garbage): skip the PDU.
            sink.message(&self.buf);
            self.drain(self.buf.len(), buffered);
            self.mode = Mode::Skip {
                skip: rest,
                rest: 0,
            };
            return true;
        };
        let next = u64::from(h.next_command);
        let msg_len = if next >= smb2::HEADER_LEN as u64 && next <= avail {
            next
        } else {
            avail
        };
        let max_pdu = limits.max_pdu as u64;
        let cap = if msg_len <= max_pdu {
            max_pdu
        } else {
            LARGE_HEAD as u64
        };
        let want = usize::try_from(msg_len.min(cap)).unwrap_or(LARGE_HEAD);
        if !self.fill_large(input, want, &mut rest, buffered, limits) {
            return false;
        }
        if msg_len <= max_pdu {
            if let Some(msg) = self.buf.get(..want) {
                sink.message(msg);
            }
            self.drain(want, buffered);
            return true;
        }
        // A large message: `want` bytes buffered, `beyond` more in the stream.
        let beyond = msg_len - want as u64;
        let after_msg = rest.saturating_sub(beyond);
        let located = sink.large(&self.buf).and_then(|(span, target)| {
            let end = span.end()?;
            (span.offset <= want && end as u64 <= msg_len).then_some((span, end, target))
        });
        self.mode = Mode::Skip {
            skip: beyond,
            rest: after_msg,
        };
        if let Some((span, end, target)) = located {
            let in_head = self.buf.get(span.offset..end.min(want)).unwrap_or_default();
            if !in_head.is_empty() {
                sink.data(&target, 0, in_head);
            }
            let left = (end as u64).saturating_sub(want as u64);
            self.mode = Mode::Data {
                target,
                done: in_head.len() as u64,
                left,
                after: beyond - left,
                rest: after_msg,
            };
        }
        self.drain(self.buf.len(), buffered);
        true
    }
}

/// First offset where an NBSS session message carrying an SMB header begins.
fn frame_start(buf: &[u8]) -> Option<usize> {
    let last = buf.len().saturating_sub(8);
    (0..=last).find(|&i| {
        buf.get(i) == Some(&NBSS_SESSION_MESSAGE)
            && matches!(buf.get(i + 4), Some(0xfd..=0xff))
            && buf.get(i + 5..i + 8) == Some(b"SMB".as_slice())
    })
}

/// Per-flow SMB state (everything but the framing buffers).
#[derive(Debug)]
struct FlowState {
    client: Endpoint,
    server: Endpoint,
    first_ts: i64,
    last_ts: i64,
    seen: bool,
    protocol: Option<SmbProtocol>,
    dialect: Option<String>,
    signing: Signing,
    server_guid: Option<[u8; 16]>,
    domain: Option<String>,
    account: Option<String>,
    workstation: Option<String>,
    ntlm_phase: Option<NtlmPhase>,
    /// SMB1 dialects offered by the client's `NEGOTIATE` (the response names one by index).
    smb1_dialects: Vec<String>,
    /// Server challenges awaiting their response, keyed by SMB2 `SessionId` (0 for SMB1).
    pending: HashMap<u64, [u8; 8]>,
    /// SMB3 encrypted messages.
    encrypted: u64,
    files: Files,
}

/// Per-flow SMB state and framing.
#[derive(Debug)]
struct SmbFlow {
    state: FlowState,
    to_server: DirBuf,
    to_client: DirBuf,
}

impl SmbFlow {
    fn new(client: Endpoint, server: Endpoint, ts: i64) -> Self {
        Self {
            state: FlowState {
                client,
                server,
                first_ts: ts,
                last_ts: ts,
                seen: false,
                protocol: None,
                dialect: None,
                signing: Signing::Unknown,
                server_guid: None,
                domain: None,
                account: None,
                workstation: None,
                ntlm_phase: None,
                smb1_dialects: Vec::new(),
                pending: HashMap::new(),
                encrypted: 0,
                files: Files::default(),
            },
            to_server: DirBuf::default(),
            to_client: DirBuf::default(),
        }
    }

    fn buffered(&self) -> usize {
        self.to_server.buf.len() + self.to_client.buf.len()
    }
}

/// The handler of one call: the flow state plus what the file tracker needs.
struct Handler<'a> {
    state: &'a mut FlowState,
    id: FlowId,
    ts: i64,
    config: &'a SmbConfig,
    open_files: &'a mut usize,
    out: &'a mut dyn RecordSink<FilesRecord>,
}

impl Handler<'_> {
    fn ctx(&mut self) -> (&mut Files, Ctx<'_>) {
        let cx = Ctx {
            config: self.config,
            open_files: &mut *self.open_files,
            out: &mut *self.out,
            flow_id: self.id,
            client: self.state.client,
            server: self.state.server,
            ts: self.ts,
        };
        (&mut self.state.files, cx)
    }

    /// An SMB2 message of the files tracker (also marks the flow as SMB).
    fn file_message(&mut self, msg: &[u8]) {
        if msg.get(..4) == Some(smb2::MAGIC.as_slice()) {
            self.state.seen = true;
            self.state.protocol.get_or_insert(SmbProtocol::Smb2);
            let (files, mut cx) = self.ctx();
            files.message(msg, &mut cx);
        } else if smb2::transform(msg).is_some() {
            self.encrypted();
        }
    }

    fn encrypted(&mut self) {
        self.state.seen = true;
        self.state.protocol.get_or_insert(SmbProtocol::Smb2);
        self.state.encrypted = self.state.encrypted.saturating_add(1);
    }
}

impl PduSink for Handler<'_> {
    fn pdu(&mut self, pdu: &[u8]) {
        if smb2::transform(pdu).is_some() {
            self.encrypted();
            return;
        }
        if let Some(ev) = message::parse_pdu(pdu) {
            handle_event(self.state, self.id, self.ts, ev, self.out);
        }
        if pdu.get(..4) == Some(smb2::MAGIC.as_slice()) {
            self.state.files.pdu_start();
            for msg in smb2::compound(pdu) {
                self.file_message(msg);
            }
        }
    }

    fn large_start(&mut self) {
        self.state.files.pdu_start();
    }

    fn message(&mut self, msg: &[u8]) {
        self.file_message(msg);
    }

    fn large(&mut self, head: &[u8]) -> Option<(DataSpan, Target)> {
        if head.get(..4) != Some(smb2::MAGIC.as_slice()) {
            return None;
        }
        self.state.seen = true;
        let (files, mut cx) = self.ctx();
        files.data_target(head, &mut cx)
    }

    fn data(&mut self, target: &Target, at: u64, bytes: &[u8]) {
        let (files, mut cx) = self.ctx();
        files.data(target, at, bytes, &mut cx);
    }
}

/// See the module documentation.
#[derive(Debug)]
pub struct SmbAnalyzer {
    pub(super) config: SmbConfig,
    flows: HashMap<FlowId, SmbFlow>,
    /// Total bytes held by every flow's framing buffers (kept under `max_total_buffer`).
    pub(super) buffered: usize,
    /// Open files followed on every flow (kept under `max_open_files`).
    pub(super) open_files: usize,
}

impl SmbAnalyzer {
    pub const ID: AnalyzerId = AnalyzerId("smb");

    pub fn new(config: &FilesConfig) -> Self {
        Self {
            config: config.smb.clone(),
            flows: HashMap::new(),
            buffered: 0,
            open_files: 0,
        }
    }

    /// Frames stream data (bounded) and handles every PDU.
    fn ingest(
        &mut self,
        id: FlowId,
        dir: Direction,
        ts: i64,
        gap: u64,
        data: &[u8],
        out: &mut dyn RecordSink<FilesRecord>,
    ) {
        let Some(flow) = self.flows.get_mut(&id) else {
            return;
        };
        flow.state.last_ts = ts;
        let limits = Limits {
            max_pdu: self.config.max_pdu.max(smb2::HEADER_LEN),
            budget: self.config.max_total_buffer,
        };
        let d = match dir {
            Direction::ToServer => &mut flow.to_server,
            Direction::ToClient => &mut flow.to_client,
        };
        let mut handler = Handler {
            state: &mut flow.state,
            id,
            ts,
            config: &self.config,
            open_files: &mut self.open_files,
            out,
        };
        d.feed(data, gap, &mut self.buffered, limits, &mut handler);
    }

    /// Ends a flow: its open files, then its session record.
    fn end_flow(&mut self, id: FlowId, mut flow: SmbFlow, out: &mut dyn RecordSink<FilesRecord>) {
        self.buffered = self.buffered.saturating_sub(flow.buffered());
        let ts = flow.state.last_ts;
        let mut handler = Handler {
            state: &mut flow.state,
            id,
            ts,
            config: &self.config,
            open_files: &mut self.open_files,
            out: &mut *out,
        };
        let (files, mut cx) = handler.ctx();
        files.finish(&mut cx);
        emit_session(id, &flow.state, out);
    }
}

/// Raises `phase` to `next` when `next` is further along.
fn raise_phase(phase: &mut Option<NtlmPhase>, next: NtlmPhase) {
    let rank = |p: NtlmPhase| match p {
        NtlmPhase::Negotiate => 0u8,
        NtlmPhase::Challenge => 1,
        NtlmPhase::Authenticate => 2,
    };
    if phase.is_none_or(|p| rank(p) < rank(next)) {
        *phase = Some(next);
    }
}

/// Applies one parsed SMB event to the flow, emitting a credential for a real AUTHENTICATE.
fn handle_event(
    flow: &mut FlowState,
    id: FlowId,
    ts: i64,
    ev: SmbEvent,
    out: &mut dyn RecordSink<FilesRecord>,
) {
    flow.seen = true;
    match ev {
        SmbEvent::Magic(proto) => {
            flow.protocol.get_or_insert(proto);
        }
        SmbEvent::Smb1Dialects(dialects) => {
            flow.protocol.get_or_insert(SmbProtocol::Smb1);
            flow.smb1_dialects = dialects;
        }
        SmbEvent::Negotiate {
            protocol,
            dialect,
            signing,
            server_guid,
            dialect_index,
        } => {
            flow.protocol = Some(protocol);
            let dialect = dialect.or_else(|| {
                let i = usize::from(dialect_index?);
                flow.smb1_dialects.get(i).cloned()
            });
            if dialect.is_some() {
                flow.dialect = dialect;
            }
            if signing != Signing::Unknown {
                flow.signing = signing;
            }
            if server_guid.is_some() {
                flow.server_guid = server_guid;
            }
        }
        SmbEvent::SessionSetup {
            protocol,
            session_id,
            ntlm,
        } => {
            flow.protocol.get_or_insert(protocol);
            match ntlm {
                Some(NtlmMessage::Negotiate) => {
                    raise_phase(&mut flow.ntlm_phase, NtlmPhase::Negotiate);
                }
                Some(NtlmMessage::Challenge { server_challenge }) => {
                    raise_phase(&mut flow.ntlm_phase, NtlmPhase::Challenge);
                    if flow.pending.len() < MAX_PENDING_CHALLENGES
                        || flow.pending.contains_key(&session_id)
                    {
                        flow.pending.insert(session_id, server_challenge);
                    }
                }
                Some(NtlmMessage::Authenticate(auth)) => {
                    raise_phase(&mut flow.ntlm_phase, NtlmPhase::Authenticate);
                    if auth.domain.is_some() {
                        flow.domain.clone_from(&auth.domain);
                    }
                    if auth.workstation.is_some() {
                        flow.workstation.clone_from(&auth.workstation);
                    }
                    // Pair with (and consume) the matching challenge: one credential per response.
                    let challenge = flow.pending.remove(&session_id);
                    if !auth.anonymous {
                        if auth.user.is_some() {
                            flow.account.clone_from(&auth.user);
                        }
                        out.emit(FilesRecord::Credential(build_credential(
                            id, flow, ts, &auth, challenge,
                        )));
                    }
                }
                None => {}
            }
        }
    }
}

/// Builds the generic credential for a non-anonymous AUTHENTICATE.
fn build_credential(
    id: FlowId,
    flow: &FlowState,
    ts: i64,
    auth: &NtlmAuth,
    challenge: Option<[u8; 8]>,
) -> Credential {
    let line = challenge.and_then(|c| ntlmssp::hashcat(c, auth));
    let (kind, mode, hashcat_line, state) = match &line {
        Some(l) => (
            l.kind,
            Some(l.mode),
            Some(l.line.clone()),
            SecretState::Recoverable,
        ),
        None => ("ntlm", None, None, SecretState::MetadataOnly),
    };
    let mut details = Vec::new();
    if let Some(d) = &flow.dialect {
        details.push(("dialect".to_owned(), d.clone()));
    }
    if let Some(c) = challenge {
        details.push(("server_challenge".to_owned(), to_hex(&c)));
    }
    Credential {
        source_protocol: "smb",
        kind,
        flow_id: Some(id),
        client: Some(flow.client),
        server: Some(flow.server),
        ts,
        username: auth.user.clone(),
        domain: auth.domain.clone(),
        workstation: auth.workstation.clone(),
        secret_state: state,
        secret: None,
        hashcat_mode: mode,
        hashcat_line,
        details,
    }
}

/// True when a flow key is an SMB-over-TCP conversation.
fn is_smb_flow(client: Endpoint, server: Endpoint) -> bool {
    SMB_PORTS.contains(&server.port) || SMB_PORTS.contains(&client.port)
}

impl Analyzer<FilesRecord> for SmbAnalyzer {
    fn id(&self) -> AnalyzerId {
        Self::ID
    }

    fn on_packet(
        &mut self,
        ctx: &PacketCtx,
        pkt: &Decoded<'_>,
        out: &mut dyn RecordSink<FilesRecord>,
    ) {
        let Some((src_port, dst_port)) = pkt.ports() else {
            return;
        };
        if pkt.udp().is_none() || (src_port != NETBIOS_DGM_PORT && dst_port != NETBIOS_DGM_PORT) {
            return;
        }
        let Some(ip) = pkt.ip() else { return };
        if pkt.payload.len() < browser::MIN_DATAGRAM_LEN {
            return;
        }
        if let Some(ann) = browser::parse_datagram(pkt.payload) {
            out.emit(FilesRecord::Smb(SmbRecord::Announce(SmbAnnounce {
                ts: ctx.ts_ns,
                src_ip: ip.src,
                kind: ann.kind,
                server_name: ann.server_name,
                dst_name: ann.destination.display(),
                os_major: ann.os_major,
                os_minor: ann.os_minor,
                os_label: os::os_label(ann.os_major, ann.os_minor),
                server_type: ann.server_type,
                comment: ann.comment,
            })));
        }
    }

    fn on_stream(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<FilesRecord>,
    ) {
        let (client, server) = (ctx.key.client, ctx.key.server);
        if !is_smb_flow(client, server) {
            return;
        }
        if !self.flows.contains_key(&ctx.id) {
            if self.flows.len() >= self.config.max_flows {
                return;
            }
            self.flows
                .insert(ctx.id, SmbFlow::new(client, server, ctx.ts_ns));
        }
        self.ingest(ctx.id, dir, ctx.ts_ns, ctx.gap_before, data, out);
    }

    fn on_flow_end(&mut self, ctx: &FlowCtx, out: &mut dyn RecordSink<FilesRecord>) {
        if let Some(flow) = self.flows.remove(&ctx.id) {
            self.end_flow(ctx.id, flow, out);
        }
    }

    fn finish(&mut self, out: &mut dyn RecordSink<FilesRecord>) {
        let mut flows: Vec<(FlowId, SmbFlow)> =
            std::mem::take(&mut self.flows).into_iter().collect();
        flows.sort_by_key(|(id, _)| *id);
        for (id, flow) in flows {
            self.end_flow(id, flow, out);
        }
        self.buffered = 0;
    }
}

/// Emits the `smb_sessions` record for a flow that carried SMB, if any.
fn emit_session(id: FlowId, flow: &FlowState, out: &mut dyn RecordSink<FilesRecord>) {
    if !flow.seen {
        return;
    }
    out.emit(FilesRecord::Smb(SmbRecord::Session(SmbSession {
        flow_id: id,
        client: flow.client,
        server: flow.server,
        first_ts: flow.first_ts,
        last_ts: flow.last_ts,
        protocol: flow.protocol.unwrap_or(SmbProtocol::Smb2),
        dialect: flow.dialect.clone(),
        signing: flow.signing,
        server_guid: flow.server_guid,
        domain: flow.domain.clone(),
        account: flow.account.clone(),
        workstation: flow.workstation.clone(),
        ntlm_phase: flow.ntlm_phase,
        encrypted: flow.encrypted,
    })));
}
