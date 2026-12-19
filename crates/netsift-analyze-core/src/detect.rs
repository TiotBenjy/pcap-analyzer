//! Recognition of protocols by content, on TCP connections whose ports identify nothing
//! (ADR-056), shared by every analyzer that needs it: each one runs its own [`TcpSniffer`] on the
//! flows it sees, so they all reach the same verdict from the same bytes, whatever the shard,
//! without passing anything to one another.
//!
//! Recognized protocols, each by several concordant clues, never by one byte or one word:
//! - **greeting protocols** (the server speaks first): FTP and SMTP (`220` greeting), POP3
//!   (`+OK`), IMAP (`* OK` / `* PREAUTH`). The greeting, the first client command (a command that
//!   can open a session of that protocol: `USER`, `AUTH TLS`, `FEAT`... for FTP, `EHLO` / `HELO` for
//!   SMTP...) and the server's reply to it (syntax of the protocol) must all agree; a greeting that
//!   names the other protocol (`FTP` / `SMTP`) contradicts the command and rejects the flow;
//! - **SIP** (the client speaks first): one complete message with every mandatory header
//!   ([`netsift_dissect::sip::parse_strict`]);
//! - **LDAP** (the client speaks first): a complete `LDAPMessage` request of exact BER lengths,
//!   then a response of the matching type with the same message id ([`ldap`]).
//!
//! The decision is taken on the first bytes of the connection only (at most [`MAX_SNIFF`] per
//! direction) and is final: a gap, a buffer full or a first byte that fits no protocol rejects
//! the flow. A connection picked up in the middle is never recognized.
//!
//! [`starttls`] follows the upgrade of a recognized text protocol to TLS (`STARTTLS`, `STLS`,
//! `AUTH TLS`).

mod ldap;
pub mod starttls;
mod text;

use std::collections::HashMap;
use std::fmt;

use netsift_flow::{Direction, FlowId, FlowKey, StreamCtx};

use crate::classify::{AppProto, flow_app_proto, ip_proto, well_known};

/// Most bytes buffered per direction while a decision is pending. A greeting protocol decides
/// within a few short lines; a SIP message or an LDAP request is a few KiB at most.
pub const MAX_SNIFF: usize = 8 * 1024;

/// Most sniffers an analyzer keeps pending at once (per shard); more flows are not sniffed.
/// Beyond it the result depends on the number of shards, as for the other per-shard bounds.
pub const MAX_PENDING: usize = 1024;

/// Most bytes held by the pending sniffers of one analyzer (per shard), data of both directions
/// and segment positions ([`TcpSniffer::footprint`]): a flow whose data would go beyond is not
/// recognized. With [`MAX_PENDING`], bounds the memory of a table however the connections are
/// cut into segments (`docs/PERFORMANCE.md`).
pub const MAX_TABLE_BYTES: usize = 1024 * 1024;

/// Most segments a pending sniffer remembers for its replay: beyond, the data of a direction
/// that follows data of the same direction extends the last segment (as the reassembler merges
/// small segments), and data of the other direction rejects the flow.
pub const MAX_SEGMENTS: usize = 64;

/// Datagrams of a UDP flow examined before giving up on recognizing it ([`UdpTries`]).
pub const UDP_TRIES: u8 = 4;

/// A protocol recognized on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Verdict {
    pub proto: AppProto,
    /// Direction of the data sent by the server of the protocol: [`Direction::ToClient`] when the
    /// flow key is oriented like the protocol.
    pub server_dir: Direction,
}

impl Verdict {
    /// True when the server of the protocol is the client side of the flow key.
    pub fn swapped(self) -> bool {
        self.server_dir == Direction::ToServer
    }

    /// True when `dir` carries data from the server of the protocol.
    pub fn from_server(self, dir: Direction) -> bool {
        dir == self.server_dir
    }
}

/// State of a sniffed connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniff {
    /// More bytes are needed.
    Pending,
    Detected(Verdict),
    /// Not a recognized protocol (final).
    Rejected,
}

/// True when the TCP flow `key` can be sniffed: no well-known port identifies it
/// ([`flow_app_proto`]). A protocol on the well-known port of another one keeps the label of the
/// port (FTP on TCP 80 stays HTTP).
pub fn sniffable(key: &FlowKey) -> bool {
    key.proto == ip_proto::TCP && flow_app_proto(key).is_none()
}

/// Text protocol of a TCP flow from its well-known ports (FTP 21, SMTP 25 and 587, POP3 110,
/// IMAP 143), server port first. Port 20 (FTP data) is not a control connection.
pub fn text_proto_by_port(key: &FlowKey) -> Option<Verdict> {
    if key.proto != ip_proto::TCP {
        return None;
    }
    let text = |port: u16| {
        well_known(ip_proto::TCP, port).filter(|p| {
            port != 20
                && matches!(
                    p,
                    AppProto::Ftp | AppProto::Smtp | AppProto::Pop3 | AppProto::Imap
                )
        })
    };
    if let Some(proto) = text(key.server.port) {
        return Some(Verdict {
            proto,
            server_dir: Direction::ToClient,
        });
    }
    text(key.client.port).map(|proto| Verdict {
        proto,
        server_dir: Direction::ToServer,
    })
}

/// Position of a segment kept for the replay: its bytes stay in the buffer of its direction.
#[derive(Debug, Clone, Copy)]
struct Kept {
    ts_ns: i64,
    frame: u64,
    chunk_id: u32,
    dir: Direction,
    len: usize,
}

/// The data of a connection seen before its recognition, for the analyzers that parse the
/// protocol from its first byte: the segments in arrival order ([`Self::segments`], the data
/// that decided excluded), and the whole data of each direction ([`Self::stream`], that data
/// included). `Debug` shows lengths only: it may hold a password.
pub struct Replay {
    id: FlowId,
    key: FlowKey,
    to_server: Vec<u8>,
    to_client: Vec<u8>,
    kept: Vec<Kept>,
}

impl fmt::Debug for Replay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replay")
            .field("segments", &self.kept.len())
            .field("to_server", &self.to_server.len())
            .field("to_client", &self.to_client.len())
            .finish_non_exhaustive()
    }
}

impl Replay {
    /// The segments before the decision, in order, with their context (no gap: a gap rejects).
    pub fn segments(&self) -> impl Iterator<Item = (StreamCtx, Direction, &[u8])> + '_ {
        let (mut to_server, mut to_client) = (0usize, 0usize);
        self.kept.iter().map(move |k| {
            let (buf, at) = match k.dir {
                Direction::ToServer => (&self.to_server, &mut to_server),
                Direction::ToClient => (&self.to_client, &mut to_client),
            };
            let data = buf.get(*at..*at + k.len).unwrap_or_default();
            *at += k.len;
            let ctx = StreamCtx {
                ts_ns: k.ts_ns,
                chunk_id: k.chunk_id,
                frame: k.frame,
                id: self.id,
                key: self.key,
                gap_before: 0,
            };
            (ctx, k.dir, data)
        })
    }

    /// Every byte of `dir` seen up to the decision, the data that decided included.
    pub fn stream(&self, dir: Direction) -> &[u8] {
        match dir {
            Direction::ToServer => &self.to_server,
            Direction::ToClient => &self.to_client,
        }
    }

    /// Time of the first segment kept, if any.
    pub fn first_ts(&self) -> Option<i64> {
        self.kept.first().map(|k| k.ts_ns)
    }
}

/// Recognizes the protocol of one TCP connection from its first bytes (see the module
/// documentation). A replaying sniffer ([`TcpSniffer::replaying`]) also remembers where the
/// segments given before the decision start and end, so that the analyzer can parse them once
/// the protocol is known ([`TcpSniffer::take_replay`]): the bytes are kept once, in the buffer
/// of each direction. The rules are applied again only when new data can change the outcome
/// (see [`Self::push`]), so a connection cut into tiny segments costs linear time. `Debug` shows lengths
/// only.
pub struct TcpSniffer {
    first: Option<Direction>,
    to_server: Vec<u8>,
    to_client: Vec<u8>,
    kept: Option<Vec<Kept>>,
    /// Length of the first speaker's data at which a pending message is complete.
    wake: usize,
    state: Sniff,
}

impl fmt::Debug for TcpSniffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpSniffer")
            .field("state", &self.state)
            .field("first", &self.first)
            .field("to_server", &self.to_server.len())
            .field("to_client", &self.to_client.len())
            .field("segments", &self.kept.as_ref().map(Vec::len))
            .field("wake", &self.wake)
            .finish()
    }
}

impl Default for TcpSniffer {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpSniffer {
    /// A sniffer that only gives a verdict.
    pub fn new() -> Self {
        Self {
            first: None,
            to_server: Vec::new(),
            to_client: Vec::new(),
            kept: None,
            wake: usize::MAX,
            state: Sniff::Pending,
        }
    }

    /// A sniffer that keeps the segments given before the decision ([`Self::take_replay`]).
    pub fn replaying() -> Self {
        Self {
            kept: Some(Vec::new()),
            ..Self::new()
        }
    }

    /// Current state.
    pub fn state(&self) -> Sniff {
        self.state
    }

    /// Bytes held: data of both directions and segment positions (counted against
    /// [`MAX_TABLE_BYTES`]).
    pub fn footprint(&self) -> usize {
        self.to_server.len()
            + self.to_client.len()
            + self
                .kept
                .as_ref()
                .map_or(0, |k| k.len() * size_of::<Kept>())
    }

    /// Approximate heap size of the sniffer: its box, buffers and segment positions.
    pub fn heap_size(&self) -> usize {
        size_of::<Self>()
            + self.to_server.capacity()
            + self.to_client.capacity()
            + self
                .kept
                .as_ref()
                .map_or(0, |k| k.capacity() * size_of::<Kept>())
    }

    /// Feeds the in-order data of one direction. Once the state is no longer
    /// [`Sniff::Pending`] it never changes, and further data is ignored. When this call decides,
    /// `data` itself is not among the replayed segments: the caller handles it after them.
    pub fn push(&mut self, ctx: &StreamCtx, dir: Direction, data: &[u8]) -> Sniff {
        if self.state != Sniff::Pending || data.is_empty() {
            return self.state;
        }
        if ctx.gap_before > 0 || ctx.key.proto != ip_proto::TCP {
            return self.settle(Sniff::Rejected);
        }
        let first = *self.first.get_or_insert(dir);
        let buf = match dir {
            Direction::ToServer => &mut self.to_server,
            Direction::ToClient => &mut self.to_client,
        };
        let before = buf.len();
        let room = MAX_SNIFF.saturating_sub(buf.len());
        // Data beyond the buffer can still decide (a long reply after a short request), never
        // wait: it is cut, and a flow still pending is rejected.
        let full = data.len() > room;
        let taken = data.get(..room.min(data.len())).unwrap_or_default();
        // Grow by doubling, but never past `MAX_SNIFF`.
        let need = buf.len() + taken.len();
        if need > buf.capacity() {
            let target = need.max(buf.capacity() * 2).min(MAX_SNIFF);
            buf.reserve_exact(target - buf.len());
        }
        buf.extend_from_slice(taken);
        let (speaker, other) = match first {
            Direction::ToServer => (&self.to_server, &self.to_client),
            Direction::ToClient => (&self.to_client, &self.to_server),
        };
        // Only new data that can change the outcome applies the rules again: the first data of
        // a direction, a line end, a line growing past another `MAX_LINE` bytes (a line too long
        // rejects), the announced length of a message reached, or a BER envelope (checked on its
        // headers only).
        let after = before + data.len().min(room);
        let useful = full
            || before == 0
            || before / text::MAX_LINE != after / text::MAX_LINE
            || data.contains(&b'\n')
            || speaker.first() == Some(&0x30)
            || (dir == first && speaker.len() >= self.wake);
        let decision = if useful {
            decide(speaker, other)
        } else {
            Decision::Pending
        };
        let state = match decision {
            Decision::Yes(proto, speaker_is_server) => Sniff::Detected(Verdict {
                proto,
                server_dir: if speaker_is_server {
                    first
                } else {
                    opposite(first)
                },
            }),
            Decision::No => Sniff::Rejected,
            Decision::Pending | Decision::Need(_) if full => Sniff::Rejected,
            Decision::Need(len) => {
                self.wake = len;
                self.keep(ctx, dir, data.len())
            }
            Decision::Pending => self.keep(ctx, dir, data.len()),
        };
        self.settle(state)
    }

    /// Remembers a segment of a pending flow for the replay.
    fn keep(&mut self, ctx: &StreamCtx, dir: Direction, len: usize) -> Sniff {
        let Some(kept) = &mut self.kept else {
            return Sniff::Pending;
        };
        if kept.len() < MAX_SEGMENTS {
            kept.push(Kept {
                ts_ns: ctx.ts_ns,
                frame: ctx.frame,
                chunk_id: ctx.chunk_id,
                dir,
                len,
            });
            return Sniff::Pending;
        }
        match kept.last_mut() {
            Some(last) if last.dir == dir => {
                last.len += len;
                Sniff::Pending
            }
            _ => Sniff::Rejected,
        }
    }

    /// The data seen before the decision of a recognized connection (`ctx`: any context of the
    /// flow). Empty segments for a sniffer that does not replay or a flow not recognized.
    pub fn take_replay(&mut self, ctx: &StreamCtx) -> Replay {
        Replay {
            id: ctx.id,
            key: ctx.key,
            to_server: std::mem::take(&mut self.to_server),
            to_client: std::mem::take(&mut self.to_client),
            kept: self.kept.take().unwrap_or_default(),
        }
    }

    fn settle(&mut self, state: Sniff) -> Sniff {
        self.state = state;
        if state == Sniff::Rejected {
            self.to_server = Vec::new();
            self.to_client = Vec::new();
            self.kept = None;
        }
        state
    }
}

/// What an analyzer does with the data of one [`SniffTable::push`].
#[derive(Debug)]
pub enum Sniffed {
    /// Nothing: the flow is not sniffed, still pending, or rejected.
    Skip,
    /// Decided with this data: parse the segments of `replay` (in order), then this data.
    Decided { verdict: Verdict, replay: Replay },
    /// Recognized earlier: parse this data.
    Known(Verdict),
}

#[derive(Debug)]
enum Entry {
    Pending(Box<TcpSniffer>),
    Done(Option<Verdict>),
}

/// The sniffers of one analyzer (one shard): a [`TcpSniffer`] per [`sniffable`] flow until its
/// verdict, then the verdict until the flow ends ([`Self::remove`]). At most [`MAX_PENDING`]
/// sniffers are pending at once, holding at most [`MAX_TABLE_BYTES`] together: the flows beyond
/// are not recognized.
#[derive(Debug, Default)]
pub struct SniffTable {
    flows: HashMap<FlowId, Entry>,
    pending: usize,
    /// Bytes buffered by the pending sniffers.
    bytes: usize,
    replay: bool,
}

impl SniffTable {
    /// A table whose sniffers only give a verdict.
    pub fn new() -> Self {
        Self::default()
    }

    /// A table whose sniffers keep the segments before the decision, for the analyzers that
    /// parse the protocol from its first byte.
    pub fn replaying() -> Self {
        Self {
            replay: true,
            ..Self::default()
        }
    }

    /// Feeds stream data of a flow (see [`Sniffed`]).
    pub fn push(&mut self, ctx: &StreamCtx, dir: Direction, data: &[u8]) -> Sniffed {
        let over = self.bytes.saturating_add(data.len()) > MAX_TABLE_BYTES;
        if let Some(entry) = self.flows.get_mut(&ctx.id) {
            let sniffer = match entry {
                Entry::Done(Some(v)) => return Sniffed::Known(*v),
                Entry::Done(None) => return Sniffed::Skip,
                Entry::Pending(s) => s,
            };
            if over {
                return self.settle(ctx, Sniff::Rejected);
            }
            let before = sniffer.footprint();
            let state = sniffer.push(ctx, dir, data);
            self.bytes = self.bytes.saturating_sub(before) + sniffer.footprint();
            return self.settle(ctx, state);
        }
        if data.is_empty() || !sniffable(&ctx.key) {
            return Sniffed::Skip;
        }
        if self.pending >= MAX_PENDING || over {
            self.flows.insert(ctx.id, Entry::Done(None));
            return Sniffed::Skip;
        }
        let mut sniffer = Box::new(if self.replay {
            TcpSniffer::replaying()
        } else {
            TcpSniffer::new()
        });
        let state = sniffer.push(ctx, dir, data);
        self.bytes += sniffer.footprint();
        self.flows.insert(ctx.id, Entry::Pending(sniffer));
        self.pending += 1;
        self.settle(ctx, state)
    }

    fn settle(&mut self, ctx: &StreamCtx, state: Sniff) -> Sniffed {
        let verdict = match state {
            Sniff::Pending => return Sniffed::Skip,
            Sniff::Detected(v) => Some(v),
            Sniff::Rejected => None,
        };
        let Some(Entry::Pending(mut sniffer)) = self.flows.insert(ctx.id, Entry::Done(verdict))
        else {
            return Sniffed::Skip;
        };
        self.pending = self.pending.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(sniffer.footprint());
        match verdict {
            Some(verdict) => Sniffed::Decided {
                verdict,
                replay: sniffer.take_replay(ctx),
            },
            None => Sniffed::Skip,
        }
    }

    /// The verdict of a flow, once recognized.
    pub fn verdict(&self, id: FlowId) -> Option<Verdict> {
        match self.flows.get(&id) {
            Some(Entry::Done(v)) => *v,
            _ => None,
        }
    }

    /// True while the sniffer of a flow waits for more bytes.
    pub fn is_pending(&self, id: FlowId) -> bool {
        matches!(self.flows.get(&id), Some(Entry::Pending(_)))
    }

    /// Sniffers pending and the bytes they buffer.
    pub fn load(&self) -> (usize, usize) {
        (self.pending, self.bytes)
    }

    /// Forgets a flow (at its end).
    pub fn remove(&mut self, id: FlowId) {
        if let Some(Entry::Pending(s)) = self.flows.remove(&id) {
            self.pending = self.pending.saturating_sub(1);
            self.bytes = self.bytes.saturating_sub(s.footprint());
        }
    }

    /// Forgets every flow (end of the capture).
    pub fn clear(&mut self) {
        self.flows.clear();
        self.pending = 0;
        self.bytes = 0;
    }
}

/// Recognition of a UDP flow whose ports identify nothing, datagram by datagram: its first
/// [`UDP_TRIES`] datagrams are examined, then, once one was recognized, every datagram. Shared by
/// the analyzers that recognize SIP or SNMP datagrams, so that a flow of other traffic (RTP...)
/// costs a few attempts only.
#[derive(Debug, Default)]
pub struct UdpTries {
    /// Datagrams examined, or [`Self::RECOGNIZED`].
    flows: HashMap<FlowId, u8>,
}

impl UdpTries {
    const RECOGNIZED: u8 = u8::MAX;

    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `recognize` on a datagram of flow `id` when the flow is still examined, and
    /// remembers whether it recognized something.
    pub fn check<T>(&mut self, id: FlowId, recognize: impl FnOnce() -> Option<T>) -> Option<T> {
        let tries = self.flows.entry(id).or_insert(0);
        if *tries != Self::RECOGNIZED && *tries >= UDP_TRIES {
            return None;
        }
        let found = recognize();
        if found.is_some() {
            *tries = Self::RECOGNIZED;
        } else if *tries != Self::RECOGNIZED {
            *tries += 1;
        }
        found
    }

    /// Forgets a flow (at its end).
    pub fn remove(&mut self, id: FlowId) {
        self.flows.remove(&id);
    }

    /// Forgets every flow.
    pub fn clear(&mut self) {
        self.flows.clear();
    }
}

fn opposite(dir: Direction) -> Direction {
    match dir {
        Direction::ToServer => Direction::ToClient,
        Direction::ToClient => Direction::ToServer,
    }
}

/// Outcome of the rules on the bytes seen so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Pending,
    /// Pending until the first speaker sent this many bytes (a message of announced length).
    Need(usize),
    No,
    /// Protocol, and whether the first speaker is its server.
    Yes(AppProto, bool),
}

/// Applies the rules to the bytes of the side that spoke first (`speaker`) and of the other.
fn decide(speaker: &[u8], other: &[u8]) -> Decision {
    if let Some(d) = text::server_first(speaker, other) {
        return d;
    }
    if speaker.first() == Some(&0x30) {
        return ldap::client_first(speaker, other);
    }
    sip_client_first(speaker)
}

/// One complete SIP message, recognized strictly, from the first speaker.
fn sip_client_first(speaker: &[u8]) -> Decision {
    use netsift_dissect::sip;
    let data = speaker
        .get(sip::keepalive_len(speaker)..)
        .unwrap_or_default();
    if data.is_empty() {
        return Decision::Pending;
    }
    match sip::framed_len(data) {
        Err(_) => Decision::No,
        Ok(None) => Decision::Pending,
        Ok(Some(n)) if data.len() < n => {
            let need = speaker.len() - data.len() + n;
            if need > MAX_SNIFF {
                Decision::No
            } else {
                Decision::Need(need)
            }
        }
        Ok(Some(n)) => match data.get(..n).and_then(sip::parse_strict) {
            Some(_) => Decision::Yes(AppProto::Sip, false),
            None => Decision::No,
        },
    }
}

#[cfg(test)]
mod tests;
