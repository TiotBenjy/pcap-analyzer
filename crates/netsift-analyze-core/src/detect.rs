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
pub const MAX_PENDING: usize = 4096;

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

/// A piece of stream data kept by a replaying sniffer. `Debug` shows its length only: it may
/// hold a password.
#[derive(Clone)]
pub struct Segment {
    pub ctx: StreamCtx,
    pub dir: Direction,
    pub data: Vec<u8>,
}

impl fmt::Debug for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Segment")
            .field("dir", &self.dir)
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// Recognizes the protocol of one TCP connection from its first bytes (see the module
/// documentation). A replaying sniffer ([`TcpSniffer::replaying`]) also keeps the segments it was
/// given before the decision, so that the analyzer can parse them once the protocol is known.
/// `Debug` shows lengths only.
pub struct TcpSniffer {
    first: Option<Direction>,
    to_server: Vec<u8>,
    to_client: Vec<u8>,
    segments: Option<Vec<Segment>>,
    state: Sniff,
}

impl fmt::Debug for TcpSniffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpSniffer")
            .field("state", &self.state)
            .field("first", &self.first)
            .field("to_server", &self.to_server.len())
            .field("to_client", &self.to_client.len())
            .field("segments", &self.segments.as_ref().map(Vec::len))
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
            segments: None,
            state: Sniff::Pending,
        }
    }

    /// A sniffer that keeps the segments given before the decision ([`Self::take_segments`]).
    pub fn replaying() -> Self {
        Self {
            segments: Some(Vec::new()),
            ..Self::new()
        }
    }

    /// Current state.
    pub fn state(&self) -> Sniff {
        self.state
    }

    /// Feeds the in-order data of one direction. Once the state is no longer
    /// [`Sniff::Pending`] it never changes, and further data is ignored. When this call decides,
    /// `data` itself is not kept: the caller handles it after the replayed segments.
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
        let room = MAX_SNIFF.saturating_sub(buf.len());
        let full = data.len() > room;
        buf.extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
        let (speaker, other) = match first {
            Direction::ToServer => (&self.to_server, &self.to_client),
            Direction::ToClient => (&self.to_client, &self.to_server),
        };
        let state = match decide(speaker, other) {
            Decision::Yes(proto, speaker_is_server) => Sniff::Detected(Verdict {
                proto,
                server_dir: if speaker_is_server {
                    first
                } else {
                    opposite(first)
                },
            }),
            Decision::No => Sniff::Rejected,
            Decision::Pending if full => Sniff::Rejected,
            Decision::Pending => {
                if let Some(segments) = &mut self.segments {
                    segments.push(Segment {
                        ctx: *ctx,
                        dir,
                        data: data.to_vec(),
                    });
                }
                Sniff::Pending
            }
        };
        self.settle(state)
    }

    /// The segments kept before the decision, in arrival order (empty for a sniffer that does
    /// not replay).
    pub fn take_segments(&mut self) -> Vec<Segment> {
        self.segments.take().unwrap_or_default()
    }

    fn settle(&mut self, state: Sniff) -> Sniff {
        self.state = state;
        if state != Sniff::Pending {
            self.to_server = Vec::new();
            self.to_client = Vec::new();
            if state == Sniff::Rejected {
                self.segments = None;
            }
        }
        state
    }
}

/// What an analyzer does with the data of one [`SniffTable::push`].
#[derive(Debug)]
pub enum Sniffed {
    /// Nothing: the flow is not sniffed, still pending, or rejected.
    Skip,
    /// Decided with this data: parse `replay` (the earlier segments, in order), then this data.
    Decided {
        verdict: Verdict,
        replay: Vec<Segment>,
    },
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
/// sniffers are pending at once: the flows beyond are not sniffed.
#[derive(Debug, Default)]
pub struct SniffTable {
    flows: HashMap<FlowId, Entry>,
    pending: usize,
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
        if let Some(entry) = self.flows.get_mut(&ctx.id) {
            let sniffer = match entry {
                Entry::Done(Some(v)) => return Sniffed::Known(*v),
                Entry::Done(None) => return Sniffed::Skip,
                Entry::Pending(s) => s,
            };
            let state = sniffer.push(ctx, dir, data);
            return self.settle(ctx.id, state);
        }
        if data.is_empty() || !sniffable(&ctx.key) {
            return Sniffed::Skip;
        }
        if self.pending >= MAX_PENDING {
            self.flows.insert(ctx.id, Entry::Done(None));
            return Sniffed::Skip;
        }
        let mut sniffer = Box::new(if self.replay {
            TcpSniffer::replaying()
        } else {
            TcpSniffer::new()
        });
        let state = sniffer.push(ctx, dir, data);
        self.flows.insert(ctx.id, Entry::Pending(sniffer));
        self.pending += 1;
        self.settle(ctx.id, state)
    }

    fn settle(&mut self, id: FlowId, state: Sniff) -> Sniffed {
        let verdict = match state {
            Sniff::Pending => return Sniffed::Skip,
            Sniff::Detected(v) => Some(v),
            Sniff::Rejected => None,
        };
        let Some(Entry::Pending(mut sniffer)) = self.flows.insert(id, Entry::Done(verdict)) else {
            return Sniffed::Skip;
        };
        self.pending = self.pending.saturating_sub(1);
        match verdict {
            Some(verdict) => Sniffed::Decided {
                verdict,
                replay: sniffer.take_segments(),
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

    /// Forgets a flow (at its end).
    pub fn remove(&mut self, id: FlowId) {
        if let Some(Entry::Pending(_)) = self.flows.remove(&id) {
            self.pending = self.pending.saturating_sub(1);
        }
    }

    /// Forgets every flow (end of the capture).
    pub fn clear(&mut self) {
        self.flows.clear();
        self.pending = 0;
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
    match sip::message_len(data) {
        Err(_) => Decision::No,
        Ok(None) => Decision::Pending,
        Ok(Some(n)) => match data.get(..n).and_then(sip::parse_strict) {
            Some(_) => Decision::Yes(AppProto::Sip, false),
            None => Decision::No,
        },
    }
}

#[cfg(test)]
mod tests;
