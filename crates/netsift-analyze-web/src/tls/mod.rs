//! The `tls` analyzer: TLS sessions over TCP, detected by content (any port).
//!
//! For each TCP flow whose first payload is a TLS `ClientHello` (or, when the client side was
//! not captured, a `ServerHello`), the analyzer follows the record layer of both directions
//! ([`stream`]) and decodes:
//! - the hellos ([`hello`]): versions (`supported_versions` included), cipher suites, SNI, ALPN,
//!   groups, signature algorithms, and the client fingerprints JA3 and JA4 ([`fingerprint`]);
//! - the server certificate chain when it is in clear (TLS 1.2 and earlier, [`cert`]): each DER
//!   certificate is stored once as a blob of the session ([`RecordSink::put_blob`]); in TLS 1.3
//!   certificates are encrypted and the session is marked so, without error;
//! - the first plaintext alert, resumption, and whether both sides reached encrypted traffic.
//!
//! A connection of FTP, SMTP, POP3 or IMAP (by well-known port, or recognized by content on a
//! port that identifies nothing, [`netsift_analyze_core::detect`]) is followed in clear until its
//! upgrade to TLS (`STARTTLS`, `STLS`, `AUTH TLS`, [`starttls`]); the handshake that follows is
//! analyzed like any other and its session carries the protocol it upgraded ([`TlsSession::starttls`]).
//!
//! DTLS (1.0, 1.2, and 1.3 as far as its hellos go) is recognized by content on UDP flows
//! ([`dtls`]): a datagram that starts a plaintext handshake of epoch 0 starts a session, decoded
//! like a TLS one ([`TlsSession::dtls`]).
//!
//! A [`TlsSession`] record is emitted as soon as both sides send application data or when the
//! flow ends. A flow may carry several sessions ([`TlsSession::id`]): a new `ClientHello` in clear
//! after a handshake that did not reach encryption (a retry on the same connection), a new
//! plaintext `ClientHello` on a TCP connection whose session completed (the record layer of the
//! client keeps being followed, without buffering), and a new DTLS handshake (another client
//! random) on the same UDP flow. A TLS renegotiation is encrypted: it is not seen. Every buffer
//! is bounded per flow and per shard ([`TlsConfig`], shares of global bounds, ADR-023); hostile
//! input never panics. Nothing here reads key material or helps decrypt.

pub mod cert;
pub mod dtls;
pub mod fingerprint;
pub mod hello;
pub mod stream;
pub mod suites;

use std::collections::{HashMap, HashSet};

use netsift_analyze_core::bounds::shard_share;
use netsift_analyze_core::classify::AppProto;
use netsift_analyze_core::detect::starttls::{Starttls, Step};
use netsift_analyze_core::detect::{self, SniffTable, Sniffed, Verdict};
use netsift_dissect::Decoded;
use netsift_flow::{Direction, Endpoint, FlowCtx, FlowId, PacketCtx, PacketFlow, StreamCtx};
use tls_parser::{TlsMessage, TlsMessageHandshake, parse_tls_message_handshake};

use crate::WebConfig;
use crate::analyzer::{Analyzer, AnalyzerId, RecordSink};
use crate::record::WebRecord;
use cert::Certificate;
use dtls::DtlsDir;
use fingerprint::Ja3;
use hello::{ClientHello, ServerHello};
use stream::{DirParser, Event};

/// Settings of the `tls` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    /// Handshakes followed at the same time per shard; more flows are ignored (and counted).
    /// Bounds apart, to the same value, the completed TCP sessions whose client keeps being
    /// watched for a new handshake (past it, the connection is no longer watched).
    pub max_flows: usize,
    /// Longest handshake message reassembled (certificate chains), in bytes.
    pub max_handshake_message: usize,
    /// Bytes buffered by all the handshakes of a shard; past it, a direction is abandoned.
    pub max_buffered: usize,
    /// Certificates kept per chain.
    pub max_chain: usize,
    /// Largest certificate decoded and stored, in bytes.
    pub max_certificate: usize,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            max_flows: 262_144,
            max_handshake_message: 128 * 1024,
            max_buffered: 256 * 1024 * 1024,
            max_chain: 10,
            max_certificate: 64 * 1024,
        }
    }
}

/// Smallest per-shard share of [`TlsConfig::max_flows`] and of [`TlsConfig::max_buffered`].
const MIN_FLOWS: usize = 4096;
const MIN_BUFFERED: usize = 8 * 1024 * 1024;

impl TlsConfig {
    /// Prepares one import by `shards` shards (see `AnalyzerConfig::for_import`): the flows
    /// followed and the bytes buffered are global bounds (ADR-023), each shard gets its share.
    /// Before P7.8 they were per shard; the defaults are the totals for the whole import.
    pub fn for_import(&mut self, shards: usize) {
        self.max_flows = shard_share(self.max_flows, shards, MIN_FLOWS);
        self.max_buffered = shard_share(self.max_buffered, shards, MIN_BUFFERED);
    }
}

/// Bits of [`TlsSession::cert_issues`].
pub mod cert_issue {
    /// A certificate had expired at the time of the session.
    pub const EXPIRED: u32 = 1;
    /// A certificate was not valid yet at the time of the session.
    pub const NOT_YET_VALID: u32 = 2;
    /// The leaf certificate is self-signed.
    pub const SELF_SIGNED: u32 = 4;
    /// A public key is too short (RSA/DSA below 2048 bits, EC below 224 bits).
    pub const WEAK_KEY: u32 = 8;
}

/// How far the handshake went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Both sides switched to encrypted traffic, without fatal alert.
    Complete,
    Partial,
}

/// Visibility of the server certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    Present,
    /// TLS 1.3: the certificates are encrypted.
    Encrypted,
    /// No certificate message seen.
    None,
}

/// First plaintext alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alert {
    pub level: u8,
    pub description: u8,
    pub from_server: bool,
}

impl Alert {
    /// `fatal` level (RFC 5246 7.2).
    pub fn is_fatal(&self) -> bool {
        self.level == 2
    }
}

/// A cipher suite with its IANA name and weakness ([`suites::describe`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherInfo {
    pub id: u16,
    pub name: &'static str,
    pub weak: Option<&'static str>,
}

/// One TLS session (a handshake of a TCP flow) or DTLS session (a handshake of a UDP flow).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSession {
    /// Session id: the flow id for the first session of a flow, else the index of the frame that
    /// carried the start of its handshake (unique: a frame belongs to one flow, ADR-022).
    pub id: FlowId,
    pub flow: FlowId,
    /// DTLS over UDP (else TLS over TCP).
    pub dtls: bool,
    pub client: Endpoint,
    pub server: Endpoint,
    /// Packet time of the first TLS message.
    pub ts_ns: i64,
    pub client_hello: Option<ClientHello>,
    /// Final `ServerHello` (after a `HelloRetryRequest`, the second one).
    pub server_hello: Option<ServerHello>,
    /// Negotiated suite, when known to the IANA registry.
    pub cipher: Option<CipherInfo>,
    pub ja3: Option<Ja3>,
    pub ja4: Option<String>,
    pub resumed: bool,
    pub outcome: Outcome,
    pub alert: Option<Alert>,
    pub cert_status: CertStatus,
    /// Server chain, leaf first.
    pub certificates: Vec<Certificate>,
    /// Bits of [`cert_issue`].
    pub cert_issues: u32,
    /// Suites of this session whose name was not sent before by this shard.
    pub cipher_names: Vec<CipherInfo>,
    /// Text protocol upgraded to TLS on this connection (`ftp`, `smtp`, `pop3`, `imap`).
    pub starttls: Option<AppProto>,
}

impl TlsSession {
    pub fn sni(&self) -> Option<&str> {
        self.client_hello.as_ref()?.sni.as_deref()
    }

    /// IBM MQ channel announced by the server name (`<mapped name>.chl.mq.ibm.com`), stored with
    /// the session for the IBM MQ view (`docs/specs/ibm-mq.md`).
    pub fn mq_channel(&self) -> Option<String> {
        self.sni()
            .and_then(netsift_dissect::ibm_mq::channel_from_sni)
    }

    pub fn offered_version(&self) -> Option<u16> {
        self.client_hello.as_ref().map(ClientHello::offered_version)
    }

    /// Negotiated version.
    pub fn version(&self) -> Option<u16> {
        self.server_hello.as_ref().map(ServerHello::version)
    }

    pub fn alpn(&self) -> Option<&str> {
        self.server_hello.as_ref()?.alpn.as_deref()
    }
}

/// Record parsers of both sides of a handshake.
#[derive(Debug)]
enum Parsers {
    Tls {
        client: DirParser,
        server: DirParser,
    },
    Dtls {
        client: DtlsDir,
        server: DtlsDir,
    },
}

impl Parsers {
    fn buffered(&self) -> usize {
        match self {
            Self::Tls { client, server } => client.buffered() + server.buffered(),
            Self::Dtls { client, server } => client.buffered() + server.buffered(),
        }
    }

    /// The side switched to encryption with `ChangeCipherSpec` (TLS 1.2 and earlier).
    fn encrypted(&self, from_server: bool) -> bool {
        match (self, from_server) {
            (Self::Tls { server, .. }, true) => server.encrypted,
            (Self::Tls { client, .. }, false) => client.encrypted,
            (Self::Dtls { server, .. }, true) => server.encrypted,
            (Self::Dtls { client, .. }, false) => client.encrypted,
        }
    }

    fn set_tls13(&mut self) {
        match self {
            Self::Tls { client, server } => {
                client.set_tls13();
                server.set_tls13();
            }
            Self::Dtls { client, server } => {
                for d in [client, server] {
                    d.tls13 = true;
                    d.encrypted = false;
                }
            }
        }
    }

    fn tls13(&self) -> bool {
        match self {
            Self::Tls { client, .. } => client.tls13,
            Self::Dtls { client, .. } => client.tls13,
        }
    }

    fn is_dtls(&self) -> bool {
        matches!(self, Self::Dtls { .. })
    }
}

/// Handshake being followed.
#[derive(Debug)]
struct Tracked {
    /// Session id ([`TlsSession::id`]).
    id: FlowId,
    /// Frame of the data that started this session (one new session per frame at most).
    frame: u64,
    client_ep: Endpoint,
    server_ep: Endpoint,
    /// Direction of the client's data within the flow (DTLS: the flow may start with the server).
    client_dir: Direction,
    ts_ns: i64,
    parsers: Parsers,
    client_hello: Option<ClientHello>,
    server_hello: Option<ServerHello>,
    certificates: Vec<Certificate>,
    certificate_seen: bool,
    alert: Option<Alert>,
    client_app: bool,
    server_app: bool,
    /// Approximate heap size of the decoded hellos and certificates (shard memory bound).
    decoded: usize,
    /// Text protocol upgraded to TLS before this handshake.
    starttls: Option<AppProto>,
    /// Index of the event that starts a new session (a second `ClientHello`), set by `apply`.
    restart: Option<usize>,
}

/// A completed TCP session whose client keeps being followed for a new plaintext handshake.
#[derive(Debug)]
struct Watch {
    client: DirParser,
    client_ep: Endpoint,
    server_ep: Endpoint,
    starttls: Option<AppProto>,
    /// Frame of the data that started the last session.
    frame: u64,
}

/// Most connections followed in clear until their upgrade (STARTTLS) per shard, about 1 KiB
/// each at most (two partial lines): more are not followed (`docs/PERFORMANCE.md`).
pub const MAX_CLEAR_FLOWS: usize = 4096;

#[derive(Debug)]
enum FlowState {
    /// Not TLS (or over the flow bound): ignored until the flow ends.
    Ignored,
    /// A text protocol followed in clear until its upgrade to TLS.
    Clear(Box<Starttls>),
    /// Upgraded to TLS: the handshake starts with the next data (and its time).
    Upgraded(AppProto),
    Tracked(Box<Tracked>),
    /// TCP session emitted: the client is watched for a new handshake.
    Watch(Box<Watch>),
    /// Session emitted: the rest of the flow is ignored (UDP: until a new DTLS handshake).
    Done,
}

/// TLS 1.3 or DTLS 1.3 (drafts included): certificates encrypted, `ChangeCipherSpec` a dummy.
fn is_tls13(v: u16) -> bool {
    (0x0304..0x7f00).contains(&v) || v == dtls::DTLS_1_3
}

/// First bytes of a stream that start a TLS handshake record carrying `hs_type`.
fn looks_like_tls(data: &[u8], hs_type: u8) -> bool {
    let expect = [Some(22), Some(3), None, None, None, Some(hs_type)];
    !data.is_empty()
        && data
            .iter()
            .zip(expect)
            .enumerate()
            .all(|(i, (b, e))| match (i, e) {
                (2, _) => *b <= 4,
                (_, Some(e)) => *b == e,
                _ => true,
            })
}

/// See the module documentation.
#[derive(Debug)]
pub struct TlsAnalyzer {
    config: TlsConfig,
    flows: HashMap<FlowId, FlowState>,
    /// Flows in [`FlowState::Tracked`].
    tracked: usize,
    /// Flows in [`FlowState::Watch`], bounded apart: they never take the room of a handshake.
    watched: usize,
    /// Handshakes not followed for lack of room (the bounds), emitted by [`Analyzer::finish`].
    unfollowed: u64,
    /// Flows in [`FlowState::Clear`].
    clear: usize,
    /// Connections whose ports identify nothing: text protocols recognized by content.
    sniffers: SniffTable,
    buffered: usize,
    /// Suites whose name was already emitted by this shard.
    named: HashSet<u16>,
}

/// Session id of a new handshake of flow `flow` started by frame `frame`: the flow id for the
/// first session of the flow, else the frame.
fn session_id(flow: FlowId, frame: u64, first: bool) -> FlowId {
    if first {
        flow
    } else {
        FlowId::from_first_frame(frame)
    }
}

impl TlsAnalyzer {
    pub const ID: AnalyzerId = AnalyzerId("tls");

    pub fn new(config: &WebConfig) -> Self {
        Self {
            config: config.tls.clone(),
            flows: HashMap::new(),
            tracked: 0,
            watched: 0,
            unfollowed: 0,
            clear: 0,
            sniffers: SniffTable::replaying(),
            buffered: 0,
            named: HashSet::new(),
        }
    }

    /// State of a flow from its first data: a handshake, or a text protocol that may upgrade.
    fn start(&mut self, ctx: &StreamCtx, dir: Direction, data: &[u8]) -> FlowState {
        let hs_type = if dir == Direction::ToServer { 1 } else { 2 };
        if ctx.key.proto != 6 {
            return FlowState::Ignored;
        }
        if looks_like_tls(data, hs_type) {
            return self.track_tcp(ctx, ctx.id, None);
        }
        match detect::text_proto_by_port(&ctx.key) {
            Some(v) => self.clear(v),
            None => FlowState::Ignored,
        }
    }

    /// A text protocol followed until its upgrade, when its server is the server of the flow key
    /// (a connection picked up the other way round is not followed).
    fn clear(&mut self, verdict: Verdict) -> FlowState {
        if verdict.swapped() || self.clear >= MAX_CLEAR_FLOWS {
            return FlowState::Ignored;
        }
        match Starttls::new(verdict.proto) {
            Some(t) => {
                self.clear += 1;
                FlowState::Clear(Box::new(t))
            }
            None => FlowState::Ignored,
        }
    }

    /// Room for one more followed flow.
    fn has_room(&self) -> bool {
        self.tracked < self.config.max_flows && self.buffered < self.config.max_buffered
    }

    /// [`Self::has_room`], counting the handshake refused when there is none.
    fn take_room(&mut self) -> bool {
        let room = self.has_room();
        if !room {
            self.unfollowed = self.unfollowed.saturating_add(1);
        }
        room
    }

    /// Starts following a TCP handshake of session `id`, if the bounds allow it.
    fn track_tcp(&mut self, ctx: &StreamCtx, id: FlowId, starttls: Option<AppProto>) -> FlowState {
        if !self.take_room() {
            return FlowState::Ignored;
        }
        self.tracked += 1;
        FlowState::Tracked(Box::new(Tracked::new(
            id,
            ctx.frame,
            (ctx.key.client, ctx.key.server, Direction::ToServer),
            ctx.ts_ns,
            Parsers::Tls {
                client: DirParser::default(),
                server: DirParser::default(),
            },
            starttls,
        )))
    }

    /// Feeds a text protocol: once it upgrades, the bytes that follow go to a new handshake.
    fn clear_data(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        let Some(FlowState::Clear(t)) = self.flows.get_mut(&ctx.id) else {
            return;
        };
        let proto = t.proto();
        match t.feed(dir == Direction::ToClient, data, ctx.gap_before > 0) {
            Step::Clear => {}
            Step::Off => {
                self.clear = self.clear.saturating_sub(1);
                self.flows.insert(ctx.id, FlowState::Ignored);
            }
            Step::Tls(rest) => {
                self.clear = self.clear.saturating_sub(1);
                if rest.is_empty() {
                    self.flows.insert(ctx.id, FlowState::Upgraded(proto));
                } else {
                    let state = self.track_tcp(ctx, ctx.id, Some(proto));
                    self.flows.insert(ctx.id, state);
                    let mut handshake = *ctx;
                    handshake.gap_before = 0;
                    self.handshake(&handshake, dir, rest, out);
                }
            }
        }
    }

    /// Handles the decoded events of one direction, from `events[from..]`. A second
    /// `ClientHello` (not the one that answers a `HelloRetryRequest`) stops there: its index is
    /// left in [`Tracked::restart`].
    fn apply(
        config: &TlsConfig,
        t: &mut Tracked,
        from_server: bool,
        events: &[Event],
        from: usize,
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        for (i, event) in events.iter().enumerate().skip(from) {
            match event {
                Event::Handshake(msg) => {
                    // DTLS: a new handshake is told by its client random (`datagram`), a
                    // second `ClientHello` answers a `HelloVerifyRequest`.
                    let again = !from_server
                        && !t.parsers.is_dtls()
                        && msg.first() == Some(&1)
                        && t.client_hello.is_some()
                        && t.server_hello.as_ref().is_none_or(|sh| !sh.retry);
                    if again {
                        t.restart = Some(i);
                        return;
                    }
                    Self::message(config, t, from_server, msg, out);
                }
                Event::ChangeCipherSpec => {}
                &Event::Alert(level, description) => {
                    if t.alert.is_none() {
                        t.alert = Some(Alert {
                            level,
                            description,
                            from_server,
                        });
                    }
                }
                Event::ApplicationData => {
                    if from_server {
                        t.server_app = true;
                    } else {
                        t.client_app = true;
                    }
                }
            }
        }
    }

    fn message(
        config: &TlsConfig,
        t: &mut Tracked,
        from_server: bool,
        msg: &[u8],
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        let (Some(&kind), Some(body)) = (msg.first(), msg.get(4..)) else {
            return;
        };
        let is_dtls = t.parsers.is_dtls();
        match (from_server, kind) {
            (false, 1) if t.client_hello.is_none() => {
                t.client_hello = if is_dtls {
                    dtls::client_hello_as_tls(body).and_then(|b| hello::parse_client_hello(&b))
                } else {
                    hello::parse_client_hello(body)
                };
                t.decoded += t.client_hello.as_ref().map_or(0, ClientHello::approx_size);
            }
            (true, 2) if t.server_hello.as_ref().is_none_or(|sh| sh.retry) => {
                let parsed = if is_dtls {
                    dtls::parse_server_hello(body)
                } else {
                    hello::parse_server_hello(body)
                };
                if let Some(sh) = parsed {
                    t.decoded += sh.approx_size();
                    t.server_hello = Some(sh);
                }
            }
            (true, 11) if !t.certificate_seen => {
                // TLS 1.3 certificates are encrypted and never reach this point in clear.
                t.certificate_seen = true;
                let Ok((_, TlsMessage::Handshake(TlsMessageHandshake::Certificate(chain)))) =
                    parse_tls_message_handshake(msg)
                else {
                    return;
                };
                for raw in chain.cert_chain.iter().take(config.max_chain) {
                    if raw.data.len() > config.max_certificate {
                        continue;
                    }
                    // The blob store hashes the content: its digest is reused.
                    let blob = out.put_blob(raw.data);
                    let mut c = Certificate::from_der_with_digest(raw.data, blob.map(|b| b.sha256));
                    c.stored = blob.is_some();
                    t.decoded += c.approx_size();
                    t.certificates.push(c);
                }
            }
            _ => {}
        }
    }

    /// The session record of a finished (or ended) handshake, `None` without any hello.
    fn session(&mut self, flow: FlowId, t: Tracked) -> Option<TlsSession> {
        if t.client_hello.is_none() && t.server_hello.is_none() {
            return None;
        }
        let version = t.server_hello.as_ref().map(ServerHello::version);
        let tls13 = version.is_some_and(is_tls13);
        let side_done =
            |app: bool, from_server: bool| app || (!tls13 && t.parsers.encrypted(from_server));
        let fatal = t.alert.is_some_and(|a| a.is_fatal());
        let outcome = if t.server_hello.as_ref().is_some_and(|sh| !sh.retry)
            && !fatal
            && side_done(t.client_app, false)
            && side_done(t.server_app, true)
        {
            Outcome::Complete
        } else {
            Outcome::Partial
        };
        let resumed = match (&t.client_hello, &t.server_hello) {
            (_, Some(sh)) if tls13 => sh.psk,
            (Some(ch), Some(sh)) => {
                (!sh.session_id.is_empty() && sh.session_id == ch.session_id)
                    || (!t.certificate_seen && t.parsers.encrypted(true) && ch.session_ticket)
            }
            _ => false,
        };
        let cert_status = if tls13 {
            CertStatus::Encrypted
        } else if t.certificates.is_empty() {
            CertStatus::None
        } else {
            CertStatus::Present
        };
        let mut cert_issues = 0;
        for (i, info) in t
            .certificates
            .iter()
            .enumerate()
            .filter_map(|(i, c)| Some((i, c.info.as_ref()?)))
        {
            if info.not_after_ns < t.ts_ns {
                cert_issues |= cert_issue::EXPIRED;
            }
            if info.not_before_ns > t.ts_ns {
                cert_issues |= cert_issue::NOT_YET_VALID;
            }
            if i == 0 && info.self_signed {
                cert_issues |= cert_issue::SELF_SIGNED;
            }
            if info.weak_key() {
                cert_issues |= cert_issue::WEAK_KEY;
            }
        }
        let selected = t.server_hello.as_ref().map(|sh| sh.cipher_suite);
        let cipher = selected
            .and_then(|id| suites::describe(id).map(|(name, weak)| CipherInfo { id, name, weak }));
        let mut cipher_names = Vec::new();
        let offered = t
            .client_hello
            .as_ref()
            .map(|ch| ch.cipher_suites.as_slice())
            .unwrap_or_default();
        for &id in offered.iter().chain(selected.as_ref()) {
            if self.named.contains(&id) {
                continue;
            }
            if let Some((name, weak)) = suites::describe(id) {
                self.named.insert(id);
                cipher_names.push(CipherInfo { id, name, weak });
            }
        }
        let dtls = t.parsers.is_dtls();
        let ja4 = t
            .client_hello
            .as_ref()
            .map(|ch| fingerprint::ja4_over(ch, if dtls { 'd' } else { 't' }));
        Some(TlsSession {
            id: t.id,
            flow,
            dtls,
            client: t.client_ep,
            server: t.server_ep,
            ts_ns: t.ts_ns,
            ja3: t.client_hello.as_ref().map(fingerprint::ja3),
            ja4,
            client_hello: t.client_hello,
            server_hello: t.server_hello,
            cipher,
            resumed,
            outcome,
            alert: t.alert,
            cert_status,
            certificates: t.certificates,
            cert_issues,
            cipher_names,
            starttls: t.starttls,
        })
    }

    /// Emits the session of a tracked flow and forgets its buffers.
    fn close(&mut self, flow: FlowId, t: Tracked, out: &mut dyn RecordSink<WebRecord>) {
        self.tracked = self.tracked.saturating_sub(1);
        self.buffered = self
            .buffered
            .saturating_sub(t.parsers.buffered() + t.decoded);
        if let Some(session) = self.session(flow, t) {
            out.emit(WebRecord::Tls(Box::new(session)));
        }
    }

    /// Feeds a followed handshake (TCP stream data or a DTLS datagram).
    fn handshake(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        let Self {
            config,
            flows,
            buffered,
            ..
        } = self;
        let Some(FlowState::Tracked(t)) = flows.get_mut(&ctx.id) else {
            return;
        };
        let from_server = dir != t.client_dir;
        let mut events = Vec::new();
        {
            let before = t.parsers.buffered();
            match &mut t.parsers {
                Parsers::Tls { client, server } => {
                    let parser = if from_server { server } else { client };
                    if ctx.gap_before > 0 {
                        parser.abandon();
                    }
                    parser.feed(data, config.max_handshake_message, &mut events);
                }
                Parsers::Dtls { client, server } => {
                    let parser = if from_server { server } else { client };
                    parser.feed(data, config.max_handshake_message, &mut events);
                }
            }
            let after = t.parsers.buffered();
            *buffered = buffered.saturating_sub(before).saturating_add(after);
            if *buffered > config.max_buffered {
                // Over the bound: the direction just fed gives up what it was rebuilding.
                let held = match &mut t.parsers {
                    Parsers::Tls { client, server } => {
                        let parser = if from_server { server } else { client };
                        let held = parser.buffered();
                        parser.abandon();
                        held
                    }
                    Parsers::Dtls { client, server } => {
                        let parser = if from_server { server } else { client };
                        let held = parser.buffered();
                        parser.abandon();
                        held
                    }
                };
                *buffered = buffered.saturating_sub(held);
            }
        }
        let decoded = t.decoded;
        Self::apply(config, t, from_server, &events, 0, out);
        *buffered = buffered.saturating_add(t.decoded.saturating_sub(decoded));
        if let Some(at) = t.restart.take() {
            self.restart(ctx, from_server, &events, at, out);
        }
        self.after_events(ctx, out);
    }

    /// A second `ClientHello` at `events[at]`: the current session is emitted and a new one,
    /// with the same record parsers, takes the rest of the events. One new session per frame:
    /// a further `ClientHello` of the same frame is ignored.
    fn restart(
        &mut self,
        ctx: &StreamCtx,
        from_server: bool,
        events: &[Event],
        at: usize,
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        let Some(FlowState::Tracked(old)) = self.flows.remove(&ctx.id) else {
            return;
        };
        let mut old = *old;
        if old.frame == ctx.frame {
            // Same frame: the rest of the events go to the current session.
            let decoded = old.decoded;
            Self::apply_skipping(&self.config, &mut old, from_server, events, at, out);
            self.buffered = self
                .buffered
                .saturating_add(old.decoded.saturating_sub(decoded));
            self.flows.insert(ctx.id, FlowState::Tracked(Box::new(old)));
            return;
        }
        let parsers = std::mem::replace(
            &mut old.parsers,
            Parsers::Tls {
                client: DirParser::default(),
                server: DirParser::default(),
            },
        );
        let mut new = Tracked::new(
            FlowId::from_first_frame(ctx.frame),
            ctx.frame,
            (old.client_ep, old.server_ep, old.client_dir),
            ctx.ts_ns,
            parsers,
            old.starttls,
        );
        self.tracked += 1;
        // The buffers now belong to the new session: `old` holds empty parsers.
        self.close(ctx.id, old, out);
        let decoded = new.decoded;
        Self::apply_skipping(&self.config, &mut new, from_server, events, at, out);
        self.buffered = self
            .buffered
            .saturating_add(new.decoded.saturating_sub(decoded));
        self.flows.insert(ctx.id, FlowState::Tracked(Box::new(new)));
    }

    /// [`Self::apply`] from `events[at]`, where a `ClientHello` that may not restart is taken
    /// as the hello of `t` if it has none, else ignored, and so are later ones.
    fn apply_skipping(
        config: &TlsConfig,
        t: &mut Tracked,
        from_server: bool,
        events: &[Event],
        at: usize,
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        let mut from = at;
        loop {
            if let Some(Event::Handshake(msg)) = events.get(from)
                && !from_server
                && msg.first() == Some(&1)
            {
                if t.client_hello.is_none() {
                    Self::message(config, t, from_server, msg, out);
                }
                from += 1;
            }
            Self::apply(config, t, from_server, events, from, out);
            match t.restart.take() {
                Some(next) => from = next,
                None => return,
            }
        }
    }

    /// Once both sides of a followed session sent application data, the session is emitted;
    /// the client of a TCP connection keeps being watched for a new handshake.
    fn after_events(&mut self, ctx: &StreamCtx, out: &mut dyn RecordSink<WebRecord>) {
        let Some(FlowState::Tracked(t)) = self.flows.get_mut(&ctx.id) else {
            return;
        };
        // TLS 1.3 (or a HelloRetryRequest): `ChangeCipherSpec` is a compatibility dummy on both
        // sides, so that the plaintext hellos that follow it are still parsed.
        if !t.parsers.tls13()
            && t.server_hello
                .as_ref()
                .is_some_and(|sh| sh.retry || is_tls13(sh.version()))
        {
            t.parsers.set_tls13();
        }
        if !(t.client_app && t.server_app) {
            return;
        }
        let Some(FlowState::Tracked(mut t)) = self.flows.remove(&ctx.id) else {
            return;
        };
        let watch = match &mut t.parsers {
            Parsers::Tls { client, .. } if !client.broken => Some(Watch {
                client: std::mem::take(client).into_watch(),
                client_ep: t.client_ep,
                server_ep: t.server_ep,
                starttls: t.starttls,
                frame: t.frame,
            }),
            _ => None,
        };
        self.close(ctx.id, *t, out);
        let state = match watch {
            Some(w) if self.watched < self.config.max_flows => {
                self.watched += 1;
                FlowState::Watch(Box::new(w))
            }
            _ => FlowState::Done,
        };
        self.flows.insert(ctx.id, state);
    }

    /// Client data of a watched TCP connection: a new plaintext `ClientHello` starts a session.
    fn watch(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        if dir != Direction::ToServer {
            return;
        }
        let Some(FlowState::Watch(w)) = self.flows.get_mut(&ctx.id) else {
            return;
        };
        if ctx.gap_before > 0 {
            w.client.abandon();
        }
        let found = w.client.watch(data);
        if w.client.broken {
            self.watched = self.watched.saturating_sub(1);
            self.flows.insert(ctx.id, FlowState::Done);
            return;
        }
        let Some(at) = found else { return };
        if w.frame == ctx.frame {
            return;
        }
        let (client_ep, server_ep, starttls) = (w.client_ep, w.server_ep, w.starttls);
        self.watched = self.watched.saturating_sub(1);
        if !self.take_room() {
            self.flows.insert(ctx.id, FlowState::Done);
            return;
        }
        self.tracked += 1;
        let t = Tracked::new(
            FlowId::from_first_frame(ctx.frame),
            ctx.frame,
            (client_ep, server_ep, Direction::ToServer),
            ctx.ts_ns,
            Parsers::Tls {
                client: DirParser::default(),
                server: DirParser::default(),
            },
            starttls,
        );
        self.flows.insert(ctx.id, FlowState::Tracked(Box::new(t)));
        let mut handshake = *ctx;
        handshake.gap_before = 0;
        self.handshake(&handshake, dir, data.get(at..).unwrap_or_default(), out);
    }

    /// One UDP datagram: DTLS handshakes recognized by content.
    fn datagram(
        &mut self,
        ctx: &PacketCtx,
        pf: PacketFlow,
        data: &[u8],
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        let stream = StreamCtx {
            ts_ns: ctx.ts_ns,
            chunk_id: ctx.chunk_id,
            frame: ctx.frame,
            id: pf.id,
            key: pf.key,
            gap_before: 0,
        };
        let first = match self.flows.get(&pf.id) {
            Some(FlowState::Tracked(t)) => {
                let from_server = pf.dir != t.client_dir;
                let new_random = !from_server
                    && dtls::hello_type(data) == Some(1)
                    && t.client_hello.as_ref().is_some_and(|ch| {
                        dtls::client_random(data).is_some_and(|r| r != ch.random)
                    });
                if !new_random || t.frame == ctx.frame {
                    self.handshake(&stream, pf.dir, data, out);
                    return;
                }
                // A new handshake (another client random) on the same flow.
                if let Some(FlowState::Tracked(t)) = self.flows.remove(&pf.id) {
                    self.close(pf.id, *t, out);
                }
                false
            }
            Some(FlowState::Done) => false,
            None => true,
            Some(_) => return,
        };
        let Some(kind) = dtls::hello_type(data) else {
            if !first {
                self.flows.insert(pf.id, FlowState::Done);
            }
            return;
        };
        if !self.take_room() {
            if !first {
                self.flows.insert(pf.id, FlowState::Done);
            }
            return;
        }
        // The sender of a `ClientHello` is the client, of a `ServerHello` the server.
        let sender_is_client = kind == 1;
        let (from, to) = if pf.dir == Direction::ToServer {
            (pf.key.client, pf.key.server)
        } else {
            (pf.key.server, pf.key.client)
        };
        let (client_ep, server_ep, client_dir) = if sender_is_client {
            (from, to, pf.dir)
        } else {
            let reverse = match pf.dir {
                Direction::ToServer => Direction::ToClient,
                Direction::ToClient => Direction::ToServer,
            };
            (to, from, reverse)
        };
        self.tracked += 1;
        let t = Tracked::new(
            session_id(pf.id, ctx.frame, first),
            ctx.frame,
            (client_ep, server_ep, client_dir),
            ctx.ts_ns,
            Parsers::Dtls {
                client: DtlsDir::default(),
                server: DtlsDir::default(),
            },
            None,
        );
        self.flows.insert(pf.id, FlowState::Tracked(Box::new(t)));
        self.handshake(&stream, pf.dir, data, out);
    }

    /// Forgets the state of a flow, emitting its session if one is followed.
    fn forget(&mut self, id: FlowId, state: FlowState, out: &mut dyn RecordSink<WebRecord>) {
        match state {
            FlowState::Tracked(t) => self.close(id, *t, out),
            FlowState::Watch(_) => self.watched = self.watched.saturating_sub(1),
            FlowState::Clear(_) => self.clear = self.clear.saturating_sub(1),
            _ => {}
        }
    }
}

impl Tracked {
    fn new(
        id: FlowId,
        frame: u64,
        (client_ep, server_ep, client_dir): (Endpoint, Endpoint, Direction),
        ts_ns: i64,
        parsers: Parsers,
        starttls: Option<AppProto>,
    ) -> Self {
        Self {
            id,
            frame,
            client_ep,
            server_ep,
            client_dir,
            ts_ns,
            parsers,
            client_hello: None,
            server_hello: None,
            certificates: Vec::new(),
            certificate_seen: false,
            alert: None,
            client_app: false,
            server_app: false,
            decoded: 0,
            starttls,
            restart: None,
        }
    }
}

impl Analyzer<WebRecord> for TlsAnalyzer {
    fn id(&self) -> AnalyzerId {
        Self::ID
    }

    fn on_packet(
        &mut self,
        ctx: &PacketCtx,
        pkt: &Decoded<'_>,
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        let (Some(_), Some(pf)) = (pkt.udp(), ctx.flow) else {
            return;
        };
        if !pkt.payload.is_empty() {
            self.datagram(ctx, pf, pkt.payload, out);
        }
    }

    fn on_stream(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<WebRecord>,
    ) {
        if data.is_empty() {
            return;
        }
        if !self.flows.contains_key(&ctx.id) {
            let sniffing = self.sniffers.is_pending(ctx.id)
                || (detect::sniffable(&ctx.key)
                    && !looks_like_tls(data, 1)
                    && !looks_like_tls(data, 2));
            if sniffing {
                // A text protocol on a port that identifies nothing: recognized by content, then
                // followed from its first byte (the segments before the decision are replayed).
                match self.sniffers.push(ctx, dir, data) {
                    Sniffed::Decided { verdict, replay } => {
                        let state = self.clear(verdict);
                        self.flows.insert(ctx.id, state);
                        for (seg_ctx, seg_dir, seg_data) in replay.segments() {
                            self.clear_data(&seg_ctx, seg_dir, seg_data, out);
                        }
                        self.clear_data(ctx, dir, data, out);
                    }
                    Sniffed::Skip | Sniffed::Known(_) => {
                        if !self.sniffers.is_pending(ctx.id) {
                            self.flows.insert(ctx.id, FlowState::Ignored);
                        }
                    }
                }
                return;
            }
            let state = self.start(ctx, dir, data);
            self.flows.insert(ctx.id, state);
        }
        match self.flows.get(&ctx.id) {
            Some(FlowState::Clear(_)) => self.clear_data(ctx, dir, data, out),
            Some(&FlowState::Upgraded(proto)) => {
                let state = self.track_tcp(ctx, ctx.id, Some(proto));
                self.flows.insert(ctx.id, state);
                self.handshake(ctx, dir, data, out);
            }
            Some(FlowState::Tracked(_)) => self.handshake(ctx, dir, data, out),
            Some(FlowState::Watch(_)) => self.watch(ctx, dir, data, out),
            _ => {}
        }
    }

    fn on_flow_end(&mut self, ctx: &FlowCtx, out: &mut dyn RecordSink<WebRecord>) {
        self.sniffers.remove(ctx.id);
        if let Some(state) = self.flows.remove(&ctx.id) {
            self.forget(ctx.id, state, out);
        }
    }

    fn finish(&mut self, out: &mut dyn RecordSink<WebRecord>) {
        self.sniffers.clear();
        // Every flow has ended before `finish`; flush defensively in a deterministic order.
        let mut left: Vec<(FlowId, FlowState)> = self.flows.drain().collect();
        left.sort_unstable_by_key(|(id, _)| *id);
        for (id, state) in left {
            self.forget(id, state, out);
        }
        self.clear = 0;
        self.tracked = 0;
        self.watched = 0;
        if self.unfollowed > 0 {
            out.emit(WebRecord::TlsUnfollowed(std::mem::take(
                &mut self.unfollowed,
            )));
        }
    }
}

#[cfg(test)]
mod tests;
