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
//! - WebSocket (RFC 7118): a connection that starts with an Upgrade request offering `sip`, on any
//!   port ([`super::ws`]); each WebSocket message is one SIP message (transport `ws`).
//!
//! A request with `Authorization: Bearer` (RFC 8898) gives a `sip-bearer` credential (the token
//! is a secret) and the non-secret claims of its JWT ([`jwt::claims`]) in the record, never the
//! token. UDP datagrams of other flows that have the shape of RTP are cut into runs per SSRC
//! ([`super::rtp`]) for the exact byte counts of each call.
//!
//! Per-flow state (TCP buffers, credential counters) is dropped at the end of the flow, so memory
//! is bounded by the active flows. SIP over TLS (5061) and WSS are not decrypted.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use netsift_analyze_core::bounds::shard_share;
use netsift_analyze_core::classify::{AppProto, flow_app_proto};
use netsift_analyze_core::credential::MAX_PER_FLOW;
use netsift_analyze_core::credential::jwt::{self, JwtClaims};
use netsift_analyze_core::credential::text::{MAX_IDENTITY, MAX_SECRET, clip};
use netsift_analyze_core::credential::uri;
use netsift_analyze_core::detect::{SniffTable, Sniffed, UdpTries};
use netsift_dissect::Decoded;
use netsift_dissect::sip::{self, AuthHeader, SipMessage};
use netsift_flow::{Direction, Endpoint, FlowCtx, FlowId, PacketCtx, StreamCtx};

use super::rtp::{self, RtpTable, SipRtpRun};
use super::scanner;
use super::ws::WsFlow;
use crate::MessagingConfig;
use crate::analyzer::{Analyzer, AnalyzerId, RecordSink};
use crate::record::{Credential, MessagingRecord, SecretState};

/// SIP port (RFC 3261 section 19.1.2).
pub const SIP_PORT: u16 = 5060;
/// SIP over TLS port: never taken for RTP.
const SIPS_PORT: u16 = 5061;

/// Settings of the `sip` analyzer (bounds of one import, shared between shards, ADR-023).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipConfig {
    /// Bytes held by the SIP over WebSocket connections: opening heads, client bytes before the
    /// answer, messages being gathered. Beyond, a new connection is not followed and a message
    /// being gathered is skipped.
    pub max_ws_bytes: usize,
    /// UDP flows whose RTP runs are followed at a time; a flow beyond is counted whole.
    pub max_rtp_flows: usize,
}

impl Default for SipConfig {
    fn default() -> Self {
        Self {
            max_ws_bytes: 32 * 1024 * 1024,
            max_rtp_flows: 131_072,
        }
    }
}

impl SipConfig {
    /// Prepares one import by `shards` shards: each shard gets its share of the bounds.
    pub fn for_import(&mut self, shards: usize) {
        self.max_ws_bytes = shard_share(self.max_ws_bytes, shards, 1024 * 1024);
        self.max_rtp_flows = shard_share(self.max_rtp_flows, shards, 1024);
    }
}

/// Transport of a SIP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SipTransport {
    Udp,
    Tcp,
    /// WebSocket (RFC 7118) over TCP in clear.
    Ws,
}

impl SipTransport {
    /// Stable label stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Ws => "ws",
        }
    }
}

/// What a request with `Authorization: Bearer` says, without the token (a secret, carried by the
/// `sip-bearer` credential only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipBearer {
    pub header: AuthHeader,
    /// The token is a JWT whose claims could be read.
    pub jwt: bool,
    /// Length of the token, in bytes.
    pub length: usize,
    /// The token was cut by the parser bound or the end of the message.
    pub cut: bool,
    /// Claims of the JWT (unverified: the signature is neither kept nor checked).
    pub claims: Option<JwtClaims>,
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
    /// The message; its bearer token, if any, is taken out ([`Self::bearer`] says what it was).
    pub message: SipMessage,
    /// Scanning tool named by the user agent ([`scanner::tool`]).
    pub scanner: Option<&'static str>,
    /// `Authorization: Bearer` of a request, without its token.
    pub bearer: Option<SipBearer>,
    /// Host of the OAuth 2.0 / OIDC provider named by the message: the `authz_server` of a
    /// `Bearer` challenge, else the issuer of the bearer token.
    pub provider: Option<String>,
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

/// Emits the record of one message and, for a request with a Digest or Bearer authorization,
/// its credentials (both when it carries both), counted in `credentials` (at most [`MAX_PER_FLOW`] per flow). `token` is the
/// bearer token taken out of the message by [`record`].
pub(super) fn emit_record(
    (record, token): (SipRecord, Option<String>),
    credentials: &mut usize,
    out: &mut dyn RecordSink<MessagingRecord>,
) {
    // A request may carry both (`Authorization: Digest` and `Proxy-Authorization: Bearer`).
    let digest = credential(&record);
    let bearer = bearer_credential(&record, token);
    for cred in [digest, bearer].into_iter().flatten() {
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
pub(super) struct FlowState {
    to_server: DirBuf,
    to_client: DirBuf,
    pub(super) credentials: usize,
}

/// See the module documentation. `Debug` shows counts only: buffers may hold credentials.
#[derive(Default)]
pub struct SipAnalyzer {
    pub(super) config: SipConfig,
    pub(super) flows: HashMap<FlowId, FlowState>,
    /// Connections that started with `GET ` (SIP over WebSocket, [`super::ws`]).
    pub(super) ws: HashMap<FlowId, WsFlow>,
    /// Bytes held by `ws` (at most [`SipConfig::max_ws_bytes`]).
    pub(super) ws_bytes: usize,
    /// RTP runs being built ([`super::rtp`]).
    rtp: RtpTable,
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
            .field("ws", &self.ws.len())
            .finish_non_exhaustive()
    }
}

impl SipAnalyzer {
    pub const ID: AnalyzerId = AnalyzerId("sip");

    pub fn new(config: &MessagingConfig) -> Self {
        Self {
            config: config.sip.clone(),
            sniffers: SniffTable::replaying(),
            ..Self::default()
        }
    }

    /// Emits the runs closed by the RTP table.
    fn emit_runs(runs: Vec<SipRtpRun>, out: &mut dyn RecordSink<MessagingRecord>) {
        for run in runs {
            out.emit(MessagingRecord::SipRtp(run));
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

/// The record of one message, and its bearer token taken out of it (only a request's).
pub(super) fn record(
    ts: i64,
    src: Endpoint,
    dst: Endpoint,
    transport: SipTransport,
    flow_id: Option<FlowId>,
    mut message: SipMessage,
) -> (SipRecord, Option<String>) {
    let scanner = message.software().and_then(scanner::tool);
    let taken = message.bearer.take().filter(|_| message.is_request());
    let (bearer, token) = match taken {
        Some(b) => {
            let claims = jwt::claims(&b.token);
            let info = SipBearer {
                header: b.header,
                jwt: claims.is_some(),
                length: b.token.len(),
                cut: b.cut,
                claims,
            };
            (Some(info), Some(b.token))
        }
        None => (None, None),
    };
    // Defense in depth: the token, or any JWT, elsewhere in the kept text (body, URI, custom
    // header) or in a field read from an authentication header is masked too, as are the
    // sensitive URI parameters of the start line and headers; the authorization headers
    // already are (`sip::redact_auth`).
    if let Some(raw) = mask_raw_uris(&message.raw) {
        message.raw = raw;
    }
    if let Some(raw) = jwt::mask_tokens(&message.raw, token.as_deref(), sip::MASK) {
        message.raw = raw;
    }
    mask_auth_fields(&mut message, token.as_deref());
    let provider = message
        .bearer_challenge
        .as_ref()
        .and_then(|c| c.authz_server.as_deref())
        .and_then(jwt::url_host)
        .or_else(|| {
            bearer
                .as_ref()
                .and_then(|b| b.claims.as_ref())
                .and_then(|c| c.iss.as_deref())
                .and_then(jwt::url_host)
        });
    let record = SipRecord {
        ts,
        src,
        dst,
        transport,
        flow_id,
        message,
        scanner,
        bearer,
        provider,
    };
    (record, token)
}

/// The fields read from authentication headers (Bearer challenge, Digest parameters), with every
/// copy of `token` and every JWT masked: an `error_description` may quote the refused token.
fn mask_auth_fields(message: &mut SipMessage, token: Option<&str>) {
    let mask = |v: &mut Option<String>| {
        if let Some(m) = v
            .as_deref()
            .and_then(|t| jwt::mask_tokens(t, token, sip::MASK))
        {
            *v = Some(m);
        }
    };
    if let Some(c) = message.bearer_challenge.as_mut() {
        for f in [
            &mut c.realm,
            &mut c.scope,
            &mut c.authz_server,
            &mut c.error,
            &mut c.error_description,
        ] {
            mask(f);
        }
    }
    if let Some(a) = message.auth.as_mut() {
        for f in [
            &mut a.username,
            &mut a.realm,
            &mut a.uri,
            &mut a.algorithm,
            &mut a.qop,
        ] {
            mask(f);
        }
    }
    mask(&mut message.challenge_realm);
}

/// `raw` with the values of the sensitive URI parameters of its start line and headers masked
/// (`?access_token=`, `;sid=`), as the URIs of HTTP are ([`uri::mask_header_uri`]); `None` when
/// nothing changes. The body (after the first empty line) is left to [`jwt::mask_tokens`].
fn mask_raw_uris(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut changed = false;
    let mut rest = raw;
    while !rest.is_empty() {
        let (line, next) = rest.split_at(rest.find('\n').map_or(rest.len(), |i| i + 1));
        let text = line.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            out.push_str(rest);
            break;
        }
        match uri::mask_header_uri(text) {
            Cow::Owned(masked) => {
                changed = true;
                out.push_str(&masked);
                out.push_str(line.get(text.len()..).unwrap_or_default());
            }
            Cow::Borrowed(_) => out.push_str(line),
        }
        rest = next;
    }
    changed.then_some(out)
}

/// `sip-bearer` credential of a request carrying `Authorization` / `Proxy-Authorization: Bearer`
/// (RFC 8898): the token is the secret (`plaintext`: whoever replays it before it expires is
/// authenticated), cut to [`MAX_SECRET`] characters like the OAuth tokens of HTTP; the identity
/// and context come from its JWT claims, which are **not verified**.
fn bearer_credential(r: &SipRecord, token: Option<String>) -> Option<Credential> {
    let bearer = r.bearer.as_ref()?;
    let token = token?;
    let claims = bearer.claims.clone().unwrap_or_default();
    let mut details = Vec::new();
    if let Some(m) = r.message.method() {
        details.push(("method".to_owned(), m.to_owned()));
    }
    details.push(("header".to_owned(), bearer.header.as_str().to_owned()));
    let format = if bearer.jwt { "jwt" } else { "opaque" };
    details.push(("token_format".to_owned(), format.to_owned()));
    details.push(("token_length".to_owned(), bearer.length.to_string()));
    if bearer.cut {
        details.push(("token_cut".to_owned(), "true".to_owned()));
    }
    // In the order of the SIP view; `token_scope`, not `scope`: the scope of a token's claims is
    // not verified, unlike the one an HTTP token response grants.
    for (key, value) in [
        ("iss", claims.iss.clone()),
        (
            "aud",
            (!claims.aud.is_empty()).then(|| claims.aud.join(", ")),
        ),
        ("azp", claims.azp.clone()),
        ("sub", claims.sub.clone()),
        ("token_scope", claims.scope.clone()),
        ("alg", claims.alg.clone()),
        ("typ", claims.typ.clone()),
        ("iat", claims.iat.and_then(jwt::utc_text)),
        ("exp", claims.exp.and_then(jwt::utc_text)),
    ] {
        if let Some(v) = value {
            details.push((key.to_owned(), v));
        }
    }
    Some(Credential {
        source_protocol: "sip",
        kind: "sip-bearer",
        flow_id: r.flow_id,
        client: Some(r.src),
        server: Some(r.dst),
        ts: r.ts,
        username: claims
            .preferred_username
            .or(claims.sub)
            .map(|u| clip(&u, MAX_IDENTITY)),
        domain: r.provider.clone(),
        workstation: None,
        secret_state: SecretState::Plaintext,
        secret: Some(clip(&token, MAX_SECRET)),
        hashcat_mode: None,
        hashcat_line: None,
        details,
    })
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
        let sip_port = |p: u16| p == SIP_PORT || p == SIPS_PORT;
        if let Some(flow) = ctx.flow
            && udp.src_port >= 1024
            && udp.dst_port >= 1024
            && !sip_port(udp.src_port)
            && !sip_port(udp.dst_port)
            && let Some(h) = rtp::header(pkt.payload)
        {
            let mut done = Vec::new();
            let max = self.config.max_rtp_flows;
            self.rtp
                .packet(flow.id, ctx.ts_ns, ctx.wire_len, h, max, &mut done);
            Self::emit_runs(done, out);
            return;
        }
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
        // SIP over WebSocket, on any port (RFC 7118).
        if self.ws.contains_key(&ctx.id) || self.ws_start(ctx, dir, data) {
            self.ws_stream(ctx, dir, data, out);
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

    fn on_flow_end(&mut self, ctx: &FlowCtx, out: &mut dyn RecordSink<MessagingRecord>) {
        self.flows.remove(&ctx.id);
        self.udp.remove(ctx.id);
        self.sniffers.remove(ctx.id);
        if let Some(WsFlow::Ws(mut w)) = self.ws.remove(&ctx.id) {
            self.ws_release(&mut w);
        }
        let mut done = Vec::new();
        self.rtp.end(ctx.id, &mut done);
        Self::emit_runs(done, out);
    }

    fn finish(&mut self, out: &mut dyn RecordSink<MessagingRecord>) {
        self.sniffers.clear();
        self.udp.clear();
        self.ws.clear();
        self.ws_bytes = 0;
        let mut done = Vec::new();
        self.rtp.finish(&mut done);
        Self::emit_runs(done, out);
    }
}
