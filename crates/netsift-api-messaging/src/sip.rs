//! SIP view routes (`docs/specs/sip.md`): statistics, dialogs and calls with their RTP media,
//! messages with their raw text, and scanners.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/sip/stats` | [`SipStats`] |
//! | GET | `/sessions/{id}/sip/dialogs` | [`Page`](netsift_api_core::contract::Page)`<`[`SipDialogInfo`]`>` |
//! | GET | `/sessions/{id}/sip/messages` | [`Page`](netsift_api_core::contract::Page)`<`[`SipMessageInfo`]`>` |
//! | GET | `/sessions/{id}/sip/scanners` | `Vec<`[`SipScannerInfo`]`>` |
//!
//! Time range (ADR-030): messages, their statistics and scanners are point records (`ts`);
//! dialogs are folded rows that overlap the range, with the counters of the whole session (and
//! their exchanges with an OAuth 2.0 / OIDC provider, whatever the range).

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::contract::Page;
use netsift_api_core::endpoint::Endpoint;
use netsift_api_core::extract::ApiQuery;
use netsift_api_core::range::ApiRange;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking, convert};
use netsift_store_core::PageRequest;
use netsift_store_messaging::sip::{
    self, DialogType, SipBearerChallenge, SipBearerInfo, SipDialogEntry, SipDialogFilter,
    SipMediaEntry, SipMessageEntry, SipMessageFilter, SipProviderLink, SipScannerEntry,
    SipTokenClaims,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Entries of each ranking of `/sip/stats`.
const TOP_LIMIT: u32 = 10;
/// Scanners listed by `/sip/scanners`.
const SCANNER_LIMIT: u32 = 50;
/// Longest accepted search text or exact filter value, in bytes.
const MAX_FILTER_LEN: usize = 512;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/sessions/{id}/sip/stats", get(stats))
        .route("/sessions/{id}/sip/dialogs", get(dialogs))
        .route("/sessions/{id}/sip/messages", get(messages))
        .route("/sessions/{id}/sip/scanners", get(scanners))
}

/// Request or response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum SipMessageKind {
    Request,
    Response,
}

impl SipMessageKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// Type of dialog, from its method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum SipDialogType {
    /// INVITE.
    Call,
    /// REGISTER.
    Register,
    /// Any other method.
    Other,
}

impl SipDialogType {
    fn of_method(method: &str) -> Self {
        match method {
            "INVITE" => Self::Call,
            "REGISTER" => Self::Register,
            _ => Self::Other,
        }
    }

    fn store(self) -> DialogType {
        match self {
            Self::Call => DialogType::Call,
            Self::Register => DialogType::Register,
            Self::Other => DialogType::Other,
        }
    }
}

/// Outcome of a dialog (`docs/specs/sip.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum SipDialogState {
    /// Call answered then hung up (BYE).
    Completed,
    /// Call answered, end not seen.
    Answered,
    /// Call cancelled (CANCEL or 487).
    Cancelled,
    /// Final response >= 300.
    Rejected,
    /// No final response.
    NoAnswer,
    /// Non-INVITE dialog accepted (2xx).
    Ok,
}

impl SipDialogState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Answered => "answered",
            Self::Cancelled => "cancelled",
            Self::Rejected => "rejected",
            Self::NoAnswer => "no-answer",
            Self::Ok => "ok",
        }
    }

    fn from_stored(s: &str) -> Self {
        match s {
            "completed" => Self::Completed,
            "answered" => Self::Answered,
            "cancelled" => Self::Cancelled,
            "rejected" => Self::Rejected,
            "ok" => Self::Ok,
            _ => Self::NoAnswer,
        }
    }
}

/// Claims of a bearer token (JWT) that are not secrets. **Not verified**: the signature is
/// neither kept nor checked, a forged token reads the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipTokenClaimsInfo {
    pub alg: Option<String>,
    pub typ: Option<String>,
    /// Issuer (the provider's realm URL for Keycloak).
    pub iss: Option<String>,
    pub aud: Vec<String>,
    /// Client the token was issued to.
    pub azp: Option<String>,
    pub sub: Option<String>,
    pub preferred_username: Option<String>,
    pub scope: Option<String>,
    pub exp_us: Option<i64>,
    pub iat_us: Option<i64>,
}

fn claims_info(c: SipTokenClaims) -> SipTokenClaimsInfo {
    let us = |s: Option<i64>| s.map(|v| v.saturating_mul(1_000_000));
    SipTokenClaimsInfo {
        alg: c.alg,
        typ: c.typ,
        iss: c.iss,
        aud: c.aud,
        azp: c.azp,
        sub: c.sub,
        preferred_username: c.preferred_username,
        scope: c.scope,
        exp_us: us(c.exp),
        iat_us: us(c.iat),
    }
}

/// A bearer token sent by a request (RFC 8898), without the token: it is a secret, served only by
/// the Credentials detail route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipBearerTokenInfo {
    /// `Authorization` or `Proxy-Authorization`.
    pub header: String,
    /// A JWT whose claims were read; otherwise an opaque token.
    pub jwt: bool,
    /// Length of the token, bytes.
    pub length: u64,
    /// The token was cut (longer than 8 KiB, or cut with its message).
    pub cut: bool,
    pub claims: Option<SipTokenClaimsInfo>,
}

fn bearer_info(b: SipBearerInfo) -> SipBearerTokenInfo {
    SipBearerTokenInfo {
        header: b.header,
        jwt: b.jwt,
        length: b.length,
        cut: b.cut,
        claims: b.claims.map(claims_info),
    }
}

/// Parameters of a `Bearer` challenge (RFC 8898).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipBearerChallengeInfo {
    pub realm: Option<String>,
    pub scope: Option<String>,
    /// Authorization server the client must get its token from.
    pub authz_server: Option<String>,
    /// `invalid_token`, `insufficient_scope`...
    pub error: Option<String>,
    /// Text of the error for a person, as the server wrote it.
    pub error_description: Option<String>,
}

fn challenge_info(c: SipBearerChallenge) -> SipBearerChallengeInfo {
    SipBearerChallengeInfo {
        realm: c.realm,
        scope: c.scope,
        authz_server: c.authz_server,
        error: c.error,
        error_description: c.error_description,
    }
}

/// Kind of an exchange with the OAuth 2.0 / OIDC provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum SipProviderLinkKind {
    /// HTTP transaction in clear to the provider's host.
    Http,
    /// TLS session whose server name is the provider's host.
    Tls,
}

/// One exchange of the session with the provider of a dialog, observed in the capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipProviderLinkInfo {
    pub kind: SipProviderLinkKind,
    pub ts_us: i64,
    pub flow_id: u64,
    pub client_ip: String,
    pub server_ip: String,
    pub server_port: u16,
    /// The client of the exchange is the client of the dialog.
    pub same_client: bool,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    /// OIDC endpoint named by the path: `discovery`, `token`, `authorization`, `certs`,
    /// `userinfo`, `logout`, `introspect`, `oidc`.
    pub endpoint: Option<String>,
    pub sni: Option<String>,
}

fn link_info(l: SipProviderLink) -> SipProviderLinkInfo {
    SipProviderLinkInfo {
        kind: if l.kind == "tls" {
            SipProviderLinkKind::Tls
        } else {
            SipProviderLinkKind::Http
        },
        ts_us: convert::us(l.ts),
        flow_id: u64::try_from(l.flow_id).unwrap_or(0),
        client_ip: l.client_ip.to_string(),
        server_ip: l.server_ip.to_string(),
        server_port: l.server_port,
        same_client: l.same_client,
        method: l.method,
        path: l.path,
        status: l.status,
        endpoint: l.endpoint,
        sni: l.sni,
    }
}

/// Authentication of a dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipDialogAuth {
    /// `bearer`, `digest` or another scheme of its requests; `null` without authorization.
    pub scheme: Option<String>,
    /// Host of the OAuth 2.0 / OIDC provider (`authz_server` of a challenge, else issuer).
    pub provider: Option<String>,
    /// First bearer token of its requests (without the token).
    pub token: Option<SipBearerTokenInfo>,
    /// First `Bearer` challenge of its responses, or the latest one that tells an error.
    pub challenge: Option<SipBearerChallengeInfo>,
    /// Schemes of its challenges, lower case.
    pub challenge_schemes: Vec<String>,
    /// Exchanges with the provider around the dialog (an hour before to a minute after), at most
    /// 8 HTTP and 8 TLS.
    pub provider_links: Vec<SipProviderLinkInfo>,
}

/// One SIP message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipMessageInfo {
    /// Row id (key of the list, stable within a session).
    pub id: i64,
    pub ts_us: i64,
    pub source: Endpoint,
    pub src_port: u16,
    pub destination: Endpoint,
    pub dst_port: u16,
    /// `udp`, `tcp` or `ws` (WebSocket, RFC 7118).
    pub transport: String,
    pub kind: SipMessageKind,
    /// Method of the request, or of the `CSeq` of a response.
    pub method: Option<String>,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub request_uri: Option<String>,
    pub call_id: Option<String>,
    pub from_uri: Option<String>,
    pub to_uri: Option<String>,
    pub cseq: Option<u32>,
    /// `User-Agent`, else `Server`.
    pub user_agent: Option<String>,
    /// Scanning tool named by the user agent.
    pub scanner: Option<String>,
    /// Digest user name of an `Authorization` header, else the user named by a bearer token.
    pub auth_user: Option<String>,
    /// Message size, bytes.
    pub size: u64,
    /// First 4096 bytes as text (LF line ends, control characters replaced, authentication
    /// secrets masked). Display as text only.
    pub raw: String,
    /// The message is longer than `raw`.
    pub raw_truncated: bool,
    /// Scheme of the request's authorization (`digest`, `bearer`...).
    pub auth_scheme: Option<String>,
    /// Schemes of the response's challenges.
    pub challenge_schemes: Vec<String>,
    pub bearer: Option<SipBearerTokenInfo>,
    pub bearer_challenge: Option<SipBearerChallengeInfo>,
    /// Host of the OAuth 2.0 / OIDC provider named by the message.
    pub provider: Option<String>,
}

fn message_info(e: SipMessageEntry) -> SipMessageInfo {
    SipMessageInfo {
        id: e.id,
        ts_us: convert::us(e.ts),
        source: Endpoint::new(e.src_ip, e.source),
        src_port: e.src_port,
        destination: Endpoint::new(e.dst_ip, e.destination),
        dst_port: e.dst_port,
        transport: e.transport,
        kind: if e.kind == "request" {
            SipMessageKind::Request
        } else {
            SipMessageKind::Response
        },
        method: e.method,
        status: e.status,
        reason: e.reason,
        request_uri: e.request_uri,
        call_id: e.call_id,
        from_uri: e.from_uri,
        to_uri: e.to_uri,
        cseq: e.cseq,
        user_agent: e.software,
        scanner: e.scanner,
        auth_user: e.auth_user,
        size: e.size,
        raw: e.raw,
        raw_truncated: e.raw_truncated,
        auth_scheme: e.auth_scheme,
        challenge_schemes: e.challenge_schemes,
        bearer: e.bearer.map(bearer_info),
        bearer_challenge: e.bearer_challenge.map(challenge_info),
        provider: e.provider,
    }
}

/// One media stream announced in the SDP of a dialog, with the UDP flows of its address and port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipMediaInfo {
    /// `audio`, `video`...
    pub media: String,
    pub address: Endpoint,
    /// 0 for a refused media (never joined to flows).
    pub port: u16,
    pub proto: String,
    pub codecs: Vec<String>,
    /// `sendrecv`, `sendonly`, `recvonly`, `inactive`.
    pub direction: Option<String>,
    /// Sender of the first SDP announcing it.
    pub offered_by: String,
    pub offer_ts_us: i64,
    /// UDP flows with this address and port during the dialog.
    pub flow_count: u64,
    /// Packets and bytes of those flows, whole (a flow that carries several calls counts for each).
    pub packets: u64,
    pub bytes: u64,
    /// The joined flow that started first, for a link to the flow.
    pub first_flow_id: Option<u64>,
    /// RTP streams (SSRC) of those flows that belong to this dialog, with their exact packets and
    /// bytes; `null` when the flows had none (not RTP, not followed, or a session imported
    /// before): `packets` and `bytes` then stand.
    pub rtp_streams: Option<u64>,
    pub rtp_packets: Option<u64>,
    pub rtp_bytes: Option<u64>,
}

fn media_info(m: SipMediaEntry) -> SipMediaInfo {
    SipMediaInfo {
        media: m.media,
        address: Endpoint::new(m.ip, m.address),
        port: m.port,
        proto: m.proto,
        codecs: m.codecs,
        direction: m.direction,
        offered_by: m.offered_by.to_string(),
        offer_ts_us: convert::us(m.offer_ts),
        flow_count: m.flow_count,
        packets: m.packets,
        bytes: m.bytes,
        first_flow_id: m.first_flow_id,
        rtp_streams: m.rtp_streams,
        rtp_packets: m.rtp_packets,
        rtp_bytes: m.rtp_bytes,
    }
}

/// One dialog (Call-ID), folded over the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipDialogInfo {
    /// Row id (key of the list).
    pub id: i64,
    pub call_id: String,
    pub dialog_type: SipDialogType,
    /// `INVITE`, `REGISTER`, `OPTIONS`...; `UNKNOWN` when only responses were seen.
    pub method: String,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
    /// Sender of the first request.
    pub client: Endpoint,
    pub client_port: u16,
    pub server: Endpoint,
    pub server_port: u16,
    pub transport: String,
    pub from_name: Option<String>,
    pub from_uri: Option<String>,
    pub to_name: Option<String>,
    pub to_uri: Option<String>,
    pub contact: Option<String>,
    pub user_agent: Option<String>,
    pub server_agent: Option<String>,
    /// Counters of the whole session (also under a time range).
    pub requests: u64,
    pub responses: u64,
    pub invite_ts_us: Option<i64>,
    pub ringing_ts_us: Option<i64>,
    pub answer_ts_us: Option<i64>,
    pub bye_ts_us: Option<i64>,
    pub cancelled: bool,
    pub final_status: Option<u16>,
    pub final_reason: Option<String>,
    pub state: SipDialogState,
    /// Answered calls: BYE - answer (`completed`), else last message - answer (`answered`).
    pub duration_us: Option<i64>,
    pub auth_user: Option<String>,
    /// A 401 / 407 challenge was seen.
    pub challenged: bool,
    pub scanner: Option<String>,
    pub media: Vec<SipMediaInfo>,
    pub auth: SipDialogAuth,
}

fn dialog_info(e: SipDialogEntry) -> SipDialogInfo {
    let us = |v: Option<i64>| v.map(convert::us);
    SipDialogInfo {
        id: e.id,
        dialog_type: SipDialogType::of_method(&e.method),
        call_id: e.call_id,
        method: e.method,
        first_ts_us: convert::us(e.first_ts),
        last_ts_us: convert::us(e.last_ts),
        client: Endpoint::new(e.client_ip, e.client),
        client_port: e.client_port,
        server: Endpoint::new(e.server_ip, e.server),
        server_port: e.server_port,
        transport: e.transport,
        from_name: e.from_name,
        from_uri: e.from_uri,
        to_name: e.to_name,
        to_uri: e.to_uri,
        contact: e.contact,
        user_agent: e.user_agent,
        server_agent: e.server_agent,
        requests: e.requests,
        responses: e.responses,
        invite_ts_us: us(e.invite_ts),
        ringing_ts_us: us(e.ringing_ts),
        answer_ts_us: us(e.answer_ts),
        bye_ts_us: us(e.bye_ts),
        cancelled: e.cancelled,
        final_status: e.final_status,
        final_reason: e.final_reason,
        state: SipDialogState::from_stored(&e.state),
        duration_us: e.duration_ns.map(|d| d / 1000),
        auth_user: e.auth_user,
        challenged: e.challenged,
        scanner: e.scanner,
        media: e.media.into_iter().map(media_info).collect(),
        auth: SipDialogAuth {
            scheme: e.auth_scheme,
            provider: e.auth_provider,
            token: e.auth.bearer.map(bearer_info),
            challenge: e.auth.challenge.map(challenge_info),
            challenge_schemes: e.auth.challenge_schemes,
            provider_links: e.provider_links.into_iter().map(link_info).collect(),
        },
    }
}

/// One entry of a ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipNameCount {
    pub name: String,
    pub count: u64,
}

/// One status code of the ranking, with one of its reason phrases (the smallest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipStatusCount {
    pub status: u16,
    pub reason: String,
    pub count: u64,
}

/// One user agent of the ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipAgentCount {
    pub name: String,
    /// Scanning tool named by this user agent.
    pub scanner: Option<String>,
    pub count: u64,
}

/// Calls in one state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipStateCount {
    pub state: SipDialogState,
    pub count: u64,
}

/// `GET /sip/stats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipStats {
    pub messages: u64,
    pub requests: u64,
    pub responses: u64,
    /// Messages whose user agent names a scanning tool.
    pub scanner_messages: u64,
    /// Distinct sending addresses.
    pub senders: u64,
    /// Distinct user agents.
    pub user_agents: u64,
    /// Dialogs (overlapping the range under a range).
    pub dialogs: u64,
    /// True while the end-of-import step that builds the dialogs has not run (a session served
    /// read-only before its steps, a failed step): `dialogs`, `calls` and `registrations` are 0
    /// without meaning that there are none.
    pub dialogs_pending: bool,
    pub calls: u64,
    /// Calls by state.
    pub call_states: Vec<SipStateCount>,
    pub registrations: u64,
    /// Total duration of the completed calls, microseconds.
    pub call_duration_us: i64,
    /// Requests per method, at most 10.
    pub methods: Vec<SipNameCount>,
    /// Most frequent response codes, at most 10.
    pub statuses: Vec<SipStatusCount>,
    /// Most frequent user agents, at most 10.
    pub top_user_agents: Vec<SipAgentCount>,
    /// TLS sessions to the SIP ports of TLS and secure WebSocket (5061, 7443): SIP not readable
    /// without decryption (seen in the TLS view).
    pub encrypted_sessions: u64,
}

/// One scanning tool seen from one address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SipScannerInfo {
    pub tool: String,
    pub address: Endpoint,
    pub messages: u64,
    /// Distinct methods sent.
    pub methods: Vec<String>,
    /// Distinct destination addresses.
    pub targets: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

fn scanner_info(e: SipScannerEntry) -> SipScannerInfo {
    SipScannerInfo {
        tool: e.tool,
        address: Endpoint::new(e.ip, e.address),
        messages: e.messages,
        methods: e.methods,
        targets: e.targets,
        first_ts_us: convert::us(e.first_ts),
        last_ts_us: convert::us(e.last_ts),
    }
}

#[derive(Debug, Default, Deserialize)]
struct DialogsQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    #[serde(rename = "type")]
    dialog_type: Option<SipDialogType>,
    state: Option<SipDialogState>,
    /// Text in the Call-ID, From, To, user agents or user name.
    q: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct MessagesQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    kind: Option<SipMessageKind>,
    method: Option<String>,
    call_id: Option<String>,
    src: Option<IpAddr>,
    /// Exact user agent.
    agent: Option<String>,
    /// `true`: only the messages of scanners.
    scanner: Option<bool>,
    /// Text in the Call-ID, From, To, request URI or user agent.
    q: Option<String>,
}

/// A text filter: trimmed, `None` when empty, 400 when too long.
fn text(name: &str, v: Option<String>) -> Result<Option<String>, ApiError> {
    match v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(s) if s.len() > MAX_FILTER_LEN => {
            Err(ApiError::BadRequest(format!("{name}: too long")))
        }
        other => Ok(other),
    }
}

async fn stats(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiRange(range): ApiRange,
) -> Result<Json<SipStats>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let r = sip::stats(session.conn(), TOP_LIMIT, range)?;
        Ok(SipStats {
            messages: r.messages,
            requests: r.requests,
            responses: r.responses,
            scanner_messages: r.scanner_messages,
            senders: r.senders,
            user_agents: r.agents,
            dialogs: r.dialogs,
            dialogs_pending: r.dialogs_pending,
            calls: r.calls,
            call_states: r
                .call_states
                .into_iter()
                .map(|(state, count)| SipStateCount {
                    state: SipDialogState::from_stored(&state),
                    count,
                })
                .collect(),
            registrations: r.registrations,
            call_duration_us: r.call_duration_ns / 1000,
            methods: r
                .methods
                .into_iter()
                .map(|(name, count)| SipNameCount { name, count })
                .collect(),
            statuses: r
                .statuses
                .into_iter()
                .map(|(status, reason, count)| SipStatusCount {
                    status,
                    reason,
                    count,
                })
                .collect(),
            top_user_agents: r
                .top_agents
                .into_iter()
                .map(|(name, scanner, count)| SipAgentCount {
                    name,
                    scanner,
                    count,
                })
                .collect(),
            encrypted_sessions: r.encrypted_sessions,
        })
    })
    .await
    .map(Json)
}

async fn dialogs(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<DialogsQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<SipDialogInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let mut filter = SipDialogFilter {
        kind: query.dialog_type.map(SipDialogType::store),
        state: query.state.map(|s| s.as_str().to_owned()),
        q: text("q", query.q)?,
        range: None,
    };
    let request = PageRequest {
        limit: query.limit.unwrap_or(0),
        cursor: query.cursor,
    };
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        filter.range = range.resolve(&session)?;
        let conn = session.conn();
        let page = sip::dialogs_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(dialog_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(sip::count_dialogs(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn messages(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<MessagesQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<SipMessageInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let mut filter = SipMessageFilter {
        kind: query.kind.map(|k| k.as_str().to_owned()),
        method: text("method", query.method)?.map(|m| m.to_ascii_uppercase()),
        call_id: text("call_id", query.call_id)?,
        src: query.src,
        software: text("agent", query.agent)?,
        scanner: query.scanner.unwrap_or(false),
        q: text("q", query.q)?,
        range: None,
    };
    let request = PageRequest {
        limit: query.limit.unwrap_or(0),
        cursor: query.cursor,
    };
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        filter.range = range.resolve(&session)?;
        let conn = session.conn();
        let page = sip::messages_page(conn, &filter, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(message_info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(sip::count_messages(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn scanners(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiRange(range): ApiRange,
) -> Result<Json<Vec<SipScannerInfo>>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let rows = sip::scanners(session.conn(), SCANNER_LIMIT, range)?;
        Ok(rows.into_iter().map(scanner_info).collect())
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod tests;
