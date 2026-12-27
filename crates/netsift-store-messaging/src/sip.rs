//! Rows, end-of-import step and read queries of the SIP analyzer (`sip_messages`,
//! `sip_dialogs`, `sip_media`).
//!
//! Messages are written as they come. Dialogs (one per Call-ID) and their media are built by the
//! step `sip` ([`finalize`]) once every message is stored: the messages of one Call-ID cross flows
//! and shards. The step reads them in a total order (`call_id`, `ts`, source, `CSeq`, kind, raw
//! text), so the result does not depend on arrival order nor on the shard count.
//!
//! Under a time range (ADR-030, `docs/specs/sip.md`): messages are point records (`ts`),
//! dialogs are folded rows (overlap of `first_ts` / `last_ts`, counters of the session). The
//! step also counts the messages by time bucket for the statistics ([`buckets`], P6.5).

pub(crate) mod buckets;

use std::net::IpAddr;

use rusqlite::types::Value;
use rusqlite::{Connection, params};

use crate::error::Result;
use crate::query::EndpointInfo;
use crate::query::{Conditions, Keyset, Page, PageRequest, keyset_page};
use crate::range::{PointSql, TimeRange, query_ranged, query_row_ranged, where_overlap};
use crate::records::conversion;

/// Media kept per dialog.
pub const MAX_DIALOG_MEDIA: usize = 16;
/// RTP flows may outlive the dialog's last message by this much (ns) and still be joined.
pub const RTP_GRACE_NS: i64 = 10_000_000_000;
/// Distinct methods listed per scanner.
const MAX_SCANNER_METHODS: u32 = 16;
/// Distinct senders whose first software is remembered per dialog.
const MAX_AGENTS: usize = 8;

fn ip(raw: &str, col: usize) -> rusqlite::Result<IpAddr> {
    raw.parse().map_err(|e| conversion(col, e))
}

fn json_strings(raw: Option<String>, col: usize) -> rusqlite::Result<Vec<String>> {
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => serde_json::from_str(&raw).map_err(|e| conversion(col, e)),
    }
}

fn unsigned(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn signed(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// `%q%` with LIKE wildcards escaped; `None` for an empty search.
fn like_pattern(q: Option<&str>) -> Option<String> {
    let q = q.map(str::trim).filter(|q| !q.is_empty())?;
    let mut out = String::with_capacity(q.len() + 2);
    out.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    Some(out)
}

/// One media description of an SDP body, as stored in `sip_messages.media`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipMediaDesc {
    /// `audio`, `video`...
    pub media: String,
    /// Media address (its own `c=`, else the session's), when known.
    pub ip: Option<IpAddr>,
    pub port: u16,
    pub proto: String,
    pub codecs: Vec<String>,
    pub direction: Option<String>,
}

/// Claims of a bearer token (JWT) that are not secrets, as read by the analyzer: never verified.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SipTokenClaims {
    pub alg: Option<String>,
    pub typ: Option<String>,
    pub iss: Option<String>,
    pub aud: Vec<String>,
    pub azp: Option<String>,
    pub sub: Option<String>,
    pub preferred_username: Option<String>,
    pub scope: Option<String>,
    /// Seconds since the Unix epoch, as in the token.
    pub exp: Option<i64>,
    pub iat: Option<i64>,
}

/// What a bearer token of a request was, without the token (`sip_messages.bearer`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SipBearerInfo {
    /// `Authorization` or `Proxy-Authorization`.
    pub header: String,
    /// A JWT whose claims were read.
    pub jwt: bool,
    /// Length of the token, in bytes.
    pub length: u64,
    /// Cut by the parser bound or the end of the message.
    pub cut: bool,
    pub claims: Option<SipTokenClaims>,
}

/// Parameters of a `Bearer` challenge (RFC 8898), none secret (`sip_messages.bearer_challenge`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SipBearerChallenge {
    pub realm: Option<String>,
    pub scope: Option<String>,
    pub authz_server: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

fn opt_text(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(str::to_owned)
}

impl SipTokenClaims {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "alg": self.alg, "typ": self.typ, "iss": self.iss, "aud": self.aud,
            "azp": self.azp, "sub": self.sub, "preferred_username": self.preferred_username,
            "scope": self.scope, "exp": self.exp, "iat": self.iat,
        })
    }

    fn from_json(v: &serde_json::Value) -> Self {
        Self {
            alg: opt_text(v, "alg"),
            typ: opt_text(v, "typ"),
            iss: opt_text(v, "iss"),
            aud: v
                .get("aud")
                .and_then(|a| a.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
            azp: opt_text(v, "azp"),
            sub: opt_text(v, "sub"),
            preferred_username: opt_text(v, "preferred_username"),
            scope: opt_text(v, "scope"),
            exp: v.get("exp").and_then(serde_json::Value::as_i64),
            iat: v.get("iat").and_then(serde_json::Value::as_i64),
        }
    }

    /// The user named by the token: `preferred_username`, else `sub`.
    pub fn user(&self) -> Option<&str> {
        self.preferred_username.as_deref().or(self.sub.as_deref())
    }
}

impl SipBearerInfo {
    fn to_json(&self) -> String {
        serde_json::json!({
            "header": self.header, "jwt": self.jwt, "length": self.length, "cut": self.cut,
            "claims": self.claims.as_ref().map(SipTokenClaims::to_json),
        })
        .to_string()
    }

    /// Inverse of [`Self::to_json`]; `None` for anything else.
    pub fn parse(raw: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        Some(Self {
            header: opt_text(&v, "header")?,
            jwt: v
                .get("jwt")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            length: v
                .get("length")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            cut: v
                .get("cut")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            claims: v
                .get("claims")
                .filter(|c| c.is_object())
                .map(SipTokenClaims::from_json),
        })
    }
}

impl SipBearerChallenge {
    fn to_json(&self) -> String {
        serde_json::json!({
            "realm": self.realm, "scope": self.scope, "authz_server": self.authz_server,
            "error": self.error, "error_description": self.error_description,
        })
        .to_string()
    }

    /// Inverse of [`Self::to_json`]; `None` for anything else.
    pub fn parse(raw: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        v.is_object().then(|| Self {
            realm: opt_text(&v, "realm"),
            scope: opt_text(&v, "scope"),
            authz_server: opt_text(&v, "authz_server"),
            error: opt_text(&v, "error"),
            error_description: opt_text(&v, "error_description"),
        })
    }
}

/// Authentication of a dialog (`sip_dialogs.auth_info`): the first bearer token and Bearer
/// challenge of its messages, and the schemes of its challenges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SipDialogAuthInfo {
    pub bearer: Option<SipBearerInfo>,
    pub challenge: Option<SipBearerChallenge>,
    pub challenge_schemes: Vec<String>,
}

impl SipDialogAuthInfo {
    fn is_empty(&self) -> bool {
        self.bearer.is_none() && self.challenge.is_none() && self.challenge_schemes.is_empty()
    }

    fn to_json(&self) -> String {
        let parse = |s: String| serde_json::from_str::<serde_json::Value>(&s).unwrap_or_default();
        serde_json::json!({
            "bearer": self.bearer.as_ref().map(|b| parse(b.to_json())),
            "challenge": self.challenge.as_ref().map(|c| parse(c.to_json())),
            "challenge_schemes": self.challenge_schemes,
        })
        .to_string()
    }

    /// Inverse of [`Self::to_json`]; empty for anything else.
    pub fn parse(raw: &str) -> Self {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) else {
            return Self::default();
        };
        let sub = |k: &str| v.get(k).filter(|x| x.is_object()).map(ToString::to_string);
        Self {
            bearer: sub("bearer").and_then(|s| SipBearerInfo::parse(&s)),
            challenge: sub("challenge").and_then(|s| SipBearerChallenge::parse(&s)),
            challenge_schemes: v
                .get("challenge_schemes")
                .and_then(|a| a.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

/// One SIP message emitted by the analyzer. `Debug` never prints the raw text.
#[derive(Clone, PartialEq, Eq)]
pub struct SipRow {
    pub ts: i64,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    /// `udp` or `tcp`.
    pub transport: String,
    pub flow_id: Option<i64>,
    /// `request` or `response`.
    pub kind: String,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub request_uri: Option<String>,
    pub call_id: Option<String>,
    pub from_name: Option<String>,
    pub from_uri: Option<String>,
    pub from_tag: Option<String>,
    pub to_name: Option<String>,
    pub to_uri: Option<String>,
    pub to_tag: Option<String>,
    pub cseq: Option<u32>,
    pub user_agent: Option<String>,
    pub server: Option<String>,
    pub scanner: Option<String>,
    pub contact: Option<String>,
    pub via: Option<String>,
    pub expires: Option<u32>,
    pub content_type: Option<String>,
    pub auth_user: Option<String>,
    pub auth_realm: Option<String>,
    pub challenge_realm: Option<String>,
    /// Scheme of the request's `Authorization` / `Proxy-Authorization`, lower case.
    pub auth_scheme: Option<String>,
    /// Distinct schemes of the challenges, lower case, sorted.
    pub challenge_schemes: Vec<String>,
    pub bearer: Option<SipBearerInfo>,
    pub bearer_challenge: Option<SipBearerChallenge>,
    /// Host of the OAuth 2.0 / OIDC provider named by the message.
    pub provider: Option<String>,
    pub media: Vec<SipMediaDesc>,
    pub size: u64,
    pub raw: String,
    pub raw_truncated: bool,
}

impl std::fmt::Debug for SipRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SipRow")
            .field("ts", &self.ts)
            .field("src", &(self.src_ip, self.src_port))
            .field("dst", &(self.dst_ip, self.dst_port))
            .field("kind", &self.kind)
            .field("method", &self.method)
            .field("status", &self.status)
            .field("call_id", &self.call_id)
            .field("size", &self.size)
            .field("raw", &format_args!("<{} bytes>", self.raw.len()))
            .finish_non_exhaustive()
    }
}

impl SipMediaDesc {
    /// `[media, ip, port, proto, [codecs], direction]`.
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!([
            self.media,
            self.ip.map(|ip| ip.to_string()),
            self.port,
            self.proto,
            self.codecs,
            self.direction
        ])
    }

    /// Inverse of [`Self::to_json`]; `None` for anything else.
    fn from_json(v: &serde_json::Value) -> Option<Self> {
        let a = v.as_array()?;
        let text = |i: usize| a.get(i).and_then(|v| v.as_str()).map(str::to_owned);
        Some(Self {
            media: text(0)?,
            ip: text(1).and_then(|ip| ip.parse().ok()),
            port: u16::try_from(a.get(2)?.as_u64()?).ok()?,
            proto: text(3)?,
            codecs: a
                .get(4)?
                .as_array()?
                .iter()
                .filter_map(|c| c.as_str().map(str::to_owned))
                .collect(),
            direction: text(5),
        })
    }

    /// The media of a stored `sip_messages.media` value.
    fn parse_list(raw: &str) -> Vec<Self> {
        serde_json::from_str::<serde_json::Value>(raw)
            .ok()
            .and_then(|v| {
                v.as_array()
                    .map(|a| a.iter().filter_map(Self::from_json).collect())
            })
            .unwrap_or_default()
    }
}

netsift_store_core::write_record!(SipRow, "sip_messages");

impl SipRow {
    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        let media = if self.media.is_empty() {
            None
        } else {
            let list: Vec<serde_json::Value> =
                self.media.iter().map(SipMediaDesc::to_json).collect();
            Some(serde_json::Value::Array(list).to_string())
        };
        conn.prepare_cached(
            "INSERT INTO sip_messages \
             (ts, src_ip, src_port, dst_ip, dst_port, transport, flow_id, kind, method, status, \
              reason, request_uri, call_id, from_name, from_uri, from_tag, to_name, to_uri, \
              to_tag, cseq, user_agent, server, software, scanner, contact, via, expires, \
              content_type, auth_user, auth_realm, challenge_realm, media, size, raw, \
              raw_truncated, auth_scheme, challenge_schemes, bearer, bearer_challenge, provider) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
                     ?18, ?19, ?20, ?21, ?22, coalesce(?21, ?22), ?23, ?24, ?25, ?26, ?27, ?28, \
                     ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39)",
        )?
        .execute(params![
            self.ts,
            self.src_ip.to_string(),
            self.src_port,
            self.dst_ip.to_string(),
            self.dst_port,
            self.transport,
            self.flow_id,
            self.kind,
            self.method,
            self.status,
            self.reason,
            self.request_uri,
            self.call_id,
            self.from_name,
            self.from_uri,
            self.from_tag,
            self.to_name,
            self.to_uri,
            self.to_tag,
            self.cseq,
            self.user_agent,
            self.server,
            self.scanner,
            self.contact,
            self.via,
            self.expires,
            self.content_type,
            self.auth_user,
            self.auth_realm,
            self.challenge_realm,
            media,
            signed(self.size),
            self.raw,
            self.raw_truncated,
            self.auth_scheme,
            (!self.challenge_schemes.is_empty()).then(|| self.challenge_schemes.join(",")),
            self.bearer.as_ref().map(SipBearerInfo::to_json),
            self.bearer_challenge
                .as_ref()
                .map(SipBearerChallenge::to_json),
            self.provider,
        ])?;
        Ok(())
    }

    /// Rough heap size, for the writer's batch accounting.
    pub fn approx_size(&self) -> usize {
        let opt = |v: &Option<String>| v.as_ref().map_or(0, String::len);
        240 + self.raw.len()
            + opt(&self.method)
            + opt(&self.reason)
            + opt(&self.request_uri)
            + opt(&self.call_id)
            + opt(&self.from_name)
            + opt(&self.from_uri)
            + opt(&self.from_tag)
            + opt(&self.to_name)
            + opt(&self.to_uri)
            + opt(&self.to_tag)
            + opt(&self.user_agent)
            + opt(&self.server)
            + opt(&self.contact)
            + opt(&self.via)
            + opt(&self.content_type)
            + opt(&self.auth_user)
            + opt(&self.auth_realm)
            + opt(&self.challenge_realm)
            + opt(&self.provider)
            + self.bearer.as_ref().map_or(0, |_| 512)
            + self.bearer_challenge.as_ref().map_or(0, |_| 256)
            + self.media.len() * 96
    }
}

/// One run of RTP packets of a UDP flow (`sip_rtp_runs`), see `netsift_analyze::sip::rtp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipRtpRunRow {
    pub flow_id: i64,
    pub ssrc: u32,
    pub payload_type: u8,
    pub first_ts: i64,
    pub last_ts: i64,
    pub packets: u64,
    pub bytes: u64,
}

netsift_store_core::write_record!(SipRtpRunRow, "sip_rtp_runs");

impl SipRtpRunRow {
    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        conn.prepare_cached(
            "INSERT INTO sip_rtp_runs (flow_id, ssrc, payload_type, first_ts, last_ts, packets, \
             bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?
        .execute(params![
            self.flow_id,
            self.ssrc,
            self.payload_type,
            self.first_ts,
            self.last_ts,
            signed(self.packets),
            signed(self.bytes),
        ])?;
        Ok(())
    }
}

// ---- end-of-import step ------------------------------------------------------------------------

/// What the step reads of one message.
struct Msg {
    ts: i64,
    src_ip: String,
    src_port: i64,
    dst_ip: String,
    dst_port: i64,
    transport: String,
    request: bool,
    method: Option<String>,
    status: Option<i64>,
    reason: Option<String>,
    from_name: Option<String>,
    from_uri: Option<String>,
    to_name: Option<String>,
    to_uri: Option<String>,
    contact: Option<String>,
    software: Option<String>,
    scanner: Option<String>,
    auth_user: Option<String>,
    media: Option<String>,
    auth_scheme: Option<String>,
    challenge_schemes: Option<String>,
    bearer: Option<String>,
    bearer_challenge: Option<String>,
    provider: Option<String>,
}

/// One dialog being folded.
#[allow(clippy::struct_excessive_bools)] // Flags of a fold, set once each.
#[derive(Default)]
struct Dialog {
    call_id: String,
    first_ts: i64,
    last_ts: i64,
    /// First request (else first message): defines client and server.
    first: Option<Msg>,
    first_is_request: bool,
    has_invite: bool,
    first_method: Option<String>,
    requests: i64,
    responses: i64,
    invite_ts: Option<i64>,
    ringing_ts: Option<i64>,
    answer: Option<(i64, i64, Option<String>)>,
    bye_ts: Option<i64>,
    cancelled: bool,
    /// Last final response to an INVITE, and to any method.
    invite_final: Option<(i64, Option<String>)>,
    last_final: Option<(i64, Option<String>)>,
    agents: Vec<(String, String)>,
    auth_user: Option<String>,
    challenged: bool,
    scanner: Option<String>,
    media: Vec<(SipMediaDesc, String, i64)>,
    /// Schemes of the requests' authorizations seen (lower case).
    auth_schemes: Vec<String>,
    provider: Option<String>,
    auth: SipDialogAuthInfo,
}

/// Distinct schemes remembered per dialog.
const MAX_SCHEMES: usize = 4;

/// Result of a folded dialog.
struct Outcome {
    method: String,
    state: &'static str,
    /// Final status code and reason.
    final_: Option<(i64, Option<String>)>,
    duration: Option<i64>,
}

impl Outcome {
    fn new(
        method: String,
        state: &'static str,
        final_: Option<(i64, Option<String>)>,
        duration: Option<i64>,
    ) -> Self {
        Self {
            method,
            state,
            final_,
            duration,
        }
    }
}

impl Dialog {
    fn add(&mut self, m: Msg) {
        if self.first.is_none() {
            self.first_ts = m.ts;
        }
        self.last_ts = self.last_ts.max(m.ts);
        let method = m.method.as_deref().unwrap_or_default();
        if m.request {
            self.requests += 1;
            if self.first_method.is_none() {
                self.first_method.clone_from(&m.method);
            }
            match method {
                "INVITE" => {
                    self.has_invite = true;
                    self.invite_ts.get_or_insert(m.ts);
                }
                "BYE" => {
                    self.bye_ts.get_or_insert(m.ts);
                }
                "CANCEL" => self.cancelled = true,
                _ => {}
            }
            if self.auth_user.is_none() {
                self.auth_user.clone_from(&m.auth_user);
            }
        } else {
            self.responses += 1;
            let status = m.status.unwrap_or_default();
            let invite = method == "INVITE";
            if invite && (status == 180 || status == 183) {
                self.ringing_ts.get_or_insert(m.ts);
            }
            if invite && (200..300).contains(&status) && self.answer.is_none() {
                self.answer = Some((m.ts, status, m.reason.clone()));
            }
            if status == 401 || status == 407 {
                self.challenged = true;
            }

            if status >= 200 {
                if invite {
                    self.invite_final = Some((status, m.reason.clone()));
                }
                self.last_final = Some((status, m.reason.clone()));
            }
        }
        if let Some(sw) = &m.software
            && self.agents.len() < MAX_AGENTS
            && !self.agents.iter().any(|(ip, _)| *ip == m.src_ip)
        {
            self.agents.push((m.src_ip.clone(), sw.clone()));
        }
        self.add_auth(&m);
        if let Some(s) = &m.scanner
            && self.scanner.as_ref().is_none_or(|cur| s > cur)
        {
            self.scanner = Some(s.clone());
        }
        if let Some(raw) = &m.media {
            for d in SipMediaDesc::parse_list(raw) {
                if self.media.len() >= MAX_DIALOG_MEDIA {
                    break;
                }
                if d.ip.is_none() {
                    continue;
                }
                let known = self
                    .media
                    .iter()
                    .any(|(x, _, _)| x.media == d.media && x.ip == d.ip && x.port == d.port);
                if !known {
                    self.media.push((d, m.src_ip.clone(), m.ts));
                }
            }
        }
        // The first request wins over a first response (a dialog seen from its middle).
        if self.first.is_none() || (m.request && !self.first_is_request) {
            self.first_is_request = m.request;
            self.first = Some(m);
        }
    }

    /// Method, state, final status and duration of the folded dialog.
    fn outcome(&self) -> Outcome {
        if self.has_invite {
            let method = "INVITE".to_owned();
            if let Some((ts, status, reason)) = &self.answer {
                let final_ = Some((*status, reason.clone()));
                return match self.bye_ts.filter(|b| b >= ts) {
                    Some(bye) => Outcome::new(method, "completed", final_, Some(bye - ts)),
                    None => Outcome::new(method, "answered", final_, Some(self.last_ts - ts)),
                };
            }
            let final_ = self.invite_final.clone();
            let state = match final_.as_ref().map(|(s, _)| *s) {
                _ if self.cancelled => "cancelled",
                Some(487) => "cancelled",
                Some(s) if s >= 300 => "rejected",
                _ => "no-answer",
            };
            return Outcome::new(method, state, final_, None);
        }
        let method = self
            .first_method
            .clone()
            .unwrap_or_else(|| "UNKNOWN".to_owned());
        let final_ = self.last_final.clone();
        let state = match final_.as_ref().map(|(s, _)| *s) {
            Some(s) if (200..300).contains(&s) => "ok",
            Some(_) => "rejected",
            None => "no-answer",
        };
        Outcome::new(method, state, final_, None)
    }

    /// Authentication of a message: schemes and bearer token of a request, Bearer challenge and
    /// schemes of a response, provider.
    fn add_auth(&mut self, m: &Msg) {
        if self.provider.is_none() {
            self.provider.clone_from(&m.provider);
        }
        if m.request {
            // A session imported before 4200 has no scheme: a Digest user name tells it.
            let scheme = m
                .auth_scheme
                .clone()
                .or_else(|| m.auth_user.as_ref().map(|_| "digest".to_owned()));
            if let Some(scheme) = scheme
                && !self.auth_schemes.contains(&scheme)
                && self.auth_schemes.len() < MAX_SCHEMES
            {
                self.auth_schemes.push(scheme);
            }
            if self.auth.bearer.is_none() {
                self.auth.bearer = m.bearer.as_deref().and_then(SipBearerInfo::parse);
            }
            return;
        }
        // The first challenge, replaced by a later one that tells an error (a refused token).
        if let Some(c) = m
            .bearer_challenge
            .as_deref()
            .and_then(SipBearerChallenge::parse)
            && (self.auth.challenge.is_none() || c.error.is_some())
        {
            self.auth.challenge = Some(c);
        }
        for scheme in m
            .challenge_schemes
            .as_deref()
            .unwrap_or_default()
            .split(',')
        {
            if !scheme.is_empty()
                && !self.auth.challenge_schemes.iter().any(|s| s == scheme)
                && self.auth.challenge_schemes.len() < MAX_SCHEMES
            {
                self.auth.challenge_schemes.push(scheme.to_owned());
            }
        }
    }

    /// The scheme of the dialog: `bearer` over `digest` over any other one seen.
    fn auth_scheme(&self) -> Option<&str> {
        ["bearer", "digest"]
            .into_iter()
            .find(|s| self.auth_schemes.iter().any(|x| x == s))
            .or_else(|| self.auth_schemes.first().map(String::as_str))
    }

    fn write(mut self, conn: &Connection) -> Result<()> {
        self.auth.challenge_schemes.sort();
        let auth_info = (!self.auth.is_empty()).then(|| self.auth.to_json());
        let auth_scheme = self.auth_scheme().map(str::to_owned);
        let Some(first) = &self.first else {
            return Ok(());
        };
        let Outcome {
            method,
            state,
            final_,
            duration,
        } = self.outcome();
        let agent_of = |client: bool| {
            self.agents
                .iter()
                .find(|(ip, _)| (*ip == first.src_ip) == client)
                .map(|(_, sw)| sw.clone())
        };
        conn.prepare_cached(
            "INSERT INTO sip_dialogs \
             (call_id, method, first_ts, last_ts, client_ip, client_port, server_ip, server_port, \
              transport, from_name, from_uri, to_name, to_uri, contact, user_agent, server_agent, \
              requests, responses, invite_ts, ringing_ts, answer_ts, bye_ts, cancelled, \
              final_status, final_reason, state, duration_ns, auth_user, challenged, scanner, \
              media_count, auth_scheme, auth_provider, auth_info) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
                     ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, \
                     ?33, ?34)",
        )?
        .execute(params![
            self.call_id,
            method,
            self.first_ts,
            self.last_ts,
            first.src_ip,
            first.src_port,
            first.dst_ip,
            first.dst_port,
            first.transport,
            first.from_name,
            first.from_uri,
            first.to_name,
            first.to_uri,
            first.contact,
            agent_of(true),
            agent_of(false),
            self.requests,
            self.responses,
            self.invite_ts,
            self.ringing_ts,
            self.answer.as_ref().map(|(ts, _, _)| *ts),
            self.bye_ts,
            self.cancelled,
            final_.as_ref().map(|(s, _)| *s),
            final_.and_then(|(_, r)| r),
            state,
            duration,
            self.auth_user,
            self.challenged,
            self.scanner,
            i64::try_from(self.media.len()).unwrap_or(0),
            auth_scheme,
            self.provider,
            auth_info,
        ])?;
        let dialog = conn.last_insert_rowid();
        let mut insert = conn.prepare_cached(
            "INSERT INTO sip_media \
             (dialog_id, media, ip, port, proto, codecs, direction, offered_by, offer_ts) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT DO NOTHING",
        )?;
        for (d, by, ts) in &self.media {
            let Some(addr) = d.ip else { continue };
            insert.execute(params![
                dialog,
                d.media,
                addr.to_string(),
                d.port,
                d.proto,
                d.codecs.join(","),
                d.direction,
                by,
                ts,
            ])?;
        }
        Ok(())
    }
}

/// End-of-import step `sip` ([`finalize`]), registered in
/// `netsift_store::finalize::SESSION_FINALIZERS` (ADR-014, ADR-036).
pub const FINALIZER: crate::finalize::Finalizer = crate::finalize::Finalizer {
    id: "sip",
    // 2: message counters by time bucket (`sip_bucket_*`, P6.5). 3: reason phrase of the latest
    // response of a status (`sip_bucket_statuses.reason_ts`, 3903). 4: authentication of the
    // dialogs and exact RTP counts of the media (4200, P7.11).
    version: 4,
    // Reads the messages by `sip_messages_call` and the flows by their address indexes.
    after: &["indexes"],
    fills: &[
        "sip_dialogs",
        "sip_media",
        "sip_bucket_agents",
        "sip_bucket_methods",
        "sip_bucket_scanners",
        "sip_bucket_statuses",
    ],
    reads: &["sip_messages", "sip_rtp_runs", "flows"],
    run: finalize,
    // Over the whole session after an append: dialogs pair messages of every call (P6.7).
    incremental: None,
};

/// End-of-import step `sip` ([`FINALIZER`]): rebuilds `sip_dialogs` and
/// `sip_media` from `sip_messages`, then joins each media to the UDP flows of its address and
/// port, then counts the messages by time bucket ([`buckets::build`]). One pass over the messages
/// by the index `(call_id, ts)`, memory bounded by one dialog.
pub(crate) fn finalize(conn: &Connection) -> Result<()> {
    conn.execute_batch("DELETE FROM sip_media; DELETE FROM sip_dialogs;")?;
    let mut stmt = conn.prepare(
        "SELECT call_id, ts, src_ip, src_port, dst_ip, dst_port, transport, kind = 'request', \
         method, status, reason, from_name, from_uri, to_name, to_uri, contact, software, \
         scanner, auth_user, media, auth_scheme, challenge_schemes, bearer, bearer_challenge, \
         provider FROM sip_messages WHERE call_id IS NOT NULL \
         ORDER BY call_id, ts, src_ip, src_port, dst_ip, dst_port, transport, cseq, kind, raw",
    )?;
    let mut rows = stmt.query([])?;
    let mut current: Option<Dialog> = None;
    while let Some(r) = rows.next()? {
        let call_id: String = r.get(0)?;
        let msg = Msg {
            ts: r.get(1)?,
            src_ip: r.get(2)?,
            src_port: r.get(3)?,
            dst_ip: r.get(4)?,
            dst_port: r.get(5)?,
            transport: r.get(6)?,
            request: r.get(7)?,
            method: r.get(8)?,
            status: r.get(9)?,
            reason: r.get(10)?,
            from_name: r.get(11)?,
            from_uri: r.get(12)?,
            to_name: r.get(13)?,
            to_uri: r.get(14)?,
            contact: r.get(15)?,
            software: r.get(16)?,
            scanner: r.get(17)?,
            auth_user: r.get(18)?,
            media: r.get(19)?,
            auth_scheme: r.get(20)?,
            challenge_schemes: r.get(21)?,
            bearer: r.get(22)?,
            bearer_challenge: r.get(23)?,
            provider: r.get(24)?,
        };
        if current.as_ref().is_some_and(|d| d.call_id != call_id)
            && let Some(done) = current.take()
        {
            done.write(conn)?;
        }
        current
            .get_or_insert_with(|| Dialog {
                call_id,
                ..Dialog::default()
            })
            .add(msg);
    }
    if let Some(done) = current {
        done.write(conn)?;
    }
    join_media_flows(conn)?;
    attribute_rtp_runs(conn)?;
    buckets::build(conn)
}

/// Gives each RTP run (`sip_rtp_runs`) to one media of each end of its flow that is announced in
/// a SDP: among the media of that end whose window `[offer, end of the dialog + RTP_GRACE_NS]`
/// overlaps the run, the one announced last before the run started, else the first announced.
/// A flow carrying two calls (port reused within the UDP flow timeout) thus gives each call its
/// own runs (SSRC and time), never the whole flow; the sums go to `rtp_streams`, `rtp_packets`
/// and `rtp_bytes` of the media that got at least one run.
///
/// One pass over the media (grouped by end, in memory) and one over the runs joined to their
/// flow; the result does not depend on the order of the rows (ties broken by media id).
pub(crate) fn attribute_rtp_runs(conn: &Connection) -> Result<()> {
    use std::collections::HashMap;
    /// `(offer, window end, media id)` of the media of one end.
    type EndMedia = Vec<(i64, i64, i64)>;
    let any: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sip_rtp_runs) AND EXISTS (SELECT 1 FROM sip_media WHERE port > 0)",
        [],
        |r| r.get(0),
    )?;
    if !any {
        return Ok(());
    }
    // (ip, port) -> [(offer, window end, media id)], sorted by offer then id.
    let mut ends: HashMap<(String, i64), EndMedia> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT m.id, m.ip, m.port, m.offer_ts, d.last_ts FROM sip_media m \
             JOIN sip_dialogs d ON d.id = m.dialog_id WHERE m.port > 0",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let (id, ip, port, offer, last): (i64, String, i64, i64, i64) =
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
            ends.entry((ip, port)).or_default().push((
                offer,
                last.saturating_add(RTP_GRACE_NS),
                id,
            ));
        }
    }
    for list in ends.values_mut() {
        list.sort_unstable();
    }
    // media id -> (streams, packets, bytes)
    let mut sums: HashMap<i64, (i64, i64, i64)> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT r.first_ts, r.last_ts, r.packets, r.bytes, f.src_ip, f.src_port, f.dst_ip, \
             f.dst_port FROM sip_rtp_runs r JOIN flows f ON f.id = r.flow_id AND f.transport = 17",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let (first, last, packets, bytes): (i64, i64, i64, i64) =
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
            let a: (String, i64) = (r.get(4)?, r.get(5)?);
            let b: (String, i64) = (r.get(6)?, r.get(7)?);
            let both = if a == b { vec![a] } else { vec![a, b] };
            for end in both {
                let Some(list) = ends.get(&end) else { continue };
                let overlapping = list
                    .iter()
                    .filter(|(offer, until, _)| *offer <= last && *until >= first);
                // The last announced before the run started, else the first announced.
                let before = overlapping
                    .clone()
                    .filter(|(offer, _, _)| *offer <= first)
                    .max_by_key(|(offer, _, id)| (*offer, -*id));
                let Some(&(_, _, id)) = before.or_else(|| overlapping.min()) else {
                    continue;
                };
                let e = sums.entry(id).or_default();
                *e = (
                    e.0.saturating_add(1),
                    e.1.saturating_add(packets),
                    e.2.saturating_add(bytes),
                );
            }
        }
    }
    let mut update = conn.prepare(
        "UPDATE sip_media SET rtp_streams = ?2, rtp_packets = ?3, rtp_bytes = ?4 WHERE id = ?1",
    )?;
    let mut ids: Vec<i64> = sums.keys().copied().collect();
    ids.sort_unstable();
    for id in ids {
        if let Some((streams, packets, bytes)) = sums.get(&id) {
            update.execute(params![id, streams, packets, bytes])?;
        }
    }
    Ok(())
}

/// Joins each media of `sip_media` to the UDP flows of its address and port that overlap
/// `[offer, end of the dialog + RTP_GRACE_NS]`, whenever they started (a call seen from its middle
/// only shows a refreshing re-INVITE, long after its RTP began).
///
/// Linear in the flows (plus sorts): the distinct media ends go to a temporary table keyed by
/// `(ip, port)`; the flows that reach an end as destination are found through `flows_service`
/// (`(dst_ip, dst_port, transport)`, exact), those that leave from one by a single pass over the
/// flows with a key lookup in that table (`flows` has no `(src_ip, src_port)` index, and a media
/// gateway may send hundreds of thousands of flows from one address). Candidates and media are
/// then read once each, grouped by end, and each media is answered by binary searches over the
/// flows of its end ([`EndFlows`]), whatever the number of flows that reuse the same port.
pub(crate) fn join_media_flows(conn: &Connection) -> Result<()> {
    let any: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sip_media WHERE port > 0)",
        [],
        |r| r.get(0),
    )?;
    if !any {
        return Ok(());
    }
    conn.execute_batch(
        "DROP TABLE IF EXISTS temp.sip_media_ends; \
         DROP TABLE IF EXISTS temp.sip_media_flows; \
         DROP TABLE IF EXISTS temp.sip_media_join; \
         CREATE TEMP TABLE sip_media_ends (ip TEXT NOT NULL, port INTEGER NOT NULL, \
             PRIMARY KEY (ip, port)) WITHOUT ROWID; \
         INSERT OR IGNORE INTO temp.sip_media_ends SELECT ip, port FROM sip_media WHERE port > 0; \
         CREATE TEMP TABLE sip_media_flows (ip TEXT NOT NULL, port INTEGER NOT NULL, \
             flow_id INTEGER NOT NULL, first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, \
             packets INTEGER NOT NULL, bytes INTEGER NOT NULL); \
         INSERT INTO temp.sip_media_flows \
             SELECT e.ip, e.port, f.id, f.first_ts, f.last_ts, f.packets_fwd + f.packets_rev, \
                    f.bytes_fwd + f.bytes_rev \
             FROM temp.sip_media_ends e JOIN flows f \
                 ON f.dst_ip = e.ip AND f.dst_port = e.port AND f.transport = 17; \
         INSERT INTO temp.sip_media_flows \
             SELECT e.ip, e.port, f.id, f.first_ts, f.last_ts, f.packets_fwd + f.packets_rev, \
                    f.bytes_fwd + f.bytes_rev \
             FROM flows f CROSS JOIN temp.sip_media_ends e \
                 ON e.ip = f.src_ip AND e.port = f.src_port \
             WHERE f.transport = 17 AND NOT (f.dst_ip = f.src_ip AND f.dst_port = f.src_port); \
         CREATE INDEX temp.sip_media_flows_end ON sip_media_flows (ip, port, first_ts, flow_id); \
         CREATE TEMP TABLE sip_media_join (id INTEGER PRIMARY KEY, flow_count INTEGER NOT NULL, \
             packets INTEGER NOT NULL, bytes INTEGER NOT NULL, first_flow_id INTEGER);",
    )?;
    {
        let mut flows = conn.prepare(
            "SELECT ip, port, flow_id, first_ts, last_ts, packets, bytes FROM temp.sip_media_flows \
             ORDER BY ip, port, first_ts, flow_id",
        )?;
        let mut flows = flows.query([])?;
        let mut media = conn.prepare(
            "SELECT m.id, m.ip, m.port, m.offer_ts, d.last_ts FROM sip_media m \
             JOIN sip_dialogs d ON d.id = m.dialog_id WHERE m.port > 0 \
             ORDER BY m.ip, m.port, m.id",
        )?;
        let mut media = media.query([])?;
        let mut insert = conn.prepare(
            "INSERT INTO temp.sip_media_join (id, flow_count, packets, bytes, first_flow_id) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        // Next flow row not yet put in a group, and the group being answered.
        let mut next_flow: Option<(String, i64, [i64; 5])> = read_flow(flows.next()?)?;
        let mut group = EndFlows::default();
        while let Some(m) = media.next()? {
            let (id, ip, port): (i64, String, i64) = (m.get(0)?, m.get(1)?, m.get(2)?);
            let (offer, end): (i64, i64) = (m.get(3)?, m.get(4)?);
            if group
                .key
                .as_ref()
                .is_none_or(|(gi, gp)| (gi.as_str(), *gp) != (ip.as_str(), port))
            {
                // Skip the flows of ends without media, then gather those of this end.
                while next_flow
                    .as_ref()
                    .is_some_and(|(fi, fp, _)| (fi.as_str(), *fp) < (ip.as_str(), port))
                {
                    next_flow = read_flow(flows.next()?)?;
                }
                let mut rows = Vec::new();
                while let Some((fi, fp, v)) = next_flow.take() {
                    if (fi.as_str(), fp) != (ip.as_str(), port) {
                        next_flow = Some((fi, fp, v));
                        break;
                    }
                    rows.push(v);
                    next_flow = read_flow(flows.next()?)?;
                }
                group = EndFlows::new((ip, port), &rows);
            }
            let j = group.overlapping(offer, end.saturating_add(RTP_GRACE_NS));
            insert.execute(params![id, j.count, j.packets, j.bytes, j.first_flow])?;
        }
    }
    conn.execute_batch(
        "UPDATE sip_media SET flow_count = j.flow_count, packets = j.packets, bytes = j.bytes, \
             first_flow_id = j.first_flow_id \
         FROM temp.sip_media_join j WHERE j.id = sip_media.id; \
         DROP TABLE temp.sip_media_join; DROP TABLE temp.sip_media_flows; \
         DROP TABLE temp.sip_media_ends;",
    )?;
    Ok(())
}

/// One candidate flow row: `(ip, port, [flow id, first ts, last ts, packets, bytes])`.
fn read_flow(row: Option<&rusqlite::Row<'_>>) -> Result<Option<(String, i64, [i64; 5])>> {
    let Some(r) = row else { return Ok(None) };
    Ok(Some((
        r.get(0)?,
        r.get(1)?,
        [r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?],
    )))
}

/// Flows overlapping one media.
struct Joined {
    count: i64,
    packets: i64,
    bytes: i64,
    /// The flow that started first.
    first_flow: Option<i64>,
}

/// The flows of one media end, prepared to answer "which flows overlap `[a, b]`" in logarithmic
/// time: a flow overlaps when `first <= b` and `last >= a`, and every flow with `last < a` has
/// `first <= b` (as `a <= b`), so the overlapping ones are those with `first <= b` minus those
/// with `last < a`, counted and summed by prefix sums over both orders.
#[derive(Default)]
struct EndFlows {
    key: Option<(String, i64)>,
    /// Sorted by first ts: first ts, flow id, running max of the last ts.
    firsts: Vec<i64>,
    ids: Vec<i64>,
    max_last: Vec<i64>,
    /// Prefix sums (packets, bytes) in first-ts order, `len + 1` entries.
    by_first: Vec<(i64, i64)>,
    /// Last ts sorted, with the prefix sums (packets, bytes) in that order.
    lasts: Vec<i64>,
    by_last: Vec<(i64, i64)>,
}

impl EndFlows {
    /// `rows`: `[flow id, first ts, last ts, packets, bytes]`, sorted by first ts then id.
    fn new(key: (String, i64), rows: &[[i64; 5]]) -> Self {
        let mut e = Self {
            key: Some(key),
            ..Self::default()
        };
        e.by_first.push((0, 0));
        let mut max_last = i64::MIN;
        for [id, first, last, packets, bytes] in rows {
            e.firsts.push(*first);
            e.ids.push(*id);
            max_last = max_last.max(*last);
            e.max_last.push(max_last);
            let (p, b) = e.by_first.last().copied().unwrap_or_default();
            e.by_first
                .push((p.saturating_add(*packets), b.saturating_add(*bytes)));
        }
        let mut by_last: Vec<(i64, i64, i64)> = rows.iter().map(|r| (r[2], r[3], r[4])).collect();
        by_last.sort_unstable();
        e.by_last.push((0, 0));
        for (last, packets, bytes) in by_last {
            e.lasts.push(last);
            let (p, b) = e.by_last.last().copied().unwrap_or_default();
            e.by_last
                .push((p.saturating_add(packets), b.saturating_add(bytes)));
        }
        e
    }

    fn overlapping(&self, a: i64, b: i64) -> Joined {
        let started = self.firsts.partition_point(|f| *f <= b);
        let ended = self.lasts.partition_point(|l| *l < a);
        let sum = |v: &[(i64, i64)], i: usize| v.get(i).copied().unwrap_or_default();
        let (p1, b1) = sum(&self.by_first, started);
        let (p0, b0) = sum(&self.by_last, ended);
        // First flow (in start order) still running at `a`: the running max is sorted.
        let i = self
            .max_last
            .get(..started)
            .unwrap_or_default()
            .partition_point(|m| *m < a);
        Joined {
            count: i64::try_from(started.saturating_sub(ended)).unwrap_or(0),
            packets: p1.saturating_sub(p0),
            bytes: b1.saturating_sub(b0),
            first_flow: (i < started).then(|| self.ids.get(i).copied()).flatten(),
        }
    }
}

// ---- messages ----------------------------------------------------------------------------------

/// Filters of the message list (all optional, combined with AND).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SipMessageFilter {
    /// `request` or `response`.
    pub kind: Option<String>,
    /// Method (of the request, or of the `CSeq` of a response).
    pub method: Option<String>,
    pub call_id: Option<String>,
    /// Sending address.
    pub src: Option<IpAddr>,
    /// Exact user agent (`User-Agent`, else `Server`).
    pub software: Option<String>,
    /// Only the messages of scanners.
    pub scanner: bool,
    /// Text in the Call-ID, From, To, request URI or user agent.
    pub q: Option<String>,
    /// Messages whose `ts` is within this range.
    pub range: Option<TimeRange>,
}

/// One stored message with what the session knows about both ends. `Debug` never prints the raw
/// text.
#[derive(Clone, PartialEq, Eq)]
pub struct SipMessageEntry {
    pub id: i64,
    pub ts: i64,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub transport: String,
    pub kind: String,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub request_uri: Option<String>,
    pub call_id: Option<String>,
    pub from_uri: Option<String>,
    pub to_uri: Option<String>,
    pub cseq: Option<u32>,
    pub software: Option<String>,
    pub scanner: Option<String>,
    pub auth_user: Option<String>,
    pub size: u64,
    pub raw: String,
    pub raw_truncated: bool,
    pub auth_scheme: Option<String>,
    pub challenge_schemes: Vec<String>,
    pub bearer: Option<SipBearerInfo>,
    pub bearer_challenge: Option<SipBearerChallenge>,
    pub provider: Option<String>,
    pub source: EndpointInfo,
    pub destination: EndpointInfo,
}

impl std::fmt::Debug for SipMessageEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SipMessageEntry")
            .field("id", &self.id)
            .field("ts", &self.ts)
            .field("src", &(self.src_ip, self.src_port))
            .field("dst", &(self.dst_ip, self.dst_port))
            .field("kind", &self.kind)
            .field("method", &self.method)
            .field("status", &self.status)
            .field("call_id", &self.call_id)
            .field("size", &self.size)
            .field("raw", &format_args!("<{} bytes>", self.raw.len()))
            .finish_non_exhaustive()
    }
}

const MESSAGE_FROM: &str = "sip_messages m \
    LEFT JOIN hosts hs ON hs.ip = m.src_ip LEFT JOIN hosts hd ON hd.ip = m.dst_ip";
const MESSAGE_SELECT: &str = "m.id, m.ts, m.src_ip, m.src_port, m.dst_ip, m.dst_port, \
    m.transport, m.kind, m.method, m.status, m.reason, m.request_uri, m.call_id, m.from_uri, \
    m.to_uri, m.cseq, m.software, m.scanner, m.auth_user, m.size, m.raw, m.raw_truncated, \
    hs.names, hs.category, hs.country, hd.names, hd.category, hd.country, m.auth_scheme, \
    m.challenge_schemes, m.bearer, m.bearer_challenge, m.provider";

fn message_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<SipMessageEntry> {
    let src: String = r.get(2)?;
    let dst: String = r.get(4)?;
    Ok(SipMessageEntry {
        id: r.get(0)?,
        ts: r.get(1)?,
        src_ip: ip(&src, 2)?,
        src_port: r.get(3)?,
        dst_ip: ip(&dst, 4)?,
        dst_port: r.get(5)?,
        transport: r.get(6)?,
        kind: r.get(7)?,
        method: r.get(8)?,
        status: r.get(9)?,
        reason: r.get(10)?,
        request_uri: r.get(11)?,
        call_id: r.get(12)?,
        from_uri: r.get(13)?,
        to_uri: r.get(14)?,
        cseq: r.get(15)?,
        software: r.get(16)?,
        scanner: r.get(17)?,
        auth_user: r.get(18)?,
        size: unsigned(r.get(19)?),
        raw: r.get(20)?,
        raw_truncated: r.get(21)?,
        auth_scheme: r.get(28)?,
        challenge_schemes: r
            .get::<_, Option<String>>(29)?
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        bearer: r
            .get::<_, Option<String>>(30)?
            .and_then(|s| SipBearerInfo::parse(&s)),
        bearer_challenge: r
            .get::<_, Option<String>>(31)?
            .and_then(|s| SipBearerChallenge::parse(&s)),
        provider: r.get(32)?,
        source: EndpointInfo {
            names: json_strings(r.get(22)?, 22)?,
            category: r.get(23)?,
            country: r.get(24)?,
        },
        destination: EndpointInfo {
            names: json_strings(r.get(25)?, 25)?,
            category: r.get(26)?,
            country: r.get(27)?,
        },
    })
}

fn message_conditions(filter: &SipMessageFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(k) = &filter.kind {
        c.push("m.kind = ?", [Value::Text(k.clone())]);
    }
    if let Some(v) = &filter.method {
        c.push("m.method = ?", [Value::Text(v.clone())]);
    }
    if let Some(v) = &filter.call_id {
        c.push("m.call_id = ?", [Value::Text(v.clone())]);
    }
    if let Some(s) = filter.src {
        c.push("m.src_ip = ?", [Value::Text(s.to_string())]);
    }
    if let Some(v) = &filter.software {
        c.push("m.software = ?", [Value::Text(v.clone())]);
    }
    if filter.scanner {
        c.push("m.scanner IS NOT NULL", []);
    }
    if let Some(p) = like_pattern(filter.q.as_deref()) {
        c.push(
            "m.call_id LIKE ? ESCAPE '\\' OR m.from_uri LIKE ? ESCAPE '\\' \
             OR m.to_uri LIKE ? ESCAPE '\\' OR m.request_uri LIKE ? ESCAPE '\\' \
             OR m.software LIKE ? ESCAPE '\\'",
            std::iter::repeat_n(Value::Text(p), 5),
        );
    }
    if let Some(r) = filter.range {
        r.push_point(&mut c, "m.ts");
    }
    c
}

/// One page of messages, by time then id (ascending).
pub fn messages_page(
    conn: &Connection,
    filter: &SipMessageFilter,
    request: &PageRequest,
) -> Result<Page<SipMessageEntry>> {
    let c = message_conditions(filter);
    let where_sql = c.sql();
    let query = Keyset {
        from: MESSAGE_FROM,
        select: MESSAGE_SELECT,
        sort: "m.ts",
        tiebreak: "m.id",
        descending: false,
        filter: where_sql.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, message_entry)
}

/// Number of messages matching `filter`.
pub fn count_messages(conn: &Connection, filter: &SipMessageFilter) -> Result<u64> {
    let c = message_conditions(filter);
    let sql = match c.sql() {
        Some(w) => format!("SELECT count(*) FROM sip_messages m WHERE {w}"),
        None => "SELECT count(*) FROM sip_messages m".to_owned(),
    };
    let n: i64 = conn.query_row(&sql, c.params().as_slice(), |r| r.get(0))?;
    Ok(unsigned(n))
}

// ---- dialogs -----------------------------------------------------------------------------------

/// Type of dialog listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogType {
    /// INVITE dialogs.
    Call,
    /// REGISTER dialogs.
    Register,
    /// Every other method (OPTIONS, MESSAGE, SUBSCRIBE...).
    Other,
}

/// Filters of the dialog list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SipDialogFilter {
    pub kind: Option<DialogType>,
    /// `completed`, `answered`, `cancelled`, `rejected`, `no-answer`, `ok`.
    pub state: Option<String>,
    /// Text in the Call-ID, From, To, user agents or user name.
    pub q: Option<String>,
    /// Dialogs whose span overlaps this range.
    pub range: Option<TimeRange>,
}

/// One media of a dialog with its joined flows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipMediaEntry {
    pub media: String,
    pub ip: IpAddr,
    pub port: u16,
    pub proto: String,
    pub codecs: Vec<String>,
    pub direction: Option<String>,
    pub offered_by: IpAddr,
    pub offer_ts: i64,
    pub flow_count: u64,
    pub packets: u64,
    pub bytes: u64,
    pub first_flow_id: Option<u64>,
    /// RTP runs (SSRC) of its flows given to this dialog, with their exact packets and bytes;
    /// `None` when its flows had none (the flow counters are then the whole flows).
    pub rtp_streams: Option<u64>,
    pub rtp_packets: Option<u64>,
    pub rtp_bytes: Option<u64>,
    pub address: EndpointInfo,
}

/// One dialog with what the session knows about both ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipDialogEntry {
    pub id: i64,
    pub call_id: String,
    pub method: String,
    pub first_ts: i64,
    pub last_ts: i64,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub transport: String,
    pub from_name: Option<String>,
    pub from_uri: Option<String>,
    pub to_name: Option<String>,
    pub to_uri: Option<String>,
    pub contact: Option<String>,
    pub user_agent: Option<String>,
    pub server_agent: Option<String>,
    pub requests: u64,
    pub responses: u64,
    pub invite_ts: Option<i64>,
    pub ringing_ts: Option<i64>,
    pub answer_ts: Option<i64>,
    pub bye_ts: Option<i64>,
    pub cancelled: bool,
    pub final_status: Option<u16>,
    pub final_reason: Option<String>,
    pub state: String,
    pub duration_ns: Option<i64>,
    pub auth_user: Option<String>,
    pub challenged: bool,
    pub scanner: Option<String>,
    pub media: Vec<SipMediaEntry>,
    /// `bearer`, `digest` or another scheme of its requests; `None` without authorization.
    pub auth_scheme: Option<String>,
    /// Host of the OAuth 2.0 / OIDC provider named by its messages.
    pub auth_provider: Option<String>,
    pub auth: SipDialogAuthInfo,
    /// Exchanges of the session with the provider around the dialog ([`provider_links`]).
    pub provider_links: Vec<SipProviderLink>,
    pub client: EndpointInfo,
    pub server: EndpointInfo,
}

const DIALOG_FROM: &str = "sip_dialogs d \
    LEFT JOIN hosts hc ON hc.ip = d.client_ip LEFT JOIN hosts hv ON hv.ip = d.server_ip";
const DIALOG_SELECT: &str = "d.id, d.call_id, d.method, d.first_ts, d.last_ts, d.client_ip, \
    d.client_port, d.server_ip, d.server_port, d.transport, d.from_name, d.from_uri, d.to_name, \
    d.to_uri, d.contact, d.user_agent, d.server_agent, d.requests, d.responses, d.invite_ts, \
    d.ringing_ts, d.answer_ts, d.bye_ts, d.cancelled, d.final_status, d.final_reason, d.state, \
    d.duration_ns, d.auth_user, d.challenged, d.scanner, hc.names, hc.category, hc.country, \
    hv.names, hv.category, hv.country, d.auth_scheme, d.auth_provider, d.auth_info";

fn dialog_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<SipDialogEntry> {
    let client: String = r.get(5)?;
    let server: String = r.get(7)?;
    Ok(SipDialogEntry {
        id: r.get(0)?,
        call_id: r.get(1)?,
        method: r.get(2)?,
        first_ts: r.get(3)?,
        last_ts: r.get(4)?,
        client_ip: ip(&client, 5)?,
        client_port: r.get(6)?,
        server_ip: ip(&server, 7)?,
        server_port: r.get(8)?,
        transport: r.get(9)?,
        from_name: r.get(10)?,
        from_uri: r.get(11)?,
        to_name: r.get(12)?,
        to_uri: r.get(13)?,
        contact: r.get(14)?,
        user_agent: r.get(15)?,
        server_agent: r.get(16)?,
        requests: unsigned(r.get(17)?),
        responses: unsigned(r.get(18)?),
        invite_ts: r.get(19)?,
        ringing_ts: r.get(20)?,
        answer_ts: r.get(21)?,
        bye_ts: r.get(22)?,
        cancelled: r.get(23)?,
        final_status: r.get(24)?,
        final_reason: r.get(25)?,
        state: r.get(26)?,
        duration_ns: r.get(27)?,
        auth_user: r.get(28)?,
        challenged: r.get(29)?,
        scanner: r.get(30)?,
        media: Vec::new(),
        auth_scheme: r.get(37)?,
        auth_provider: r.get(38)?,
        auth: r
            .get::<_, Option<String>>(39)?
            .map(|s| SipDialogAuthInfo::parse(&s))
            .unwrap_or_default(),
        provider_links: Vec::new(),
        client: EndpointInfo {
            names: json_strings(r.get(31)?, 31)?,
            category: r.get(32)?,
            country: r.get(33)?,
        },
        server: EndpointInfo {
            names: json_strings(r.get(34)?, 34)?,
            category: r.get(35)?,
            country: r.get(36)?,
        },
    })
}

fn dialog_conditions(filter: &SipDialogFilter) -> Conditions {
    let mut c = Conditions::new();
    match filter.kind {
        Some(DialogType::Call) => c.push("d.method = 'INVITE'", []),
        Some(DialogType::Register) => c.push("d.method = 'REGISTER'", []),
        Some(DialogType::Other) => c.push("d.method NOT IN ('INVITE', 'REGISTER')", []),
        None => {}
    }
    if let Some(s) = &filter.state {
        c.push("d.state = ?", [Value::Text(s.clone())]);
    }
    if let Some(p) = like_pattern(filter.q.as_deref()) {
        c.push(
            "d.call_id LIKE ? ESCAPE '\\' OR d.from_uri LIKE ? ESCAPE '\\' \
             OR d.to_uri LIKE ? ESCAPE '\\' OR d.from_name LIKE ? ESCAPE '\\' \
             OR d.to_name LIKE ? ESCAPE '\\' OR d.user_agent LIKE ? ESCAPE '\\' \
             OR d.server_agent LIKE ? ESCAPE '\\' OR d.auth_user LIKE ? ESCAPE '\\'",
            std::iter::repeat_n(Value::Text(p), 8),
        );
    }
    if let Some(r) = filter.range {
        r.push_overlap(&mut c, "d.first_ts", "d.last_ts");
    }
    c
}

/// One page of dialogs, by start then id (ascending), with their media (one query per page).
pub fn dialogs_page(
    conn: &Connection,
    filter: &SipDialogFilter,
    request: &PageRequest,
) -> Result<Page<SipDialogEntry>> {
    let c = dialog_conditions(filter);
    let where_sql = c.sql();
    let query = Keyset {
        from: DIALOG_FROM,
        select: DIALOG_SELECT,
        sort: "d.first_ts",
        tiebreak: "d.id",
        descending: false,
        filter: where_sql.as_deref(),
    };
    let mut page = keyset_page(conn, &query, &c.params(), request, dialog_entry)?;
    if page.items.is_empty() {
        return Ok(page);
    }
    let ids: Vec<String> = page.items.iter().map(|d| d.id.to_string()).collect();
    // Integer ids only: safe to inline.
    let sql = format!(
        "SELECT s.dialog_id, s.media, s.ip, s.port, s.proto, s.codecs, s.direction, \
         s.offered_by, s.offer_ts, s.flow_count, s.packets, s.bytes, s.first_flow_id, \
         h.names, h.category, h.country, s.rtp_streams, s.rtp_packets, s.rtp_bytes \
         FROM sip_media s LEFT JOIN hosts h ON h.ip = s.ip \
         WHERE s.dialog_id IN ({}) ORDER BY s.dialog_id, s.offer_ts, s.id",
        ids.join(",")
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |r| {
        let addr: String = r.get(2)?;
        let by: String = r.get(7)?;
        let codecs: String = r.get(5)?;
        Ok((
            r.get::<_, i64>(0)?,
            SipMediaEntry {
                media: r.get(1)?,
                ip: ip(&addr, 2)?,
                port: r.get(3)?,
                proto: r.get(4)?,
                codecs: codecs
                    .split(',')
                    .filter(|c| !c.is_empty())
                    .map(str::to_owned)
                    .collect(),
                direction: r.get(6)?,
                offered_by: ip(&by, 7)?,
                offer_ts: r.get(8)?,
                flow_count: unsigned(r.get(9)?),
                packets: unsigned(r.get(10)?),
                bytes: unsigned(r.get(11)?),
                first_flow_id: r.get::<_, Option<i64>>(12)?.map(unsigned),
                rtp_streams: r.get::<_, Option<i64>>(16)?.map(unsigned),
                rtp_packets: r.get::<_, Option<i64>>(17)?.map(unsigned),
                rtp_bytes: r.get::<_, Option<i64>>(18)?.map(unsigned),
                address: EndpointInfo {
                    names: json_strings(r.get(13)?, 13)?,
                    category: r.get(14)?,
                    country: r.get(15)?,
                },
            },
        ))
    })?;
    for row in rows {
        let (dialog, media) = row?;
        if let Some(d) = page.items.iter_mut().find(|d| d.id == dialog) {
            d.media.push(media);
        }
    }
    for d in &mut page.items {
        if let Some(host) = d.auth_provider.clone() {
            d.provider_links = provider_links(conn, &host, d)?;
        }
    }
    Ok(page)
}

/// Exchanges of the session with a provider looked at before the start of a dialog: a token is
/// fetched before it is used, and lives minutes to an hour.
pub const PROVIDER_BEFORE_NS: i64 = 3_600_000_000_000;
/// ... and after its last message.
pub const PROVIDER_AFTER_NS: i64 = 60_000_000_000;
/// Links kept per dialog and per kind (HTTP, TLS).
pub const MAX_PROVIDER_LINKS: usize = 8;
/// HTTP transactions of the provider read per dialog before choosing.
const PROVIDER_HTTP_CANDIDATES: i64 = 64;

/// One exchange of the session with the OAuth 2.0 / OIDC provider of a dialog: an HTTP
/// transaction in clear to its host, or a TLS session whose server name is its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipProviderLink {
    /// `http` or `tls`.
    pub kind: String,
    pub ts: i64,
    pub flow_id: i64,
    pub client_ip: IpAddr,
    pub server_ip: IpAddr,
    pub server_port: u16,
    /// The client of the exchange is the client of the dialog.
    pub same_client: bool,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    /// OIDC / OAuth 2.0 endpoint named by the path ([`oidc_endpoint`]).
    pub endpoint: Option<String>,
    /// Server name of a TLS session.
    pub sni: Option<String>,
}

/// The OIDC / OAuth 2.0 endpoint of a request path: `discovery`, `token`, `authorization`,
/// `certs`, `userinfo`, `logout`, `introspect`, `oidc` (another Keycloak `openid-connect` path);
/// `None` for any other path. Keycloak paths (`/realms/<realm>/protocol/openid-connect/<x>`) and
/// the generic ones of other providers (`/oauth2/token`, `/authorize`...).
pub fn oidc_endpoint(path: &str) -> Option<&'static str> {
    let p = path
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let p = p.trim_end_matches('/');
    if p.ends_with("/.well-known/openid-configuration")
        || p.ends_with("/.well-known/oauth-authorization-server")
    {
        return Some("discovery");
    }
    if let Some((_, rest)) = p.split_once("/protocol/openid-connect/") {
        let name = rest.split('/').next().unwrap_or_default();
        return Some(match name {
            "token" if rest.contains("/introspect") => "introspect",
            "token" => "token",
            "auth" => "authorization",
            "certs" => "certs",
            "userinfo" => "userinfo",
            "logout" => "logout",
            _ => "oidc",
        });
    }
    let last = p.rsplit('/').next().unwrap_or_default();
    match last {
        "token" if p.contains("oauth") || p.contains("connect") => Some("token"),
        "authorize" => Some("authorization"),
        "userinfo" => Some("userinfo"),
        "introspect" => Some("introspect"),
        "jwks" | "jwks.json" => Some("certs"),
        _ => None,
    }
}

/// HTTP transactions in clear to `host` (any port) and TLS sessions whose server name is `host`,
/// within `[first_ts - PROVIDER_BEFORE_NS, last_ts + PROVIDER_AFTER_NS]` of the dialog: those of
/// the dialog's client first, then OIDC endpoints, then by time; at most [`MAX_PROVIDER_LINKS`]
/// of each kind. Only what the capture shows: nothing is inferred from an address alone.
///
/// Reads `http_transactions` (index on `host`) and `tls_sessions` (index `(sni, ts)`), tables of
/// the web group, in SQL only (ADR-067, as ADR-053).
pub fn provider_links(
    conn: &Connection,
    host: &str,
    d: &SipDialogEntry,
) -> Result<Vec<SipProviderLink>> {
    let from = d.first_ts.saturating_sub(PROVIDER_BEFORE_NS);
    let to = d.last_ts.saturating_add(PROVIDER_AFTER_NS);
    let client = d.client_ip.to_string();
    let mut http = Vec::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT flow_id, ts, client_ip, server_ip, server_port, method, path, status \
             FROM http_transactions \
             WHERE (host = ?1 OR (host >= ?2 AND host < ?3)) AND ts BETWEEN ?4 AND ?5 \
             ORDER BY ts, id LIMIT ?6",
        )?;
        let mut rows = stmt.query(params![
            host,
            format!("{host}:"),
            format!("{host};"),
            from,
            to,
            PROVIDER_HTTP_CANDIDATES
        ])?;
        while let Some(r) = rows.next()? {
            let (c, sv): (String, String) = (r.get(2)?, r.get(3)?);
            let path: Option<String> = r.get(6)?;
            http.push(SipProviderLink {
                kind: "http".to_owned(),
                ts: r.get(1)?,
                flow_id: r.get(0)?,
                same_client: c == client,
                client_ip: ip(&c, 2)?,
                server_ip: ip(&sv, 3)?,
                server_port: r.get(4)?,
                method: r.get(5)?,
                endpoint: path.as_deref().and_then(oidc_endpoint).map(str::to_owned),
                path,
                status: r.get(7)?,
                sni: None,
            });
        }
    }
    http.sort_by_key(|l| (!l.same_client, l.endpoint.is_none(), l.ts));
    http.truncate(MAX_PROVIDER_LINKS);
    http.sort_by_key(|l| l.ts);
    let mut tls = Vec::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT coalesce(flow_id, id), ts, client_ip, server_ip, server_port, sni \
             FROM tls_sessions WHERE sni = ?1 AND ts BETWEEN ?2 AND ?3 \
             ORDER BY client_ip = ?4 DESC, ts, id LIMIT ?5",
        )?;
        let mut rows = stmt.query(params![
            host,
            from,
            to,
            client,
            i64::try_from(MAX_PROVIDER_LINKS).unwrap_or(8)
        ])?;
        while let Some(r) = rows.next()? {
            let (c, sv): (String, String) = (r.get(2)?, r.get(3)?);
            tls.push(SipProviderLink {
                kind: "tls".to_owned(),
                ts: r.get(1)?,
                flow_id: r.get(0)?,
                same_client: c == client,
                client_ip: ip(&c, 2)?,
                server_ip: ip(&sv, 3)?,
                server_port: r.get(4)?,
                method: None,
                path: None,
                status: None,
                endpoint: None,
                sni: r.get(5)?,
            });
        }
    }
    tls.sort_by_key(|l| l.ts);
    http.extend(tls);
    Ok(http)
}

/// Number of dialogs matching `filter`.
pub fn count_dialogs(conn: &Connection, filter: &SipDialogFilter) -> Result<u64> {
    let c = dialog_conditions(filter);
    let sql = match c.sql() {
        Some(w) => format!("SELECT count(*) FROM sip_dialogs d WHERE {w}"),
        None => "SELECT count(*) FROM sip_dialogs d".to_owned(),
    };
    let n: i64 = conn.query_row(&sql, c.params().as_slice(), |r| r.get(0))?;
    Ok(unsigned(n))
}

// ---- statistics --------------------------------------------------------------------------------

/// Aggregates of the SIP view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SipStatsRows {
    pub messages: u64,
    pub requests: u64,
    pub responses: u64,
    /// Messages of scanners.
    pub scanner_messages: u64,
    /// Distinct sending addresses.
    pub senders: u64,
    /// Distinct user agents.
    pub agents: u64,
    /// Dialogs overlapping the range (all without range).
    pub dialogs: u64,
    /// True while the step `sip` has never run (a session served read-only before its steps, a
    /// failed step): the dialogs are not built yet, their counters are 0 without meaning "none".
    pub dialogs_pending: bool,
    pub calls: u64,
    /// Calls by state: `(state, dialogs)`, sorted by state.
    pub call_states: Vec<(String, u64)>,
    pub registrations: u64,
    /// Total duration of the completed calls (ns).
    pub call_duration_ns: i64,
    /// `(method, requests)`, most frequent first.
    pub methods: Vec<(String, u64)>,
    /// `(status, one reason phrase (the smallest), responses)`, most frequent first.
    pub statuses: Vec<(u16, String, u64)>,
    /// `(user agent, scanner tool, messages)`, most frequent first.
    pub top_agents: Vec<(String, Option<String>, u64)>,
    /// TLS sessions to the SIP ports of TLS and secure WebSocket (5061, 7443) in the range: SIP
    /// that cannot be read without decryption.
    pub encrypted_sessions: u64,
}

/// Aggregates for the view, bounded to `limit` entries per ranking. The message counters are read
/// from the counters by bucket of the step `sip` ([`buckets`]) once it ran in its version 2, else
/// from the covering indexes ending with `ts` (migration 1300); the senders from the index
/// `(src_ip, ts)`; the dialog ones from the overlap index.
pub fn stats(conn: &Connection, limit: u32, range: Option<TimeRange>) -> Result<SipStatsRows> {
    let mut out = SipStatsRows {
        // `sip_dialogs` is filled since the first version of the step.
        dialogs_pending: !crate::finalize::step_done_since(conn, "sip", 1)?,
        ..SipStatsRows::default()
    };
    if FINALIZER.done(conn)? {
        buckets::message_stats(conn, limit, range, &mut out)?;
    } else {
        scanned_message_stats(conn, limit, range, &mut out)?;
    }
    let plan = PointSql::new(conn, "sip_messages", "ts", range)?;
    out.senders = unsigned(query_row_ranged(
        conn,
        &format!(
            "SELECT count(DISTINCT src_ip) FROM sip_messages{}",
            plan.where_()
        ),
        &[],
        range,
        |r| r.get(0),
    )?);
    dialog_stats(conn, range, &mut out)?;
    out.encrypted_sessions = encrypted_sessions(conn, range)?;
    Ok(out)
}

/// SIP ports of TLS (RFC 3261) and of secure WebSocket (a common default, RFC 7118 names none).
pub const ENCRYPTED_PORTS: [u16; 2] = [5061, 7443];

/// TLS sessions to [`ENCRYPTED_PORTS`] whose `ts` is in `range` (`tls_sessions`, web group, read
/// in SQL like the provider links).
/// Expression of the partial index `tls_sessions_sip` (`4200_sip_oauth.sql`), repeated word for
/// word so that SQLite uses it.
pub(crate) const ENCRYPTED_FILTER: &str = "server_port IN (5061, 7443)";

fn encrypted_sessions(conn: &Connection, range: Option<TimeRange>) -> Result<u64> {
    let plan = PointSql::new(conn, "tls_sessions", "ts", range)?;
    let n: i64 = query_row_ranged(
        conn,
        &format!(
            "SELECT count(*) FROM tls_sessions WHERE {ENCRYPTED_FILTER}{}",
            plan.and()
        ),
        &[],
        range,
        |r| r.get(0),
    )?;
    Ok(unsigned(n))
}

/// Adds the message counts by kind and method to `out` (totals, then the `limit` most frequent
/// request methods).
fn add_kinds(out: &mut SipStatsRows, kinds: Vec<(String, Option<String>, i64)>, limit: u32) {
    for (kind, method, n) in kinds {
        let n = unsigned(n);
        out.messages += n;
        if kind == "request" {
            out.requests += n;
            out.methods.push((method.unwrap_or_default(), n));
        } else {
            out.responses += n;
        }
    }
    out.methods
        .sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(&y.0)));
    out.methods.truncate(limit as usize);
}

/// Sets the top user agents of `out` from rows `(agent, tool, messages, distinct agents)`.
fn add_agents(out: &mut SipStatsRows, agents: Vec<(String, Option<String>, u64, i64)>) {
    out.agents = agents.first().map_or(0, |a| unsigned(a.3));
    out.top_agents = agents.into_iter().map(|(a, t, n, _)| (a, t, n)).collect();
}

/// The message counters of [`stats`] (everything but the senders and the dialogs) by counting
/// the messages of the range in the covering indexes ending with `ts`: before the step `sip` of
/// version 2.
pub(crate) fn scanned_message_stats(
    conn: &Connection,
    limit: u32,
    range: Option<TimeRange>,
    out: &mut SipStatsRows,
) -> Result<()> {
    let plan = PointSql::new(conn, "sip_messages", "ts", range)?;
    let where_ts = plan.where_();
    let and_ts = plan.and();
    let kinds: Vec<(String, Option<String>, i64)> = query_ranged(
        conn,
        &format!("SELECT kind, method, count(*) FROM sip_messages{where_ts} GROUP BY kind, method"),
        &[],
        range,
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    add_kinds(out, kinds, limit);

    // Top statuses in SQL, each with the reason phrase of its latest response with one (ties: the
    // greatest phrase, as the counters by bucket), in one pass over the covering index `(status,
    // reason, ts)`, then over its groups.
    out.statuses = query_ranged(
        conn,
        &format!(
            "SELECT status, reason, total FROM ( \
                 SELECT status, reason, sum(n) OVER w AS total, \
                        row_number() OVER (w ORDER BY reason IS NULL, rts DESC, reason DESC) AS rn \
                 FROM (SELECT status, reason, count(*) AS n, \
                              iif(reason IS NULL, NULL, max(ts)) AS rts \
                       FROM sip_messages WHERE status IS NOT NULL{and_ts} \
                       GROUP BY status, reason) \
                 WINDOW w AS (PARTITION BY status)) \
             WHERE rn = 1 ORDER BY total DESC, status LIMIT ?1"
        ),
        &[&limit],
        range,
        |r| {
            Ok((
                r.get(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                unsigned(r.get(2)?),
            ))
        },
    )?;

    out.scanner_messages = unsigned(query_row_ranged(
        conn,
        &format!("SELECT count(*) FROM sip_messages WHERE scanner IS NOT NULL{and_ts}"),
        &[],
        range,
        |r| r.get(0),
    )?);
    // Top user agents in SQL, with the number of distinct ones in the same pass (the scanner tool
    // is a function of the user agent: one group per user agent).
    let agents: Vec<(String, Option<String>, u64, i64)> = query_ranged(
        conn,
        &format!(
            "SELECT software, scanner, n, count(*) OVER () FROM \
             (SELECT software, scanner, count(*) AS n FROM sip_messages \
              WHERE software IS NOT NULL{and_ts} GROUP BY software, scanner) \
             ORDER BY n DESC, software, scanner LIMIT ?1"
        ),
        &[&limit],
        range,
        |r| Ok((r.get(0)?, r.get(1)?, unsigned(r.get(2)?), r.get(3)?)),
    )?;
    add_agents(out, agents);
    Ok(())
}

/// Dialog counters of [`stats`]: dialogs overlapping `range`, by method and state.
fn dialog_stats(conn: &Connection, range: Option<TimeRange>, out: &mut SipStatsRows) -> Result<()> {
    let overlap = where_overlap(range, "first_ts", "last_ts");
    let dialogs: Vec<(String, String, i64, i64)> = query_ranged(
        conn,
        &format!(
            "SELECT method, state, count(*), coalesce(sum(duration_ns), 0) FROM sip_dialogs{overlap} \
             GROUP BY method, state"
        ),
        &[],
        range,
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    for (method, state, n, duration) in dialogs {
        let n = unsigned(n);
        out.dialogs += n;
        match method.as_str() {
            "INVITE" => {
                out.calls += n;
                if state == "completed" {
                    out.call_duration_ns = out.call_duration_ns.saturating_add(duration);
                }
                match out.call_states.iter_mut().find(|(s, _)| *s == state) {
                    Some(e) => e.1 += n,
                    None => out.call_states.push((state, n)),
                }
            }
            "REGISTER" => out.registrations += n,
            _ => {}
        }
    }
    out.call_states.sort();
    Ok(())
}

/// One scanner: a tool seen from one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipScannerEntry {
    pub tool: String,
    pub ip: IpAddr,
    pub messages: u64,
    /// Distinct methods sent, sorted.
    pub methods: Vec<String>,
    /// Distinct destination addresses.
    pub targets: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub address: EndpointInfo,
}

/// Senders of scanner messages within `range`, most messages first, at most `limit`.
pub fn scanners(
    conn: &Connection,
    limit: u32,
    range: Option<TimeRange>,
) -> Result<Vec<SipScannerEntry>> {
    let plan = PointSql::new(conn, "sip_messages", "ts", range)?;
    let a = plan.and();
    let mut rows = query_ranged(
        conn,
        &format!(
            "SELECT s.tool, s.ip, s.n, s.targets, s.first_ts, s.last_ts, h.names, h.category, \
             h.country FROM \
             (SELECT scanner AS tool, src_ip AS ip, count(*) AS n, \
              count(DISTINCT dst_ip) AS targets, min(ts) AS first_ts, max(ts) AS last_ts \
              FROM sip_messages WHERE scanner IS NOT NULL{a} GROUP BY scanner, src_ip \
              ORDER BY n DESC, scanner, src_ip LIMIT ?1) s \
             LEFT JOIN hosts h ON h.ip = s.ip ORDER BY s.n DESC, s.tool, s.ip"
        ),
        &[&limit],
        range,
        |r| {
            let raw: String = r.get(1)?;
            Ok(SipScannerEntry {
                tool: r.get(0)?,
                ip: ip(&raw, 1)?,
                messages: unsigned(r.get(2)?),
                methods: Vec::new(),
                targets: unsigned(r.get(3)?),
                first_ts: r.get(4)?,
                last_ts: r.get(5)?,
                address: EndpointInfo {
                    names: json_strings(r.get(6)?, 6)?,
                    category: r.get(7)?,
                    country: r.get(8)?,
                },
            })
        },
    )?;
    // Distinct methods of each scanner, bounded (a tool may send any token as a method).
    for row in &mut rows {
        let address = row.ip.to_string();
        row.methods = query_ranged(
            conn,
            &format!(
                "SELECT DISTINCT method FROM sip_messages \
                 WHERE scanner = ?1 AND src_ip = ?2 AND method IS NOT NULL{a} \
                 ORDER BY method LIMIT ?3"
            ),
            &[&row.tool, &address, &MAX_SCANNER_METHODS],
            range,
            |r| r.get(0),
        )?;
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
