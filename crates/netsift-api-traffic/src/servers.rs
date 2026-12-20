//! Servers route: hosts playing an infrastructure role, grouped by role, with their evidence.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/servers?role&category&limit&q&from_us&to_us` | [`ServersOverview`] |
//!
//! Roles are derived at read time (`netsift_store_traffic::servers`, ADR-017). Every role is listed, in
//! a fixed order, even without server; `limit` bounds the servers listed per role (strongest
//! evidence first, bounded per role in SQL after the category filter), `total` gives how many
//! there are. `q` (at most 256 bytes, else 400) keeps the servers whose address starts with it or
//! one of whose names contains it, case-insensitively, before the limit; it does not filter
//! `signals`. A session upgraded after its import is not
//! analyzed (`analyzed: false`, no server), ADR-013; a role whose analyzer was added after the
//! import (MQTT, IBM MQ) has `analyzed: false` alone. `signals` lists what deserves a check on the
//! servers (rogue DHCP servers, ADR-053), after the same role and category filters (not `q`). Like the other views: 404 for an unknown
//! session, 409 while importing or failed. Under a time range (ADR-030) the evidence is derived from
//! the records of the range (range database, `netsift_api_core::range::open_view`).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::endpoint::{Endpoint, parse_categories};
use netsift_api_core::extract::ApiQuery;
use netsift_api_core::range::{AggregateRange, open_view};
use netsift_api_core::session::parse_id;
use netsift_api_core::{ApiError, AppState, blocking, convert};
use netsift_store_traffic::servers::{self as store, RoleEvidence};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Default and largest number of servers listed per role.
pub(crate) const DEFAULT_LIMIT: u32 = 50;
pub(crate) const MAX_LIMIT: u32 = 500;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/sessions/{id}/servers", get(list))
}

/// Infrastructure role of a host, in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ServerRole {
    Dns,
    Dhcp,
    Ldap,
    Ntp,
    Kerberos,
    Smb,
    Http,
    /// MQTT broker.
    Mqtt,
    /// IBM MQ queue manager.
    IbmMq,
}

impl ServerRole {
    pub(crate) const ALL: [Self; 9] = [
        Self::Dns,
        Self::Dhcp,
        Self::Ldap,
        Self::Ntp,
        Self::Kerberos,
        Self::Smb,
        Self::Http,
        Self::Mqtt,
        Self::IbmMq,
    ];

    /// Label of the `server_evidence` view.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Dhcp => "dhcp",
            Self::Ldap => "ldap",
            Self::Ntp => "ntp",
            Self::Kerberos => "kerberos",
            Self::Smb => "smb",
            Self::Http => "http",
            Self::Mqtt => "mqtt",
            Self::IbmMq => "ibm_mq",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

/// What was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum EvidenceKind {
    /// Unicast DNS responses sent.
    DnsResponse,
    /// Service seen answering on a well-known port of the role (example: `389/tcp`).
    OpenPort,
    /// Named by a DNS SRV record (`_ldap._tcp`, `_gc._tcp`, `_kerberos._tcp|_udp`; example: the
    /// record owner).
    DnsSrv,
    /// DHCP OFFER / ACK / NAK sent (example: the latest address offered or leased).
    DhcpOffer,
    DhcpAck,
    DhcpNak,
    /// DHCPv6 ADVERTISE / REPLY sent (example: the latest address offered or leased).
    DhcpAdvertise,
    DhcpReply,
    /// NTP server responses (mode 4; example: stratum and reference of the latest).
    NtpResponse,
    /// NTP broadcasts (mode 5, no client counted; example: stratum and reference of the latest).
    NtpBroadcast,
    /// KDC replies (example: the realm).
    KdcAsRep,
    KdcTgsRep,
    KdcError,
    /// SMB sessions served (example: highest dialect).
    SmbSession,
    /// NetBIOS browser announcement of the server service (example: the announced name).
    BrowserServer,
    /// NetBIOS browser announcement of a domain controller (example: the announced name).
    BrowserDc,
    /// HTTP responses sent.
    HttpResponse,
    /// MQTT connections where the broker sent MQTT packets (example: the software announced on
    /// `$SYS/broker/version`, else the port and transport of the latest connection, `8080/ws`).
    MqttConnection,
    /// IBM MQ connections the queue manager answered (example: the queue manager name).
    MqConnection,
}

impl EvidenceKind {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "dns_response" => Self::DnsResponse,
            "open_port" => Self::OpenPort,
            "dns_srv" => Self::DnsSrv,
            "dhcp_offer" => Self::DhcpOffer,
            "dhcp_ack" => Self::DhcpAck,
            "dhcp_nak" => Self::DhcpNak,
            "dhcp_advertise" => Self::DhcpAdvertise,
            "dhcp_reply" => Self::DhcpReply,
            "ntp_response" => Self::NtpResponse,
            "ntp_broadcast" => Self::NtpBroadcast,
            "kdc_as_rep" => Self::KdcAsRep,
            "kdc_tgs_rep" => Self::KdcTgsRep,
            "kdc_error" => Self::KdcError,
            "smb_session" => Self::SmbSession,
            "browser_server" => Self::BrowserServer,
            "browser_dc" => Self::BrowserDc,
            "http_response" => Self::HttpResponse,
            "mqtt_connection" => Self::MqttConnection,
            "mq_connection" => Self::MqConnection,
            _ => return None,
        })
    }
}

/// One piece of evidence of a role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct ServerEvidence {
    pub kind: EvidenceKind,
    /// Occurrences (responses, replies, announcements, flows to the port...).
    pub count: u64,
    /// Distinct clients, when it applies.
    pub clients: Option<u64>,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
    /// Representative value (see [`EvidenceKind`]).
    pub example: Option<String>,
}

/// A server of one role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct RoleServer {
    pub endpoint: Endpoint,
    /// Sum of the evidence counts (sort key).
    pub count: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
    /// Strongest first.
    pub evidence: Vec<ServerEvidence>,
}

/// The servers of one role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct RoleServers {
    pub role: ServerRole,
    /// False when the analyzer of this role did not run (added after the import of the session).
    pub analyzed: bool,
    /// Servers of this role (matching the category filter), listed or not.
    pub total: u64,
    /// At most `limit`, by decreasing evidence count, then address.
    pub servers: Vec<RoleServer>,
}

/// What deserves a check on a server (ADR-053).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ServerSignalKind {
    /// DHCP replies carrying the identifier of the server (option 54) but sent from another
    /// address (`other`), relay legs apart: a rogue server may claim the identifier of the
    /// legitimate one.
    DhcpIdMismatch,
    /// DHCP transactions answered (OFFER or ACK) by this server and another one (`other`): two
    /// servers answer the same clients.
    DhcpCompeting,
}

impl ServerSignalKind {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "dhcp_id_mismatch" => Self::DhcpIdMismatch,
            "dhcp_competing" => Self::DhcpCompeting,
            _ => return None,
        })
    }
}

/// A signal of a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct ServerSignal {
    pub role: ServerRole,
    /// The server (for `dhcp_id_mismatch`, the identifier the replies carry).
    pub endpoint: Endpoint,
    pub kind: ServerSignalKind,
    /// Replies (`dhcp_id_mismatch`) or transactions (`dhcp_competing`).
    pub count: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
    /// The sender of the replies, or the competing server.
    pub other: Option<Endpoint>,
}

/// `GET /servers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct ServersOverview {
    /// False for a session imported before this view existed (not analyzed, re-import it).
    pub analyzed: bool,
    /// Every role (or the requested one), in display order.
    pub roles: Vec<RoleServers>,
    /// Signals of the servers of the listed roles, at most 100, by decreasing count.
    pub signals: Vec<ServerSignal>,
    /// Signals matching the filters, listed or not.
    pub signals_total: u64,
}

/// Largest number of signals listed.
pub(crate) const MAX_SIGNALS: u32 = 100;

#[derive(Debug, Default, Deserialize)]
struct ServersQuery {
    /// Only this role.
    role: Option<String>,
    /// Comma-separated address categories (`private,public`); all when absent.
    category: Option<String>,
    /// Servers listed per role: default 50, clamped to `1..=500`.
    limit: Option<u32>,
    /// Only the servers whose address starts with this text or whose names contain it.
    q: Option<String>,
}

/// Address category label of a server, as `Endpoint::new` computes it.
fn category_label(ip: IpAddr, stored: Option<&str>) -> &'static str {
    stored
        .and_then(|c| netsift_geo::AddressCategory::from_str(c).ok())
        .unwrap_or_else(|| netsift_geo::AddressCategory::of(ip))
        .as_str()
}

/// Groups evidence rows (in the order of the store: role, server rank, evidence count) by role
/// and server. Rows of servers without a stored category are filtered here from their address;
/// such a dropped server also leaves the total of its role.
pub(crate) fn group(
    found: RoleEvidence,
    roles: &[ServerRole],
    categories: Option<&[String]>,
    limit: usize,
    unanalyzed: &[&str],
) -> Vec<RoleServers> {
    let mut by_role: HashMap<ServerRole, (Vec<RoleServer>, HashMap<IpAddr, usize>)> =
        HashMap::new();
    let mut dropped: HashMap<ServerRole, HashSet<IpAddr>> = HashMap::new();
    for e in found.entries {
        let (Some(role), Some(kind)) = (ServerRole::parse(&e.role), EvidenceKind::parse(&e.kind))
        else {
            continue;
        };
        if !roles.contains(&role) {
            continue;
        }
        if let Some(allowed) = categories {
            let label = category_label(e.ip, e.host.category.as_deref());
            if !allowed.iter().any(|c| c == label) {
                dropped.entry(role).or_default().insert(e.ip);
                continue;
            }
        }
        let evidence = ServerEvidence {
            kind,
            count: e.count,
            clients: e.clients,
            first_ts_us: convert::us(e.first_ts),
            last_ts_us: convert::us(e.last_ts),
            example: e.example,
        };
        let (servers, index) = by_role.entry(role).or_default();
        let at = *index.entry(e.ip).or_insert_with(|| {
            servers.push(RoleServer {
                endpoint: Endpoint::new(e.ip, e.host),
                count: 0,
                first_ts_us: evidence.first_ts_us,
                last_ts_us: evidence.last_ts_us,
                evidence: Vec::new(),
            });
            servers.len() - 1
        });
        if let Some(server) = servers.get_mut(at) {
            server.count = server.count.saturating_add(evidence.count);
            server.first_ts_us = server.first_ts_us.min(evidence.first_ts_us);
            server.last_ts_us = server.last_ts_us.max(evidence.last_ts_us);
            server.evidence.push(evidence);
        }
    }
    let totals: HashMap<ServerRole, u64> = found
        .totals
        .iter()
        .filter_map(|(r, n)| ServerRole::parse(r).map(|r| (r, *n)))
        .collect();
    roles
        .iter()
        .map(|role| {
            let mut servers = by_role.remove(role).map(|(s, _)| s).unwrap_or_default();
            for s in &mut servers {
                s.evidence
                    .sort_by(|a, b| b.count.cmp(&a.count).then(a.kind.cmp(&b.kind)));
            }
            // Stable: equal counts keep the rank order of the store.
            servers.sort_by_key(|s| std::cmp::Reverse(s.count));
            let dropped = dropped.get(role).map_or(0, |d| d.len() as u64);
            let total = totals
                .get(role)
                .map_or(servers.len() as u64, |n| n.saturating_sub(dropped))
                .max(servers.len() as u64);
            servers.truncate(limit);
            RoleServers {
                role: *role,
                analyzed: !unanalyzed.contains(&role.as_str()),
                total,
                servers,
            }
        })
        .collect()
}

/// Signals of the listed roles whose server passes the category filter (servers without a stored
/// category are filtered here from their address), at most [`MAX_SIGNALS`]; the total drops the
/// signals filtered here.
pub(crate) fn signals(
    found: store::Signals,
    roles: &[ServerRole],
    categories: Option<&[String]>,
) -> (Vec<ServerSignal>, u64) {
    let mut dropped = 0u64;
    let mut out = Vec::new();
    for e in found.entries {
        let (Some(role), Some(kind)) =
            (ServerRole::parse(&e.role), ServerSignalKind::parse(&e.kind))
        else {
            dropped += 1;
            continue;
        };
        let allowed = categories.is_none_or(|allowed| {
            let label = category_label(e.ip, e.host.category.as_deref());
            allowed.iter().any(|c| c == label)
        });
        if !roles.contains(&role) || !allowed {
            dropped += 1;
            continue;
        }
        if out.len() < MAX_SIGNALS as usize {
            out.push(ServerSignal {
                role,
                endpoint: Endpoint::new(e.ip, e.host),
                kind,
                count: e.count,
                first_ts_us: convert::us(e.first_ts),
                last_ts_us: convert::us(e.last_ts),
                other: e.other.map(|(ip, host)| Endpoint::new(ip, host)),
            });
        }
    }
    let total = found.total.saturating_sub(dropped).max(out.len() as u64);
    (out, total)
}

async fn list(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<ServersQuery>,
    range: AggregateRange,
) -> Result<Json<ServersOverview>, ApiError> {
    let id = parse_id(&id)?;
    let roles: Vec<ServerRole> = match query.role.as_deref() {
        None => ServerRole::ALL.to_vec(),
        Some(r) => vec![
            ServerRole::parse(r)
                .ok_or_else(|| ApiError::BadRequest("role: unknown server role".to_owned()))?,
        ],
    };
    let categories = parse_categories(query.category.as_deref())?;
    let search = query
        .q
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty());
    if search
        .as_ref()
        .is_some_and(|t| t.len() > store::MAX_SEARCH_LEN)
    {
        return Err(ApiError::BadRequest("q: too long".to_owned()));
    }
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as usize;
    let (params, cancel) = (range.params, range.flag());
    blocking(&state, move |s| {
        let (_, view) = open_view(s, &id, params, &cancel)?;
        let conn = view.conn();
        if !store::analyzed(conn)? {
            let all: Vec<&str> = roles.iter().map(|r| r.as_str()).collect();
            return Ok(ServersOverview {
                analyzed: false,
                roles: group(RoleEvidence::default(), &roles, None, limit, &all),
                signals: Vec::new(),
                signals_total: 0,
            });
        }
        let unanalyzed = store::unanalyzed_roles(conn)?;
        let role = match roles.as_slice() {
            [only] => Some(only.as_str()),
            _ => None,
        };
        let q = store::EvidenceQuery {
            role,
            categories: categories.as_deref(),
            limit: u32::try_from(limit).unwrap_or(MAX_LIMIT),
            search: search.as_deref(),
        };
        let found = store::evidence(conn, &q)?;
        let found_signals = store::signals(conn, role, categories.as_deref(), store::MAX_SIGNALS)?;
        let (signals, signals_total) = signals(found_signals, &roles, categories.as_deref());
        Ok(ServersOverview {
            analyzed: true,
            roles: group(found, &roles, categories.as_deref(), limit, &unanalyzed),
            signals,
            signals_total,
        })
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod tests;
