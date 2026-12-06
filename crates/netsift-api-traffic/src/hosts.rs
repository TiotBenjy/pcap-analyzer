//! Hosts view routes (P5.12, `docs/specs/hosts.md`, ADR-043): the list of the hosts and the
//! sections of the host page that read the tables of the traffic group. The other sections are
//! served by the crate of their group (`/hosts/{ip}/web`, `/local`, `/files`, `/messaging`), and the
//! credentials of a host by `/credentials?host=`.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/hosts?q&category&country&sort&limit&cursor` | [`Page`]`<`[`HostItem`]`>` |
//! | GET | `/sessions/{id}/hosts/stats` | [`HostListStats`] |
//! | GET | `/sessions/{id}/hosts/{ip}` | [`HostSummary`] |
//! | GET | `/sessions/{id}/hosts/{ip}/timeline?points` | [`HostTimeline`] |
//! | GET | `/sessions/{id}/hosts/{ip}/peers?limit` | [`HostPeers`] |
//! | GET | `/sessions/{id}/hosts/{ip}/services` | [`HostServices`] |
//!
//! All accept the time range (`from_us`, `to_us`, ADR-030). The list, its statistics, the summary,
//! the peers and the services read the range database of the range (hosts active in the range,
//! their traffic, conversations, open ports and roles): a host inactive in the range is not found
//! (404). The time series reads the flows of the session over the range.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::contract::Page;
use netsift_api_core::endpoint::{AddressCategory, Endpoint, parse_categories};
use netsift_api_core::extract::ApiQuery;
use netsift_api_core::host::parse_ip;
use netsift_api_core::range::{AggregateRange, ApiRange, RangeParams, range_view};
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking, convert};
use netsift_store_core::query::get_meta;
use netsift_store_core::ranges::{CancelFlag, RangeView};
use netsift_store_core::{Connection, PageRequest, Session, SessionId, TimeRange};
use netsift_store_traffic::hosts::{self as store, CountryFilter, HostEntry, HostFilter, HostSort};
use netsift_store_traffic::network::host_roles;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::network::{NetworkNeighbor, server_roles};
use crate::ports::OpenPortInfo;
use crate::servers::ServerRole;

/// Default number of peers of `/peers`.
const DEFAULT_PEERS: u32 = 20;
/// Default number of points of `/timeline`.
const DEFAULT_POINTS: usize = 120;
/// Fewest points of `/timeline`.
const MIN_POINTS: usize = 10;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/sessions/{id}/hosts", get(list))
        .route("/sessions/{id}/hosts/stats", get(stats))
        .route("/sessions/{id}/hosts/{ip}", get(summary))
        .route("/sessions/{id}/hosts/{ip}/timeline", get(timeline))
        .route("/sessions/{id}/hosts/{ip}/peers", get(peers))
        .route("/sessions/{id}/hosts/{ip}/services", get(services))
}

/// Order of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum HostListSort {
    /// Total bytes, most first.
    #[default]
    Bytes,
    /// Last activity, most recent first.
    LastSeen,
    /// Address, ascending (text order).
    Address,
}

/// One host of the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostItem {
    pub endpoint: Endpoint,
    /// MAC addresses of its packets (at most 16).
    pub macs: Vec<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

fn item(e: HostEntry) -> HostItem {
    HostItem {
        endpoint: Endpoint::new(e.ip, e.info),
        macs: e.macs,
        bytes_sent: e.bytes_sent,
        bytes_received: e.bytes_received,
        packets_sent: e.packets_sent,
        packets_received: e.packets_received,
        first_ts_us: convert::us(e.first_ts),
        last_ts_us: convert::us(e.last_ts),
    }
}

/// Hosts of one address category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostCategoryCount {
    pub category: AddressCategory,
    pub count: u64,
}

/// Hosts of one country (`null`: without country).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostCountryCount {
    pub country: Option<String>,
    pub count: u64,
}

/// `GET /hosts/stats`: figures of the filters of the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostListStats {
    pub hosts: u64,
    /// Most hosts first.
    pub categories: Vec<HostCategoryCount>,
    /// Most hosts first.
    pub countries: Vec<HostCountryCount>,
}

/// `GET /hosts/{ip}`: identity and figures of a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostSummary {
    pub host: HostItem,
    /// Distinct peers.
    pub peers: u64,
    pub flows_initiated: u64,
    pub flows_received: u64,
    /// Server roles (Servers view, ADR-017), in display order.
    pub roles: Vec<ServerRole>,
}

/// `GET /hosts/{ip}/timeline`: bytes of the host per bucket and direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostTimeline {
    /// Start of the first bucket.
    pub start_us: i64,
    /// Width of every bucket.
    pub bucket_us: i64,
    /// Bytes sent by the host, one value per bucket.
    pub sent: Vec<u64>,
    /// Bytes received by the host, one value per bucket.
    pub received: Vec<u64>,
}

/// `GET /hosts/{ip}/peers`: the peers with the most bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostPeers {
    /// Distinct peers.
    pub total: u64,
    pub peers: Vec<NetworkNeighbor>,
}

/// `GET /hosts/{ip}/services`: what the host offers and the protocols it speaks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostServices {
    /// At most 200, TCP then UDP, by port.
    pub ports: Vec<OpenPortInfo>,
    /// Open ports of the host.
    pub ports_total: u64,
    /// Server roles (Servers view), in display order.
    pub roles: Vec<ServerRole>,
    /// Labels of the conversations the host initiated, sorted.
    pub client_protocols: Vec<String>,
    /// Labels of the conversations the host answered, sorted.
    pub server_protocols: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ListQuery {
    q: Option<String>,
    category: Option<String>,
    country: Option<String>,
    sort: Option<HostListSort>,
    limit: Option<u32>,
    cursor: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct TimelineQuery {
    points: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct PeersQuery {
    limit: Option<u32>,
}

fn filter(q: ListQuery) -> Result<(HostFilter, HostSort, PageRequest), ApiError> {
    let text = q.q.map(|t| t.trim().to_owned()).filter(|t| !t.is_empty());
    if text
        .as_ref()
        .is_some_and(|t| t.len() > store::MAX_QUERY_LEN)
    {
        return Err(ApiError::BadRequest("q: too long".to_owned()));
    }
    let country = match q.country.as_deref().map(str::trim) {
        None | Some("") => None,
        Some("none") => Some(CountryFilter::None),
        Some(c) if c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()) => {
            Some(CountryFilter::Code(c.to_ascii_uppercase()))
        }
        Some(_) => return Err(ApiError::BadRequest("country: invalid code".to_owned())),
    };
    let sort = match q.sort.unwrap_or_default() {
        HostListSort::Bytes => HostSort::Bytes,
        HostListSort::LastSeen => HostSort::LastSeen,
        HostListSort::Address => HostSort::Address,
    };
    Ok((
        HostFilter {
            q: text,
            categories: parse_categories(q.category.as_deref())?,
            country,
        },
        sort,
        PageRequest {
            limit: q.limit.unwrap_or(0),
            cursor: q.cursor,
        },
    ))
}

/// A session opened for the aggregated sections, with the range resolved against it and, under a
/// range that does not cover it, its range database.
struct Opened {
    session: Session,
    range: Option<TimeRange>,
    view: Option<RangeView>,
}

impl Opened {
    fn new(
        s: &AppState,
        id: &SessionId,
        params: RangeParams,
        cancel: &CancelFlag,
    ) -> Result<Self, ApiError> {
        let (_, session) = open_ready(s, id)?;
        let range = params.resolve(&session)?;
        let view = range
            .map(|r| range_view(s, id, &session, r, cancel))
            .transpose()?;
        Ok(Self {
            session,
            range,
            view,
        })
    }

    /// The range database under a range, else the session.
    fn conn(&self) -> &Connection {
        self.view
            .as_ref()
            .map_or_else(|| self.session.conn(), RangeView::conn)
    }
}

async fn list(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<ListQuery>,
    range: AggregateRange,
) -> Result<Json<Page<HostItem>>, ApiError> {
    let id = parse_id(&id)?;
    let (f, sort, request) = filter(query)?;
    let (params, cancel) = (range.params, range.flag());
    blocking(&state, move |s| {
        let opened = Opened::new(s, &id, params, &cancel)?;
        let conn = opened.conn();
        let page = store::page(conn, &f, sort, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(item).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(store::count(conn, &f)?),
        })
    })
    .await
    .map(Json)
}

async fn stats(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    range: AggregateRange,
) -> Result<Json<HostListStats>, ApiError> {
    let id = parse_id(&id)?;
    let (params, cancel) = (range.params, range.flag());
    blocking(&state, move |s| {
        let opened = Opened::new(s, &id, params, &cancel)?;
        let st = store::stats(opened.conn())?;
        Ok(HostListStats {
            hosts: st.hosts,
            categories: st
                .categories
                .into_iter()
                .filter_map(|(c, count)| {
                    c.parse::<netsift_geo::AddressCategory>()
                        .ok()
                        .map(|c| HostCategoryCount {
                            category: c.into(),
                            count,
                        })
                })
                .collect(),
            countries: st
                .countries
                .into_iter()
                .map(|(country, count)| HostCountryCount { country, count })
                .collect(),
        })
    })
    .await
    .map(Json)
}

async fn summary(
    State(state): State<Arc<AppState>>,
    UrlPath((id, ip)): UrlPath<(String, String)>,
    range: AggregateRange,
) -> Result<Json<HostSummary>, ApiError> {
    let id = parse_id(&id)?;
    let ip = parse_ip(&ip)?;
    let (params, cancel) = (range.params, range.flag());
    blocking(&state, move |s| {
        let opened = Opened::new(s, &id, params, &cancel)?;
        let conn = opened.conn();
        let found = store::summary(conn, ip, opened.range)?.ok_or(ApiError::NotFound)?;
        Ok(HostSummary {
            host: item(found.entry),
            peers: found.peers,
            flows_initiated: found.flows_initiated,
            flows_received: found.flows_received,
            roles: roles(conn, ip)?,
        })
    })
    .await
    .map(Json)
}

fn roles(conn: &Connection, ip: IpAddr) -> Result<Vec<ServerRole>, ApiError> {
    Ok(server_roles(host_roles(conn, &[ip])?.remove(&ip)))
}

/// Period of the series: the captured period of the session (statistics of `meta`), else the span
/// of the host, cut to the range.
fn period(session: &Session, ip: IpAddr, range: Option<TimeRange>) -> Result<TimeRange, ApiError> {
    let conn = session.conn();
    let bound = |key: &str| -> Result<Option<i64>, ApiError> {
        Ok(get_meta(conn, key)?.and_then(|v| v.parse::<i64>().ok()))
    };
    let (first, last) = match (bound("stats.first_ts")?, bound("stats.last_ts")?) {
        (Some(f), Some(l)) => (f, l),
        _ => {
            store::summary(conn, ip, None)?.map_or((0, 0), |s| (s.entry.first_ts, s.entry.last_ts))
        }
    };
    let (mut from, mut to) = (first, last.saturating_add(1));
    if let Some(r) = range {
        from = from.max(r.from_ns());
        to = to.min(r.to_ns());
    }
    TimeRange::new(from, to.max(from)).ok_or(ApiError::Internal)
}

async fn timeline(
    State(state): State<Arc<AppState>>,
    UrlPath((id, ip)): UrlPath<(String, String)>,
    ApiQuery(query): ApiQuery<TimelineQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<HostTimeline>, ApiError> {
    let id = parse_id(&id)?;
    let ip = parse_ip(&ip)?;
    let points = query
        .points
        .unwrap_or(DEFAULT_POINTS)
        .clamp(MIN_POINTS, store::MAX_POINTS);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let period = period(&session, ip, range)?;
        let t = store::timeline(session.conn(), ip, period, points)?;
        Ok(HostTimeline {
            start_us: convert::us(t.start_ns),
            bucket_us: t.bucket_ns / 1000,
            sent: t.sent,
            received: t.received,
        })
    })
    .await
    .map(Json)
}

async fn peers(
    State(state): State<Arc<AppState>>,
    UrlPath((id, ip)): UrlPath<(String, String)>,
    ApiQuery(query): ApiQuery<PeersQuery>,
    range: AggregateRange,
) -> Result<Json<HostPeers>, ApiError> {
    let id = parse_id(&id)?;
    let ip = parse_ip(&ip)?;
    let limit = query.limit.unwrap_or(DEFAULT_PEERS);
    let (params, cancel) = (range.params, range.flag());
    blocking(&state, move |s| {
        let opened = Opened::new(s, &id, params, &cancel)?;
        let (total, list) = store::peers(opened.conn(), ip, limit)?;
        Ok(HostPeers {
            total,
            peers: list
                .into_iter()
                .map(|n| NetworkNeighbor {
                    endpoint: Endpoint::new(n.ip, n.info),
                    bytes_sent: n.bytes_sent,
                    bytes_received: n.bytes_received,
                    protocols: n.protocols,
                })
                .collect(),
        })
    })
    .await
    .map(Json)
}

async fn services(
    State(state): State<Arc<AppState>>,
    UrlPath((id, ip)): UrlPath<(String, String)>,
    range: AggregateRange,
) -> Result<Json<HostServices>, ApiError> {
    let id = parse_id(&id)?;
    let ip = parse_ip(&ip)?;
    let (params, cancel) = (range.params, range.flag());
    blocking(&state, move |s| {
        let opened = Opened::new(s, &id, params, &cancel)?;
        let conn = opened.conn();
        let found = store::services(conn, ip)?;
        Ok(HostServices {
            ports: found.ports.into_iter().map(OpenPortInfo::from).collect(),
            ports_total: found.ports_total,
            roles: roles(conn, ip)?,
            client_protocols: found.client_protocols,
            server_protocols: found.server_protocols,
        })
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod tests;
