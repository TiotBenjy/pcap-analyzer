//! Wi-Fi view routes (`docs/specs/wifi.md`): an inventory of IEEE 802.11 management traffic in
//! four sub-tabs. No handshake, key or EAPOL data is ever read or served (scope note of the spec).
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/wifi/counts` | [`WifiCounts`] |
//! | GET | `/sessions/{id}/wifi/access-points` | [`Page`](netsift_api_core::contract::Page)`<`[`WifiAccessPoint`]`>` |
//! | GET | `/sessions/{id}/wifi/broadcast` | [`Page`](netsift_api_core::contract::Page)`<`[`WifiBroadcast`]`>` |
//! | GET | `/sessions/{id}/wifi/client-links` | [`Page`](netsift_api_core::contract::Page)`<`[`WifiClientLink`]`>` |
//! | GET | `/sessions/{id}/wifi/probe-requests` | [`Page`](netsift_api_core::contract::Page)`<`[`WifiProbeRequest`]`>` |
//!
//! SSID bytes are returned as lossy UTF-8 text; the UI sanitizes bidi / invisible characters
//! (P6.1). Every row is folded, so under a time range a row is kept when its span overlaps it,
//! with the counters of the whole session.

use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::contract::Page;
use netsift_api_core::extract::ApiQuery;
use netsift_api_core::range::ApiRange;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking, convert};
use netsift_store_core::PageRequest;
use netsift_store_local::wifi::{
    self, ApFilter, LinkFilter, MacFilter, ProbeFilter, WifiApEntry, WifiLinkEntry, WifiProbeEntry,
    WifiSort,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::ethernet::{MacAddress, MacKind};

/// Longest accepted search text, in bytes.
const MAX_FILTER_LEN: usize = 512;
/// Highest encryption rank (WPA3).
const MAX_ENCRYPTION_RANK: u8 = 4;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/sessions/{id}/wifi/counts", get(counts))
        .route("/sessions/{id}/wifi/access-points", get(access_points))
        .route("/sessions/{id}/wifi/broadcast", get(broadcast))
        .route("/sessions/{id}/wifi/client-links", get(client_links))
        .route("/sessions/{id}/wifi/probe-requests", get(probe_requests))
}

/// Announced encryption of an access point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum WifiEncryption {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
}

impl WifiEncryption {
    fn from_rank(rank: u8) -> Self {
        match rank {
            1 => Self::Wep,
            2 => Self::Wpa,
            3 => Self::Wpa2,
            4 => Self::Wpa3,
            _ => Self::Open,
        }
    }
}

/// Row counters of the four sub-tabs (their sum is the sidebar badge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct WifiCounts {
    pub access_points: u64,
    pub probe_requests: u64,
    pub broadcast: u64,
    pub client_links: u64,
}

/// One access point (BSSID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct WifiAccessPoint {
    pub bssid: MacAddress,
    /// SSID as lossy UTF-8 text; `None` when the BSSID was never named.
    pub ssid: Option<String>,
    pub channel: Option<u8>,
    pub encryption: WifiEncryption,
    pub beacons: u64,
    pub probe_responses: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

/// One probe request target (station and SSID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct WifiProbeRequest {
    /// Row identifier, unique in the session (the SSID text is lossy, so station and SSID may
    /// not be).
    pub id: i64,
    pub station: MacAddress,
    /// SSID searched for, as lossy UTF-8 text (empty for a wildcard probe).
    pub ssid: String,
    /// The station probes for any network (empty SSID).
    pub wildcard: bool,
    pub count: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

/// One broadcast/multicast sender.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct WifiBroadcast {
    pub address: MacAddress,
    pub frames: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

/// One station-to-station link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct WifiClientLink {
    pub source: MacAddress,
    pub destination: MacAddress,
    pub frames: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

/// Builds a [`MacAddress`] from stored text and vendor: the class is derived from the first octet
/// (I/G and U/L bits); Wi-Fi senders are unicast, stations may be locally administered (random).
fn mac_address(mac: String, vendor: Option<String>) -> MacAddress {
    let first = mac
        .get(0..2)
        .and_then(|h| u8::from_str_radix(h, 16).ok())
        .unwrap_or(0);
    let kind = if first & 0x01 != 0 {
        if mac == "ff:ff:ff:ff:ff:ff" {
            MacKind::Broadcast
        } else {
            MacKind::Multicast
        }
    } else {
        MacKind::Unicast
    };
    MacAddress {
        mac,
        vendor,
        kind,
        local: first & 0x02 != 0,
        group: None,
    }
}

fn lossy(ssid: &[u8]) -> String {
    String::from_utf8_lossy(ssid).into_owned()
}

/// Sort order from the `sort` query parameter.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SortParam {
    #[default]
    Frames,
    FirstSeen,
    LastSeen,
}

impl From<SortParam> for WifiSort {
    fn from(s: SortParam) -> Self {
        match s {
            SortParam::Frames => Self::Frames,
            SortParam::FirstSeen => Self::FirstSeen,
            SortParam::LastSeen => Self::LastSeen,
        }
    }
}

/// The `q` search text: trimmed, `None` when empty, 400 when too long.
fn search_text(v: Option<String>) -> Result<Option<String>, ApiError> {
    match v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(s) if s.len() > MAX_FILTER_LEN => Err(ApiError::BadRequest("q: too long".to_owned())),
        other => Ok(other),
    }
}

/// The `mac` filter: a MAC address (`aa:bb:..`, `aa-bb-..`, any case) normalized to the stored
/// text, `None` when empty, 400 otherwise.
fn mac_param(v: Option<&str>) -> Result<Option<String>, ApiError> {
    match v.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => crate::arp::parse_mac(raw)
            .map(Some)
            .ok_or_else(|| ApiError::BadRequest("mac: not a MAC address".to_owned())),
    }
}

/// The `encryption` filter: a rank from 0 (open) to 4 (WPA3), 400 above.
fn encryption_param(v: Option<u8>) -> Result<Option<u8>, ApiError> {
    match v {
        Some(rank) if rank > MAX_ENCRYPTION_RANK => Err(ApiError::BadRequest(
            "encryption: rank from 0 (open) to 4 (wpa3)".to_owned(),
        )),
        other => Ok(other),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ListQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    sort: Option<SortParam>,
    q: Option<String>,
    /// Access points of this encryption only (0 open .. 4 wpa3).
    encryption: Option<u8>,
    /// Client links of this address only (source or destination).
    mac: Option<String>,
}

impl ListQuery {
    fn request(&self) -> PageRequest {
        PageRequest {
            limit: self.limit.unwrap_or(0),
            cursor: self.cursor.clone(),
        }
    }
}

async fn counts(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiRange(range): ApiRange,
) -> Result<Json<WifiCounts>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let c = wifi::counts(session.conn(), range)?;
        Ok(WifiCounts {
            access_points: c.access_points,
            probe_requests: c.probe_requests,
            broadcast: c.broadcast,
            client_links: c.client_links,
        })
    })
    .await
    .map(Json)
}

async fn access_points(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<ListQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<WifiAccessPoint>>, ApiError> {
    let id = parse_id(&id)?;
    let request = query.request();
    let sort = WifiSort::from(query.sort.unwrap_or_default());
    let q = search_text(query.q)?;
    let encryption = encryption_param(query.encryption)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = ApFilter {
            q,
            encryption,
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = wifi::access_points_page(conn, &filter, sort, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(access_point).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(wifi::count_access_points(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

fn access_point(e: WifiApEntry) -> WifiAccessPoint {
    WifiAccessPoint {
        bssid: mac_address(e.bssid, e.vendor),
        ssid: e.ssid.as_deref().map(lossy),
        channel: e.channel,
        encryption: WifiEncryption::from_rank(e.encryption),
        beacons: e.beacons,
        probe_responses: e.probe_responses,
        first_ts_us: convert::us(e.first_ts),
        last_ts_us: convert::us(e.last_ts),
    }
}

async fn probe_requests(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<ListQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<WifiProbeRequest>>, ApiError> {
    let id = parse_id(&id)?;
    let request = query.request();
    let sort = WifiSort::from(query.sort.unwrap_or_default());
    let q = search_text(query.q)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = ProbeFilter {
            q,
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = wifi::probe_requests_page(conn, &filter, sort, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(probe_request).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(wifi::count_probe_requests(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

fn probe_request(e: WifiProbeEntry) -> WifiProbeRequest {
    WifiProbeRequest {
        id: e.id,
        station: mac_address(e.station, e.vendor),
        wildcard: e.ssid.is_empty(),
        ssid: lossy(&e.ssid),
        count: e.count,
        first_ts_us: convert::us(e.first_ts),
        last_ts_us: convert::us(e.last_ts),
    }
}

async fn broadcast(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<ListQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<WifiBroadcast>>, ApiError> {
    let id = parse_id(&id)?;
    let request = query.request();
    let sort = WifiSort::from(query.sort.unwrap_or_default());
    let q = search_text(query.q)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = MacFilter {
            q,
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = wifi::broadcast_page(conn, &filter, sort, &request)?;
        Ok(Page {
            items: page
                .items
                .into_iter()
                .map(|e| WifiBroadcast {
                    address: mac_address(e.mac, e.vendor),
                    frames: e.frames,
                    first_ts_us: convert::us(e.first_ts),
                    last_ts_us: convert::us(e.last_ts),
                })
                .collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(wifi::count_broadcast(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

async fn client_links(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<ListQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<WifiClientLink>>, ApiError> {
    let id = parse_id(&id)?;
    let request = query.request();
    let sort = WifiSort::from(query.sort.unwrap_or_default());
    let q = search_text(query.q)?;
    let mac = mac_param(query.mac.as_deref())?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let filter = LinkFilter {
            q,
            mac,
            range: range.resolve(&session)?,
        };
        let conn = session.conn();
        let page = wifi::client_links_page(conn, &filter, sort, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(link).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(wifi::count_client_links(conn, &filter)?),
        })
    })
    .await
    .map(Json)
}

fn link(e: WifiLinkEntry) -> WifiClientLink {
    WifiClientLink {
        source: mac_address(e.src, e.src_vendor),
        destination: mac_address(e.dst, e.dst_vendor),
        frames: e.frames,
        first_ts_us: convert::us(e.first_ts),
        last_ts_us: convert::us(e.last_ts),
    }
}

#[cfg(test)]
mod tests;
