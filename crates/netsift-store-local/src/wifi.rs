//! Tables `wifi_access_points`, `wifi_probe_requests`, `wifi_broadcast` and `wifi_client_links`
//! (migration `1700_wifi.sql`): rows written by the `wifi` analyzer and the read queries of the
//! Wi-Fi view (`docs/specs/wifi.md`).
//!
//! Merge rules (commutative, the `ethernet` model): counters are **added** (saturating at
//! `i64::MAX`), `first_ts` = min, `last_ts` = max; `vendor` keeps its first non-NULL value; an
//! access point keeps the largest SSID (raw bytes), the largest channel and the strongest
//! encryption rank seen. SSIDs are stored as raw bytes (BLOB); the UI sanitizes them (P6.1).
//!
//! Time range (ADR-030): every row is folded, so a row is kept when its span overlaps the range
//! and its counters stay those of the session.

use rusqlite::types::Value;
use rusqlite::{Connection, params};

use crate::error::Result;
use crate::query::{Conditions, Keyset, Page, PageRequest, keyset_page};
use crate::range::{TimeRange, query_row_ranged, where_overlap};
use crate::records::{format_mac, sat};

fn count(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

// --- rows written by the analyzer ------------------------------------------------------------

/// Additive delta of one access point (by BSSID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiApRow {
    pub bssid: [u8; 6],
    pub vendor: Option<String>,
    pub ssid: Option<Vec<u8>>,
    pub channel: Option<u8>,
    /// Encryption rank (0 open .. 4 wpa3).
    pub encryption: u8,
    pub beacons: u64,
    pub probe_responses: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Additive delta of one probe request target (by station and SSID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiProbeRow {
    pub station: [u8; 6],
    pub vendor: Option<String>,
    pub ssid: Vec<u8>,
    pub count: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Additive delta of one broadcast/multicast sender (by MAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiBroadcastRow {
    pub mac: [u8; 6],
    pub vendor: Option<String>,
    pub frames: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Additive delta of one station-to-station link (by source and destination).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiLinkRow {
    pub src: [u8; 6],
    pub dst: [u8; 6],
    pub src_vendor: Option<String>,
    pub dst_vendor: Option<String>,
    pub frames: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Rows of the `wifi` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WifiRow {
    AccessPoint(WifiApRow),
    ProbeRequest(WifiProbeRow),
    Broadcast(WifiBroadcastRow),
    ClientLink(WifiLinkRow),
}

netsift_store_core::write_record!(WifiRow, dynamic);

const AP_UPSERT: &str = "INSERT INTO wifi_access_points \
    (bssid, vendor, ssid, channel, encryption, beacons, probe_responses, first_ts, last_ts) \
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT (bssid) DO UPDATE SET \
    vendor = coalesce(wifi_access_points.vendor, excluded.vendor), \
    ssid = coalesce(max(wifi_access_points.ssid, excluded.ssid), \
                    wifi_access_points.ssid, excluded.ssid), \
    channel = coalesce(max(wifi_access_points.channel, excluded.channel), \
                       wifi_access_points.channel, excluded.channel), \
    encryption = max(wifi_access_points.encryption, excluded.encryption), \
    beacons = min(wifi_access_points.beacons + excluded.beacons, 9223372036854775807), \
    probe_responses = min(wifi_access_points.probe_responses + excluded.probe_responses, \
                          9223372036854775807), \
    first_ts = min(wifi_access_points.first_ts, excluded.first_ts), \
    last_ts = max(wifi_access_points.last_ts, excluded.last_ts)";

const PROBE_UPSERT: &str = "INSERT INTO wifi_probe_requests \
    (station, vendor, ssid, count, first_ts, last_ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
    ON CONFLICT (station, ssid) DO UPDATE SET \
    vendor = coalesce(wifi_probe_requests.vendor, excluded.vendor), \
    count = min(wifi_probe_requests.count + excluded.count, 9223372036854775807), \
    first_ts = min(wifi_probe_requests.first_ts, excluded.first_ts), \
    last_ts = max(wifi_probe_requests.last_ts, excluded.last_ts)";

const BROADCAST_UPSERT: &str = "INSERT INTO wifi_broadcast \
    (mac, vendor, frames, first_ts, last_ts) VALUES (?1, ?2, ?3, ?4, ?5) \
    ON CONFLICT (mac) DO UPDATE SET \
    vendor = coalesce(wifi_broadcast.vendor, excluded.vendor), \
    frames = min(wifi_broadcast.frames + excluded.frames, 9223372036854775807), \
    first_ts = min(wifi_broadcast.first_ts, excluded.first_ts), \
    last_ts = max(wifi_broadcast.last_ts, excluded.last_ts)";

const LINK_UPSERT: &str = "INSERT INTO wifi_client_links \
    (src_mac, dst_mac, src_vendor, dst_vendor, frames, first_ts, last_ts) \
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT (src_mac, dst_mac) DO UPDATE SET \
    src_vendor = coalesce(wifi_client_links.src_vendor, excluded.src_vendor), \
    dst_vendor = coalesce(wifi_client_links.dst_vendor, excluded.dst_vendor), \
    frames = min(wifi_client_links.frames + excluded.frames, 9223372036854775807), \
    first_ts = min(wifi_client_links.first_ts, excluded.first_ts), \
    last_ts = max(wifi_client_links.last_ts, excluded.last_ts)";

impl WifiRow {
    /// Table written by the row (key of the writer statistics).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::AccessPoint(_) => "wifi_access_points",
            Self::ProbeRequest(_) => "wifi_probe_requests",
            Self::Broadcast(_) => "wifi_broadcast",
            Self::ClientLink(_) => "wifi_client_links",
        }
    }

    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        match self {
            Self::AccessPoint(r) => {
                conn.prepare_cached(AP_UPSERT)?.execute(params![
                    format_mac(r.bssid),
                    r.vendor,
                    r.ssid,
                    r.channel,
                    r.encryption,
                    sat(r.beacons),
                    sat(r.probe_responses),
                    r.first_ts,
                    r.last_ts,
                ])?;
            }
            Self::ProbeRequest(r) => {
                conn.prepare_cached(PROBE_UPSERT)?.execute(params![
                    format_mac(r.station),
                    r.vendor,
                    r.ssid,
                    sat(r.count),
                    r.first_ts,
                    r.last_ts,
                ])?;
            }
            Self::Broadcast(r) => {
                conn.prepare_cached(BROADCAST_UPSERT)?.execute(params![
                    format_mac(r.mac),
                    r.vendor,
                    sat(r.frames),
                    r.first_ts,
                    r.last_ts,
                ])?;
            }
            Self::ClientLink(r) => {
                conn.prepare_cached(LINK_UPSERT)?.execute(params![
                    format_mac(r.src),
                    format_mac(r.dst),
                    r.src_vendor,
                    r.dst_vendor,
                    sat(r.frames),
                    r.first_ts,
                    r.last_ts,
                ])?;
            }
        }
        Ok(())
    }
}

// --- read queries ----------------------------------------------------------------------------

/// `%q%` with LIKE wildcards escaped, lower case (MAC addresses are stored lower case). The
/// caller applies it to text columns; SSID blobs are matched with `CAST(ssid AS TEXT)`.
fn like_pattern(q: Option<&str>) -> Option<String> {
    let q = q.map(str::trim).filter(|q| !q.is_empty())?;
    let mut out = String::with_capacity(q.len() + 2);
    out.push('%');
    for c in q.to_ascii_lowercase().chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    Some(out)
}

/// Counters of the four sub-tabs over `range` when set (rows that overlap it). Their sum is the
/// sidebar badge of the Wi-Fi view.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WifiCounts {
    pub access_points: u64,
    pub probe_requests: u64,
    pub broadcast: u64,
    pub client_links: u64,
}

impl WifiCounts {
    pub fn total(self) -> u64 {
        self.access_points
            .saturating_add(self.probe_requests)
            .saturating_add(self.broadcast)
            .saturating_add(self.client_links)
    }
}

fn count_table(conn: &Connection, table: &str, range: Option<TimeRange>) -> Result<u64> {
    let w = where_overlap(range, "first_ts", "last_ts");
    let n: i64 = query_row_ranged(
        conn,
        &format!("SELECT count(*) FROM {table}{w}"),
        &[],
        range,
        |r| r.get(0),
    )?;
    Ok(count(n))
}

/// The four sub-tab counters.
pub fn counts(conn: &Connection, range: Option<TimeRange>) -> Result<WifiCounts> {
    Ok(WifiCounts {
        access_points: count_table(conn, "wifi_access_points", range)?,
        probe_requests: count_table(conn, "wifi_probe_requests", range)?,
        broadcast: count_table(conn, "wifi_broadcast", range)?,
        client_links: count_table(conn, "wifi_client_links", range)?,
    })
}

/// Sort orders shared by the Wi-Fi lists: a counter and the two activity times.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WifiSort {
    #[default]
    Frames,
    FirstSeen,
    LastSeen,
}

// --- access points ---------------------------------------------------------------------------

/// One access point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiApEntry {
    pub bssid: String,
    pub vendor: Option<String>,
    pub ssid: Option<Vec<u8>>,
    pub channel: Option<u8>,
    pub encryption: u8,
    pub beacons: u64,
    pub probe_responses: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Filters of the access point list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApFilter {
    /// Text in the BSSID, vendor or SSID.
    pub q: Option<String>,
    /// Encryption rank (0 open .. 4 wpa3).
    pub encryption: Option<u8>,
    pub range: Option<TimeRange>,
}

fn ap_conditions(f: &ApFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "bssid LIKE ? ESCAPE '\\' OR vendor LIKE ? ESCAPE '\\' \
             OR CAST(ssid AS TEXT) LIKE ? ESCAPE '\\'",
            [
                Value::Text(p.clone()),
                Value::Text(p.clone()),
                Value::Text(p),
            ],
        );
    }
    if let Some(e) = f.encryption {
        c.push("encryption = ?", [Value::Integer(i64::from(e))]);
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "first_ts", "last_ts");
    }
    c
}

fn ap_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<WifiApEntry> {
    Ok(WifiApEntry {
        bssid: r.get(0)?,
        vendor: r.get(1)?,
        ssid: r.get(2)?,
        channel: r.get(3)?,
        encryption: r.get(4)?,
        beacons: count(r.get(5)?),
        probe_responses: count(r.get(6)?),
        first_ts: r.get(7)?,
        last_ts: r.get(8)?,
    })
}

const AP_SELECT: &str = "bssid, vendor, ssid, channel, encryption, beacons, probe_responses, \
    first_ts, last_ts";

fn ap_sort(sort: WifiSort) -> (&'static str, bool) {
    match sort {
        WifiSort::Frames => ("frames_total", true),
        WifiSort::FirstSeen => ("first_ts", false),
        WifiSort::LastSeen => ("last_ts", true),
    }
}

/// One page of access points.
pub fn access_points_page(
    conn: &Connection,
    filter: &ApFilter,
    sort: WifiSort,
    request: &PageRequest,
) -> Result<Page<WifiApEntry>> {
    let c = ap_conditions(filter);
    let where_sql = c.sql();
    let (sort, descending) = ap_sort(sort);
    let query = Keyset {
        from: "wifi_access_points",
        select: AP_SELECT,
        sort,
        tiebreak: "bssid",
        descending,
        filter: where_sql.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, ap_entry)
}

/// Number of access points matching `filter`.
pub fn count_access_points(conn: &Connection, filter: &ApFilter) -> Result<u64> {
    let c = ap_conditions(filter);
    let w = c.sql().map_or_else(String::new, |s| format!(" WHERE {s}"));
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM wifi_access_points{w}"),
        c.params().as_slice(),
        |r| r.get(0),
    )?;
    Ok(count(n))
}

// --- probe requests --------------------------------------------------------------------------

/// One probe request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiProbeEntry {
    pub id: i64,
    pub station: String,
    pub vendor: Option<String>,
    pub ssid: Vec<u8>,
    pub count: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Filters of the probe request list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeFilter {
    /// Text in the station MAC, vendor or SSID.
    pub q: Option<String>,
    pub range: Option<TimeRange>,
}

fn probe_conditions(f: &ProbeFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "station LIKE ? ESCAPE '\\' OR vendor LIKE ? ESCAPE '\\' \
             OR CAST(ssid AS TEXT) LIKE ? ESCAPE '\\'",
            [
                Value::Text(p.clone()),
                Value::Text(p.clone()),
                Value::Text(p),
            ],
        );
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "first_ts", "last_ts");
    }
    c
}

fn probe_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<WifiProbeEntry> {
    Ok(WifiProbeEntry {
        id: r.get(0)?,
        station: r.get(1)?,
        vendor: r.get(2)?,
        ssid: r.get(3)?,
        count: count(r.get(4)?),
        first_ts: r.get(5)?,
        last_ts: r.get(6)?,
    })
}

const PROBE_SELECT: &str = "id, station, vendor, ssid, count, first_ts, last_ts";

/// One page of probe requests.
pub fn probe_requests_page(
    conn: &Connection,
    filter: &ProbeFilter,
    sort: WifiSort,
    request: &PageRequest,
) -> Result<Page<WifiProbeEntry>> {
    let c = probe_conditions(filter);
    let where_sql = c.sql();
    let (sort, descending) = match sort {
        WifiSort::Frames => ("count", true),
        WifiSort::FirstSeen => ("first_ts", false),
        WifiSort::LastSeen => ("last_ts", true),
    };
    let query = Keyset {
        from: "wifi_probe_requests",
        select: PROBE_SELECT,
        sort,
        // The station and SSID, not the row id: the order does not depend on the arrival of
        // the rows (nor on the number of flow shards).
        tiebreak: "pair_key",
        descending,
        filter: where_sql.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, probe_entry)
}

/// Number of probe request targets matching `filter`.
pub fn count_probe_requests(conn: &Connection, filter: &ProbeFilter) -> Result<u64> {
    let c = probe_conditions(filter);
    let w = c.sql().map_or_else(String::new, |s| format!(" WHERE {s}"));
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM wifi_probe_requests{w}"),
        c.params().as_slice(),
        |r| r.get(0),
    )?;
    Ok(count(n))
}

// --- broadcast -------------------------------------------------------------------------------

/// One broadcast/multicast sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiBroadcastEntry {
    pub mac: String,
    pub vendor: Option<String>,
    pub frames: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Filter of the broadcast list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacFilter {
    /// Text in the MAC or vendor.
    pub q: Option<String>,
    pub range: Option<TimeRange>,
}

fn broadcast_conditions(f: &MacFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "mac LIKE ? ESCAPE '\\' OR vendor LIKE ? ESCAPE '\\'",
            [Value::Text(p.clone()), Value::Text(p)],
        );
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "first_ts", "last_ts");
    }
    c
}

fn broadcast_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<WifiBroadcastEntry> {
    Ok(WifiBroadcastEntry {
        mac: r.get(0)?,
        vendor: r.get(1)?,
        frames: count(r.get(2)?),
        first_ts: r.get(3)?,
        last_ts: r.get(4)?,
    })
}

/// One page of broadcast senders.
pub fn broadcast_page(
    conn: &Connection,
    filter: &MacFilter,
    sort: WifiSort,
    request: &PageRequest,
) -> Result<Page<WifiBroadcastEntry>> {
    let c = broadcast_conditions(filter);
    let where_sql = c.sql();
    let (sort, descending) = match sort {
        WifiSort::Frames => ("frames", true),
        WifiSort::FirstSeen => ("first_ts", false),
        WifiSort::LastSeen => ("last_ts", true),
    };
    let query = Keyset {
        from: "wifi_broadcast",
        select: "mac, vendor, frames, first_ts, last_ts",
        sort,
        tiebreak: "mac",
        descending,
        filter: where_sql.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, broadcast_entry)
}

/// Number of broadcast senders matching `filter`.
pub fn count_broadcast(conn: &Connection, filter: &MacFilter) -> Result<u64> {
    let c = broadcast_conditions(filter);
    let w = c.sql().map_or_else(String::new, |s| format!(" WHERE {s}"));
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM wifi_broadcast{w}"),
        c.params().as_slice(),
        |r| r.get(0),
    )?;
    Ok(count(n))
}

// --- client links ----------------------------------------------------------------------------

/// One station-to-station link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiLinkEntry {
    pub id: i64,
    pub src: String,
    pub dst: String,
    pub src_vendor: Option<String>,
    pub dst_vendor: Option<String>,
    pub frames: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Filters of the client link list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkFilter {
    /// Text in either MAC or either vendor.
    pub q: Option<String>,
    /// One address, as source or destination (lower-case text).
    pub mac: Option<String>,
    pub range: Option<TimeRange>,
}

fn link_conditions(f: &LinkFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "src_mac LIKE ? ESCAPE '\\' OR dst_mac LIKE ? ESCAPE '\\' \
             OR src_vendor LIKE ? ESCAPE '\\' OR dst_vendor LIKE ? ESCAPE '\\'",
            [
                Value::Text(p.clone()),
                Value::Text(p.clone()),
                Value::Text(p.clone()),
                Value::Text(p),
            ],
        );
    }
    if let Some(m) = &f.mac {
        let m = m.trim().to_ascii_lowercase().replace('-', ":");
        c.push(
            "src_mac = ? OR dst_mac = ?",
            [Value::Text(m.clone()), Value::Text(m)],
        );
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "first_ts", "last_ts");
    }
    c
}

fn link_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<WifiLinkEntry> {
    Ok(WifiLinkEntry {
        id: r.get(0)?,
        src: r.get(1)?,
        dst: r.get(2)?,
        src_vendor: r.get(3)?,
        dst_vendor: r.get(4)?,
        frames: count(r.get(5)?),
        first_ts: r.get(6)?,
        last_ts: r.get(7)?,
    })
}

const LINK_SELECT: &str = "id, src_mac, dst_mac, src_vendor, dst_vendor, frames, first_ts, last_ts";

/// One page of client links.
pub fn client_links_page(
    conn: &Connection,
    filter: &LinkFilter,
    sort: WifiSort,
    request: &PageRequest,
) -> Result<Page<WifiLinkEntry>> {
    let c = link_conditions(filter);
    let where_sql = c.sql();
    let (sort, descending) = match sort {
        WifiSort::Frames => ("frames", true),
        WifiSort::FirstSeen => ("first_ts", false),
        WifiSort::LastSeen => ("last_ts", true),
    };
    let query = Keyset {
        from: "wifi_client_links",
        select: LINK_SELECT,
        sort,
        // The two addresses, not the row id (see `probe_requests_page`).
        tiebreak: "pair_key",
        descending,
        filter: where_sql.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, link_entry)
}

/// Number of client links matching `filter`.
pub fn count_client_links(conn: &Connection, filter: &LinkFilter) -> Result<u64> {
    let c = link_conditions(filter);
    let w = c.sql().map_or_else(String::new, |s| format!(" WHERE {s}"));
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM wifi_client_links{w}"),
        c.params().as_slice(),
        |r| r.get(0),
    )?;
    Ok(count(n))
}

#[cfg(test)]
mod tests;
