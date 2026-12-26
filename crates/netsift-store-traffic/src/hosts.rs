//! Hosts view (P5.12, `docs/specs/hosts.md`, ADR-043): the list of the hosts and the sections of the
//! host page that read the tables of the traffic group (identity and figures, time series, peers,
//! services). The other sections live in the store crate of their group.
//!
//! The list, the summary, the peers and the services read `hosts`, `host_traffic`, `conversations`
//! and `open_ports`: under a time range the API opens the range database of the range (ADR-030), whose
//! tables hold the rows of the range under the same names, so these queries are unchanged. The time
//! series reads `flows` (in the session, also attached to a range database) through the covering
//! indexes `flows_host_src` and `flows_host_dst` (migration 2400).

use std::collections::BTreeSet;
use std::net::IpAddr;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, params};

use crate::connections::EndpointInfo;
use crate::error::Result;
use crate::network::{Neighbor, endpoint_infos, neighbors};
use crate::ports::{OpenPortEntry, OpenPortRow};
use crate::query::{Conditions, Keyset, Page, PageRequest, keyset_page};
use crate::range::{TimeRange, and_overlap, query_row_ranged};
use crate::records::conversion;

/// Longest accepted search text, in bytes.
pub const MAX_QUERY_LEN: usize = 256;
/// Most open ports listed by [`services`].
pub const MAX_PORTS: u32 = 200;
/// Most peers listed by [`peers`].
pub const MAX_PEERS: u32 = 100;
/// Most points of a [`timeline`].
pub const MAX_POINTS: usize = 500;
/// Narrowest bucket of a [`timeline`] (1 ms).
const MIN_BUCKET_NS: i64 = 1_000_000;

/// Country filter of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CountryFilter {
    /// ISO 3166-1 alpha-2 code.
    Code(String),
    /// Addresses without a country (local addresses, unknown public ones).
    None,
}

/// Filters of the list; `None` = no filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostFilter {
    /// Prefix of the address or part of a name (case-insensitive).
    pub q: Option<String>,
    /// Address categories (stored labels, ADR-009).
    pub categories: Option<Vec<String>>,
    pub country: Option<CountryFilter>,
}

/// Order of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostSort {
    /// Total bytes, most first (hosts without traffic last).
    #[default]
    Bytes,
    /// Last activity, most recent first.
    LastSeen,
    /// Address text, ascending.
    Address,
}

/// One host of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    pub ip: IpAddr,
    pub info: EndpointInfo,
    pub macs: Vec<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

const FROM: &str = "hosts h LEFT JOIN host_traffic t ON t.ip = h.ip";
const SELECT: &str = "h.ip, h.names, h.category, h.country, h.macs, h.first_ts, h.last_ts, \
    coalesce(t.bytes_sent, 0), coalesce(t.bytes_received, 0), coalesce(t.packets_sent, 0), \
    coalesce(t.packets_received, 0)";

fn json_vec(raw: Option<String>, col: usize) -> rusqlite::Result<Vec<String>> {
    raw.map_or(Ok(Vec::new()), |raw| {
        serde_json::from_str(&raw).map_err(|e| conversion(col, e))
    })
}

fn u64_of(r: &rusqlite::Row<'_>, col: usize) -> rusqlite::Result<u64> {
    Ok(u64::try_from(r.get::<_, i64>(col)?).unwrap_or(0))
}

fn entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<HostEntry> {
    let ip: String = r.get(0)?;
    Ok(HostEntry {
        ip: ip.parse().map_err(|e| conversion(0, e))?,
        info: EndpointInfo {
            names: json_vec(r.get(1)?, 1)?,
            category: r.get(2)?,
            country: r.get(3)?,
        },
        macs: json_vec(r.get(4)?, 4)?,
        first_ts: r.get(5)?,
        last_ts: r.get(6)?,
        bytes_sent: u64_of(r, 7)?,
        bytes_received: u64_of(r, 8)?,
        packets_sent: u64_of(r, 9)?,
        packets_received: u64_of(r, 10)?,
    })
}

/// The active filters, on `h` (`hosts`) only.
fn conditions(filter: &HostFilter) -> Result<Conditions> {
    let mut c = Conditions::new();
    if let Some(q) = filter.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        // Addresses are stored in lower case; names are folded beyond ASCII (P7.7).
        let ip = q.to_lowercase();
        let (names, params) = crate::query::names_contain("h.names", q);
        c.push_owned(
            format!("substr(h.ip, 1, length(?)) = ? OR {names}"),
            [Value::Text(ip.clone()), Value::Text(ip)]
                .into_iter()
                .chain(params),
        );
    }
    if let Some(categories) = filter
        .categories
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?
    {
        c.push(
            "h.category IN (SELECT value FROM json_each(?))",
            [Value::Text(categories)],
        );
    }
    match &filter.country {
        Some(CountryFilter::Code(code)) => {
            c.push("h.country = ?", [Value::Text(code.to_uppercase())]);
        }
        Some(CountryFilter::None) => c.push("h.country IS NULL", []),
        None => {}
    }
    Ok(c)
}

/// One page of the hosts matching `filter`, in the order of `sort`.
pub fn page(
    conn: &Connection,
    filter: &HostFilter,
    sort: HostSort,
    request: &PageRequest,
) -> Result<Page<HostEntry>> {
    let cond = conditions(filter)?;
    let where_sql = cond.sql();
    let (sort_sql, descending) = match sort {
        HostSort::Bytes => (
            "coalesce(t.bytes_sent, 0) + coalesce(t.bytes_received, 0)",
            true,
        ),
        HostSort::LastSeen => ("h.last_ts", true),
        HostSort::Address => ("h.ip", false),
    };
    let query = Keyset {
        from: FROM,
        select: SELECT,
        sort: sort_sql,
        tiebreak: "h.ip",
        descending,
        filter: where_sql.as_deref(),
    };
    keyset_page(conn, &query, &cond.params(), request, entry)
}

/// Number of hosts matching `filter`.
pub fn count(conn: &Connection, filter: &HostFilter) -> Result<u64> {
    let cond = conditions(filter)?;
    let sql = cond.sql().map_or_else(
        || "SELECT count(*) FROM hosts h".to_owned(),
        |w| format!("SELECT count(*) FROM hosts h WHERE {w}"),
    );
    let n: i64 = conn.query_row(&sql, cond.params().as_slice(), |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Figures of the filters of the list (no filter applied).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostListStats {
    pub hosts: u64,
    /// Stored category label (empty when unknown) -> hosts, most first.
    pub categories: Vec<(String, u64)>,
    /// Country code (`None`: without country) -> hosts, most first.
    pub countries: Vec<(Option<String>, u64)>,
}

/// Number of hosts per category and per country.
pub fn stats(conn: &Connection) -> Result<HostListStats> {
    let mut out = HostListStats::default();
    let mut stmt = conn.prepare(
        "SELECT coalesce(category, ''), count(*) FROM hosts GROUP BY 1 ORDER BY 2 DESC, 1",
    )?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, u64_of(r, 1)?)))? {
        let (category, n) = row?;
        out.hosts += n;
        out.categories.push((category, n));
    }
    drop(stmt);
    let mut stmt =
        conn.prepare("SELECT country, count(*) FROM hosts GROUP BY country ORDER BY 2 DESC, 1")?;
    out.countries = stmt
        .query_map([], |r| Ok((r.get::<_, Option<String>>(0)?, u64_of(r, 1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}

/// Identity and figures of one host (first section of the host page).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSummary {
    pub entry: HostEntry,
    /// Distinct peers (conversations in either direction).
    pub peers: u64,
    /// Flows initiated by the host (overlapping the range, if any).
    pub flows_initiated: u64,
    /// Flows received by the host.
    pub flows_received: u64,
}

/// Summary of `ip`; `None` when the session (or the range database) does not know it. `range`
/// filters the flow counts: the other figures come from the tables of `conn`, already those of the
/// range in a range database.
pub fn summary(
    conn: &Connection,
    ip: IpAddr,
    range: Option<TimeRange>,
) -> Result<Option<HostSummary>> {
    let text = ip.to_string();
    let entry = conn
        .query_row(
            &format!("SELECT {SELECT} FROM {FROM} WHERE h.ip = ?1"),
            [&text],
            entry,
        )
        .optional()?;
    let Some(entry) = entry else {
        return Ok(None);
    };
    let peers: i64 = conn.query_row(
        "SELECT count(*) FROM (SELECT dst_ip FROM conversations WHERE src_ip = ?1 \
         UNION SELECT src_ip FROM conversations WHERE dst_ip = ?1)",
        [&text],
        |r| r.get(0),
    )?;
    let overlap = and_overlap(range, "first_ts", "last_ts");
    let (initiated, received): (i64, i64) = query_row_ranged(
        conn,
        &format!(
            "SELECT (SELECT count(*) FROM flows WHERE src_ip = ?1{overlap}), \
                    (SELECT count(*) FROM flows WHERE dst_ip = ?1{overlap})"
        ),
        &[&text],
        range,
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(Some(HostSummary {
        entry,
        peers: u64::try_from(peers).unwrap_or(0),
        flows_initiated: u64::try_from(initiated).unwrap_or(0),
        flows_received: u64::try_from(received).unwrap_or(0),
    }))
}

/// Bytes of one host per time bucket, by direction.
#[derive(Debug, Clone, PartialEq)]
pub struct Timeline {
    /// Start of the first bucket (ns).
    pub start_ns: i64,
    /// Width of every bucket (ns).
    pub bucket_ns: i64,
    /// Bytes sent by the host, per bucket.
    pub sent: Vec<u64>,
    /// Bytes received by the host, per bucket.
    pub received: Vec<u64>,
}

/// Bytes sent and received by `ip` over `period`, in at most `points` buckets (1 to
/// [`MAX_POINTS`]). Every flow of the host overlapping the period counts; its bytes are spread
/// evenly over its span (no per-packet detail is stored) and only the part inside the period is
/// kept. A flow from the host to itself counts in both directions.
pub fn timeline(
    conn: &Connection,
    ip: IpAddr,
    period: TimeRange,
    points: usize,
) -> Result<Timeline> {
    let points = points.clamp(1, MAX_POINTS);
    let span = period.to_ns().saturating_sub(period.from_ns());
    let n = i64::try_from(points).unwrap_or(1);
    // A whole number of microseconds (the unit of the API), at least `MIN_BUCKET_NS`.
    let bucket = (span.saturating_add(n - 1) / n).max(MIN_BUCKET_NS);
    let bucket = bucket.saturating_add(999) / 1000 * 1000;
    let buckets = if span <= 0 {
        0
    } else {
        usize::try_from(span.saturating_add(bucket - 1) / bucket).unwrap_or(0)
    };
    let mut spread = Spread::new(period, bucket, buckets);
    if buckets > 0 {
        let text = ip.to_string();
        // Flows initiated (sent = forward bytes), then received (sent = reverse bytes).
        let mut stmt = conn.prepare_cached(
            "SELECT first_ts, last_ts, bytes_fwd, bytes_rev FROM flows \
             WHERE src_ip = ?1 AND first_ts < ?3 AND last_ts >= ?2 \
             UNION ALL SELECT first_ts, last_ts, bytes_rev, bytes_fwd FROM flows \
             WHERE dst_ip = ?1 AND first_ts < ?3 AND last_ts >= ?2",
        )?;
        let mut rows = stmt.query(params![text, period.from_ns(), period.to_ns()])?;
        while let Some(r) = rows.next()? {
            let (first, last): (i64, i64) = (r.get(0)?, r.get(1)?);
            spread.add(first, last.max(first), [r.get(2)?, r.get(3)?]);
        }
    }
    let [sent, received] = spread.finish();
    Ok(Timeline {
        start_ns: period.from_ns(),
        bucket_ns: bucket,
        sent,
        received,
    })
}

/// Bytes of flows spread evenly over their span into the buckets of a period, in constant time per
/// flow: the partial first and last buckets of a flow are added directly, the full buckets between
/// them through a difference array (one addition at each end), summed once at the end.
struct Spread {
    start: i64,
    end: i64,
    bucket: i64,
    /// Sent, received: bytes of the partial buckets.
    direct: [Vec<f64>; 2],
    /// Sent, received: difference array of the bytes of the full buckets (one more slot).
    full: [Vec<f64>; 2],
}

impl Spread {
    fn new(period: TimeRange, bucket: i64, buckets: usize) -> Self {
        Self {
            start: period.from_ns(),
            end: period.to_ns(),
            bucket,
            direct: [vec![0.0; buckets], vec![0.0; buckets]],
            full: [vec![0.0; buckets + 1], vec![0.0; buckets + 1]],
        }
    }

    fn buckets(&self) -> usize {
        self.direct[0].len()
    }

    /// Adds one flow (`[first, last]`, inclusive), `bytes` sent and received by the host.
    #[allow(clippy::cast_precision_loss)] // byte counts and durations far below 2^53 in practice
    fn add(&mut self, first: i64, last: i64, bytes: [i64; 2]) {
        let n = self.buckets();
        let a = first.max(self.start);
        let b = last.min(self.end.saturating_sub(1));
        if b < a || self.bucket <= 0 || n == 0 {
            return;
        }
        let duration = last.saturating_sub(first).saturating_add(1) as f64;
        let first_bucket = usize::try_from((a - self.start) / self.bucket).unwrap_or(0);
        let last_bucket = usize::try_from((b - self.start) / self.bucket)
            .unwrap_or(usize::MAX)
            .min(n - 1);
        let (start, bucket) = (self.start, self.bucket);
        let overlap = |i: usize| -> f64 {
            let lo =
                start.saturating_add(i64::try_from(i).unwrap_or(i64::MAX).saturating_mul(bucket));
            let hi = lo.saturating_add(bucket).saturating_sub(1);
            b.min(hi).saturating_sub(a.max(lo)).saturating_add(1).max(0) as f64
        };
        for (dir, value) in bytes.into_iter().enumerate() {
            let rate = value.max(0) as f64 / duration;
            let (Some(direct), Some(full)) = (self.direct.get_mut(dir), self.full.get_mut(dir))
            else {
                continue;
            };
            if let Some(d) = direct.get_mut(first_bucket) {
                *d += rate * overlap(first_bucket);
            }
            if last_bucket > first_bucket {
                if let Some(d) = direct.get_mut(last_bucket) {
                    *d += rate * overlap(last_bucket);
                }
                if last_bucket > first_bucket + 1 {
                    let whole = rate * bucket as f64;
                    if let Some(f) = full.get_mut(first_bucket + 1) {
                        *f += whole;
                    }
                    if let Some(f) = full.get_mut(last_bucket) {
                        *f -= whole;
                    }
                }
            }
        }
    }

    /// Bytes sent and received per bucket, rounded.
    fn finish(self) -> [Vec<u64>; 2] {
        let [ds, dr] = self.direct;
        let [fs, fr] = self.full;
        let sum = |direct: Vec<f64>, full: Vec<f64>| -> Vec<u64> {
            let mut running = 0.0;
            direct
                .into_iter()
                .zip(full)
                .map(|(d, f)| {
                    running += f;
                    // Bounded, non-negative: the cast saturates.
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let v = (d + running).round().max(0.0) as u64;
                    v
                })
                .collect()
        };
        [sum(ds, fs), sum(dr, fr)]
    }
}

/// Number of peers of `ip` and the `limit` (at most [`MAX_PEERS`]) with the most bytes.
pub fn peers(conn: &Connection, ip: IpAddr, limit: u32) -> Result<(u64, Vec<Neighbor>)> {
    let text = ip.to_string();
    let (total, mut list) = neighbors(conn, &text, limit.clamp(1, MAX_PEERS))?;
    let ips: Vec<String> = list.iter().map(|n| n.ip.to_string()).collect();
    let mut infos = endpoint_infos(conn, &ips)?;
    for n in &mut list {
        n.info = infos.remove(&n.ip).unwrap_or_default();
    }
    Ok((total, list))
}

/// Services offered by one host and the protocols it speaks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostServices {
    /// At most [`MAX_PORTS`], by transport then port.
    pub ports: Vec<OpenPortEntry>,
    /// Open ports of the host (all of them).
    pub ports_total: u64,
    /// Labels of the conversations the host initiated, sorted.
    pub client_protocols: Vec<String>,
    /// Labels of the conversations the host answered, sorted.
    pub server_protocols: Vec<String>,
}

/// Open ports of `ip` (with their distinct clients) and its conversation labels by role. The
/// server roles are read by the caller (`network::host_roles`).
pub fn services(conn: &Connection, ip: IpAddr) -> Result<HostServices> {
    let text = ip.to_string();
    let ranged = crate::ranges::is_range_db(conn)?;
    let clients = if ranged {
        "coalesce((SELECT c.clients FROM open_port_clients c \
          WHERE c.ip = o.ip AND c.transport = o.transport AND c.port = o.port), 0)"
    } else {
        "(SELECT count(DISTINCT f.src_ip) FROM flows f \
          WHERE f.dst_ip = o.ip AND f.dst_port = o.port AND f.transport = o.transport)"
    };
    let mut out = HostServices::default();
    let mut stmt = conn.prepare(&format!(
        "SELECT o.transport, o.port, o.evidence, o.service, o.detected, o.banner, o.first_ts, \
         o.last_ts, {clients} FROM open_ports o WHERE o.ip = ?1 \
         ORDER BY o.transport, o.port LIMIT ?2"
    ))?;
    out.ports = stmt
        .query_map(params![text, MAX_PORTS], |r| {
            Ok(OpenPortEntry {
                row: OpenPortRow {
                    ip,
                    transport: r.get(0)?,
                    port: r.get(1)?,
                    evidence: r.get(2)?,
                    service: r.get(3)?,
                    detected: r.get(4)?,
                    banner: r.get(5)?,
                    first_ts: r.get(6)?,
                    last_ts: r.get(7)?,
                },
                clients: u64_of(r, 8)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);
    let total: i64 = conn.query_row(
        "SELECT count(*) FROM open_ports WHERE ip = ?1",
        [&text],
        |r| r.get(0),
    )?;
    out.ports_total = u64::try_from(total).unwrap_or(0);
    out.client_protocols = labels(
        conn,
        "SELECT DISTINCT j.value FROM conversations c, json_each(c.protocols) j \
         WHERE c.src_ip = ?1",
        &text,
    )?;
    out.server_protocols = labels(
        conn,
        "SELECT DISTINCT j.value FROM conversations c, json_each(c.protocols) j \
         WHERE c.dst_ip = ?1",
        &text,
    )?;
    Ok(out)
}

fn labels(conn: &Connection, sql: &str, text: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare_cached(sql)?;
    let set: BTreeSet<String> = stmt
        .query_map([text], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(set.into_iter().collect())
}

#[cfg(test)]
mod tests;
