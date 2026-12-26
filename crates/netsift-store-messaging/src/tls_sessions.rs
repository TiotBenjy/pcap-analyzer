//! TLS sessions of a messaging protocol, read from `tls_sessions` (written by the TLS analyzer of
//! the web group, read here through its stored contract): the encrypted sub-tabs of IBM MQ (port
//! 1414, channel announced by the server name) and MQTT (port 8883, ALPN `mqtt`). Point records
//! (`ts`), paged by time then id, each view through its own partial index.

use std::net::IpAddr;

use rusqlite::types::Value;
use rusqlite::{Connection, Row};

use crate::error::Result;
use crate::query::{Conditions, EndpointInfo, Keyset, Page, PageRequest, keyset_page};
use crate::range::TimeRange;
use crate::records::conversion;

/// The sessions of one view: a filter on `tls_sessions t` (written as the expression of the
/// view's partial index, so that SQLite uses it) and the columns searched by `q`.
#[derive(Debug, Clone, Copy)]
pub struct TlsView {
    pub filter: &'static str,
    pub search: &'static [&'static str],
}

/// One TLS session of a view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsEntry {
    pub id: i64,
    /// Flow of the session (ADR-064): its id for the first session of a flow.
    pub flow_id: i64,
    pub ts: i64,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub sni: Option<String>,
    /// IBM MQ channel decoded from the server name at import (`1901_ibm_mq_tls.sql`).
    pub mq_channel: Option<String>,
    pub version: Option<u16>,
    pub offered_version: Option<u16>,
    pub cipher_suite: Option<u16>,
    pub cipher_name: Option<String>,
    pub cipher_weak: Option<String>,
    pub alpn_offered: Vec<String>,
    pub alpn: Option<String>,
    pub ja3: Option<String>,
    pub ja3_hash: Option<String>,
    pub ja4: Option<String>,
    pub resumed: bool,
    pub outcome: String,
    /// First plaintext alert: level, description, sender (`client`, `server`).
    pub alert: Option<(u8, u8, String)>,
    pub cert_status: String,
    pub cert_count: u32,
    pub leaf_sha256: Option<String>,
    /// Bits of `netsift_store_web::tls::cert_issue` (stored contract of `tls_sessions`).
    pub cert_issues: u32,
    pub leaf_cn: Option<String>,
    pub client: EndpointInfo,
    pub server: EndpointInfo,
}

fn ip(raw: &str, col: usize) -> rusqlite::Result<IpAddr> {
    raw.parse().map_err(|e| conversion(col, e))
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

fn endpoint_info(r: &Row<'_>, prefix: &str) -> rusqlite::Result<EndpointInfo> {
    let names: Option<String> = r.get(format!("{prefix}_names").as_str())?;
    Ok(EndpointInfo {
        names: match names {
            None => Vec::new(),
            Some(raw) => serde_json::from_str(&raw).map_err(|e| conversion(0, e))?,
        },
        category: r.get(format!("{prefix}_category").as_str())?,
        country: r.get(format!("{prefix}_country").as_str())?,
    })
}

fn conditions(view: &TlsView, q: Option<&str>, range: Option<TimeRange>) -> Conditions {
    let mut c = Conditions::new();
    c.push(view.filter, []);
    if let Some(p) = like_pattern(q) {
        let any = view
            .search
            .iter()
            .map(|col| format!("{col} LIKE ? ESCAPE '\\'"))
            .collect::<Vec<_>>()
            .join(" OR ");
        c.push_owned(any, std::iter::repeat_n(Value::Text(p), view.search.len()));
    }
    if let Some(r) = range {
        r.push_point(&mut c, "t.ts");
    }
    c
}

/// The page query of a view, `filter` being its conditions.
fn keyset(filter: Option<&str>) -> Keyset<'_> {
    Keyset {
        from: "tls_sessions t \
               LEFT JOIN tls_certificates lc ON lc.sha256 = t.leaf_sha256 \
               LEFT JOIN hosts hc ON hc.ip = t.client_ip LEFT JOIN hosts hs ON hs.ip = t.server_ip",
        select: "t.id, t.ts, t.client_ip, t.client_port, t.server_ip, t.server_port, t.sni, \
                 t.mq_channel, t.version, t.offered_version, t.cipher_name, t.ja4, t.outcome, \
                 t.cert_status, t.cert_issues, lc.subject_cn, t.cipher_suite, t.cipher_weak, \
                 t.alpn_offered, t.alpn, t.ja3, t.ja3_hash, t.resumed, t.alert_level, \
                 t.alert_desc, t.alert_from, t.cert_count, t.leaf_sha256, hc.names AS hc_names, \
                 hc.category AS hc_category, hc.country AS hc_country, hs.names AS hs_names, \
                 hs.category AS hs_category, hs.country AS hs_country, \
                 coalesce(t.flow_id, t.id) AS flow",
        sort: "t.ts",
        tiebreak: "t.id",
        descending: false,
        filter,
    }
}

/// The SQL of the page and count queries of `view` as [`page`] and [`count`] run them (query
/// plan tests).
pub fn queries_sql(view: &TlsView, q: Option<&str>, range: Option<TimeRange>) -> [String; 2] {
    let c = conditions(view, q, range);
    let w = c.sql();
    [keyset(w.as_deref()).sql(true), count_sql(&c)]
}

fn count_sql(c: &Conditions) -> String {
    format!(
        "SELECT count(*) FROM tls_sessions t{}",
        c.sql().map_or_else(String::new, |w| format!(" WHERE {w}"))
    )
}

/// One page of the sessions of `view`, by time then id.
pub fn page(
    conn: &Connection,
    view: &TlsView,
    q: Option<&str>,
    range: Option<TimeRange>,
    request: &PageRequest,
) -> Result<Page<TlsEntry>> {
    let c = conditions(view, q, range);
    let w = c.sql();
    let query = keyset(w.as_deref());
    keyset_page(conn, &query, &c.params(), request, |r| {
        let client: String = r.get(2)?;
        let server: String = r.get(4)?;
        let alpn: String = r.get(18)?;
        let alert = match (r.get::<_, Option<u8>>(23)?, r.get::<_, Option<u8>>(24)?) {
            (Some(level), Some(desc)) => Some((
                level,
                desc,
                r.get::<_, Option<String>>(25)?.unwrap_or_default(),
            )),
            _ => None,
        };
        Ok(TlsEntry {
            id: r.get(0)?,
            flow_id: r.get("flow")?,
            ts: r.get(1)?,
            client_ip: ip(&client, 2)?,
            client_port: r.get(3)?,
            server_ip: ip(&server, 4)?,
            server_port: r.get(5)?,
            sni: r.get(6)?,
            mq_channel: r.get(7)?,
            version: r.get(8)?,
            offered_version: r.get(9)?,
            cipher_suite: r.get(16)?,
            cipher_name: r.get(10)?,
            cipher_weak: r.get(17)?,
            alpn_offered: serde_json::from_str(&alpn).map_err(|e| conversion(18, e))?,
            alpn: r.get(19)?,
            ja3: r.get(20)?,
            ja3_hash: r.get(21)?,
            ja4: r.get(11)?,
            resumed: r.get(22)?,
            outcome: r.get(12)?,
            alert,
            cert_status: r.get(13)?,
            cert_count: r.get(26)?,
            leaf_sha256: r.get(27)?,
            cert_issues: r.get(14)?,
            leaf_cn: r.get(15)?,
            client: endpoint_info(r, "hc")?,
            server: endpoint_info(r, "hs")?,
        })
    })
}

/// Number of sessions of `view`.
pub fn count(
    conn: &Connection,
    view: &TlsView,
    q: Option<&str>,
    range: Option<TimeRange>,
) -> Result<u64> {
    let c = conditions(view, q, range);
    let sql = count_sql(&c);
    let n: i64 = conn.query_row(&sql, c.params().as_slice(), |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}
