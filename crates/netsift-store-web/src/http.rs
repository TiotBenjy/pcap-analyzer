//! HTTP tables (`migrations/0200_http.sql`): rows written by the `http` analyzer and the
//! queries of the HTTP and HTTP Headers views.
//!
//! Rows are plain inserts (one transaction and its headers per record, atomically): the set of
//! rows does not depend on arrival order, only their `id`s do. The two search indexes
//! (`http_transactions_fts`, `http_headers_fts`) are built by [`finalize`] at the end of the
//! import (`0201_http_fts_deferred.sql`).

use std::net::IpAddr;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::error::{Result, StoreError};
use crate::query::EndpointInfo;
use crate::query::{Conditions, Keyset, Page, PageRequest, keyset_page};
use crate::range::{PointSql, TimeRange, query_ranged, query_row_ranged};
use crate::records::conversion;

/// Method groups of the filters and charts, in display order (`other`: any other method, or no
/// request).
pub const METHOD_GROUPS: [&str; 9] = [
    "GET", "POST", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE", "CONNECT", "other",
];
/// Status classes, in display order (`none`: no response).
pub const STATUS_CLASSES: [&str; 7] = ["1xx", "2xx", "3xx", "4xx", "5xx", "other", "none"];
/// Entries of the top lists of [`stats`].
pub const TOP: usize = 10;
/// Status codes returned by [`stats`].
pub const TOP_STATUSES: usize = 20;
/// Searches shorter than this use a substring test (the trigram index needs three characters).
const MIN_FTS_CHARS: usize = 3;
/// Longest search text accepted.
pub const MAX_QUERY_CHARS: usize = 256;

/// Group of a method ([`METHOD_GROUPS`]).
pub fn method_group(method: Option<&str>) -> &'static str {
    method
        .and_then(|m| METHOD_GROUPS.iter().find(|g| **g == m).copied())
        .unwrap_or("other")
}

/// Class of a status code ([`STATUS_CLASSES`]).
pub fn status_class(status: Option<u16>) -> &'static str {
    match status {
        None => "none",
        Some(100..=199) => "1xx",
        Some(200..=299) => "2xx",
        Some(300..=399) => "3xx",
        Some(400..=499) => "4xx",
        Some(500..=599) => "5xx",
        Some(_) => "other",
    }
}

/// One message (request or response) of an [`HttpRow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMessageRow {
    pub ts: i64,
    pub frame: u64,
    pub head_len: u64,
    pub body_wire: u64,
    pub body_len: u64,
    /// Body state label (`complete`, `truncated`...).
    pub body_state: String,
    pub chunked: bool,
    pub encoding: Option<String>,
    pub mime_magic: Option<String>,
    /// Hex SHA-256 of the extracted object.
    pub sha256: Option<String>,
    pub preview: Option<String>,
    /// Header lines as sent: (name, value).
    pub headers: Vec<(String, String)>,
}

/// One HTTP transaction and its headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRow {
    pub flow_id: u64,
    pub seq: u32,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub ts: i64,
    pub end_ts: i64,
    pub method: Option<String>,
    pub uri: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub query: Option<String>,
    pub version: Option<String>,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub content_type: Option<String>,
    pub user_agent: Option<String>,
    pub referer: Option<String>,
    pub req_content_type: Option<String>,
    pub request: Option<HttpMessageRow>,
    pub response: Option<HttpMessageRow>,
}

fn sat(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

netsift_store_core::write_record!(HttpRow, "http_transactions");

impl HttpRow {
    /// Approximate heap size (writer batches are bounded in bytes).
    pub fn heap_size(&self) -> usize {
        let opt = |s: &Option<String>| s.as_ref().map_or(0, String::len);
        let msg = |m: &Option<HttpMessageRow>| {
            m.as_ref().map_or(0, |m| {
                opt(&m.encoding)
                    + opt(&m.mime_magic)
                    + opt(&m.sha256)
                    + opt(&m.preview)
                    + m.headers
                        .iter()
                        .map(|(n, v)| n.len() + v.len() + 48)
                        .sum::<usize>()
            })
        };
        [
            &self.method,
            &self.uri,
            &self.host,
            &self.path,
            &self.query,
            &self.version,
            &self.reason,
            &self.content_type,
            &self.user_agent,
            &self.referer,
            &self.req_content_type,
        ]
        .into_iter()
        .map(opt)
        .sum::<usize>()
            + msg(&self.request)
            + msg(&self.response)
    }

    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        conn.execute_batch("SAVEPOINT http_row")?;
        let result = self.insert_rows(conn);
        if result.is_err() {
            conn.execute_batch("ROLLBACK TO http_row")?;
        }
        conn.execute_batch("RELEASE http_row")?;
        result
    }

    fn insert_rows(&self, conn: &Connection) -> Result<()> {
        let flow_id = i64::try_from(self.flow_id).map_err(|_| StoreError::InvalidValue {
            field: "http_transactions.flow_id",
            reason: "identifier above i64::MAX",
        })?;
        let req = self.request.as_ref();
        let resp = self.response.as_ref();
        let id: i64 = conn
            .prepare_cached(
                "INSERT INTO http_transactions (flow_id, seq, client_ip, client_port, server_ip, \
                 server_port, ts, end_ts, method, method_group, uri, host, path, query, version, \
                 status, status_key, status_class, reason, content_type, user_agent, referer, \
                 req_ts, req_frame, req_head_len, req_body_wire, req_body_len, req_body_state, \
                 req_chunked, req_encoding, req_content_type, req_mime_magic, req_sha256, \
                 req_preview, resp_ts, resp_frame, resp_head_len, resp_body_wire, resp_body_len, \
                 resp_body_state, resp_chunked, resp_encoding, resp_mime_magic, resp_sha256, \
                 resp_preview) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, \
                 ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, \
                 ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45) \
                 RETURNING id",
            )?
            .query_row(
                params![
                    flow_id,
                    self.seq,
                    self.client_ip.to_string(),
                    self.client_port,
                    self.server_ip.to_string(),
                    self.server_port,
                    self.ts,
                    self.end_ts,
                    self.method,
                    method_group(self.method.as_deref()),
                    self.uri,
                    self.host,
                    self.path,
                    self.query,
                    self.version,
                    self.status,
                    self.status.map_or(-1, i64::from),
                    status_class(self.status),
                    self.reason,
                    self.content_type,
                    self.user_agent,
                    self.referer,
                    req.map(|m| m.ts),
                    req.map(|m| sat(m.frame)),
                    req.map(|m| sat(m.head_len)),
                    req.map(|m| sat(m.body_wire)),
                    req.map(|m| sat(m.body_len)),
                    req.map(|m| m.body_state.as_str()),
                    req.map(|m| m.chunked),
                    req.and_then(|m| m.encoding.as_deref()),
                    self.req_content_type,
                    req.and_then(|m| m.mime_magic.as_deref()),
                    req.and_then(|m| m.sha256.as_deref()),
                    req.and_then(|m| m.preview.as_deref()),
                    resp.map(|m| m.ts),
                    resp.map(|m| sat(m.frame)),
                    resp.map(|m| sat(m.head_len)),
                    resp.map(|m| sat(m.body_wire)),
                    resp.map_or(0, |m| sat(m.body_len)),
                    resp.map(|m| m.body_state.as_str()),
                    resp.map(|m| m.chunked),
                    resp.and_then(|m| m.encoding.as_deref()),
                    resp.and_then(|m| m.mime_magic.as_deref()),
                    resp.and_then(|m| m.sha256.as_deref()),
                    resp.and_then(|m| m.preview.as_deref()),
                ],
                |r| r.get(0),
            )?;
        let mut stmt = conn.prepare_cached(
            "INSERT INTO http_headers (transaction_id, direction, idx, name, name_lc, value, ts) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for (direction, message) in [("request", req), ("response", resp)] {
            for (idx, (name, value)) in message.iter().flat_map(|m| m.headers.iter()).enumerate() {
                stmt.execute(params![
                    id,
                    direction,
                    i64::try_from(idx).unwrap_or(i64::MAX),
                    name,
                    name.to_ascii_lowercase(),
                    value,
                    self.ts,
                ])?;
            }
        }
        Ok(())
    }
}

/// Filters of the transaction lists. `None` = no filter; an empty list matches nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpFilter {
    /// Method groups ([`METHOD_GROUPS`]).
    pub methods: Option<Vec<String>>,
    /// Status classes ([`STATUS_CLASSES`]) or exact codes (`"404"`).
    pub statuses: Option<Vec<String>>,
    /// Exact host.
    pub host: Option<String>,
    /// Text in the host, target or user agent.
    pub q: Option<String>,
    /// Transactions with a header of this name (case-insensitive).
    pub header_name: Option<String>,
    /// Transactions with a header whose name or value contains this text.
    pub header_q: Option<String>,
    /// Transactions whose time (`ts`) is within this range.
    pub range: Option<TimeRange>,
}

/// Sort key of the transaction lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpSort {
    #[default]
    Time,
    /// Decoded size of the response body.
    Size,
    Status,
}

/// A transaction as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpEntry {
    pub id: i64,
    pub flow_id: i64,
    pub seq: u32,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub ts: i64,
    pub end_ts: i64,
    pub method: Option<String>,
    pub uri: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub query: Option<String>,
    pub version: Option<String>,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub content_type: Option<String>,
    pub user_agent: Option<String>,
    pub req_ts: Option<i64>,
    pub resp_ts: Option<i64>,
    pub req_body_len: Option<u64>,
    pub resp_body_len: u64,
    pub resp_body_state: Option<String>,
    /// What `hosts` knows about both ends.
    pub client: EndpointInfo,
    pub server: EndpointInfo,
}

/// Transactions with the `hosts` rows of both ends.
const ENTRY_FROM: &str = "http_transactions t \
    LEFT JOIN hosts hc ON hc.ip = t.client_ip LEFT JOIN hosts hs ON hs.ip = t.server_ip";
/// Columns of [`ENTRY_COLUMNS`].
const ENTRY_LEN: usize = 30;

const ENTRY_COLUMNS: &str = "t.id, t.flow_id, t.seq, t.client_ip, t.client_port, t.server_ip, \
    t.server_port, t.ts, t.end_ts, t.method, t.uri, t.host, t.path, t.query, t.version, t.status, \
    t.reason, t.content_type, t.user_agent, t.req_ts, t.resp_ts, t.req_body_len, t.resp_body_len, \
    t.resp_body_state, hc.names, hc.category, hc.country, hs.names, hs.category, hs.country";

fn ip(raw: &str, col: usize) -> rusqlite::Result<IpAddr> {
    raw.parse().map_err(|e| conversion(col, e))
}

fn names(raw: Option<String>, col: usize) -> rusqlite::Result<Vec<String>> {
    raw.map_or_else(
        || Ok(Vec::new()),
        |raw| serde_json::from_str(&raw).map_err(|e| conversion(col, e)),
    )
}

impl HttpEntry {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            flow_id: r.get(1)?,
            seq: r.get(2)?,
            client_ip: ip(&r.get::<_, String>(3)?, 3)?,
            client_port: r.get(4)?,
            server_ip: ip(&r.get::<_, String>(5)?, 5)?,
            server_port: r.get(6)?,
            ts: r.get(7)?,
            end_ts: r.get(8)?,
            method: r.get(9)?,
            uri: r.get(10)?,
            host: r.get(11)?,
            path: r.get(12)?,
            query: r.get(13)?,
            version: r.get(14)?,
            status: r.get(15)?,
            reason: r.get(16)?,
            content_type: r.get(17)?,
            user_agent: r.get(18)?,
            req_ts: r.get(19)?,
            resp_ts: r.get(20)?,
            req_body_len: r.get(21)?,
            resp_body_len: r.get(22)?,
            resp_body_state: r.get(23)?,
            client: EndpointInfo {
                names: names(r.get(24)?, 24)?,
                category: r.get(25)?,
                country: r.get(26)?,
            },
            server: EndpointInfo {
                names: names(r.get(27)?, 27)?,
                category: r.get(28)?,
                country: r.get(29)?,
            },
        })
    }
}

/// End-of-import step `http` ([`finalize`]), registered in
/// `netsift_store::finalize::SESSION_FINALIZERS` (ADR-014, ADR-036).
pub const FINALIZER: crate::finalize::Finalizer = crate::finalize::Finalizer {
    id: "http",
    version: 1,
    after: &[],
    fills: &["http_transactions_fts", "http_headers_fts"],
    reads: &["http_transactions", "http_headers"],
    run: finalize,
    incremental: Some(finalize_since),
};

/// End-of-import step `http` ([`FINALIZER`]): rebuilds both search
/// indexes from their content tables, in the transaction of the caller. Idempotent.
pub(crate) fn finalize(conn: &Connection) -> Result<()> {
    use crate::finalize::timed;
    timed("http", "transactions", || {
        crate::finalize::rebuild_search_index(conn, "http_transactions_fts")
    })?;
    timed("http", "headers", || {
        crate::finalize::rebuild_search_index(conn, "http_headers_fts")
    })
}

/// Incremental form of [`finalize`] after an append (P6.7): transactions and headers are only ever
/// inserted, so the rows above the base are those the search indexes lack; they are added, the
/// others are already indexed.
fn finalize_since(conn: &Connection, base: &crate::append::AppendBase) -> Result<()> {
    let (Some(transactions), Some(headers)) =
        (base.rowid("http_transactions"), base.rowid("http_headers"))
    else {
        return finalize(conn);
    };
    conn.execute(
        "INSERT INTO http_transactions_fts (rowid, host, uri, user_agent) \
         SELECT id, host, uri, user_agent FROM http_transactions WHERE id > ?1",
        [transactions],
    )?;
    conn.execute(
        "INSERT INTO http_headers_fts (rowid, name, value) \
         SELECT id, name, value FROM http_headers WHERE id > ?1",
        [headers],
    )?;
    Ok(())
}

/// A text search as (FTS5 phrase, substring test): one of them is used, depending on its
/// length. Without the search indexes (`fts_ready` false: step `http` not run, ADR-023), every
/// search uses the substring test ([`crate::query::Contains`], case folded like the trigram
/// index): slower, same matches.
fn search(
    q: Option<&str>,
    fts_ready: bool,
) -> Result<(Option<String>, Option<crate::query::Contains>)> {
    let Some(q) = q.map(str::trim).filter(|q| !q.is_empty()) else {
        return Ok((None, None));
    };
    if q.chars().count() > MAX_QUERY_CHARS {
        return Err(StoreError::InvalidValue {
            field: "q",
            reason: "search text too long",
        });
    }
    if fts_ready && q.chars().count() >= MIN_FTS_CHARS {
        Ok((Some(format!("\"{}\"", q.replace('"', "\"\""))), None))
    } else {
        Ok((None, Some(crate::query::Contains::new(q))))
    }
}

fn json_list(list: Option<&Vec<String>>) -> Result<Option<String>> {
    Ok(list.map(serde_json::to_string).transpose()?)
}

/// The active filters of [`HttpFilter`] only, so that the planner can use their indexes (a
/// condition with a parameter that may be NULL is evaluated row by row).
/// How the range condition reads `ts`: through its index (lists sorted by time, narrow ranges),
/// or not (`+ts`, wide ranges of a list sorted on another key, whose sort index is walked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangePlan {
    Index,
    Scan,
}

fn conditions(filter: &HttpFilter, fts_ready: bool) -> Result<Conditions> {
    conditions_with(filter, fts_ready, RangePlan::Index)
}

fn conditions_with(filter: &HttpFilter, fts_ready: bool, plan: RangePlan) -> Result<Conditions> {
    let (fts, text) = search(filter.q.as_deref(), fts_ready)?;
    let (hfts, htext) = search(filter.header_q.as_deref(), fts_ready)?;
    let mut c = Conditions::new();
    match (filter.range, plan) {
        (Some(r), RangePlan::Index) => r.push_point(&mut c, "t.ts"),
        (Some(r), RangePlan::Scan) => r.push_point_scan(&mut c, "t.ts"),
        (None, _) => {}
    }
    if let Some(methods) = json_list(filter.methods.as_ref())? {
        c.push(
            "t.method_group IN (SELECT value FROM json_each(?))",
            [Value::Text(methods)],
        );
    }
    if let Some(statuses) = &filter.statuses {
        // A value is a class (`4xx`, `none`...) or the decimal text of a code (`404`): each part
        // goes to its own indexed column (`status_class`, `status_key` = the code).
        let (classes, codes): (Vec<&String>, Vec<&String>) = statuses
            .iter()
            .partition(|v| STATUS_CLASSES.contains(&v.as_str()));
        let codes: Vec<i64> = codes
            .iter()
            .filter_map(|v| v.parse::<u16>().ok().filter(|n| n.to_string() == **v))
            .map(i64::from)
            .collect();
        c.push(
            "t.status_class IN (SELECT value FROM json_each(?)) \
             OR t.status_key IN (SELECT value FROM json_each(?))",
            [
                Value::Text(serde_json::to_string(&classes)?),
                Value::Text(serde_json::to_string(&codes)?),
            ],
        );
    }
    if let Some(host) = &filter.host {
        c.push("t.host = ?", [Value::Text(host.clone())]);
    }
    if let Some(fts) = fts {
        c.push(
            "t.id IN (SELECT rowid FROM http_transactions_fts WHERE http_transactions_fts MATCH ?)",
            [Value::Text(fts)],
        );
    }
    if let Some(text) = text {
        let (sql, params) = text.any_of(&["t.host", "t.uri", "t.user_agent"]);
        c.push_owned(sql, params);
    }
    let mut headers = Conditions::new();
    if let Some(name) = filter
        .header_name
        .as_deref()
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty())
    {
        headers.push("h.name_lc = ?", [Value::Text(name)]);
    }
    if let Some(hfts) = hfts {
        headers.push(
            "h.id IN (SELECT rowid FROM http_headers_fts WHERE http_headers_fts MATCH ?)",
            [Value::Text(hfts)],
        );
    }
    if let Some(htext) = htext {
        let (sql, params) = htext.any_of(&["h.name", "h.value"]);
        headers.push_owned(sql, params);
    }
    // Correlated: the headers of each transaction are read by its index, so a page stops at its
    // last row instead of collecting every matching header first.
    c.push_group(
        "EXISTS (SELECT 1 FROM http_headers h WHERE h.transaction_id = t.id AND ",
        headers,
        ")",
    );
    Ok(c)
}

/// One page of transactions matching `filter`.
pub fn transactions_page(
    conn: &Connection,
    filter: &HttpFilter,
    sort: HttpSort,
    descending: bool,
    request: &PageRequest,
) -> Result<Page<HttpEntry>> {
    let plan = match (sort, filter.range) {
        (HttpSort::Time, _) | (_, None) => RangePlan::Index,
        (_, Some(r)) => range_plan(conn, r)?,
    };
    let conditions = conditions_with(filter, FINALIZER.done(conn)?, plan)?;
    let where_sql = conditions.sql();
    // The page is chosen on `http_transactions` alone, then its rows are read with the hosts of
    // both ends (P4.8): joining `hosts` before the sort cost two searches per matching
    // transaction (12 000 for a common search word: about 190 ms of 340).
    let query = Keyset {
        from: "http_transactions t",
        select: "t.id",
        sort: match sort {
            HttpSort::Time => "t.ts",
            HttpSort::Size => "t.resp_body_len",
            HttpSort::Status => "t.status_key",
        },
        tiebreak: "t.id",
        descending,
        filter: where_sql.as_deref(),
    };
    let page = keyset_page(conn, &query, &conditions.params(), request, |r| {
        r.get::<_, i64>(0)
    })?;
    Ok(Page {
        items: entries(conn, &page.items)?,
        next_cursor: page.next_cursor,
    })
}

/// Plan of a page sorted on another key than the time, under `range` (ADR-030): walking the sort
/// index reads about `limit * total / in_range` rows before filling a page, reading the range
/// reads `in_range` rows then sorts them. Both counts read one index (a few milliseconds).
fn range_plan(conn: &Connection, range: TimeRange) -> Result<RangePlan> {
    let (in_range, total): (i64, i64) = conn.query_row(
        "SELECT (SELECT count(*) FROM http_transactions WHERE ts >= ?1 AND ts < ?2), \
                (SELECT count(*) FROM http_transactions)",
        params![range.from_ns(), range.to_ns()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    // Wider than a twentieth of the table: the sort index fills a page quickly.
    Ok(if in_range.saturating_mul(20) >= total {
        RangePlan::Scan
    } else {
        RangePlan::Index
    })
}

/// The transactions with these ids, in the order of `ids` (absent ids skipped).
fn entries(conn: &Connection, ids: &[i64]) -> Result<Vec<HttpEntry>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {ENTRY_COLUMNS} FROM json_each(?1) p \
         JOIN http_transactions t ON t.id = p.value \
         LEFT JOIN hosts hc ON hc.ip = t.client_ip LEFT JOIN hosts hs ON hs.ip = t.server_ip"
    ))?;
    let mut by_id: std::collections::HashMap<i64, HttpEntry> = stmt
        .query_map([serde_json::to_string(ids)?], HttpEntry::from_row)?
        .map(|e| e.map(|e| (e.id, e)))
        .collect::<rusqlite::Result<_>>()?;
    Ok(ids.iter().filter_map(|id| by_id.remove(id)).collect())
}

/// Method groups with their transaction counts among the transactions matching `filter`, its
/// own method filter left out, in display order: the counters of the method toggles follow the
/// search and the other filters of the list (P7.5).
pub fn filtered_method_counts(conn: &Connection, filter: &HttpFilter) -> Result<Vec<Count>> {
    let filter = HttpFilter {
        methods: None,
        ..filter.clone()
    };
    let conditions = conditions(&filter, FINALIZER.done(conn)?)?;
    let sql = match conditions.sql() {
        Some(w) => format!(
            "SELECT t.method_group, count(*) FROM http_transactions t WHERE {w} \
             GROUP BY t.method_group"
        ),
        None => "SELECT t.method_group, count(*) FROM http_transactions t \
                 GROUP BY t.method_group"
            .to_owned(),
    };
    let mut stmt = conn.prepare(&sql)?;
    let found = stmt
        .query_map(conditions.params().as_slice(), |r| {
            Ok(Count {
                key: r.get(0)?,
                count: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(ordered(found, &METHOD_GROUPS))
}

/// Number of transactions matching `filter`.
pub fn count_transactions(conn: &Connection, filter: &HttpFilter) -> Result<u64> {
    let conditions = conditions(filter, FINALIZER.done(conn)?)?;
    let sql = match conditions.sql() {
        Some(w) => format!("SELECT count(*) FROM http_transactions t WHERE {w}"),
        None => "SELECT count(*) FROM http_transactions t".to_owned(),
    };
    let n: i64 = conn.query_row(&sql, conditions.params().as_slice(), |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// One message of an [`HttpDetail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMessageDetail {
    pub ts: i64,
    pub frame: i64,
    pub head_len: u64,
    pub body_wire: u64,
    pub body_len: u64,
    pub body_state: String,
    pub chunked: bool,
    pub encoding: Option<String>,
    pub content_type: Option<String>,
    pub mime_magic: Option<String>,
    pub sha256: Option<String>,
    pub preview: Option<String>,
    pub headers: Vec<(String, String)>,
}

/// A transaction with both messages and the times of its flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpDetail {
    pub entry: HttpEntry,
    pub referer: Option<String>,
    pub request: Option<HttpMessageDetail>,
    pub response: Option<HttpMessageDetail>,
    /// First and last packet of the connection, when its flow is recorded.
    pub flow_first_ts: Option<i64>,
    pub flow_last_ts: Option<i64>,
}

fn message_detail(r: &Row<'_>, at: usize) -> rusqlite::Result<Option<HttpMessageDetail>> {
    let ts: Option<i64> = r.get(at)?;
    let Some(ts) = ts else {
        return Ok(None);
    };
    let state: Option<String> = r.get(at + 5)?;
    let chunked: Option<bool> = r.get(at + 6)?;
    Ok(Some(HttpMessageDetail {
        ts,
        frame: r.get::<_, Option<i64>>(at + 1)?.unwrap_or(0),
        head_len: r.get::<_, Option<u64>>(at + 2)?.unwrap_or(0),
        body_wire: r.get::<_, Option<u64>>(at + 3)?.unwrap_or(0),
        body_len: r.get::<_, Option<u64>>(at + 4)?.unwrap_or(0),
        body_state: state.unwrap_or_else(|| "none".to_owned()),
        chunked: chunked.unwrap_or(false),
        encoding: r.get(at + 7)?,
        content_type: r.get(at + 8)?,
        mime_magic: r.get(at + 9)?,
        sha256: r.get(at + 10)?,
        preview: r.get(at + 11)?,
        headers: Vec::new(),
    }))
}

/// One transaction by id, `None` when it does not exist.
pub fn transaction(conn: &Connection, id: i64) -> Result<Option<HttpDetail>> {
    let sql = format!(
        "SELECT {ENTRY_COLUMNS}, t.referer, \
         t.req_ts, t.req_frame, t.req_head_len, t.req_body_wire, t.req_body_len, \
         t.req_body_state, t.req_chunked, t.req_encoding, t.req_content_type, t.req_mime_magic, \
         t.req_sha256, t.req_preview, \
         t.resp_ts, t.resp_frame, t.resp_head_len, t.resp_body_wire, t.resp_body_len, \
         t.resp_body_state, t.resp_chunked, t.resp_encoding, t.content_type, t.resp_mime_magic, \
         t.resp_sha256, t.resp_preview, f.first_ts, f.last_ts \
         FROM {ENTRY_FROM} LEFT JOIN flows f ON f.id = t.flow_id WHERE t.id = ?1"
    );
    let detail = conn
        .query_row(&sql, [id], |r| {
            Ok(HttpDetail {
                entry: HttpEntry::from_row(r)?,
                referer: r.get(ENTRY_LEN)?,
                request: message_detail(r, ENTRY_LEN + 1)?,
                response: message_detail(r, ENTRY_LEN + 13)?,
                flow_first_ts: r.get(ENTRY_LEN + 25)?,
                flow_last_ts: r.get(ENTRY_LEN + 26)?,
            })
        })
        .optional()?;
    let Some(mut detail) = detail else {
        return Ok(None);
    };
    let mut stmt = conn.prepare_cached(
        "SELECT direction, name, value FROM http_headers WHERE transaction_id = ?1 \
         ORDER BY direction, idx",
    )?;
    let rows = stmt.query_map([id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (direction, name, value) = row?;
        let target = if direction == "request" {
            detail.request.as_mut()
        } else {
            detail.response.as_mut()
        };
        if let Some(m) = target {
            m.headers.push((name, value));
        }
    }
    Ok(Some(detail))
}

/// A label and how many times it occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Count {
    pub key: String,
    pub count: u64,
}

/// Aggregates of the HTTP view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpStats {
    pub transactions: u64,
    /// Every method group present, in [`METHOD_GROUPS`] order.
    pub methods: Vec<Count>,
    /// Every status class present, in [`STATUS_CLASSES`] order.
    pub status_classes: Vec<Count>,
    /// Most frequent status codes (at most [`TOP_STATUSES`]), by count.
    pub statuses: Vec<Count>,
    /// Most frequent response media types (at most [`TOP`]), and the rest.
    pub content_types: Vec<Count>,
    pub content_types_other: u64,
    pub hosts: Vec<Count>,
    pub host_count: u64,
    pub user_agents: Vec<Count>,
    pub user_agent_count: u64,
    /// Least frequent header names (number of transactions using them).
    pub rare_headers: Vec<Count>,
    pub header_count: u64,
}

fn counts(
    conn: &Connection,
    sql: &str,
    limit: usize,
    range: Option<TimeRange>,
) -> Result<Vec<Count>> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    query_ranged(conn, sql, &[&limit], range, |r| {
        let key: Value = r.get(0)?;
        let key = match key {
            Value::Text(s) => s,
            Value::Integer(i) => i.to_string(),
            Value::Null => String::new(),
            _ => return Err(conversion(0, crate::error::StoreError::InvalidCursor)),
        };
        Ok(Count {
            key,
            count: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
        })
    })
}

fn scalar(conn: &Connection, sql: &str, range: Option<TimeRange>) -> Result<u64> {
    let n: i64 = query_row_ranged(conn, sql, &[], range, |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

fn ordered(found: Vec<Count>, order: &[&str]) -> Vec<Count> {
    let mut out: Vec<Count> = order
        .iter()
        .filter_map(|k| found.iter().find(|c| c.key == *k).cloned())
        .collect();
    out.extend(
        found
            .into_iter()
            .filter(|c| !order.contains(&c.key.as_str())),
    );
    out
}

/// Method groups with their transaction counts, in display order.
pub fn method_counts(conn: &Connection, range: Option<TimeRange>) -> Result<Vec<Count>> {
    let w = PointSql::new(conn, "http_transactions", "ts", range)?.where_();
    let found = counts(
        conn,
        &format!(
            "SELECT method_group, count(*) FROM http_transactions{w} GROUP BY method_group \
             LIMIT ?1"
        ),
        METHOD_GROUPS.len(),
        range,
    )?;
    Ok(ordered(found, &METHOD_GROUPS))
}

/// Aggregates of the HTTP view (of the transactions within `range` when set).
pub fn stats(conn: &Connection, range: Option<TimeRange>) -> Result<HttpStats> {
    let plan = PointSql::new(conn, "http_transactions", "ts", range)?;
    let w = plan.where_();
    let a = plan.and();
    let transactions = scalar(
        conn,
        &format!("SELECT count(*) FROM http_transactions{w}"),
        range,
    )?;
    let status_classes = ordered(
        counts(
            conn,
            &format!(
                "SELECT status_class, count(*) FROM http_transactions{w} GROUP BY status_class \
                 LIMIT ?1"
            ),
            STATUS_CLASSES.len(),
            range,
        )?,
        &STATUS_CLASSES,
    );
    // `status_key` is the status, or -1 without one: its index serves the grouping (P4.2).
    let statuses = counts(
        conn,
        &format!(
            "SELECT status_key, count(*) c FROM http_transactions WHERE status_key >= 0{a} \
             GROUP BY status_key ORDER BY c DESC, status_key LIMIT ?1"
        ),
        TOP_STATUSES,
        range,
    )?;
    let content_types = counts(
        conn,
        &format!(
            "SELECT content_type, count(*) c FROM http_transactions \
             WHERE content_type IS NOT NULL{a} \
             GROUP BY content_type ORDER BY c DESC, content_type LIMIT ?1"
        ),
        TOP,
        range,
    )?;
    let typed = scalar(
        conn,
        &format!("SELECT count(*) FROM http_transactions WHERE content_type IS NOT NULL{a}"),
        range,
    )?;
    let shown: u64 = content_types.iter().map(|c| c.count).sum();
    // Least frequent header names: fewest transactions first, then by name (`ORDER BY c, name_lc`).
    let wide = plan.wide();
    let (names, _) = header_name_counts(conn, range, wide, true, Keep::Rarest, TOP)?;
    let lines = header_lines(conn, range, wide)?;
    Ok(HttpStats {
        transactions,
        methods: method_counts(conn, range)?,
        status_classes,
        statuses,
        content_types,
        content_types_other: typed.saturating_sub(shown),
        hosts: counts(
            conn,
            &format!(
                "SELECT host, count(*) c FROM http_transactions WHERE host IS NOT NULL{a} \
                 GROUP BY host ORDER BY c DESC, host LIMIT ?1"
            ),
            TOP,
            range,
        )?,
        host_count: scalar(
            conn,
            &format!("SELECT count(DISTINCT host) FROM http_transactions{w}"),
            range,
        )?,
        user_agents: counts(
            conn,
            &format!(
                "SELECT user_agent, count(*) c FROM http_transactions \
                 WHERE user_agent IS NOT NULL{a} \
                 GROUP BY user_agent ORDER BY c DESC, user_agent LIMIT ?1"
            ),
            TOP,
            range,
        )?,
        user_agent_count: scalar(
            conn,
            &format!("SELECT count(DISTINCT user_agent) FROM http_transactions{w}"),
            range,
        )?,
        rare_headers: names,
        header_count: lines,
    })
}

/// Which header names [`header_name_counts`] keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keep {
    /// The least frequent first (rare headers of the statistics).
    Rarest,
    /// The most frequent first (names of the headers chart).
    MostFrequent,
}

/// The `limit` best names by `keep`, ties by name (ascending), kept while the rows come: a heap
/// of at most `limit` entries, a name copied only when it enters it. Header names are free text
/// chosen by the capture (up to 128 per message): a hostile capture can hold millions of distinct
/// ones, never held at once here.
struct TopNames {
    keep: Keep,
    limit: usize,
    /// `(rank, name)`, the worst kept on top; `rank` is the count, negated for
    /// [`Keep::MostFrequent`], so that the smallest pair is the best.
    heap: std::collections::BinaryHeap<(i64, String)>,
}

impl TopNames {
    fn new(keep: Keep, limit: usize) -> Self {
        Self {
            keep,
            limit,
            heap: std::collections::BinaryHeap::with_capacity(limit.min(1024).saturating_add(1)),
        }
    }

    fn offer(&mut self, name: &str, count: i64) {
        if self.limit == 0 {
            return;
        }
        let rank = match self.keep {
            Keep::Rarest => count,
            Keep::MostFrequent => count.saturating_neg(),
        };
        if self.heap.len() < self.limit {
            self.heap.push((rank, name.to_owned()));
        } else if self
            .heap
            .peek()
            .is_some_and(|(worst, worst_name)| (rank, name) < (*worst, worst_name.as_str()))
        {
            self.heap.pop();
            self.heap.push((rank, name.to_owned()));
        }
    }

    /// The names kept, best first.
    fn into_counts(self) -> Vec<Count> {
        let keep = self.keep;
        self.heap
            .into_sorted_vec()
            .into_iter()
            .map(|(rank, key)| Count {
                key,
                count: u64::try_from(match keep {
                    Keep::Rarest => rank,
                    Keep::MostFrequent => rank.saturating_neg(),
                })
                .unwrap_or(0),
            })
            .collect()
    }
}

/// The `limit` header names (lower case) of the transactions within `range` kept by `keep`, by
/// number of lines, or of distinct transactions (`transactions`), and the sum of these numbers
/// over every name.
///
/// Header lines carry the time of their transaction (`ts`, migration 0202) but have no index on
/// it. Over the session or a wide range (`wide`, the plan of the transactions), the covering name
/// index `(name_lc, transaction_id, ts)` is read whole, one figure per pass: SQLite counts the
/// distinct transactions of a name in the order of the index, but sorts them in a temporary tree
/// as soon as a second figure is asked (250 ms instead of 100 on the bench). Over a narrow range,
/// the lines of the transactions of the range, found by the time index of the transactions (the
/// whole name index cost 100 ms on the bench, whatever the range; P6.6b). The names are ranked as
/// they come ([`TopNames`]): memory bounded by `limit`, whatever the number of distinct names.
fn header_name_counts(
    conn: &Connection,
    range: Option<TimeRange>,
    wide: bool,
    transactions: bool,
    keep: Keep,
    limit: usize,
) -> Result<(Vec<Count>, u64)> {
    let figure = if transactions {
        "count(DISTINCT transaction_id)"
    } else {
        "count(*)"
    };
    let sql = match range {
        Some(_) if !wide => format!(
            "SELECT h.name_lc, {} FROM http_transactions t \
             JOIN http_headers h ON h.transaction_id = t.id \
             WHERE t.ts >= ?98 AND t.ts < ?99 AND h.ts >= ?98 AND h.ts < ?99 \
             GROUP BY h.name_lc",
            figure.replace("transaction_id", "h.transaction_id")
        ),
        _ => format!(
            "SELECT name_lc, {figure} FROM http_headers{} GROUP BY name_lc",
            PointSql::scan("ts", range).where_()
        ),
    };
    let mut top = TopNames::new(keep, limit);
    let mut sum: u64 = 0;
    // Folded row by row, nothing kept per name (the result is a vector of `()`).
    query_ranged(conn, &sql, &[], range, |r| {
        let count: i64 = r.get(1)?;
        sum = sum.saturating_add(u64::try_from(count).unwrap_or(0));
        top.offer(
            r.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?,
            count,
        );
        Ok(())
    })?;
    Ok((top.into_counts(), sum))
}

/// Header lines of the transactions within `range` (the plans of [`header_name_counts`]).
fn header_lines(conn: &Connection, range: Option<TimeRange>, wide: bool) -> Result<u64> {
    let sql = match range {
        Some(_) if !wide => "SELECT count(*) FROM http_transactions t \
             JOIN http_headers h ON h.transaction_id = t.id \
             WHERE t.ts >= ?98 AND t.ts < ?99 AND h.ts >= ?98 AND h.ts < ?99"
            .to_owned(),
        _ => format!(
            "SELECT count(*) FROM http_headers{}",
            PointSql::scan("ts", range).where_()
        ),
    };
    scalar(conn, &sql, range)
}

/// The `limit` most frequent header names (lower case, by number of lines, then by name) and the
/// number of header lines, of the transactions within `range` when set: one pass, the lines being
/// the sum over the names.
pub fn header_names(
    conn: &Connection,
    limit: usize,
    range: Option<TimeRange>,
) -> Result<(Vec<Count>, u64)> {
    let wide = PointSql::new(conn, "http_transactions", "ts", range)?.wide();
    header_name_counts(conn, range, wide, false, Keep::MostFrequent, limit)
}

#[cfg(test)]
mod tests;
