//! Rows and read queries of the ARP analyzer (`arp_messages`, `arp_bindings`,
//! `docs/specs/arp.md`).
//!
//! Time range (ADR-030): messages are point records (`ts`); bindings are folded rows (their span
//! overlaps the range, their counters stay those of the session).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::net::IpAddr;

use rusqlite::types::Value;
use rusqlite::{Connection, params};

use crate::error::Result;
use crate::query::EndpointInfo;
use crate::query::{
    Conditions, Keyset, Page, PageRequest, decode_cursor, encode_cursor, keyset_page,
};
use crate::range::{PointSql, TimeRange, and_overlap, query_ranged, query_row_ranged};
use crate::records::{conversion, format_mac};

/// Message types, in display order (`arp_messages.kind`).
pub const KINDS: [&str; 5] = ["request", "reply", "gratuitous", "probe", "other"];

fn count(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn ip(raw: &str, col: usize) -> rusqlite::Result<IpAddr> {
    raw.parse().map_err(|e| conversion(col, e))
}

fn opt_ip(raw: Option<String>, col: usize) -> rusqlite::Result<Option<IpAddr>> {
    raw.map(|r| ip(&r, col)).transpose()
}

fn endpoint(r: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<EndpointInfo> {
    let names: Option<String> = r.get(first)?;
    Ok(EndpointInfo {
        names: match names {
            None => Vec::new(),
            Some(raw) => serde_json::from_str(&raw).map_err(|e| conversion(first, e))?,
        },
        category: r.get(first + 1)?,
        country: r.get(first + 2)?,
    })
}

/// One ARP packet emitted by the analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpRow {
    pub ts: i64,
    pub frame: u64,
    pub operation: u16,
    /// One of [`KINDS`].
    pub kind: &'static str,
    pub sender_mac: Option<[u8; 6]>,
    pub sender_ip: Option<IpAddr>,
    pub target_mac: Option<[u8; 6]>,
    pub target_ip: Option<IpAddr>,
    pub unsolicited: bool,
    /// Counted in `arp_bindings` (sender IP and MAC both set).
    pub binds: bool,
}

netsift_store_core::write_record!(ArpRow, "arp_messages");

impl ArpRow {
    /// Inserts the message, and folds it into its binding when it announces one (commutative).
    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        let sender_mac = self.sender_mac.map(format_mac);
        let sender_ip = self.sender_ip.map(|i| i.to_string());
        let binding = match (&sender_ip, &sender_mac) {
            (Some(ip), Some(mac)) if self.binds => Some((ip, mac)),
            _ => None,
        };
        conn.prepare_cached(
            "INSERT INTO arp_messages (ts, frame, operation, kind, sender_mac, sender_ip, \
             target_mac, target_ip, unsolicited, binds) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?
        .execute(params![
            self.ts,
            i64::try_from(self.frame).unwrap_or(i64::MAX),
            self.operation,
            self.kind,
            sender_mac,
            sender_ip,
            self.target_mac.map(format_mac),
            self.target_ip.map(|i| i.to_string()),
            self.unsolicited,
            binding.is_some(),
        ])?;
        if let Some((ip, mac)) = binding {
            conn.prepare_cached(
                "INSERT INTO arp_bindings (ip, mac, first_ts, last_ts, messages, requests, \
                 replies, gratuitous, unsolicited) VALUES (?1, ?2, ?3, ?3, 1, ?4, ?5, ?6, ?7) \
                 ON CONFLICT (ip, mac) DO UPDATE SET \
                 first_ts = min(arp_bindings.first_ts, excluded.first_ts), \
                 last_ts = max(arp_bindings.last_ts, excluded.last_ts), \
                 messages = arp_bindings.messages + 1, \
                 requests = arp_bindings.requests + excluded.requests, \
                 replies = arp_bindings.replies + excluded.replies, \
                 gratuitous = arp_bindings.gratuitous + excluded.gratuitous, \
                 unsolicited = arp_bindings.unsolicited + excluded.unsolicited",
            )?
            .execute(params![
                ip,
                mac,
                self.ts,
                self.kind == "request",
                self.kind == "reply",
                self.kind == "gratuitous",
                self.unsolicited,
            ])?;
        }
        Ok(())
    }
}

// --- messages ---------------------------------------------------------------------------------

/// Filters of the message list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageFilters {
    /// Types kept (any of [`KINDS`]); all when empty.
    pub kinds: Vec<String>,
    /// Sender or target address.
    pub ip: Option<IpAddr>,
    /// Sender MAC address (lower-case colon text).
    pub mac: Option<String>,
    /// Unsolicited replies only.
    pub unsolicited: bool,
}

impl MessageFilters {
    fn conditions(&self, range: Option<TimeRange>) -> Conditions {
        let mut c = Conditions::new();
        if let Some(ip) = self.ip {
            let text = ip.to_string();
            c.push(
                "m.sender_ip = ? OR m.target_ip = ?",
                [Value::Text(text.clone()), Value::Text(text)],
            );
        }
        self.push_others(&mut c, range);
        c
    }

    /// The conditions but the address filter.
    fn push_others(&self, c: &mut Conditions, range: Option<TimeRange>) {
        if !self.kinds.is_empty() {
            let marks = vec!["?"; self.kinds.len()].join(", ");
            c.push_owned(
                format!("m.kind IN ({marks})"),
                self.kinds.iter().map(|k| Value::Text(k.clone())),
            );
        }
        if let Some(mac) = &self.mac {
            c.push("m.sender_mac = ?", [Value::Text(mac.clone())]);
        }
        if self.unsolicited {
            c.push("m.unsolicited = 1", []);
        }
        if let Some(r) = range {
            r.push_point(c, "m.ts");
        }
    }
}

/// One message with what the session knows about both addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpMessageEntry {
    pub id: i64,
    pub ts: i64,
    pub operation: u16,
    pub kind: String,
    pub sender_mac: Option<String>,
    pub sender_ip: Option<IpAddr>,
    pub target_mac: Option<String>,
    pub target_ip: Option<IpAddr>,
    pub unsolicited: bool,
    pub sender: EndpointInfo,
    pub target: EndpointInfo,
}

const MESSAGE_FROM: &str = "arp_messages m \
    LEFT JOIN hosts hs ON hs.ip = m.sender_ip LEFT JOIN hosts ht ON ht.ip = m.target_ip";
const MESSAGE_SELECT: &str = "m.id, m.ts, m.operation, m.kind, m.sender_mac, m.sender_ip, \
    m.target_mac, m.target_ip, m.unsolicited, hs.names, hs.category, hs.country, ht.names, \
    ht.category, ht.country";

fn message_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<ArpMessageEntry> {
    Ok(ArpMessageEntry {
        id: r.get(0)?,
        ts: r.get(1)?,
        operation: r.get(2)?,
        kind: r.get(3)?,
        sender_mac: r.get(4)?,
        sender_ip: opt_ip(r.get(5)?, 5)?,
        target_mac: r.get(6)?,
        target_ip: opt_ip(r.get(7)?, 7)?,
        unsolicited: r.get(8)?,
        sender: endpoint(r, 9)?,
        target: endpoint(r, 12)?,
    })
}

/// One page of messages in time order.
pub fn messages_page(
    conn: &Connection,
    filters: &MessageFilters,
    request: &PageRequest,
    range: Option<TimeRange>,
) -> Result<Page<ArpMessageEntry>> {
    if let Some(ip) = filters.ip {
        return messages_page_of(conn, ip, filters, request, range);
    }
    let c = filters.conditions(range);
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

/// [`messages_page`] with an address filter (sender or target). `sender_ip = ? OR target_ip = ?`
/// is read by the union of both address indexes, then sorted: every message of the address before
/// the first page, seconds for a gateway seen in millions of messages (P5.3). Each side is read
/// here in the order of its index `(…_ip, ts)` (its rowid, the tie-breaker, follows `ts`) from the
/// cursor, at most one page each, and the two pages are merged by id (a message whose sender and
/// target are the address is in both).
fn messages_page_of(
    conn: &Connection,
    ip: IpAddr,
    filters: &MessageFilters,
    request: &PageRequest,
    range: Option<TimeRange>,
) -> Result<Page<ArpMessageEntry>> {
    let mut others = Conditions::new();
    filters.push_others(&mut others, range);
    let cursor = request.cursor.as_deref().map(decode_cursor).transpose()?;
    let limit = request.effective_limit();
    let fetch = i64::from(limit) + 1;
    let mut conds = others
        .sql()
        .map(|w| format!(" AND {w}"))
        .unwrap_or_default();
    if cursor.is_some() {
        // `ts >= ?` bounds the index range, the rest breaks the ties by id.
        conds.push_str(" AND m.ts >= ? AND (m.ts > ? OR m.id > ?)");
    }
    let side = |col: &str| {
        format!(
            "SELECT * FROM (SELECT m.id FROM arp_messages m WHERE m.{col} = ?{conds} \
             ORDER BY m.ts, m.id LIMIT ?)"
        )
    };
    let sql = format!(
        "SELECT {MESSAGE_SELECT}, m.ts, m.id FROM ({} UNION {}) k \
         JOIN arp_messages m ON m.id = k.id \
         LEFT JOIN hosts hs ON hs.ip = m.sender_ip LEFT JOIN hosts ht ON ht.ip = m.target_ip \
         ORDER BY m.ts, m.id LIMIT ?",
        side("sender_ip"),
        side("target_ip"),
    );
    let text = ip.to_string();
    let mut values: Vec<&dyn rusqlite::ToSql> = Vec::new();
    for _ in 0..2 {
        values.push(&text);
        values.extend(others.params());
        if let Some((ts, id)) = &cursor {
            values.extend([ts as &dyn rusqlite::ToSql, ts, id]);
        }
        values.push(&fetch);
    }
    values.push(&fetch);
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(values.as_slice())?;
    let (mut items, mut last, mut more) = (Vec::new(), None, false);
    while let Some(row) = rows.next()? {
        if items.len() >= usize::try_from(limit).unwrap_or(usize::MAX) {
            more = true;
            break;
        }
        items.push(message_entry(row)?);
        last = Some((row.get::<_, Value>(15)?, row.get::<_, Value>(16)?));
    }
    let next_cursor = match (more, last) {
        (true, Some((ts, id))) => Some(encode_cursor(&ts, &id)?),
        _ => None,
    };
    Ok(Page { items, next_cursor })
}

/// Number of messages matching `filters` (within `range` when set).
pub fn count_messages(
    conn: &Connection,
    filters: &MessageFilters,
    range: Option<TimeRange>,
) -> Result<u64> {
    let c = filters.conditions(range);
    let where_sql = c.sql().map(|w| format!(" WHERE {w}")).unwrap_or_default();
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM arp_messages m{where_sql}"),
        c.params().as_slice(),
        |r| r.get(0),
    )?;
    Ok(count(n))
}

/// Messages per type, plus unsolicited replies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KindCounts {
    /// Count per type of [`KINDS`] (absent types: 0).
    pub kinds: BTreeMap<String, u64>,
    pub unsolicited: u64,
}

impl KindCounts {
    pub fn get(&self, kind: &str) -> u64 {
        self.kinds.get(kind).copied().unwrap_or(0)
    }

    pub fn total(&self) -> u64 {
        self.kinds.values().sum()
    }
}

/// Messages per type within `range` (covering index `(kind, unsolicited, ts)`).
pub fn kind_counts(conn: &Connection, range: Option<TimeRange>) -> Result<KindCounts> {
    let point = PointSql::new(conn, "arp_messages", "ts", range)?;
    let rows = query_ranged(
        conn,
        &format!(
            "SELECT kind, unsolicited, count(*) FROM arp_messages{} GROUP BY kind, unsolicited",
            point.where_()
        ),
        &[],
        point.range(),
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, bool>(1)?,
                count(r.get(2)?),
            ))
        },
    )?;
    let mut out = KindCounts::default();
    for (kind, unsolicited, n) in rows {
        *out.kinds.entry(kind).or_default() += n;
        if unsolicited {
            out.unsolicited += n;
        }
    }
    Ok(out)
}

/// Time of the first and last message within `range`.
pub fn period(conn: &Connection, range: Option<TimeRange>) -> Result<Option<(i64, i64)>> {
    let w = range.map_or("", |_| " WHERE ts >= ?98 AND ts < ?99");
    let (first, last): (Option<i64>, Option<i64>) = query_row_ranged(
        conn,
        &format!(
            "SELECT (SELECT min(ts) FROM arp_messages{w}), (SELECT max(ts) FROM arp_messages{w})"
        ),
        &[],
        range,
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(first.zip(last))
}

/// One sender of binding messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderEntry {
    pub ip: IpAddr,
    pub mac: String,
    pub messages: u64,
    pub info: EndpointInfo,
}

/// The `limit` most active (IP, MAC) senders of binding messages: from the bindings without
/// range (index `(messages DESC, ip, mac)`, read up to the limit), from the messages of the range
/// otherwise (covering index `(binds, sender_ip, sender_mac, ts)`).
pub fn top_senders(
    conn: &Connection,
    limit: u32,
    range: Option<TimeRange>,
) -> Result<Vec<SenderEntry>> {
    let inner = if range.is_some() {
        let point = PointSql::new(conn, "arp_messages", "ts", range)?;
        format!(
            "SELECT sender_ip AS ip, sender_mac AS mac, count(*) AS n FROM arp_messages \
             WHERE binds = 1{} GROUP BY sender_ip, sender_mac \
             ORDER BY n DESC, ip, mac LIMIT ?1",
            point.and()
        )
    } else {
        "SELECT ip, mac, messages AS n FROM arp_bindings ORDER BY n DESC, ip, mac LIMIT ?1"
            .to_owned()
    };
    query_ranged(
        conn,
        &format!(
            "SELECT s.ip, s.mac, s.n, h.names, h.category, h.country FROM ({inner}) s \
             LEFT JOIN hosts h ON h.ip = s.ip ORDER BY s.n DESC, s.ip, s.mac"
        ),
        &[&limit],
        range,
        |r| {
            let raw: String = r.get(0)?;
            Ok(SenderEntry {
                ip: ip(&raw, 0)?,
                mac: r.get(1)?,
                messages: count(r.get(2)?),
                info: endpoint(r, 3)?,
            })
        },
    )
}

// --- bindings ---------------------------------------------------------------------------------

/// Filters of the binding table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindingFilters {
    /// Substring of the IP or of the MAC address.
    pub q: Option<String>,
    /// Only the addresses claimed by several MAC addresses.
    pub conflicts: bool,
}

/// The searched text, lower case (MAC addresses are stored in lower case, IP addresses are IPv4
/// text): `instr` on it matches like `LIKE '%q%'` without its per-character case folding (P6.6a).
fn search_text(q: Option<&str>) -> Option<String> {
    q.map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_ascii_lowercase)
}

/// `EXISTS` another MAC for the IP of `b`, without range: one probe of the unique index
/// `(ip, mac)` per binding, for a page walked in its sort order.
const OTHER_MAC: &str =
    "EXISTS (SELECT 1 FROM arp_bindings o WHERE o.ip = b.ip AND o.mac <> b.mac)";

/// The IP addresses claimed by several bindings (overlapping the range when set), gathered in one
/// grouped pass over the index `(ip, first_ts, last_ts)`. For a binding of the range, its address
/// is in the set exactly when another MAC address claims it within the range (`(ip, mac)` is
/// unique): the correlated `EXISTS` of each binding read, under a range, every binding of a much
/// claimed address that does not overlap it (minutes on the forged worst case, P6.6a).
/// `walk_sort`: keep the address out of the index choice (`+b.ip`), for a page walked in its sort
/// order rather than sorted after reading every binding of the conflicts.
fn conflicting_ips(range: Option<TimeRange>, walk_sort: bool) -> String {
    let column = if walk_sort { "+b.ip" } else { "b.ip" };
    let overlap = if range.is_some() {
        " WHERE first_ts < ? AND last_ts >= ?"
    } else {
        ""
    };
    format!("{column} IN (SELECT ip FROM arp_bindings{overlap} GROUP BY ip HAVING count(*) > 1)")
}

fn overlap_values(range: Option<TimeRange>) -> Vec<Value> {
    range.map_or_else(Vec::new, |r| {
        vec![Value::Integer(r.to_ns()), Value::Integer(r.from_ns())]
    })
}

impl BindingFilters {
    /// `page`: the conditions of a page (walked in its sort order), else of a count.
    fn conditions(&self, range: Option<TimeRange>, page: bool) -> Conditions {
        let mut c = Conditions::new();
        if let Some(q) = search_text(self.q.as_deref()) {
            c.push(
                "instr(b.ip, ?) > 0 OR instr(b.mac, ?) > 0",
                [Value::Text(q.clone()), Value::Text(q)],
            );
        }
        if self.conflicts {
            if page && range.is_none() {
                c.push(OTHER_MAC, []);
            } else {
                c.push_owned(conflicting_ips(range, page), overlap_values(range));
            }
        }
        if let Some(r) = range {
            r.push_overlap(&mut c, "b.first_ts", "b.last_ts");
        }
        c
    }
}

/// One (IP, MAC) binding with what the session knows about the IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpBindingEntry {
    pub ip: IpAddr,
    pub mac: String,
    pub first_ts: i64,
    pub last_ts: i64,
    pub messages: u64,
    pub requests: u64,
    pub replies: u64,
    pub gratuitous: u64,
    pub unsolicited: u64,
    /// Another MAC address claims the same IP (overlapping the range when set).
    pub conflict: bool,
    pub info: EndpointInfo,
}

const BINDING_FROM: &str = "arp_bindings b LEFT JOIN hosts h ON h.ip = b.ip";

/// Columns of a binding; under a range, its conflict is filled after the page by
/// [`fill_conflicts`] (`0` here).
fn binding_select(range: Option<TimeRange>) -> &'static str {
    match range {
        None => {
            "b.ip, b.mac, b.first_ts, b.last_ts, b.messages, b.requests, b.replies, \
             b.gratuitous, b.unsolicited, EXISTS (SELECT 1 FROM arp_bindings o WHERE \
             o.ip = b.ip AND o.mac <> b.mac), h.names, h.category, h.country"
        }
        Some(_) => {
            "b.ip, b.mac, b.first_ts, b.last_ts, b.messages, b.requests, b.replies, \
             b.gratuitous, b.unsolicited, 0, h.names, h.category, h.country"
        }
    }
}

/// Conflict of each binding of a page of `range`: whether its address has at least two bindings
/// overlapping the range (the binding itself overlaps it, and `(ip, mac)` is unique), probed once
/// per distinct address of the page and stopped at the second binding (index `(ip, first_ts,
/// last_ts)`). The correlated `EXISTS` of each row read the bindings of a much claimed address
/// that do not overlap the range again for every row of the page (P6.6a).
fn fill_conflicts(
    conn: &Connection,
    items: &mut [ArpBindingEntry],
    range: TimeRange,
) -> Result<()> {
    let mut ips: Vec<String> = items.iter().map(|b| b.ip.to_string()).collect();
    ips.sort_unstable();
    ips.dedup();
    if ips.is_empty() {
        return Ok(());
    }
    let list = serde_json::to_string(&ips)?;
    let mut stmt = conn.prepare_cached(
        "SELECT p.value FROM json_each(?1) p WHERE (SELECT count(*) FROM (SELECT 1 \
         FROM arp_bindings o WHERE o.ip = p.value AND o.first_ts < ?2 AND o.last_ts >= ?3 \
         LIMIT 2)) = 2",
    )?;
    let claimed = stmt
        .query_map(params![list, range.to_ns(), range.from_ns()], |r| {
            r.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<std::collections::BTreeSet<String>>>()?;
    for b in items {
        b.conflict = claimed.contains(&b.ip.to_string());
    }
    Ok(())
}

fn binding_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<ArpBindingEntry> {
    let raw: String = r.get(0)?;
    Ok(ArpBindingEntry {
        ip: ip(&raw, 0)?,
        mac: r.get(1)?,
        first_ts: r.get(2)?,
        last_ts: r.get(3)?,
        messages: count(r.get(4)?),
        requests: count(r.get(5)?),
        replies: count(r.get(6)?),
        gratuitous: count(r.get(7)?),
        unsolicited: count(r.get(8)?),
        conflict: r.get(9)?,
        info: endpoint(r, 10)?,
    })
}

/// One page of bindings by first activity.
pub fn bindings_page(
    conn: &Connection,
    filters: &BindingFilters,
    request: &PageRequest,
    range: Option<TimeRange>,
) -> Result<Page<ArpBindingEntry>> {
    let c = filters.conditions(range, true);
    let where_sql = c.sql();
    let query = Keyset {
        from: BINDING_FROM,
        select: binding_select(range),
        sort: "b.first_ts",
        tiebreak: "b.rowid",
        descending: false,
        filter: where_sql.as_deref(),
    };
    let mut page = keyset_page(conn, &query, &c.params(), request, binding_entry)?;
    if let Some(r) = range {
        fill_conflicts(conn, &mut page.items, r)?;
    }
    Ok(page)
}

/// Number of bindings matching `filters`.
pub fn count_bindings(
    conn: &Connection,
    filters: &BindingFilters,
    range: Option<TimeRange>,
) -> Result<u64> {
    let c = filters.conditions(range, false);
    let where_sql = c.sql().map(|w| format!(" WHERE {w}")).unwrap_or_default();
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM arp_bindings b{where_sql}"),
        c.params().as_slice(),
        |r| r.get(0),
    )?;
    Ok(count(n))
}

/// Bindings, distinct IP addresses and conflicting IP addresses (overlapping `range`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BindingFigures {
    pub bindings: u64,
    pub addresses: u64,
    pub conflicts: u64,
}

/// One grouped pass over the index `(ip, first_ts, last_ts)` (the unique `(ip, mac)` without
/// range): bindings and addresses are summed from the groups, no sort.
pub fn binding_figures(conn: &Connection, range: Option<TimeRange>) -> Result<BindingFigures> {
    let a = and_overlap(range, "first_ts", "last_ts");
    query_row_ranged(
        conn,
        &format!(
            "SELECT coalesce(sum(n), 0), count(*), coalesce(sum(n > 1), 0) \
             FROM (SELECT count(*) AS n FROM arp_bindings WHERE 1{a} GROUP BY ip)"
        ),
        &[],
        range,
        |r| {
            Ok(BindingFigures {
                bindings: count(r.get(0)?),
                addresses: count(r.get(1)?),
                conflicts: count(r.get(2)?),
            })
        },
    )
}

// --- conflicts --------------------------------------------------------------------------------

/// One MAC address of a conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictSide {
    pub mac: String,
    pub first_ts: i64,
    pub last_ts: i64,
    pub messages: u64,
    pub gratuitous: u64,
    pub unsolicited: u64,
    /// Other IP addresses claimed by this MAC (overlapping the range when set).
    pub other_ips: u64,
}

/// Why a conflict may be a spoofing attempt (stable labels, explained by the view).
pub const SIGNS: [&str; 5] = [
    "simultaneous",
    "successive",
    "gratuitous",
    "unsolicited",
    "multiple_ips",
];

/// An IP address claimed by several MAC addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictEntry {
    pub ip: IpAddr,
    pub info: EndpointInfo,
    /// Number of MAC addresses (all of them, `sides` may be cut).
    pub mac_count: u64,
    /// By first activity.
    pub sides: Vec<ConflictSide>,
    /// Labels of [`SIGNS`] that apply, in that order.
    pub signs: Vec<&'static str>,
}

/// MAC addresses of a conflicting address whose bindings give its signs (by first activity): the
/// list of a conflict shows fewer ([`conflicts`]`(max_sides)`), the signs read further.
pub const MAX_SIGN_MACS: u32 = 4096;
/// Messages of a conflicting address read to tell whether two MAC addresses claimed it at the same
/// time; beyond, the overlap of their periods of activity decides. Also the messages read for all
/// the conflicts of a list ([`conflicts`]): once spent, the next conflicts are decided by overlap.
pub const MAX_SIGN_MESSAGES: usize = 200_000;
/// Two MAC addresses claim an address "at the same time" when messages of both are at most this
/// far apart (30 s): a card replaced, or an address leased again, leaves a longer silence.
pub const SIMULTANEOUS_WINDOW_NS: i64 = 30_000_000_000;

/// What the bindings of a conflicting address say ([`conflict_signs`]).
#[allow(clippy::struct_excessive_bools)] // Independent facts, one per sign.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignFacts {
    /// Two periods of activity (first to last message) overlap.
    pub spans_overlap: bool,
    /// Messages of two MAC addresses at most [`SIMULTANEOUS_WINDOW_NS`] apart; `None` when the
    /// messages were not read (periods apart, or too many messages).
    pub close_messages: Option<bool>,
    pub gratuitous: bool,
    pub unsolicited: bool,
    pub multiple_ips: bool,
}

/// Labels of [`SIGNS`] for `facts`, in that order: `simultaneous` when messages of two MAC
/// addresses are close in time (or, without them, when two periods overlap), else `successive`.
pub fn signs(facts: SignFacts) -> Vec<&'static str> {
    let simultaneous = facts.close_messages.unwrap_or(facts.spans_overlap);
    let mut out = vec![if simultaneous {
        "simultaneous"
    } else {
        "successive"
    }];
    if facts.gratuitous {
        out.push("gratuitous");
    }
    if facts.unsolicited {
        out.push("unsolicited");
    }
    if facts.multiple_ips {
        out.push("multiple_ips");
    }
    out
}

/// True when two of the periods `(first, last)` overlap; also the instants covered by two of them
/// at least lie within the returned bounds (the second smallest start, the second greatest end).
fn overlap(mut spans: Vec<(i64, i64)>) -> Option<(i64, i64)> {
    spans.sort_unstable();
    let mut end = i64::MIN;
    let mut any = false;
    for &(first, last) in &spans {
        any |= first <= end;
        end = end.max(last);
    }
    if !any {
        return None;
    }
    let lo = spans.get(1).map_or(i64::MIN, |s| s.0);
    let mut ends: Vec<i64> = spans.iter().map(|s| s.1).collect();
    ends.sort_unstable();
    let hi = ends.iter().rev().nth(1).copied().unwrap_or(i64::MAX);
    Some((lo, hi))
}

/// Facts of the signs of the conflicting address `ip` (canonical text) over its first
/// [`MAX_SIGN_MACS`] MAC addresses: hints of their bindings, overlap of their periods, and, when
/// periods overlap, whether two MAC addresses sent messages close in time (the messages of the
/// overlap only, read in time order by the index `(sender_ip, ts)`, at most [`MAX_SIGN_MESSAGES`]
/// and at most `budget`, which is decreased by the messages read).
pub fn conflict_signs(
    conn: &Connection,
    ip: &str,
    range: Option<TimeRange>,
    budget: &mut usize,
) -> Result<SignFacts> {
    let sql = format!(
        "SELECT b.first_ts, b.last_ts, b.gratuitous > 0, b.unsolicited > 0, \
                EXISTS (SELECT 1 FROM arp_bindings o WHERE o.mac = b.mac AND o.ip <> b.ip{oa}) \
         FROM arp_bindings b WHERE b.ip = ?1{ba} ORDER BY b.first_ts, b.mac LIMIT ?2",
        oa = and_overlap(range, "o.first_ts", "o.last_ts"),
        ba = and_overlap(range, "b.first_ts", "b.last_ts"),
    );
    let mut facts = SignFacts::default();
    let mut spans = Vec::new();
    query_ranged(conn, &sql, &[&ip, &MAX_SIGN_MACS], range, |r| {
        spans.push((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?));
        facts.gratuitous |= r.get::<_, bool>(2)?;
        facts.unsolicited |= r.get::<_, bool>(3)?;
        facts.multiple_ips |= r.get::<_, bool>(4)?;
        Ok(())
    })?;
    let Some((lo, hi)) = overlap(spans) else {
        facts.close_messages = Some(false);
        return Ok(facts);
    };
    facts.spans_overlap = true;
    let (mut lo, mut hi) = (
        lo.saturating_sub(SIMULTANEOUS_WINDOW_NS),
        hi.saturating_add(SIMULTANEOUS_WINDOW_NS),
    );
    if let Some(r) = range {
        lo = lo.max(r.from_ns());
        hi = hi.min(r.to_ns().saturating_sub(1));
    }
    // `+binds`: not by the index of the senders (`binds` first, then the MAC: every message of the
    // address), but by `(sender_ip, ts)` over the overlap, in time order.
    let mut stmt = conn.prepare_cached(
        "SELECT sender_mac, ts FROM arp_messages \
         WHERE sender_ip = ?1 AND ts >= ?2 AND ts <= ?3 AND +binds = 1 ORDER BY ts LIMIT ?4",
    )?;
    let limit = MAX_SIGN_MESSAGES.min(*budget);
    let cap = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);
    let mut rows = stmt.query(params![ip, lo, hi, cap])?;
    let (mut seen, mut prev): (usize, Option<(Option<String>, i64)>) = (0, None);
    let mut close = false;
    while let Some(r) = rows.next()? {
        seen += 1;
        if seen > limit {
            *budget = budget.saturating_sub(limit);
            return Ok(facts);
        }
        let (mac, ts): (Option<String>, i64) = (r.get(0)?, r.get(1)?);
        // Two MAC addresses within the window always leave two consecutive messages of
        // different addresses within it.
        if let Some((p_mac, p_ts)) = &prev
            && *p_mac != mac
            && ts.saturating_sub(*p_ts) <= SIMULTANEOUS_WINDOW_NS
        {
            close = true;
            break;
        }
        prev = Some((mac, ts));
    }
    *budget = budget.saturating_sub(seen);
    facts.close_messages = Some(close);
    Ok(facts)
}

/// Up to `limit` conflicting addresses (most MAC addresses first, then by address), each with up
/// to `max_sides` MAC addresses, and the number of conflicting addresses.
pub fn conflicts(
    conn: &Connection,
    limit: u32,
    max_sides: u32,
    range: Option<TimeRange>,
) -> Result<(Vec<ConflictEntry>, u64)> {
    let a = and_overlap(range, "first_ts", "last_ts");
    // One grouped pass (index `(ip, first_ts, last_ts)`, in address order): every conflicting
    // address is counted, the `limit` first by (MAC addresses descending, address) are kept in a
    // bounded heap (P6.6a: the count and the heads were two passes, plus a sort of the groups).
    let mut total = 0_u64;
    let mut heap: BinaryHeap<(Reverse<u64>, String)> = BinaryHeap::new();
    let keep = usize::try_from(limit).unwrap_or(usize::MAX);
    // Rows of a zero-sized type: the groups are folded as they come, nothing is collected.
    query_ranged(
        conn,
        &format!(
            "SELECT ip, count(*) FROM arp_bindings WHERE 1{a} GROUP BY ip HAVING count(*) > 1"
        ),
        &[],
        range,
        |row| {
            total += 1;
            if keep > 0 {
                let entry = (Reverse(count(row.get(1)?)), row.get::<_, String>(0)?);
                if heap.len() < keep {
                    heap.push(entry);
                } else if heap.peek().is_some_and(|worst| entry < *worst) {
                    heap.pop();
                    heap.push(entry);
                }
            }
            Ok(())
        },
    )?;
    let mut host = conn.prepare_cached(
        "SELECT h.names, h.category, h.country FROM (SELECT ?1 AS ip) s \
         LEFT JOIN hosts h ON h.ip = s.ip",
    )?;
    let heads = heap
        .into_sorted_vec()
        .into_iter()
        .map(|(Reverse(n), raw)| {
            let info = host.query_row([&raw], |r| endpoint(r, 0))?;
            Ok((ip(&raw, 0)?, n, info))
        })
        .collect::<Result<Vec<_>>>()?;
    let sides_sql = format!(
        "SELECT b.mac, b.first_ts, b.last_ts, b.messages, b.gratuitous, b.unsolicited, \
                (SELECT count(*) FROM arp_bindings o WHERE o.mac = b.mac AND o.ip <> b.ip{oa}) \
         FROM arp_bindings b WHERE b.ip = ?1{ba} ORDER BY b.first_ts, b.mac LIMIT ?2",
        oa = and_overlap(range, "o.first_ts", "o.last_ts"),
        ba = and_overlap(range, "b.first_ts", "b.last_ts"),
    );
    let mut out = Vec::with_capacity(heads.len());
    let mut budget = MAX_SIGN_MESSAGES;
    for (address, mac_count, info) in heads {
        let text = address.to_string();
        let sides = query_ranged(conn, &sides_sql, &[&text, &max_sides], range, |r| {
            Ok(ConflictSide {
                mac: r.get(0)?,
                first_ts: r.get(1)?,
                last_ts: r.get(2)?,
                messages: count(r.get(3)?),
                gratuitous: count(r.get(4)?),
                unsolicited: count(r.get(5)?),
                other_ips: count(r.get(6)?),
            })
        })?;
        out.push(ConflictEntry {
            ip: address,
            info,
            mac_count,
            signs: signs(conflict_signs(conn, &text, range, &mut budget)?),
            sides,
        });
    }
    Ok((out, total))
}

#[cfg(test)]
mod tests;
