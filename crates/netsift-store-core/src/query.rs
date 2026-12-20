//! Read queries and the keyset pagination helper shared with the API.
//!
//! Pagination never uses `OFFSET`: a page ends with an opaque cursor holding the
//! `(sort value, tie-breaker)` of its last row, and the next page starts strictly after it
//! with a row-value comparison that the sort index can serve.

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, ToSql};

use crate::error::{Result, StoreError};
use crate::records::{CHUNK_COLUMNS, ChunkRow, FLOW_COLUMNS, FlowRow, conversion};
use crate::session::tables_added_after_import;

/// Largest accepted page size.
pub const MAX_PAGE_LIMIT: u32 = 1000;
/// Largest accepted encoded cursor, in characters.
const MAX_CURSOR_LEN: usize = 2048;

/// What the client asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageRequest {
    /// Page size, clamped to `1..=MAX_PAGE_LIMIT` (0 means 100).
    pub limit: u32,
    /// Cursor returned with the previous page, `None` for the first page.
    pub cursor: Option<String>,
}

impl PageRequest {
    /// First page of `limit` rows.
    pub fn first(limit: u32) -> Self {
        Self {
            limit,
            cursor: None,
        }
    }

    pub fn effective_limit(&self) -> u32 {
        if self.limit == 0 {
            100
        } else {
            self.limit.min(MAX_PAGE_LIMIT)
        }
    }
}

/// One page of results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Cursor of the next page, `None` on the last page.
    pub next_cursor: Option<String>,
}

/// A `WHERE` condition made of the active filters only, each a constant SQL fragment with
/// plain `?` placeholders, and their values in order.
///
/// `?n IS NULL OR col = ?n` style conditions are evaluated row by row: SQLite cannot use the
/// index of a filter that may be off, so a rare value scans the whole table (P4.2). Leaving the
/// inactive filters out lets the planner pick the index of the active ones.
#[derive(Debug, Default)]
pub struct Conditions {
    sql: Vec<std::borrow::Cow<'static, str>>,
    params: Vec<Value>,
}

impl Conditions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a condition; `params` fill its `?` placeholders in order.
    pub fn push(&mut self, fragment: &'static str, params: impl IntoIterator<Item = Value>) {
        self.sql.push(fragment.into());
        self.params.extend(params);
    }

    /// Adds a condition built from constant fragments (column names of the caller, never
    /// input); `params` fill its `?` placeholders in order.
    pub fn push_owned(&mut self, fragment: String, params: impl IntoIterator<Item = Value>) {
        self.sql.push(fragment.into());
        self.params.extend(params);
    }

    /// Adds `prefix (inner conditions) suffix`, when `inner` holds at least one condition (a
    /// sub-query filtered by its own active filters).
    pub fn push_group(&mut self, prefix: &'static str, inner: Self, suffix: &'static str) {
        if let Some(sql) = inner.sql() {
            self.sql.push(format!("{prefix}{sql}{suffix}").into());
            self.params.extend(inner.params);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.sql.is_empty()
    }

    /// The conditions joined by `AND`, `None` when there is none.
    pub fn sql(&self) -> Option<String> {
        if self.sql.is_empty() {
            return None;
        }
        Some(
            self.sql
                .iter()
                .map(|c| format!("({c})"))
                .collect::<Vec<_>>()
                .join(" AND "),
        )
    }

    /// Values of the placeholders, in order.
    pub fn params(&self) -> Vec<&dyn ToSql> {
        self.params.iter().map(|v| v as &dyn ToSql).collect()
    }
}

/// Text value of an optional string (`NULL` when absent).
pub fn text(v: Option<&str>) -> Value {
    v.map_or(Value::Null, |s| Value::Text(s.to_owned()))
}

/// Substring test of a search that cannot go through a trigram index (fewer than three
/// characters, index not built), folded like that index (P7.6): `LIKE` for an ASCII search (it
/// folds ASCII letters, and is 2 to 3 times faster than a `GLOB` with classes), else a `GLOB`
/// pattern with a class of the case forms of each letter ([`glob_contains`]): `LIKE` would miss
/// `café` for `FÉ`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contains {
    glob: bool,
    pattern: String,
}

impl Contains {
    pub fn new(q: &str) -> Self {
        if q.is_ascii() {
            let escaped: String = q
                .chars()
                .flat_map(|c| match c {
                    '\\' | '%' | '_' => vec!['\\', c],
                    c => vec![c],
                })
                .collect();
            Self {
                glob: false,
                pattern: format!("%{escaped}%"),
            }
        } else {
            Self {
                glob: true,
                pattern: glob_contains(q),
            }
        }
    }

    /// The pattern, bound to each `?` of [`Contains::any_of`].
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Condition true when one of `columns` (constant names of the caller) contains the search,
    /// and its parameters.
    pub fn any_of(&self, columns: &[&str]) -> (String, Vec<Value>) {
        let test = if self.glob {
            "GLOB ?"
        } else {
            "LIKE ? ESCAPE '\\'"
        };
        let sql = columns
            .iter()
            .map(|c| format!("{c} {test}"))
            .collect::<Vec<_>>()
            .join(" OR ");
        (
            sql,
            columns
                .iter()
                .map(|_| Value::Text(self.pattern.clone()))
                .collect(),
        )
    }
}

/// Condition true when one of the names of `column`, a JSON array of strings (`hosts.names`;
/// a constant name of the caller, never input), contains `q` folded as [`Contains`]: any letter
/// with a one-character case form, not only ASCII (`lower()` of SQLite folds ASCII only), and
/// never the JSON syntax around the names (`","` matches no host). The raw array is tested first,
/// a cheap filter that only lets the hosts with a candidate reach `json_each`, unless `q` holds a
/// character that JSON escapes (`"`, `\`, controls), absent from the raw text. Returns the SQL
/// and its parameters.
pub fn names_contain(column: &str, q: &str) -> (String, Vec<Value>) {
    let contains = Contains::new(q);
    let (test, mut params) = contains.any_of(&["value"]);
    let each = format!("EXISTS (SELECT 1 FROM json_each({column}) WHERE {test})");
    if q.chars().any(|c| c == '"' || c == '\\' || c.is_control()) {
        return (each, params);
    }
    let (raw, raw_params) = contains.any_of(&[column]);
    params.splice(0..0, raw_params);
    (format!("({raw} AND {each})"), params)
}

/// `GLOB` pattern that matches any text containing `q`, case-insensitively for every character
/// with a one-character upper or lower case (`ab` -> `*[aA][bB]*`, `é` -> `*[éÉ]*`).
pub fn glob_contains(q: &str) -> String {
    // The case form of a character, if it is one character (`ß` -> `SS` has no class).
    fn single(mut forms: impl Iterator<Item = char>) -> Option<char> {
        let c = forms.next()?;
        forms.next().is_none().then_some(c)
    }
    let mut out = String::with_capacity(q.len().saturating_mul(4).saturating_add(2));
    out.push('*');
    for c in q.chars() {
        let mut forms = vec![c];
        for other in [single(c.to_lowercase()), single(c.to_uppercase())]
            .into_iter()
            .flatten()
        {
            if !forms.contains(&other) {
                forms.push(other);
            }
        }
        match (forms.as_slice(), c) {
            (_, '*' | '?' | '[') => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            ([only], _) => out.push(*only),
            (many, _) => {
                out.push('[');
                out.extend(many);
                out.push(']');
            }
        }
    }
    out.push('*');
    out
}

/// Description of a keyset-paginated query.
///
/// Every SQL fragment is a constant (or chosen from a whitelist by the caller), the filter
/// being made of constant fragments ([`Conditions`]): raw user input cannot reach the SQL text,
/// user values go through `params`. The sort expression and the tie-breaker must be
/// non-NULL (wrap nullable columns in `coalesce`), and the tie-breaker must be unique, or
/// rows would be skipped or repeated. Filters use plain `?` placeholders.
#[derive(Debug, Clone, Copy)]
pub struct Keyset<'a> {
    /// `FROM` clause body (table or join).
    pub from: &'a str,
    /// Selected columns, read by the row mapper from index 0.
    pub select: &'static str,
    /// Sort expression.
    pub sort: &'static str,
    /// Unique tie-breaker (usually the primary key).
    pub tiebreak: &'static str,
    /// Descending order when true.
    pub descending: bool,
    /// Optional `WHERE` condition.
    pub filter: Option<&'a str>,
}

impl Keyset<'_> {
    /// The SQL of one page (`?` parameters: the filter's, then the cursor's two when
    /// `with_cursor`, then the row limit), as [`keyset_page`] runs it.
    pub fn sql(&self, with_cursor: bool) -> String {
        let (cmp, dir) = if self.descending {
            ("<", "DESC")
        } else {
            (">", "ASC")
        };
        let mut conditions = Vec::new();
        if let Some(filter) = self.filter {
            conditions.push(format!("({filter})"));
        }
        if with_cursor {
            conditions.push(format!("({}, {}) {cmp} (?, ?)", self.sort, self.tiebreak));
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conditions.join(" AND "))
        };
        format!(
            "SELECT {select}, {sort}, {tiebreak} FROM {from}{where_clause} \
             ORDER BY {sort} {dir}, {tiebreak} {dir} LIMIT ?",
            select = self.select,
            sort = self.sort,
            tiebreak = self.tiebreak,
            from = self.from,
        )
    }
}

/// Runs one page of a keyset query.
pub fn keyset_page<T>(
    conn: &Connection,
    query: &Keyset<'_>,
    params: &[&dyn ToSql],
    request: &PageRequest,
    mut map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Page<T>> {
    let cursor = request.cursor.as_deref().map(decode_cursor).transpose()?;
    let sql = query.sql(cursor.is_some());
    let limit = request.effective_limit();
    let mut all: Vec<&dyn ToSql> = params.to_vec();
    if let Some((a, b)) = &cursor {
        all.push(a);
        all.push(b);
    }
    let fetch = i64::from(limit) + 1;
    all.push(&fetch);

    let mut stmt = conn.prepare(&sql)?;
    let n = stmt.column_count();
    let (sort_idx, tie_idx) = (n.saturating_sub(2), n.saturating_sub(1));
    let mut rows = stmt.query(all.as_slice())?;
    let mut items = Vec::new();
    let mut last_key = None;
    let mut has_more = false;
    while let Some(row) = rows.next()? {
        if items.len() >= usize::try_from(limit).unwrap_or(usize::MAX) {
            has_more = true;
            break;
        }
        items.push(map(row)?);
        last_key = Some((
            row.get::<_, Value>(sort_idx)?,
            row.get::<_, Value>(tie_idx)?,
        ));
    }
    let next_cursor = match (has_more, last_key) {
        (true, Some((a, b))) => Some(encode_cursor(&a, &b)?),
        _ => None,
    };
    Ok(Page { items, next_cursor })
}

/// Opaque cursor: hex of a two-element JSON array (URL-safe, no extra dependency).
pub fn encode_cursor(sort: &Value, tiebreak: &Value) -> Result<String> {
    let json = serde_json::to_string(&[value_to_json(sort)?, value_to_json(tiebreak)?])?;
    let mut out = String::with_capacity(json.len() * 2);
    for b in json.bytes() {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    Ok(out)
}

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn decode_cursor(s: &str) -> Result<(Value, Value)> {
    if s.len() > MAX_CURSOR_LEN || !s.len().is_multiple_of(2) {
        return Err(StoreError::InvalidCursor);
    }
    let bytes = s
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[h, l]| Some((hex_val(*h)? << 4) | hex_val(*l)?))
        .collect::<Option<Vec<u8>>>()
        .ok_or(StoreError::InvalidCursor)?;
    let parsed: Vec<serde_json::Value> =
        serde_json::from_slice(&bytes).map_err(|_| StoreError::InvalidCursor)?;
    match parsed.as_slice() {
        [a, b] => Ok((json_to_value(a)?, json_to_value(b)?)),
        _ => Err(StoreError::InvalidCursor),
    }
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn value_to_json(v: &Value) -> Result<serde_json::Value> {
    Ok(match v {
        Value::Integer(i) => serde_json::Value::from(*i),
        Value::Real(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .ok_or(StoreError::InvalidCursor)?,
        Value::Text(s) => serde_json::Value::from(s.as_str()),
        // NULL and BLOB sort keys are not supported (see `Keyset`).
        Value::Null | Value::Blob(_) => return Err(StoreError::InvalidCursor),
    })
}

fn json_to_value(v: &serde_json::Value) -> Result<Value> {
    match v {
        serde_json::Value::Number(n) => n
            .as_i64()
            .map(Value::Integer)
            .or_else(|| n.as_f64().map(Value::Real))
            .ok_or(StoreError::InvalidCursor),
        serde_json::Value::String(s) => Ok(Value::Text(s.clone())),
        _ => Err(StoreError::InvalidCursor),
    }
}

/// One page of chunks, in chunk-set order.
pub fn chunks_page(conn: &Connection, request: &PageRequest) -> Result<Page<ChunkRow>> {
    let query = Keyset {
        from: "chunks",
        select: CHUNK_COLUMNS,
        sort: "id",
        tiebreak: "id",
        descending: false,
        filter: None,
    };
    keyset_page(conn, &query, &[], request, ChunkRow::from_row)
}

/// An anomaly as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct AnomalyEntry {
    pub id: i64,
    pub kind: String,
    pub chunk_id: Option<u32>,
    pub ts: Option<i64>,
    pub detail: serde_json::Value,
}

/// One page of anomalies, by timestamp (anomalies without timestamp last), then insertion
/// order. The sort expression matches the `anomalies_ts` index.
pub fn anomalies_page(conn: &Connection, request: &PageRequest) -> Result<Page<AnomalyEntry>> {
    let query = Keyset {
        from: "anomalies",
        select: "id, kind, chunk_id, ts, detail",
        sort: "coalesce(ts, 9223372036854775807)",
        tiebreak: "id",
        descending: false,
        filter: None,
    };
    keyset_page(conn, &query, &[], request, |r| {
        let detail: String = r.get(4)?;
        Ok(AnomalyEntry {
            id: r.get(0)?,
            kind: r.get(1)?,
            chunk_id: r.get(2)?,
            ts: r.get(3)?,
            detail: serde_json::from_str(&detail).map_err(|e| conversion(4, e))?,
        })
    })
}

/// Number of flows.
pub fn count_flows(conn: &Connection) -> Result<u64> {
    Ok(conn.query_row("SELECT count(*) FROM flows", [], |r| r.get(0))?)
}

/// What the `hosts` table knows about an endpoint (absent when the host was never seen).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointInfo {
    pub names: Vec<String>,
    pub category: Option<String>,
    pub country: Option<String>,
}

/// Number of rows of `table`, `None` when it is not [analyzed](table_analyzed). A table that
/// only an end-of-import step fills is counted as it is: the overview counts some from their
/// sources while the step has not run (`netsift_store_traffic::traffic::count_rows`).
pub fn count_rows(conn: &Connection, table: &'static str) -> Result<Option<u64>> {
    if !table_analyzed(conn, table)? {
        return Ok(None);
    }
    let n: i64 = conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
    Ok(Some(u64::try_from(n).unwrap_or(0)))
}

/// False when the session has no table `table` (a module added by a later version) or when the
/// table was created by an upgrade after the import, so its analyzer did not run (ADR-013).
/// `table` comes from a static registry; anything but `[a-z0-9_]` is refused.
pub fn table_analyzed(conn: &Connection, table: &str) -> Result<bool> {
    let valid = !table.is_empty()
        && table
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Err(StoreError::InvalidValue {
            field: "table",
            reason: "not a plain table name",
        });
    }
    let exists = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1",
            [table],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    Ok(exists && !tables_added_after_import(conn)?.contains(table))
}

/// Value of a `meta` key.
pub fn get_meta(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
        .optional()?)
}

/// Sort keys accepted for flows (whitelist: the API maps its `sort` parameter onto it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowSort {
    FirstTs,
    LastTs,
    Bytes,
    Packets,
    DstPort,
}

impl FlowSort {
    fn expr(self) -> &'static str {
        match self {
            Self::FirstTs => "first_ts",
            Self::LastTs => "last_ts",
            Self::Bytes => "bytes_total",
            Self::Packets => "packets_total",
            Self::DstPort => "dst_port",
        }
    }
}

/// One page of flows.
pub fn flows_page(
    conn: &Connection,
    sort: FlowSort,
    descending: bool,
    request: &PageRequest,
) -> Result<Page<FlowRow>> {
    let query = Keyset {
        from: "flows",
        select: FLOW_COLUMNS,
        sort: sort.expr(),
        tiebreak: "id",
        descending,
        filter: None,
    };
    keyset_page(conn, &query, &[], request, FlowRow::from_row)
}

/// The flow with this id, if any (the export reads its 5-tuple and time span).
pub fn flow_by_id(conn: &Connection, id: u64) -> Result<Option<FlowRow>> {
    let Ok(id) = i64::try_from(id) else {
        return Ok(None);
    };
    Ok(conn
        .query_row(
            &format!("SELECT {FLOW_COLUMNS} FROM flows WHERE id = ?1"),
            [id],
            FlowRow::from_row,
        )
        .optional()?)
}

/// Anomaly kinds after which the packets of the session were not read in timestamp order.
const UNORDERED_KINDS: &str =
    "'out_of_order', 'merge_fanout_limit', 'timestamp_backwards', 'limit_reached'";

/// True when the import read every packet in timestamp order: no `out_of_order`,
/// `merge_fanout_limit` or `timestamp_backwards` anomaly, an anomaly list that was not cut
/// (`limit_reached`), and the end-of-import statistics present (an import stopped by a crash
/// never wrote its anomalies: unknown order, so false).
pub fn read_in_time_order(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        &format!(
            "SELECT NOT EXISTS (SELECT 1 FROM anomalies WHERE kind IN ({UNORDERED_KINDS})) \
             AND EXISTS (SELECT 1 FROM meta WHERE key = 'stats.anomalies')"
        ),
        [],
        |r| r.get(0),
    )?)
}

/// One page of the flows of a conversation (`src_ip` client, `dst_ip` server, as in
/// `conversations`), by first timestamp then id.
pub fn conversation_flows_page(
    conn: &Connection,
    src: std::net::IpAddr,
    dst: std::net::IpAddr,
    range: Option<crate::TimeRange>,
    request: &PageRequest,
) -> Result<Page<FlowRow>> {
    let mut c = Conditions::new();
    c.push(
        "src_ip = ? AND dst_ip = ?",
        [Value::Text(src.to_string()), Value::Text(dst.to_string())],
    );
    // Under a time range: the flows active in it (span overlapping it), ADR-030.
    if let Some(r) = range {
        r.push_overlap(&mut c, "first_ts", "last_ts");
    }
    let filter = c.sql();
    let query = Keyset {
        from: "flows",
        select: FLOW_COLUMNS,
        sort: "first_ts",
        tiebreak: "id",
        descending: false,
        filter: filter.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, FlowRow::from_row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_searched_folded_and_one_by_one() {
        let conn = Connection::open_in_memory().unwrap();
        let found = |names: &str, q: &str| -> bool {
            let (sql, params) = names_contain("?", q);
            let mut all = Vec::new();
            for p in params {
                all.push(Value::Text(names.to_owned()));
                all.push(p);
            }
            // Each `?` of the column comes before the pattern it is tested against.
            conn.query_row(
                &format!("SELECT {sql}"),
                rusqlite::params_from_iter(all),
                |r| r.get(0),
            )
            .unwrap()
        };
        let names = r#"["Café.local","printer \"A\""]"#;
        assert!(found(names, "CAFÉ"), "case folded beyond ASCII");
        assert!(found(names, "café"));
        assert!(found(names, "PRINTER"));
        assert!(found(names, "\"a"), "a quote, escaped in the raw JSON");
        assert!(
            !found(names, "\",\""),
            "never the JSON syntax between names"
        );
        assert!(!found(names, "local\",\"printer"));
        assert!(!found("[]", "a"));
    }

    #[test]
    fn glob_patterns_fold_every_letter_and_quote_wildcards() {
        assert_eq!(glob_contains("ab"), "*[aA][bB]*");
        assert_eq!(glob_contains("É1"), "*[Éé]1*");
        assert_eq!(glob_contains("ß"), "*ß*");
        assert_eq!(glob_contains("*?[]"), "*[*][?][[]]*");
        let conn = Connection::open_in_memory().unwrap();
        let found = |text: &str, q: &str| -> bool {
            conn.query_row(
                "SELECT ?1 GLOB ?2",
                rusqlite::params![text, glob_contains(q)],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert!(found("Café.example", "FÉ"));
        assert!(found("ÉCOLE", "éc"));
        assert!(found("a*b", "*"));
        assert!(!found("ab", "*"));
        assert!(found("x[1]", "[1"));
        assert!(!found("abc", "?"));
        let like = Contains::new("a_%");
        assert_eq!(like.pattern(), "%a\\_\\%%");
        assert_eq!(
            like.any_of(&["x", "y"]).0,
            "x LIKE ? ESCAPE '\\' OR y LIKE ? ESCAPE '\\'"
        );
        let glob = Contains::new("é");
        assert_eq!(
            (glob.any_of(&["x"]).0.as_str(), glob.pattern()),
            ("x GLOB ?", "*[éÉ]*")
        );
    }

    #[test]
    fn cursor_round_trip() {
        for (a, b) in [
            (Value::Integer(-5), Value::Integer(i64::MAX)),
            (Value::Real(1.5), Value::Integer(0)),
            (Value::Real(2.0), Value::Text("x".into())),
            (Value::Text("é\"'".into()), Value::Integer(1)),
        ] {
            let c = encode_cursor(&a, &b).unwrap();
            assert!(c.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(decode_cursor(&c).unwrap(), (a, b));
        }
    }

    #[test]
    fn rejects_hostile_cursors() {
        let long = "0".repeat(MAX_CURSOR_LEN + 2);
        for bad in [
            "zz",
            "abc",
            "",
            "5b5d",
            "5b315d",
            "5b6e756c6c2c315d",
            long.as_str(),
        ] {
            assert!(decode_cursor(bad).is_err(), "{bad}");
        }
        assert!(encode_cursor(&Value::Null, &Value::Integer(1)).is_err());
    }
}
