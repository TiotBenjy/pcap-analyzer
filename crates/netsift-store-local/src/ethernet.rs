//! Tables `eth_macs`, `eth_pairs`, `eth_types` and `eth_vlans` (migration `1100_ethernet.sql`):
//! rows written by the `ethernet` analyzer and the read queries of the Ethernet view.
//!
//! Merge rules (commutative, see `records.rs`): every counter is **added** (saturating at
//! `i64::MAX`), `first_ts` = min, `last_ts` = max, the JSON sets (`vlans`, `ethertypes`) are
//! sorted unions that keep the [`MAX_SET`] smallest values (VLAN stacks in text order, `10` <
//! `100.20` < `20`, EtherTypes in numeric order: the orders of the analyzer, so that the result
//! does not depend on the shards nor on the flushes); the class columns of an address (`vendor`,
//! `registry`, `kind`, `local`, `grp`) derive from the address and keep their first value; the
//! outer TPID of a VLAN stack is the largest seen.
//!
//! Time range (ADR-030): every row is folded, so a row is kept when its span overlaps the range
//! and its counters stay those of the session.

use std::sync::LazyLock;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Result;
use crate::query::{Conditions, Keyset, Page, PageRequest, keyset_page};
use crate::range::{TimeRange, and_overlap, query_ranged, query_row_ranged, where_overlap};
use crate::records::{conversion, sat};

/// Largest JSON set kept per row (VLAN stacks, EtherTypes).
pub const MAX_SET: usize = 16;
/// Largest number of EtherType rows returned by [`ethertypes`].
pub const MAX_ETHERTYPES: u32 = 64;
/// Largest number of VLAN rows returned by [`vlans`].
pub const MAX_VLANS: u32 = 200;
/// Largest top N of [`vendor_counts`].
pub const MAX_VENDORS: u32 = 50;

/// Lower-case `aa:bb:cc:dd:ee:ff`.
pub fn mac_text(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Additive delta of one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthMacRow {
    pub mac: [u8; 6],
    pub vendor: Option<String>,
    /// `ma-l`, `ma-m` or `ma-s`.
    pub registry: Option<String>,
    /// `unicast`, `multicast` or `broadcast`.
    pub kind: String,
    pub local: bool,
    /// Well-known group (`ipv4_multicast`, `ipv6_multicast`, `ieee8021_reserved`).
    pub group: Option<String>,
    pub frames_sent: u64,
    pub bytes_sent: u64,
    pub frames_received: u64,
    pub bytes_received: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    /// VLAN stacks (`100`, `100.20`).
    pub vlans: Vec<String>,
}

/// Additive delta of the frames from `src` to `dst`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthPairRow {
    pub src: [u8; 6],
    pub dst: [u8; 6],
    pub frames: u64,
    pub bytes: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    /// EtherType keys (see `eth_types`).
    pub ethertypes: Vec<i32>,
    pub vlans: Vec<String>,
}

/// Additive delta of the frames of one EtherType key (`eth_types`) or VLAN stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthVolume {
    pub frames: u64,
    pub bytes: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Additive delta of one VLAN stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthVlanRow {
    /// Identifiers outermost first (at least one).
    pub ids: Vec<u16>,
    pub outer_tpid: u16,
    pub volume: EthVolume,
}

impl EthVlanRow {
    /// `100` or `100.20`.
    pub fn stack(&self) -> String {
        self.ids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(".")
    }
}

/// Rows of the `ethernet` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EthernetRow {
    Mac(EthMacRow),
    Pair(EthPairRow),
    /// EtherType key and its volume.
    Type(i32, EthVolume),
    Vlan(EthVlanRow),
}

/// Sorted union of two JSON arrays, at most [`MAX_SET`] values (`col` of `table`).
fn json_union(table: &str, col: &str) -> String {
    format!(
        "{col} = CASE WHEN excluded.{col} = '[]' THEN {table}.{col} \
         ELSE (SELECT json_group_array(value ORDER BY value) FROM (\
         SELECT value FROM json_each({table}.{col}) UNION \
         SELECT value FROM json_each(excluded.{col}) ORDER BY 1 LIMIT {MAX_SET})) END"
    )
}

fn add(col: &str) -> String {
    format!("{col} = min({col} + excluded.{col}, 9223372036854775807)")
}

static MAC_UPSERT: LazyLock<String> = LazyLock::new(|| {
    let sums = [
        "frames_sent",
        "bytes_sent",
        "frames_received",
        "bytes_received",
    ]
    .map(add)
    .join(", ");
    format!(
        "INSERT INTO eth_macs (mac, vendor, registry, kind, local, grp, frames_sent, bytes_sent, \
         frames_received, bytes_received, first_ts, last_ts, vlans) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
         ON CONFLICT (mac) DO UPDATE SET {sums}, \
         first_ts = min(first_ts, excluded.first_ts), last_ts = max(last_ts, excluded.last_ts), \
         {}",
        json_union("eth_macs", "vlans")
    )
});

static PAIR_UPSERT: LazyLock<String> = LazyLock::new(|| {
    format!(
        "INSERT INTO eth_pairs (src_mac, dst_mac, frames, bytes, first_ts, last_ts, ethertypes, \
         vlans) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         ON CONFLICT (src_mac, dst_mac) DO UPDATE SET {}, {}, \
         first_ts = min(first_ts, excluded.first_ts), last_ts = max(last_ts, excluded.last_ts), \
         {}, {}",
        add("frames"),
        add("bytes"),
        json_union("eth_pairs", "ethertypes"),
        json_union("eth_pairs", "vlans")
    )
});

/// Sorted, deduplicated, bounded JSON array.
fn json_set<T: Ord + Clone + Into<serde_json::Value>>(values: &[T]) -> Result<String> {
    let mut v: Vec<T> = values.to_vec();
    v.sort_unstable();
    v.dedup();
    v.truncate(MAX_SET);
    let array = serde_json::Value::Array(v.into_iter().map(Into::into).collect());
    Ok(serde_json::to_string(&array)?)
}

netsift_store_core::write_record!(EthernetRow, dynamic);

impl EthernetRow {
    /// Table written by the row (key of the writer statistics).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Mac(_) => "eth_macs",
            Self::Pair(_) => "eth_pairs",
            Self::Type(..) => "eth_types",
            Self::Vlan(_) => "eth_vlans",
        }
    }

    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        match self {
            Self::Mac(r) => {
                conn.prepare_cached(&MAC_UPSERT)?.execute(params![
                    mac_text(r.mac),
                    r.vendor,
                    r.registry,
                    r.kind,
                    r.local,
                    r.group,
                    sat(r.frames_sent),
                    sat(r.bytes_sent),
                    sat(r.frames_received),
                    sat(r.bytes_received),
                    r.first_ts,
                    r.last_ts,
                    json_set(&r.vlans)?,
                ])?;
            }
            Self::Pair(r) => {
                conn.prepare_cached(&PAIR_UPSERT)?.execute(params![
                    mac_text(r.src),
                    mac_text(r.dst),
                    sat(r.frames),
                    sat(r.bytes),
                    r.first_ts,
                    r.last_ts,
                    json_set(&r.ethertypes)?,
                    json_set(&r.vlans)?,
                ])?;
            }
            Self::Type(key, v) => {
                conn.prepare_cached(
                    "INSERT INTO eth_types (ethertype, frames, bytes, first_ts, last_ts) \
                     VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (ethertype) DO UPDATE SET \
                     frames = min(frames + excluded.frames, 9223372036854775807), \
                     bytes = min(bytes + excluded.bytes, 9223372036854775807), \
                     first_ts = min(first_ts, excluded.first_ts), \
                     last_ts = max(last_ts, excluded.last_ts)",
                )?
                .execute(params![
                    key,
                    sat(v.frames),
                    sat(v.bytes),
                    v.first_ts,
                    v.last_ts
                ])?;
            }
            Self::Vlan(r) => {
                let (Some(outer), Some(inner)) = (r.ids.first(), r.ids.last()) else {
                    return Ok(());
                };
                conn.prepare_cached(
                    "INSERT INTO eth_vlans (stack, outer_id, inner_id, depth, outer_tpid, frames, \
                     bytes, first_ts, last_ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                     ON CONFLICT (stack) DO UPDATE SET \
                     outer_tpid = max(outer_tpid, excluded.outer_tpid), \
                     frames = min(frames + excluded.frames, 9223372036854775807), \
                     bytes = min(bytes + excluded.bytes, 9223372036854775807), \
                     first_ts = min(first_ts, excluded.first_ts), \
                     last_ts = max(last_ts, excluded.last_ts)",
                )?
                .execute(params![
                    r.stack(),
                    outer,
                    inner,
                    r.ids.len(),
                    r.outer_tpid,
                    sat(r.volume.frames),
                    sat(r.volume.bytes),
                    r.volume.first_ts,
                    r.volume.last_ts,
                ])?;
            }
        }
        Ok(())
    }
}

// --- read queries ------------------------------------------------------------------------

/// What the session knows about one address (class columns of `eth_macs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacRef {
    pub mac: String,
    pub vendor: Option<String>,
    pub kind: String,
    pub local: bool,
    pub group: Option<String>,
}

/// One stored address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacEntry {
    pub addr: MacRef,
    pub registry: Option<String>,
    pub frames_sent: u64,
    pub bytes_sent: u64,
    pub frames_received: u64,
    pub bytes_received: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub vlans: Vec<String>,
}

/// Class filter of the address list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacClass {
    /// Unicast addresses (devices).
    Unicast,
    /// Locally administered unicast addresses (not registered, possibly random).
    Local,
    /// Multicast and broadcast addresses.
    Group,
}

/// A vendor bar: one IEEE organization, or the unicast addresses without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VendorKey {
    Named(String),
    /// Locally administered unicast addresses.
    Local,
    /// Universally administered unicast addresses of an unlisted prefix.
    Unknown,
}

/// Filters of [`macs_page`] (all optional).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacFilter {
    /// Part of the address (`08:00:27`, `08-00-27`, `080027`) or of the vendor name.
    pub q: Option<String>,
    pub class: Option<MacClass>,
    pub vendor: Option<VendorKey>,
    /// VLAN stack (`10`, `100.20`).
    pub vlan: Option<String>,
    pub range: Option<TimeRange>,
}

/// Sort orders of [`macs_page`]: counters and last activity descending, first activity and
/// address ascending.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MacSort {
    #[default]
    Frames,
    Bytes,
    FirstSeen,
    LastSeen,
    Mac,
}

impl MacSort {
    /// Sort expression and direction; `sorted`: the expression kept out of the index choice
    /// (`+`), for a rare filter whose few rows are found otherwise and sorted ([`rare_filter`]).
    fn key(self, sorted: bool) -> (&'static str, bool) {
        match (self, sorted) {
            (Self::Frames, false) => ("m.frames_total", true),
            (Self::Frames, true) => ("+m.frames_total", true),
            (Self::Bytes, false) => ("m.bytes_total", true),
            (Self::Bytes, true) => ("+m.bytes_total", true),
            (Self::FirstSeen, false) => ("m.first_ts", false),
            (Self::FirstSeen, true) => ("+m.first_ts", false),
            (Self::LastSeen, false) => ("m.last_ts", true),
            (Self::LastSeen, true) => ("+m.last_ts", true),
            (Self::Mac, false) => ("m.mac", false),
            (Self::Mac, true) => ("+m.mac", false),
        }
    }
}

/// True when the VLAN or EtherType filter keeps few rows: its frames are less than a twentieth of
/// the frames of the session (`eth_vlans`, `eth_types`, a few rows each). A page then finds its
/// rows by another index (the partial index of the tagged rows) or a scan and sorts them, rather
/// than walking the index of its sort key and reading the JSON sets of every row it passes
/// (seconds over a flood of untagged frames, P6.6a).
fn rare_filter(conn: &Connection, vlan: Option<&str>, ethertype: Option<i32>) -> Result<bool> {
    if vlan.is_none() && ethertype.is_none() {
        return Ok(false);
    }
    let (total, vlan_frames, type_frames): (i64, i64, i64) = conn.query_row(
        "SELECT (SELECT coalesce(sum(frames), 0) FROM eth_types), \
                (SELECT coalesce(sum(frames), 0) FROM eth_vlans WHERE stack = ?1), \
                (SELECT coalesce(sum(frames), 0) FROM eth_types WHERE ethertype = ?2)",
        params![vlan, ethertype],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let rare = |n: i64| n.saturating_mul(20) < total || total == 0;
    Ok((vlan.is_some() && rare(vlan_frames)) || (ethertype.is_some() && rare(type_frames)))
}

/// The searched texts: the address normalized (lower case, `-` and `.` as `:`, bare hex digits
/// grouped by two), then the text in lower case for the vendor. Matched with `instr`, the vendor
/// in lower case: as `LIKE '%q%'` did (ASCII case folding only), at a fraction of its cost over a
/// flood of random addresses (P6.6a).
fn search_texts(q: &str) -> Option<(String, String)> {
    let q = q.trim();
    if q.is_empty() {
        return None;
    }
    let lower = q.to_ascii_lowercase();
    let mac = if lower.len() >= 4
        && lower.len() <= 12
        && lower.len().is_multiple_of(2)
        && lower.bytes().all(|b| b.is_ascii_hexdigit())
    {
        lower
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap_or_default())
            .collect::<Vec<_>>()
            .join(":")
    } else {
        lower.replace(['-', '.'], ":")
    };
    Some((mac, lower))
}

/// `EXISTS` a value of the JSON set `col` equal to `?`, first tested on the text of the set
/// (`needle`, a cheap `instr` that every matching row passes) so that `json_each` only runs on
/// the candidates (P6.6a: once per row, seconds over a flood).
fn json_set_contains(col: &str) -> String {
    format!("instr({col}, ?) > 0 AND EXISTS (SELECT 1 FROM json_each({col}) WHERE value = ?)")
}

/// A VLAN filter, which only tagged rows pass: the condition of the partial indexes of the tagged
/// rows (migration 2700), then [`json_set_contains`].
fn vlan_contains(col: &str) -> String {
    format!("{col} <> '[]' AND {}", json_set_contains(col))
}

/// `page`: the conditions of a page, which walks the index of its sort key (each class and
/// range column is in it, migration 2700); the class columns are then kept out of the index
/// choice (`+m.kind`), else SQLite seeks the class in `(kind, local, vendor, ...)` and sorts every
/// address of the class. A count seeks it.
fn mac_conditions(f: &MacFilter, page: bool) -> Conditions {
    let mut c = Conditions::new();
    if let Some((mac, text)) = f.q.as_deref().and_then(search_texts) {
        c.push(
            "instr(m.mac, ?) > 0 OR instr(lower(m.vendor), ?) > 0",
            [Value::Text(mac), Value::Text(text)],
        );
    }
    let (kind, local) = if page {
        ("+m.kind", "+m.local")
    } else {
        ("m.kind", "m.local")
    };
    match f.class {
        None => {}
        Some(MacClass::Unicast) => c.push_owned(format!("{kind} = 'unicast'"), []),
        Some(MacClass::Local) => {
            c.push_owned(format!("{kind} = 'unicast' AND {local} = 1"), []);
        }
        Some(MacClass::Group) => c.push_owned(format!("{kind} != 'unicast'"), []),
    }
    match &f.vendor {
        None => {}
        Some(VendorKey::Named(v)) => c.push(
            "m.kind = 'unicast' AND m.local = 0 AND m.vendor = ?",
            [Value::Text(v.clone())],
        ),
        Some(VendorKey::Local) => {
            c.push_owned(format!("{kind} = 'unicast' AND {local} = 1"), []);
        }
        Some(VendorKey::Unknown) => {
            c.push_owned(
                format!("{kind} = 'unicast' AND {local} = 0 AND m.vendor IS NULL"),
                [],
            );
        }
    }
    if let Some(v) = &f.vlan {
        let needle = serde_json::Value::String(v.clone()).to_string();
        c.push_owned(
            vlan_contains("m.vlans"),
            [Value::Text(needle), Value::Text(v.clone())],
        );
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "m.first_ts", "m.last_ts");
    }
    c
}

const MAC_SELECT: &str = "m.mac, m.vendor, m.kind, m.local, m.grp, m.registry, m.frames_sent, \
    m.bytes_sent, m.frames_received, m.bytes_received, m.first_ts, m.last_ts, m.vlans";

fn count(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn json_strings(raw: &str, col: usize) -> rusqlite::Result<Vec<String>> {
    serde_json::from_str(raw).map_err(|e| conversion(col, e))
}

fn mac_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<MacEntry> {
    Ok(MacEntry {
        addr: MacRef {
            mac: r.get(0)?,
            vendor: r.get(1)?,
            kind: r.get(2)?,
            local: r.get(3)?,
            group: r.get(4)?,
        },
        registry: r.get(5)?,
        frames_sent: count(r.get(6)?),
        bytes_sent: count(r.get(7)?),
        frames_received: count(r.get(8)?),
        bytes_received: count(r.get(9)?),
        first_ts: r.get(10)?,
        last_ts: r.get(11)?,
        vlans: json_strings(&r.get::<_, String>(12)?, 12)?,
    })
}

/// One page of addresses.
pub fn macs_page(
    conn: &Connection,
    filter: &MacFilter,
    sort: MacSort,
    request: &PageRequest,
) -> Result<Page<MacEntry>> {
    let c = mac_conditions(filter, true);
    let where_sql = c.sql();
    let (sort, descending) = sort.key(rare_filter(conn, filter.vlan.as_deref(), None)?);
    // The addresses of the page first, then their rows: `eth_macs` has no rowid, so a query that
    // reads a column outside the index it walks looks up every row it passes, not only the rows of
    // the page (seconds over a flood of addresses under a range, P6.6a).
    let query = Keyset {
        from: "eth_macs m",
        select: "m.mac",
        sort,
        tiebreak: "m.mac",
        descending,
        filter: where_sql.as_deref(),
    };
    let keys = keyset_page(conn, &query, &c.params(), request, |r| {
        r.get::<_, String>(0)
    })?;
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {MAC_SELECT} FROM eth_macs m WHERE m.mac = ?1"
    ))?;
    let mut items = Vec::with_capacity(keys.items.len());
    for mac in &keys.items {
        if let Some(entry) = stmt.query_row([mac], mac_entry).optional()? {
            items.push(entry);
        }
    }
    Ok(Page {
        items,
        next_cursor: keys.next_cursor,
    })
}

/// Number of addresses matching `filter`.
pub fn count_macs(conn: &Connection, filter: &MacFilter) -> Result<u64> {
    let c = mac_conditions(filter, false);
    let w = c.sql().map_or_else(String::new, |s| format!(" WHERE {s}"));
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM eth_macs m{w}"),
        c.params().as_slice(),
        |r| r.get(0),
    )?;
    Ok(count(n))
}

/// One stored pair, with the class columns of both addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairEntry {
    pub id: i64,
    pub src: MacRef,
    pub dst: MacRef,
    pub frames: u64,
    pub bytes: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub ethertypes: Vec<i32>,
    pub vlans: Vec<String>,
}

/// Filters of [`pairs_page`] (all optional).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PairFilter {
    /// Part of either address or of either vendor name.
    pub q: Option<String>,
    /// Pairs of this address, as source or destination (lower-case text).
    pub mac: Option<String>,
    pub vlan: Option<String>,
    /// EtherType key (see `eth_types`).
    pub ethertype: Option<i32>,
    pub range: Option<TimeRange>,
}

/// Sort orders of [`pairs_page`] (as [`MacSort`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PairSort {
    #[default]
    Frames,
    Bytes,
    FirstSeen,
    LastSeen,
}

impl PairSort {
    /// As [`MacSort::key`].
    fn key(self, sorted: bool) -> (&'static str, bool) {
        match (self, sorted) {
            (Self::Frames, false) => ("p.frames", true),
            (Self::Frames, true) => ("+p.frames", true),
            (Self::Bytes, false) => ("p.bytes", true),
            (Self::Bytes, true) => ("+p.bytes", true),
            (Self::FirstSeen, false) => ("p.first_ts", false),
            (Self::FirstSeen, true) => ("+p.first_ts", false),
            (Self::LastSeen, false) => ("p.last_ts", true),
            (Self::LastSeen, true) => ("+p.last_ts", true),
        }
    }
}

/// Unique key of a pair (both addresses have a fixed length), tie-breaker of the pages.
const PAIR_KEY: &str = "p.src_mac || '>' || p.dst_mac";
const PAIR_FROM: &str = "eth_pairs p LEFT JOIN eth_macs s ON s.mac = p.src_mac \
    LEFT JOIN eth_macs d ON d.mac = p.dst_mac";
const PAIR_SELECT: &str = "p.id, p.src_mac, s.vendor, s.kind, s.local, s.grp, p.dst_mac, \
    d.vendor, d.kind, d.local, d.grp, p.frames, p.bytes, p.first_ts, p.last_ts, p.ethertypes, \
    p.vlans";

/// Addresses whose vendor name holds the searched text (`?`, lower case): few rows, those of a
/// registered prefix (partial index of the named addresses, migration 2700).
const VENDOR_MATCH: &str =
    "(SELECT mac FROM eth_macs WHERE vendor IS NOT NULL AND instr(lower(vendor), ?) > 0)";

fn pair_conditions(f: &PairFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some((mac, text)) = f.q.as_deref().and_then(search_texts) {
        // The vendor of either end through the set of the matching addresses, not the joins of
        // each pair (two searches in `eth_macs` per pair, P6.6a); `mac` is its primary key.
        c.push_owned(
            format!(
                "instr(p.src_mac, ?) > 0 OR instr(p.dst_mac, ?) > 0 \
                 OR p.src_mac IN {VENDOR_MATCH} OR p.dst_mac IN {VENDOR_MATCH}"
            ),
            [
                Value::Text(mac.clone()),
                Value::Text(mac),
                Value::Text(text.clone()),
                Value::Text(text),
            ],
        );
    }
    if let Some(m) = &f.mac {
        let m = m.trim().to_ascii_lowercase().replace('-', ":");
        c.push(
            "p.src_mac = ? OR p.dst_mac = ?",
            [Value::Text(m.clone()), Value::Text(m)],
        );
    }
    if let Some(v) = &f.vlan {
        let needle = serde_json::Value::String(v.clone()).to_string();
        c.push_owned(
            vlan_contains("p.vlans"),
            [Value::Text(needle), Value::Text(v.clone())],
        );
    }
    if let Some(t) = f.ethertype {
        // Every value of the set is a JSON integer: its decimal text is in the text of the set.
        c.push_owned(
            json_set_contains("p.ethertypes"),
            [Value::Text(t.to_string()), Value::Integer(i64::from(t))],
        );
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "p.first_ts", "p.last_ts");
    }
    c
}

fn mac_ref(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<MacRef> {
    Ok(MacRef {
        mac: r.get(at)?,
        vendor: r.get(at + 1)?,
        // A pair always has both addresses in `eth_macs` (same flush); defaults for safety.
        kind: r
            .get::<_, Option<String>>(at + 2)?
            .unwrap_or_else(|| "unicast".to_owned()),
        local: r.get::<_, Option<bool>>(at + 3)?.unwrap_or(false),
        group: r.get(at + 4)?,
    })
}

fn pair_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<PairEntry> {
    let types: String = r.get(15)?;
    Ok(PairEntry {
        id: r.get(0)?,
        src: mac_ref(r, 1)?,
        dst: mac_ref(r, 6)?,
        frames: count(r.get(11)?),
        bytes: count(r.get(12)?),
        first_ts: r.get(13)?,
        last_ts: r.get(14)?,
        ethertypes: serde_json::from_str(&types).map_err(|e| conversion(15, e))?,
        vlans: json_strings(&r.get::<_, String>(16)?, 16)?,
    })
}

/// One page of pairs.
pub fn pairs_page(
    conn: &Connection,
    filter: &PairFilter,
    sort: PairSort,
    request: &PageRequest,
) -> Result<Page<PairEntry>> {
    let c = pair_conditions(filter);
    let where_sql = c.sql();
    let (sort, descending) = sort.key(rare_filter(conn, filter.vlan.as_deref(), filter.ethertype)?);
    let query = Keyset {
        from: PAIR_FROM,
        select: PAIR_SELECT,
        sort,
        // The addresses, not the row id: the order does not depend on the arrival of the rows.
        tiebreak: PAIR_KEY,
        descending,
        filter: where_sql.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, pair_entry)
}

/// Number of pairs matching `filter`.
pub fn count_pairs(conn: &Connection, filter: &PairFilter) -> Result<u64> {
    let c = pair_conditions(filter);
    // The vendor search reads the addresses through its own set: no join.
    let w = c.sql().map_or_else(String::new, |s| format!(" WHERE {s}"));
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM eth_pairs p{w}"),
        c.params().as_slice(),
        |r| r.get(0),
    )?;
    Ok(count(n))
}

/// Counters of the Ethernet view, over `range` when set (rows that overlap it).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EthCounts {
    pub macs: u64,
    /// Unicast addresses (devices), universally or locally administered.
    pub unicast: u64,
    /// Locally administered unicast addresses.
    pub local: u64,
    /// Multicast and broadcast addresses.
    pub group: u64,
    /// Distinct vendors of the universally administered unicast addresses.
    pub vendors: u64,
    pub pairs: u64,
    pub vlans: u64,
    /// Frames and bytes of the EtherType rows (session counters).
    pub frames: u64,
    pub bytes: u64,
    /// Frames of the VLAN rows (session counters).
    pub tagged_frames: u64,
}

/// See [`EthCounts`]. The addresses are counted from a covering index (P6.6a: `eth_macs` is
/// `WITHOUT ROWID`, reading its rows is a search by address each, seconds over a flood of random
/// addresses); the vendors from the index `(kind, local, vendor, ...)`, where only the addresses of
/// a registered prefix have one.
pub fn counts(conn: &Connection, range: Option<TimeRange>) -> Result<EthCounts> {
    let w = where_overlap(range, "first_ts", "last_ts");
    // Grouped by class in the order of a covering index: half the cost of conditional sums per
    // row. Without range, three counts: SQLite counts the entries of an index without decoding
    // them.
    let classes: Vec<(String, bool, u64)> = match range {
        None => {
            let (all, unicast, local): (i64, i64, i64) = conn.query_row(
                "SELECT (SELECT count(*) FROM eth_macs), \
                        (SELECT count(*) FROM eth_macs WHERE kind = 'unicast'), \
                        (SELECT count(*) FROM eth_macs WHERE kind = 'unicast' AND local = 1)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            vec![
                ("unicast".to_owned(), true, count(local)),
                ("unicast".to_owned(), false, count(unicast - local)),
                ("group".to_owned(), false, count(all - unicast)),
            ]
        }
        Some(_) => query_ranged(
            conn,
            &format!("SELECT kind, local, count(*) FROM eth_macs{w} GROUP BY kind, local"),
            &[],
            range,
            |r| Ok((r.get(0)?, r.get(1)?, count(r.get(2)?))),
        )?,
    };
    let (mut macs, mut unicast, mut local, mut group) = (0, 0, 0, 0);
    for (kind, is_local, n) in classes {
        macs += n;
        if kind == "unicast" {
            unicast += n;
            if is_local {
                local += n;
            }
        } else {
            group += n;
        }
    }
    let vendors: i64 = query_row_ranged(
        conn,
        &format!(
            "SELECT count(*) FROM (SELECT vendor FROM eth_macs WHERE {NAMED}{} GROUP BY vendor)",
            and_overlap(range, "+first_ts", "+last_ts")
        ),
        &[],
        range,
        |r| r.get(0),
    )?;
    let pairs: i64 = query_row_ranged(
        conn,
        &format!("SELECT count(*) FROM eth_pairs{w}"),
        &[],
        range,
        |r| r.get(0),
    )?;
    let (frames, bytes) = query_row_ranged(
        conn,
        &format!("SELECT coalesce(sum(frames), 0), coalesce(sum(bytes), 0) FROM eth_types{w}"),
        &[],
        range,
        |r| Ok((count(r.get(0)?), count(r.get(1)?))),
    )?;
    let (vlans, tagged_frames) = query_row_ranged(
        conn,
        &format!("SELECT count(*), coalesce(sum(frames), 0) FROM eth_vlans{w}"),
        &[],
        range,
        |r| Ok((count(r.get(0)?), count(r.get(1)?))),
    )?;
    Ok(EthCounts {
        macs,
        unicast,
        local,
        group,
        vendors: count(vendors),
        pairs: count(pairs),
        vlans,
        frames,
        bytes,
        tagged_frames,
    })
}

/// Universally administered unicast addresses of a registered prefix (a seek of the index
/// `(kind, local, vendor, first_ts, last_ts)`).
const NAMED: &str = "kind = 'unicast' AND local = 0 AND vendor IS NOT NULL";

/// Unicast addresses per vendor, most common first (at most `limit`, clamped to
/// [`MAX_VENDORS`]); the addresses of the other vendors are `unicast` minus their sum.
pub fn vendor_counts(
    conn: &Connection,
    limit: u32,
    range: Option<TimeRange>,
) -> Result<Vec<(VendorKey, u64)>> {
    vendor_counts_with(conn, limit, range, &counts(conn, range)?)
}

/// [`vendor_counts`] from the [`counts`] of the same range: the named vendors are grouped in
/// the order of their index, the locally administered and the unknown addresses are what the
/// counts leave (P6.6a: one group per address class over every unicast address, sorted, took
/// seconds over a flood of random addresses).
pub fn vendor_counts_with(
    conn: &Connection,
    limit: u32,
    range: Option<TimeRange>,
    counts: &EthCounts,
) -> Result<Vec<(VendorKey, u64)>> {
    let named = query_ranged(
        conn,
        &format!(
            "SELECT vendor, count(*) FROM eth_macs WHERE {NAMED}{} GROUP BY vendor",
            and_overlap(range, "+first_ts", "+last_ts")
        ),
        &[],
        range,
        |r| Ok((r.get::<_, String>(0)?, count(r.get(1)?))),
    )?;
    let named_sum: u64 = named.iter().map(|(_, n)| n).sum();
    let unknown = counts
        .unicast
        .saturating_sub(counts.local)
        .saturating_sub(named_sum);
    // The order of the former statement: count descending, universally administered first,
    // named before unknown, then by name.
    let mut out: Vec<(bool, Option<String>, u64)> = named
        .into_iter()
        .map(|(v, n)| (false, Some(v), n))
        .collect();
    out.push((false, None, unknown));
    out.push((true, None, counts.local));
    out.retain(|(_, _, n)| *n > 0);
    out.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then(a.0.cmp(&b.0))
            .then(a.1.is_none().cmp(&b.1.is_none()))
            .then(a.1.cmp(&b.1))
    });
    out.truncate(usize::try_from(limit.min(MAX_VENDORS)).unwrap_or(0));
    Ok(out
        .into_iter()
        .map(|(local, vendor, n)| {
            let key = match (local, vendor) {
                (true, _) => VendorKey::Local,
                (false, Some(v)) => VendorKey::Named(v),
                (false, None) => VendorKey::Unknown,
            };
            (key, n)
        })
        .collect())
}

/// One EtherType key with its volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthTypeEntry {
    pub ethertype: i32,
    pub volume: EthVolume,
}

fn volume(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<EthVolume> {
    Ok(EthVolume {
        frames: count(r.get(at)?),
        bytes: count(r.get(at + 1)?),
        first_ts: r.get(at + 2)?,
        last_ts: r.get(at + 3)?,
    })
}

/// EtherType keys by frames, at most [`MAX_ETHERTYPES`] (the others are summed by the caller
/// from [`counts`]).
pub fn ethertypes(conn: &Connection, range: Option<TimeRange>) -> Result<Vec<EthTypeEntry>> {
    let w = where_overlap(range, "first_ts", "last_ts");
    query_ranged(
        conn,
        &format!(
            "SELECT ethertype, frames, bytes, first_ts, last_ts FROM eth_types{w} \
             ORDER BY frames DESC, ethertype LIMIT {MAX_ETHERTYPES}"
        ),
        &[],
        range,
        |r| {
            Ok(EthTypeEntry {
                ethertype: r.get(0)?,
                volume: volume(r, 1)?,
            })
        },
    )
}

/// One VLAN stack with its volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthVlanEntry {
    pub stack: String,
    pub outer_id: u16,
    pub inner_id: u16,
    pub depth: u8,
    pub outer_tpid: u16,
    pub volume: EthVolume,
}

/// VLAN stacks by frames, at most [`MAX_VLANS`].
pub fn vlans(conn: &Connection, range: Option<TimeRange>) -> Result<Vec<EthVlanEntry>> {
    let w = where_overlap(range, "first_ts", "last_ts");
    query_ranged(
        conn,
        &format!(
            "SELECT stack, outer_id, inner_id, depth, outer_tpid, frames, bytes, first_ts, \
             last_ts FROM eth_vlans{w} ORDER BY frames DESC, stack LIMIT {MAX_VLANS}"
        ),
        &[],
        range,
        |r| {
            Ok(EthVlanEntry {
                stack: r.get(0)?,
                outer_id: r.get(1)?,
                inner_id: r.get(2)?,
                depth: r.get(3)?,
                outer_tpid: r.get(4)?,
                volume: volume(r, 5)?,
            })
        },
    )
}

#[cfg(test)]
mod tests;
