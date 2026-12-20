//! DNS tables (`0100_dns.sql`): transaction rows written by the `dns` analyzer, end-of-import
//! processing ([`finalize`]) and the read queries of the DNS view.
//!
//! # End of import
//!
//! Shards cannot pair a query sent to a group address (NBNS broadcast, LLMNR multicast) with
//! a response handled by another shard. Such queries arrive with `pending = 1`; [`finalize`]
//! pairs each one, in time order, with the earliest response-only row of the same
//! (client endpoint, transaction id, protocol, transport) within the response window of the
//! analyzer (`meta` [`PAIR_WINDOW_META_KEY`], default [`PAIR_WINDOW_NS`]), then:
//! - builds `dns_pairs` (one row per protocol, client and server, deterministic ids) and sets
//!   `dns_messages.pair_id`;
//! - rebuilds the `dns_fts` search index;
//! - adds the names resolved by the answers (A, AAAA, NB) to `hosts.names`, for the hosts
//!   already present only (a resolved address that never shows up in the traffic is not a host
//!   of the capture).
//!
//! The result does not depend on the arrival order of the rows.
//!
//! After an append (ADR-040), [`finalize_since`] does the same from the rows the append added
//! (P6.7): its group queries are the only ones pending, the pairs of its messages are created
//! (after the largest id) or counted again, its rows enter `dns_fts`, and names are fed from its
//! answers to every host and from every answer to the hosts it added.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, ToSql, params};
use serde_json::json;

use crate::error::Result;
use crate::query::EndpointInfo;
use crate::query::{Conditions, Keyset, Page, PageRequest, keyset_page};
use crate::range::{PointSql, TimeRange, query_ranged};
use crate::records::{MAX_HOST_NAMES, conversion};

/// Response window of the end-of-import pairing (same as the analyzer's default).
pub const PAIR_WINDOW_NS: i64 = 5_000_000_000;
/// Names listed per pair (`dns_pairs.top_names`).
pub const TOP_NAMES: usize = 5;
/// Entries of each statistics list (the rest is summed into `other`).
pub const STATS_TOP: usize = 10;

/// One answer record of a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswerRow {
    pub name: String,
    pub rtype: String,
    pub value: String,
    pub ttl: u32,
}

/// One transaction (see `netsift-analyze`, `dns.rs`, for the meaning of each field).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRow {
    pub ts: i64,
    pub flow_id: Option<i64>,
    pub transport: u8,
    /// `dns`, `mdns`, `llmnr` or `nbns`.
    pub proto: String,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub responder_ip: Option<IpAddr>,
    pub txid: u16,
    pub opcode: String,
    pub qname: String,
    pub qtype: String,
    pub nb_suffix: Option<u8>,
    pub flags: u16,
    pub rcode: Option<String>,
    pub latency_ns: Option<i64>,
    pub answers: Vec<DnsAnswerRow>,
    pub has_query: bool,
    pub has_response: bool,
    pub pending: bool,
}

fn answers_json(answers: &[DnsAnswerRow]) -> Result<String> {
    let v: Vec<_> = answers
        .iter()
        .map(|a| json!({ "n": a.name, "t": a.rtype, "v": a.value, "ttl": a.ttl }))
        .collect();
    Ok(serde_json::to_string(&v)?)
}

/// Owner names and values of the answers, space separated, without repetition (search text).
pub(crate) fn answers_text(answers: &[DnsAnswerRow]) -> String {
    let mut words: Vec<&str> = Vec::new();
    for a in answers {
        for w in [a.name.as_str(), a.value.as_str()] {
            if !w.is_empty() && !words.contains(&w) {
                words.push(w);
            }
        }
    }
    words.join(" ")
}

fn parse_answers(text: &str) -> serde_json::Result<Vec<DnsAnswerRow>> {
    let raw: Vec<serde_json::Value> = serde_json::from_str(text)?;
    Ok(raw
        .iter()
        .map(|a| DnsAnswerRow {
            name: a["n"].as_str().unwrap_or_default().to_owned(),
            rtype: a["t"].as_str().unwrap_or_default().to_owned(),
            value: a["v"].as_str().unwrap_or_default().to_owned(),
            ttl: a["ttl"]
                .as_u64()
                .and_then(|t| u32::try_from(t).ok())
                .unwrap_or(0),
        })
        .collect())
}

netsift_store_core::write_record!(DnsRow, "dns_messages");

impl DnsRow {
    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        conn.prepare_cached(
            "INSERT INTO dns_messages (ts, flow_id, transport, proto, client_ip, client_port, \
             server_ip, server_port, responder_ip, txid, opcode, qname, qtype, nb_suffix, flags, \
             rcode, latency_ns, answers, answers_text, has_query, has_response, pending) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
             ?18, ?19, ?20, ?21, ?22)",
        )?
        .execute(params![
            self.ts,
            self.flow_id,
            self.transport,
            self.proto,
            self.client_ip.to_string(),
            self.client_port,
            self.server_ip.to_string(),
            self.server_port,
            self.responder_ip.map(|ip| ip.to_string()),
            self.txid,
            self.opcode,
            self.qname,
            self.qtype,
            self.nb_suffix,
            self.flags,
            self.rcode,
            self.latency_ns,
            answers_json(&self.answers)?,
            answers_text(&self.answers),
            self.has_query,
            self.has_response,
            self.pending,
        ])?;
        Ok(())
    }
}

// --- End of import --------------------------------------------------------------------------

/// `meta` key of the response window used by the analyzer (ns), written by the engine.
pub const PAIR_WINDOW_META_KEY: &str = "dns.pair_window_ns";

/// End-of-import step `dns` ([`finalize`]), registered in
/// `netsift_store::finalize::SESSION_FINALIZERS` (ADR-014, ADR-036).
pub const FINALIZER: crate::finalize::Finalizer = crate::finalize::Finalizer {
    id: "dns",
    version: 1,
    after: &["indexes"],
    fills: &["dns_pairs", "dns_fts"],
    reads: &["dns_messages"],
    run: finalize,
    incremental: Some(finalize_since),
};

/// End-of-import processing of the DNS tables (see the module documentation), registered in
/// [`FINALIZER`]: runs inside the transaction of the caller.
/// Idempotent.
pub(crate) fn finalize(conn: &Connection) -> Result<()> {
    use crate::finalize::timed;
    timed("dns", "pairing", || {
        pair_pending(conn, pair_window(conn)?, None)
    })?;
    timed("dns", "pairs", || build_pairs(conn))?;
    timed("dns", "search index", || {
        crate::finalize::rebuild_search_index(conn, "dns_fts")
    })?;
    timed("dns", "host names", || {
        feed_host_names(conn, &Resolved::All)
    })?;
    Ok(())
}

/// Response window of the pairing: the one of the analyzer, recorded by the engine.
fn pair_window(conn: &Connection) -> Result<i64> {
    Ok(crate::query::get_meta(conn, PAIR_WINDOW_META_KEY)?
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|w| *w >= 0)
        .unwrap_or(PAIR_WINDOW_NS))
}

/// Incremental form of [`finalize`] after an append (P6.7), from what the session held when it
/// started (`base`, step done then): the same tables as a run over the whole session, the ids of
/// the new pairs aside (after the largest one instead of their rank among every pair, so that the
/// id of a pair emptied by an append can come back with a later one: `dns_pairs.id` is only in
/// key order after a single import, ADR-055).
///
/// Only the group queries of the append are pending; a response that one of them takes may be an
/// older row (same timestamp as the end of the session), whose search entry and pair are then
/// updated too. Pairs of the new messages are created or counted again over all their messages
/// (`dns_messages_pair_ts`); new rows enter `dns_fts` (its content table only grows otherwise);
/// names are fed from the answers of the new messages to every host, and from every answer to the
/// hosts that the append added (candidates found by `dns_fts`).
fn finalize_since(conn: &Connection, base: &crate::append::AppendBase) -> Result<()> {
    let (Some(messages), Some(hosts)) = (base.rowid("dns_messages"), base.rowid("hosts")) else {
        return finalize(conn);
    };
    // Every query of the base was settled by the step: an older pending row means another
    // writer, and a full run is always right.
    let older_pending: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM dns_messages WHERE pending = 1 AND id <= ?1)",
        [messages],
        |r| r.get(0),
    )?;
    if older_pending {
        return finalize(conn);
    }
    let touched = pair_pending(conn, pair_window(conn)?, Some(messages))?;
    build_pairs_since(conn, messages, &touched)?;
    conn.execute(
        "INSERT INTO dns_fts (rowid, qname, client_ip, server_ip, responder_ip, answers_text) \
         SELECT id, qname, client_ip, server_ip, responder_ip, answers_text FROM dns_messages \
         WHERE id > ?1",
        [messages],
    )?;
    feed_host_names(
        conn,
        &names_since(conn, messages, hosts, MAX_SEARCHED_HOSTS)?,
    )?;
    Ok(())
}

/// Hosts added by an append beyond which their names are read from every answer at once instead
/// of one search of `dns_fts` per host (a scan brings tens of thousands of hosts). Same names.
const MAX_SEARCHED_HOSTS: i64 = 2_000;

/// Answers that feed the names after an append that started above rowids `messages` and `hosts`:
/// [`Resolved::Since`], or [`Resolved::All`] when more than `max_searched` hosts were added.
fn names_since(
    conn: &Connection,
    messages: i64,
    hosts: i64,
    max_searched: i64,
) -> Result<Resolved> {
    let added: i64 = conn.query_row(
        "SELECT count(*) FROM (SELECT 1 FROM hosts WHERE rowid > ?1 LIMIT ?2 + 1)",
        params![hosts, max_searched],
        |r| r.get(0),
    )?;
    Ok(if added > max_searched {
        Resolved::All
    } else {
        Resolved::Since { messages, hosts }
    })
}

struct PendingQuery {
    id: i64,
    ts: i64,
    proto: String,
    transport: i64,
    client_ip: String,
    client_port: i64,
    txid: i64,
}

/// Group queries read per batch by [`pair_pending`].
const PENDING_BATCH: i64 = 10_000;

/// Pairs the pending group queries (see the module documentation). With `indexed`, the rows up to
/// that id are in `dns_fts` and `dns_pairs` already (incremental run): a response taken among
/// them leaves the search index, and the pair it counted in is returned.
fn pair_pending(conn: &Connection, window: i64, indexed: Option<i64>) -> Result<Vec<i64>> {
    let mut next_batch = conn.prepare_cached(
        "SELECT id, ts, proto, transport, client_ip, client_port, txid \
         FROM dns_messages WHERE pending = 1 \
         ORDER BY ts, client_ip, client_port, txid, proto, transport, qname, server_ip, id \
         LIMIT ?1",
    )?;
    let mut find = conn.prepare_cached(
        "SELECT id FROM dns_messages \
         WHERE client_ip = ?1 AND client_port = ?2 AND txid = ?3 AND proto = ?4 \
         AND transport = ?5 AND ts BETWEEN ?6 AND ?7 AND has_query = 0 \
         ORDER BY ts, server_ip, qname, id LIMIT 1",
    )?;
    let mut merge = conn.prepare_cached(
        "UPDATE dns_messages SET \
         responder_ip = CASE WHEN r.server_ip <> dns_messages.server_ip THEN r.server_ip END, \
         flags = r.flags, rcode = r.rcode, latency_ns = max(r.ts - dns_messages.ts, 0), \
         answers_text = CASE WHEN r.answers <> '[]' OR dns_messages.answers = '[]' \
                   THEN r.answers_text ELSE dns_messages.answers_text END, \
         answers = CASE WHEN r.answers <> '[]' OR dns_messages.answers = '[]' \
                   THEN r.answers ELSE dns_messages.answers END, \
         has_response = 1, pending = 0 \
         FROM (SELECT server_ip, flags, rcode, ts, answers, answers_text FROM dns_messages \
               WHERE id = ?2) AS r \
         WHERE dns_messages.id = ?1",
    )?;
    let mut delete = conn.prepare_cached("DELETE FROM dns_messages WHERE id = ?1")?;
    let mut settle = conn.prepare_cached("UPDATE dns_messages SET pending = 0 WHERE id = ?1")?;
    let mut touched = Vec::new();
    // Every query of a batch leaves the pending set, so the next batch starts after it.
    loop {
        let batch: Vec<PendingQuery> = next_batch
            .query_map([PENDING_BATCH], |r| {
                Ok(PendingQuery {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    proto: r.get(2)?,
                    transport: r.get(3)?,
                    client_ip: r.get(4)?,
                    client_port: r.get(5)?,
                    txid: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        if batch.is_empty() {
            return Ok(touched);
        }
        for q in batch {
            // The response row merged into its query goes.
            if let Some(response) = pair_one(&q, window, &mut find, &mut merge, &mut settle)? {
                if indexed.is_some_and(|i| response <= i) {
                    touched.extend(unindex(conn, response)?);
                }
                delete.execute([response])?;
            }
        }
    }
}

/// Removes the row `id` from `dns_fts` before it is deleted (an external content index must be
/// told the old values), and returns its pair.
fn unindex(conn: &Connection, id: i64) -> Result<Option<i64>> {
    conn.prepare_cached(
        "INSERT INTO dns_fts (dns_fts, rowid, qname, client_ip, server_ip, responder_ip, \
         answers_text) SELECT 'delete', id, qname, client_ip, server_ip, responder_ip, \
         answers_text FROM dns_messages WHERE id = ?1",
    )?
    .execute([id])?;
    Ok(conn
        .query_row(
            "SELECT pair_id FROM dns_messages WHERE id = ?1",
            [id],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten())
}

fn pair_one(
    q: &PendingQuery,
    window: i64,
    find: &mut rusqlite::CachedStatement<'_>,
    merge: &mut rusqlite::CachedStatement<'_>,
    settle: &mut rusqlite::CachedStatement<'_>,
) -> Result<Option<i64>> {
    let found = find
        .query_row(
            params![
                q.client_ip,
                q.client_port,
                q.txid,
                q.proto,
                q.transport,
                q.ts,
                q.ts.saturating_add(window)
            ],
            |r| r.get::<_, i64>(0),
        )
        .optional()?;
    match found {
        Some(response) => {
            merge.execute(params![q.id, response])?;
        }
        // Unpaired: keeps its outcome (`timeout`, or none when no response is expected).
        None => {
            settle.execute([q.id])?;
        }
    }
    Ok(found)
}

fn build_pairs(conn: &Connection) -> Result<()> {
    use crate::finalize::timed;
    timed("dns", "pairs: rows", || {
        conn.execute_batch(
            "DELETE FROM dns_pairs;
             INSERT INTO dns_pairs (id, proto, client_ip, server_ip, messages, errors, names, \
                                    first_ts, last_ts)
             SELECT row_number() OVER (ORDER BY proto, client_ip, server_ip), proto, client_ip,
                    server_ip, count(*), sum(is_error), count(DISTINCT nullif(qname, '')),
                    min(ts), max(ts)
             FROM dns_messages GROUP BY proto, client_ip, server_ip;",
        )?;
        Ok(())
    })?;
    // Every message gets its pair: the indexes on `pair_id` are built after them.
    timed("dns", "pairs: messages", || {
        crate::finalize::with_indexes_dropped(conn, "dns_messages", &["pair_id"], || {
            conn.execute_batch(
                "UPDATE dns_messages SET pair_id = (
                     SELECT p.id FROM dns_pairs p WHERE p.proto = dns_messages.proto
                     AND p.client_ip = dns_messages.client_ip
                     AND p.server_ip = dns_messages.server_ip);",
            )?;
            Ok(())
        })
    })?;
    timed("dns", "pairs: names", || {
        conn.execute(
            &format!("UPDATE dns_pairs SET top_names = {TOP_NAMES_SQL}"),
            [i64::try_from(TOP_NAMES).unwrap_or(5)],
        )?;
        Ok(())
    })
}

/// The [`TOP_NAMES`] most frequent names of the pair `dns_pairs.id` (`?1`: their number).
const TOP_NAMES_SQL: &str = "(SELECT json_group_array(qname ORDER BY n DESC, qname) FROM (
         SELECT qname, count(*) AS n FROM dns_messages m
         WHERE m.pair_id = dns_pairs.id AND qname <> ''
         GROUP BY qname ORDER BY n DESC, qname LIMIT ?1))";

/// [`build_pairs`] after an append (P6.7): the new rows (above `messages`) get their pair, created
/// after the largest id when it is new, and every pair they belong to, or that lost a row
/// (`lost`, responses of older rows taken by a new query), is counted again over all its messages
/// (`dns_messages_pair_ts`). A pair left without messages goes, as a full build would not have it.
fn build_pairs_since(conn: &Connection, messages: i64, lost: &[i64]) -> Result<()> {
    let last: i64 = conn.query_row("SELECT coalesce(max(id), 0) FROM dns_pairs", [], |r| {
        r.get(0)
    })?;
    conn.execute(
        "INSERT INTO dns_pairs (id, proto, client_ip, server_ip, messages, errors, names, \
                                first_ts, last_ts)
         SELECT ?2 + row_number() OVER (ORDER BY proto, client_ip, server_ip), proto, client_ip,
                server_ip, 0, 0, 0, 0, 0
         FROM (SELECT DISTINCT proto, client_ip, server_ip FROM dns_messages WHERE id > ?1) n
         WHERE NOT EXISTS (SELECT 1 FROM dns_pairs p WHERE p.proto = n.proto \
                           AND p.client_ip = n.client_ip AND p.server_ip = n.server_ip)",
        params![messages, last],
    )?;
    conn.execute(
        "UPDATE dns_messages SET pair_id = (
             SELECT p.id FROM dns_pairs p WHERE p.proto = dns_messages.proto
             AND p.client_ip = dns_messages.client_ip AND p.server_ip = dns_messages.server_ip)
         WHERE id > ?1",
        [messages],
    )?;
    conn.execute_batch(
        "DROP TABLE IF EXISTS temp.dns_touched;
         CREATE TEMP TABLE dns_touched (id INTEGER PRIMARY KEY);",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO temp.dns_touched (id) \
         SELECT DISTINCT pair_id FROM dns_messages WHERE id > ?1 AND pair_id IS NOT NULL",
        [messages],
    )?;
    let mut add = conn.prepare("INSERT OR IGNORE INTO temp.dns_touched (id) VALUES (?1)")?;
    for id in lost {
        add.execute([id])?;
    }
    drop(add);
    conn.execute_batch(
        "DELETE FROM dns_pairs WHERE id IN (SELECT id FROM temp.dns_touched)
             AND NOT EXISTS (SELECT 1 FROM dns_messages m WHERE m.pair_id = dns_pairs.id);
         UPDATE dns_pairs SET (messages, errors, names, first_ts, last_ts) = (
             SELECT count(*), sum(is_error), count(DISTINCT nullif(qname, '')), min(ts), max(ts)
             FROM dns_messages m WHERE m.pair_id = dns_pairs.id)
         WHERE id IN (SELECT id FROM temp.dns_touched);",
    )?;
    conn.execute(
        &format!(
            "UPDATE dns_pairs SET top_names = {TOP_NAMES_SQL} \
             WHERE id IN (SELECT id FROM temp.dns_touched)"
        ),
        [i64::try_from(TOP_NAMES).unwrap_or(5)],
    )?;
    conn.execute_batch("DROP TABLE temp.dns_touched")?;
    Ok(())
}

/// Answers that [`feed_host_names`] reads.
#[derive(Debug, PartialEq, Eq)]
enum Resolved {
    /// Every answer, for every host.
    All,
    /// After an append (P6.7): the answers of the messages above `messages`, for every host, and
    /// every answer for the hosts above `hosts` (rowid; candidates found by `dns_fts`).
    Since { messages: i64, hosts: i64 },
}

/// Hosts loaded in memory by [`add_resolved`] to test the addresses of the answers; beyond, each
/// address is looked up in its table.
const MAX_LOADED_HOSTS: i64 = 1_000_000;

/// Addresses that [`add_resolved`] keeps: those of a table (`hosts`, or `temp.dns_new_hosts`).
enum Kept<'c> {
    Loaded(std::collections::HashSet<String>),
    LookedUp(rusqlite::Statement<'c>),
}

impl<'c> Kept<'c> {
    /// The addresses of `table`, loaded when there are at most `max_loaded` of them.
    fn of(conn: &'c Connection, table: &str, max_loaded: i64) -> Result<Self> {
        let n: i64 = conn.query_row(
            &format!("SELECT count(*) FROM (SELECT 1 FROM {table} LIMIT ?1)"),
            [max_loaded.saturating_add(1)],
            |r| r.get(0),
        )?;
        if n > max_loaded {
            return Ok(Self::LookedUp(conn.prepare(&format!(
                "SELECT EXISTS (SELECT 1 FROM {table} WHERE ip = ?1)"
            ))?));
        }
        let ips = conn
            .prepare(&format!("SELECT ip FROM {table}"))?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Self::Loaded(ips))
    }

    fn contains(&mut self, ip: &str) -> Result<bool> {
        Ok(match self {
            Self::Loaded(ips) => ips.contains(ip),
            Self::LookedUp(stmt) => stmt.query_row([ip], |r| r.get(0))?,
        })
    }
}

/// Adds to `temp.dns_resolved` the pairs (address, name) of the A, AAAA and NB answers of the
/// messages that match `scope` (SQL condition on `m`): owner names, and query names of the A and
/// AAAA queries; only those of the addresses of `kept` (`hosts`, or `temp.dns_new_hosts`).
/// The answers are read in one pass and decoded here (P7.6: two passes of `json_each` before,
/// whose `json_extract` calls were most of the step `dns` after the pairs).
fn add_resolved(conn: &Connection, scope: &str, kept: &str) -> Result<()> {
    add_resolved_with(conn, scope, kept, ResolvedLimits::DEFAULT)
}

/// Bounds of [`add_resolved`]; smaller in the tests, to go through every branch.
#[derive(Debug, Clone, Copy)]
struct ResolvedLimits {
    /// Pairs (address, name) kept in memory before they are written.
    batch: usize,
    /// Hosts loaded in memory to test the addresses of the answers; beyond, each address is
    /// looked up in its table.
    max_loaded: i64,
}

impl ResolvedLimits {
    const DEFAULT: Self = Self {
        batch: RESOLVED_BATCH,
        max_loaded: MAX_LOADED_HOSTS,
    };
}

/// [`add_resolved`] with explicit bounds.
fn add_resolved_with(
    conn: &Connection,
    scope: &str,
    kept: &str,
    limits: ResolvedLimits,
) -> Result<()> {
    let mut kept = Kept::of(conn, kept, limits.max_loaded)?;
    let mut insert =
        conn.prepare("INSERT OR IGNORE INTO temp.dns_resolved (ip, name) VALUES (?1, ?2)")?;
    // Pairs deduplicated here and written in key order, a batch at a time (bounded memory).
    let mut batch: std::collections::BTreeSet<(String, String)> = std::collections::BTreeSet::new();
    let mut flush = |batch: &mut std::collections::BTreeSet<(String, String)>| -> Result<()> {
        for (ip, name) in std::mem::take(batch) {
            insert.execute(params![ip, name])?;
        }
        Ok(())
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT m.qtype, m.qname, m.answers FROM dns_messages m \
         WHERE {scope} AND m.answers <> '[]'"
    ))?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let (qtype, qname): (String, String) = (r.get(0)?, r.get(1)?);
        let raw = r.get_ref(2)?.as_str().map_err(rusqlite::Error::from)?;
        // Written by the store ([`answers_json`]): a row it did not write is skipped.
        let Ok(answers) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
            continue;
        };
        let asked = qtype == "A" || qtype == "AAAA";
        for a in &answers {
            let field = |k: &str| {
                a.get(k)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
            };
            let (rtype, ip) = (field("t"), field("v"));
            let address = rtype == "A" || rtype == "AAAA";
            if !(address || rtype == "NB") || !kept.contains(ip)? {
                continue;
            }
            batch.insert((ip.to_owned(), field("n").to_owned()));
            if asked && address {
                batch.insert((ip.to_owned(), qname.clone()));
            }
        }
        if batch.len() >= limits.batch {
            flush(&mut batch)?;
        }
    }
    flush(&mut batch)
}

/// Pairs (address, name) kept in memory by [`add_resolved`] before they are written.
const RESOLVED_BATCH: usize = 100_000;

/// Fills `temp.dns_resolved` (address, name) from `resolved`, for the hosts present.
fn resolve(conn: &Connection, resolved: &Resolved) -> Result<()> {
    conn.execute_batch(
        "DROP TABLE IF EXISTS temp.dns_resolved;
         CREATE TEMP TABLE dns_resolved (ip TEXT NOT NULL, name TEXT NOT NULL,
                                         PRIMARY KEY (ip, name)) WITHOUT ROWID;",
    )?;
    match *resolved {
        Resolved::All => {
            add_resolved(conn, "1", "hosts")?;
        }
        Resolved::Since { messages, hosts } => {
            add_resolved(conn, &format!("m.id > {messages}"), "hosts")?;
            resolve_new_hosts(conn, hosts)?;
        }
    }
    conn.execute_batch(
        "DELETE FROM temp.dns_resolved
         WHERE ip IS NULL OR name IS NULL OR name = '' OR length(CAST(name AS BLOB)) > 255
            OR ip NOT IN (SELECT ip FROM hosts);",
    )?;
    Ok(())
}

/// Adds to `temp.dns_resolved` the names that every message gives to the hosts above rowid
/// `hosts` (added by an append). The messages read are those whose search text holds one of their
/// addresses (`dns_fts`, trigram: a superset of the exact values compared by [`add_resolved`]).
fn resolve_new_hosts(conn: &Connection, hosts: i64) -> Result<()> {
    conn.execute_batch(
        "DROP TABLE IF EXISTS temp.dns_new_hosts;
         CREATE TEMP TABLE dns_new_hosts (ip TEXT PRIMARY KEY) WITHOUT ROWID;
         DROP TABLE IF EXISTS temp.dns_scope;
         CREATE TEMP TABLE dns_scope (id INTEGER PRIMARY KEY);",
    )?;
    conn.execute(
        "INSERT INTO temp.dns_new_hosts (ip) SELECT ip FROM hosts WHERE rowid > ?1",
        [hosts],
    )?;
    let new_hosts: Vec<String> = conn
        .prepare("SELECT ip FROM temp.dns_new_hosts")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut by_text = conn.prepare(
        "INSERT OR IGNORE INTO temp.dns_scope (id) \
         SELECT rowid FROM dns_fts WHERE dns_fts MATCH ?1",
    )?;
    let mut every = false;
    for ip in &new_hosts {
        // Shorter than a trigram (`::`): not searchable, every message is read.
        if ip.chars().count() < 3 {
            every = true;
            break;
        }
        by_text.execute([format!("answers_text : \"{}\"", ip.replace('"', "\"\""))])?;
    }
    drop(by_text);
    let scope = if every {
        "1"
    } else {
        "m.id IN (SELECT id FROM temp.dns_scope)"
    };
    if !new_hosts.is_empty() {
        add_resolved(conn, scope, "temp.dns_new_hosts")?;
    }
    conn.execute_batch("DROP TABLE temp.dns_new_hosts; DROP TABLE temp.dns_scope;")?;
    Ok(())
}

fn feed_host_names(conn: &Connection, resolved: &Resolved) -> Result<()> {
    crate::finalize::timed("dns", "host names: answers", || resolve(conn, resolved))?;
    // Names from other sources are kept; resolved names fill the room left, smallest first.
    let rows: Vec<(String, String, String)> = conn
        .prepare(
            "SELECT r.ip, h.names, json_group_array(r.name ORDER BY r.name) \
             FROM temp.dns_resolved r JOIN hosts h ON h.ip = r.ip GROUP BY r.ip",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut update = conn.prepare("UPDATE hosts SET names = ?2 WHERE ip = ?1")?;
    for (ip, existing, resolved) in rows {
        let mut names: Vec<String> = serde_json::from_str(&existing)?;
        let resolved: Vec<String> = serde_json::from_str(&resolved)?;
        let before = names.len();
        for name in resolved {
            if names.len() >= MAX_HOST_NAMES {
                break;
            }
            if !names.contains(&name) {
                names.push(name);
            }
        }
        if names.len() != before {
            names.sort_unstable();
            update.execute(params![ip, serde_json::to_string(&names)?])?;
        }
    }
    drop(update);
    conn.execute_batch("DROP TABLE temp.dns_resolved")?;
    Ok(())
}

// --- Read queries ---------------------------------------------------------------------------

/// Count of one category of the statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bucket {
    /// `None`: no value (no response expected, unknown country...).
    pub key: Option<String>,
    pub count: u64,
}

/// Countries of the servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CountryBucket {
    /// ISO 3166-1 alpha-2 code, `None` for local, group and unknown addresses.
    pub country: Option<String>,
    pub servers: u64,
    pub messages: u64,
}

/// Figures of the DNS view charts and filter counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsStats {
    pub total: u64,
    pub errors: u64,
    pub answered: u64,
    /// Per protocol, every protocol present.
    pub protocols: Vec<Bucket>,
    /// Errors per protocol (filter counters with "errors only").
    pub protocol_errors: Vec<Bucket>,
    /// Top [`STATS_TOP`] outcomes, the rest in `rcode_other`.
    pub rcodes: Vec<Bucket>,
    pub rcode_other: u64,
    /// Top [`STATS_TOP`] query types, the rest in `qtype_other`.
    pub qtypes: Vec<Bucket>,
    pub qtype_other: u64,
    /// Top [`STATS_TOP`] known countries, by messages; local and unknown in `country_unknown`.
    pub countries: Vec<CountryBucket>,
    pub country_unknown: CountryBucket,
    /// Median and 95th percentile of the response time (ns), over answered transactions.
    pub latency_p50_ns: Option<i64>,
    pub latency_p95_ns: Option<i64>,
}

fn u(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// Keeps the `n` largest buckets (already sorted) and sums the rest.
fn top(mut all: Vec<Bucket>, n: usize) -> (Vec<Bucket>, u64) {
    let rest = all.split_off(n.min(all.len()));
    (all, rest.iter().map(|b| b.count).sum())
}

/// Pairs with their messages within the range (`rn`, bound to `?98` and `?99`).
const RANGE_PAIR_COUNTS: &str = "(SELECT p.*, \
    (SELECT count(*) FROM dns_messages m WHERE m.pair_id = p.id AND m.ts >= ?98 \
     AND m.ts < ?99) AS rn FROM dns_pairs p)";

/// [`RANGE_PAIR_COUNTS`] read from outside the range (see [`RANGE_PAIRS_OUTSIDE`]).
const RANGE_PAIR_COUNTS_OUTSIDE: &str = "(SELECT p.*, p.messages \
    - (SELECT count(*) FROM dns_messages m WHERE m.pair_id = p.id AND m.ts < ?98) \
    - (SELECT count(*) FROM dns_messages m WHERE m.pair_id = p.id AND m.ts >= ?99) AS rn \
    FROM dns_pairs p)";

/// `is_error` of an outcome, as the generated column computes it. The queries test `rcode`
/// rather than `is_error`, so that an index holding `rcode` covers them: SQLite never counts an
/// index as covering for a query that reads a VIRTUAL column (migration 2600).
fn is_error(rcode: Option<&str>) -> bool {
    rcode.is_some_and(|r| r != "NOERROR")
}

/// Sums of the groups of [`stats`], folded as SQLite returns them: one entry per protocol, outcome
/// and query type, never one per group. A hostile capture can make millions of groups (4 protocols x
/// thousands of outcomes `RCODE{n}` x 65 536 types `TYPE{n}`), but at most a few thousand outcomes
/// and 65 536 types: a few megabytes whatever the capture.
#[derive(Default)]
struct Tally {
    total: i64,
    errors: i64,
    answered: i64,
    /// Messages with a response time.
    timed: i64,
    /// Messages and errors per protocol.
    protocols: BTreeMap<String, (i64, i64)>,
    /// Messages per outcome, those without one (`NULL`) apart.
    rcodes: BTreeMap<String, i64>,
    no_rcode: i64,
    /// Queries per type (groups with a query and a type).
    qtypes: BTreeMap<String, i64>,
}

/// Adds `n` to the entry of `key`, allocating the key only for a new entry.
fn add_to<V: Default>(map: &mut BTreeMap<String, V>, key: &str, add: impl FnOnce(&mut V)) {
    if let Some(v) = map.get_mut(key) {
        add(v);
    } else {
        let mut v = V::default();
        add(&mut v);
        map.insert(key.to_owned(), v);
    }
}

impl Tally {
    /// Adds one group: `messages` of `proto`, `rcode` and `qtype`, `timed` of them with a
    /// response time.
    #[allow(clippy::too_many_arguments)] // One column of the grouping each.
    fn add(
        &mut self,
        proto: &str,
        rcode: Option<&str>,
        qtype: &str,
        has_query: bool,
        has_response: bool,
        messages: i64,
        timed: i64,
    ) {
        let error = is_error(rcode);
        self.total = self.total.saturating_add(messages);
        self.timed = self.timed.saturating_add(timed);
        if error {
            self.errors = self.errors.saturating_add(messages);
        }
        if has_query && has_response {
            self.answered = self.answered.saturating_add(messages);
        }
        add_to(&mut self.protocols, proto, |(all, errors)| {
            *all = all.saturating_add(messages);
            if error {
                *errors = errors.saturating_add(messages);
            }
        });
        match rcode {
            Some(rcode) => add_to(&mut self.rcodes, rcode, |n| *n = n.saturating_add(messages)),
            None => self.no_rcode = self.no_rcode.saturating_add(messages),
        }
        if has_query && !qtype.is_empty() {
            add_to(&mut self.qtypes, qtype, |n| *n = n.saturating_add(messages));
        }
    }
}

/// Sums per key, sorted most first, then by key (`None` first: SQLite's `ORDER BY 2 DESC, 1`).
fn sorted_buckets(rows: impl Iterator<Item = (Option<String>, i64)>) -> Vec<Bucket> {
    let mut sums: BTreeMap<Option<String>, i64> = BTreeMap::new();
    for (key, n) in rows {
        let e = sums.entry(key).or_default();
        *e = e.saturating_add(n);
    }
    let mut out: Vec<Bucket> = sums
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(key, n)| Bucket { key, count: u(n) })
        .collect();
    out.sort_by(|x, y| y.count.cmp(&x.count).then_with(|| x.key.cmp(&y.key)));
    out
}

/// Statistics of the session, or of the messages within `range` (ADR-030).
///
/// Totals, protocols, outcomes, query types and the number of response times come from one pass
/// over the covering index `(proto, rcode, qtype, has_query, has_response, ts, latency_ns)`
/// (migration 2600), grouped per protocol, outcome, type and sides, then folded here as the rows
/// come ([`Tally`], bounded): four passes before P6.6b, the first of them reading every row (264 ms
/// over six days on the bench).
pub fn stats(conn: &Connection, range: Option<TimeRange>) -> Result<DnsStats> {
    let plan = PointSql::new(conn, "dns_messages", "ts", range)?;
    let w = plan.where_();
    let mut tally = Tally::default();
    query_ranged(
        conn,
        &format!(
            "SELECT proto, rcode, qtype, has_query, has_response, count(*), count(latency_ns) \
             FROM dns_messages{w} GROUP BY proto, rcode, qtype, has_query, has_response"
        ),
        &[],
        range,
        |r| {
            // Folded row by row, nothing kept per group (the result is a vector of `()`).
            tally.add(
                r.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?,
                r.get_ref(1)?
                    .as_str_or_null()
                    .map_err(rusqlite::Error::from)?,
                r.get_ref(2)?.as_str().map_err(rusqlite::Error::from)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            );
            Ok(())
        },
    )?;
    let Tally {
        total,
        errors,
        answered,
        timed,
        protocols: per_protocol,
        rcodes: per_rcode,
        no_rcode,
        qtypes: per_qtype,
    } = tally;
    let protocols = sorted_buckets(per_protocol.iter().map(|(p, &(n, _))| (Some(p.clone()), n)));
    let protocol_errors = sorted_buckets(
        per_protocol
            .into_iter()
            .map(|(p, (_, errors))| (Some(p), errors)),
    );
    let (rcodes, rcode_other) = top(
        sorted_buckets(
            std::iter::once((None, no_rcode))
                .chain(per_rcode.into_iter().map(|(r, n)| (Some(r), n))),
        ),
        STATS_TOP,
    );
    let (qtypes, qtype_other) = top(
        sorted_buckets(per_qtype.into_iter().map(|(q, n)| (Some(q), n))),
        STATS_TOP,
    );
    let (countries, country_unknown) = server_countries(conn, range)?;
    let (latency_p50_ns, latency_p95_ns) = if answered > 0 {
        latency_percentiles(conn, timed, plan)?
    } else {
        (None, None)
    };
    Ok(DnsStats {
        total: u(total),
        errors: u(errors),
        answered: u(answered),
        protocols,
        protocol_errors,
        rcodes,
        rcode_other,
        qtypes,
        qtype_other,
        countries,
        country_unknown,
        latency_p50_ns,
        latency_p95_ns,
    })
}

/// Countries of the servers (the [`STATS_TOP`] with the most messages) and the servers of unknown
/// country, of the messages within `range` when set.
fn server_countries(
    conn: &Connection,
    range: Option<TimeRange>,
) -> Result<(Vec<CountryBucket>, CountryBucket)> {
    let countries_sql = if let Some(r) = range {
        let pairs = if mostly_inside(conn, r)? {
            RANGE_PAIR_COUNTS_OUTSIDE
        } else {
            RANGE_PAIR_COUNTS
        };
        format!(
            "SELECT h.country, count(DISTINCT p.server_ip), sum(p.rn) \
             FROM {pairs} p LEFT JOIN hosts h ON h.ip = p.server_ip \
             WHERE p.rn > 0 GROUP BY h.country ORDER BY 3 DESC, 1"
        )
    } else {
        "SELECT h.country, count(DISTINCT p.server_ip), sum(p.messages) \
         FROM dns_pairs p LEFT JOIN hosts h ON h.ip = p.server_ip \
         GROUP BY h.country ORDER BY 3 DESC, 1"
            .to_owned()
    };
    let mut countries: Vec<CountryBucket> = query_ranged(conn, &countries_sql, &[], range, |r| {
        Ok(CountryBucket {
            country: r.get(0)?,
            servers: u(r.get(1)?),
            messages: u(r.get(2)?),
        })
    })?;
    let unknown_pos = countries.iter().position(|c| c.country.is_none());
    let country_unknown = unknown_pos.map_or_else(CountryBucket::default, |i| countries.remove(i));
    countries.truncate(STATS_TOP);
    Ok((countries, country_unknown))
}

/// Median and 95th percentile of the `n` response times of the plan (counted by [`stats`]): the
/// median from the shortest, the 95th percentile from the longest, so that the latency index is
/// walked over about 55 % of its entries (95 % before P6.6b, after a count of its own).
fn latency_percentiles(
    conn: &Connection,
    n: i64,
    plan: PointSql,
) -> Result<(Option<i64>, Option<i64>)> {
    if n <= 0 {
        return Ok((None, None));
    }
    let range = plan.range();
    let a = plan.and();
    // Position (ascending) of each percentile; the 95th is read at `n - 1 - i95` descending.
    let at = |percent: i64| n.saturating_sub(1).saturating_mul(percent) / 100;
    let nth = |order: &str, index: i64| -> Result<Option<i64>> {
        // Rows are read one by one (nothing kept but the last value).
        let mut last = None;
        query_ranged(
            conn,
            &format!(
                "SELECT latency_ns FROM dns_messages WHERE latency_ns IS NOT NULL{a} \
                 ORDER BY latency_ns {order} LIMIT ?1"
            ),
            &[&(index + 1)],
            range,
            |r| {
                last = Some(r.get::<_, i64>(0)?);
                Ok(())
            },
        )?;
        Ok(last)
    };
    Ok((nth("ASC", at(50))?, nth("DESC", n - 1 - at(95))?))
}

/// Filters of the pair and message lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsFilter {
    /// Protocols shown (`dns`, `mdns`, `llmnr`, `nbns`); unknown labels match nothing.
    pub protocols: Vec<String>,
    /// Only transactions with an error (pairs with at least one).
    pub errors_only: bool,
    /// Substring of a name, an address or an answer (case-insensitive).
    pub search: Option<String>,
    /// Only the messages within this time range (pairs and servers regrouped over them).
    pub range: Option<TimeRange>,
}

impl Default for DnsFilter {
    fn default() -> Self {
        Self {
            protocols: ["dns", "mdns", "llmnr", "nbns"].map(str::to_owned).to_vec(),
            errors_only: false,
            search: None,
            range: None,
        }
    }
}

/// How the search text is matched.
enum Search {
    None,
    /// Trigram full-text index (3 characters or more).
    Fts(String),
    /// Short text: substring test ([`crate::query::Contains`]) on the indexed columns.
    Like(crate::query::Contains),
}

impl DnsFilter {
    fn protocol_list(&self) -> String {
        let mut s = String::from(",");
        for p in &self.protocols {
            s.push_str(p);
            s.push(',');
        }
        s
    }

    /// Without the search index (`fts_ready` false: step `dns` not run, ADR-023), every search
    /// uses a substring test folded like the index.
    fn search(&self, fts_ready: bool) -> Search {
        let Some(q) = self
            .search
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
        else {
            return Search::None;
        };
        if fts_ready && q.chars().count() >= 3 {
            // A quoted FTS5 string: any character is literal inside.
            Search::Fts(format!("\"{}\"", q.replace('"', "\"\"")))
        } else {
            Search::Like(crate::query::Contains::new(q))
        }
    }
}

/// Message-level search condition on `dns_messages` aliased `m`, one `?` parameter.
macro_rules! fts_cond {
    () => {
        "m.id IN (SELECT rowid FROM dns_fts WHERE dns_fts MATCH ?)"
    };
}
/// Columns of the short search (`Search::Like`), on `dns_messages` aliased `m`.
const LIKE_COLUMNS: [&str; 4] = ["m.qname", "m.client_ip", "m.server_ip", "m.answers_text"];

/// Protocols stored in `dns_messages` (its `CHECK` constraint): selecting them all filters
/// nothing.
const ALL_PROTOCOLS: [&str; 4] = ["dns", "mdns", "llmnr", "nbns"];

impl DnsFilter {
    /// False when every stored protocol is selected (no condition needed).
    fn filters_protocols(&self) -> bool {
        !ALL_PROTOCOLS
            .iter()
            .all(|p| self.protocols.iter().any(|q| q == p))
    }
}

/// Adds the search condition on `dns_messages m`.
fn push_search(c: &mut Conditions, search: &Search) {
    match search {
        Search::None => {}
        Search::Fts(q) => c.push(fts_cond!(), [Value::Text(q.clone())]),
        Search::Like(q) => {
            let (sql, params) = q.any_of(&LIKE_COLUMNS);
            c.push_owned(sql, params);
        }
    }
}

/// The active filters of the message list only (P4.2): with every protocol and no other
/// filter, the count reads the table without evaluating anything per row.
fn message_conditions(filter: &DnsFilter, pair: Option<i64>, fts_ready: bool) -> Conditions {
    message_conditions_with(filter, pair, fts_ready, false)
}

/// [`message_conditions`], the range kept off the time index when `scan` (`+m.ts`).
fn message_conditions_with(
    filter: &DnsFilter,
    pair: Option<i64>,
    fts_ready: bool,
    scan: bool,
) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = pair {
        c.push("m.pair_id = ?", [Value::Integer(p)]);
    }
    if filter.filters_protocols() {
        c.push(
            "instr(?, ',' || m.proto || ',') > 0",
            [Value::Text(filter.protocol_list())],
        );
    }
    if filter.errors_only {
        c.push("m.rcode IS NOT NULL AND m.rcode <> 'NOERROR'", []);
    }
    if let Some(r) = filter.range {
        if scan {
            r.push_point_scan(&mut c, "m.ts");
        } else {
            r.push_point(&mut c, "m.ts");
        }
    }
    push_search(&mut c, &filter.search(fts_ready));
    c
}

/// Same for the pair list: the search applies to the messages of a pair.
fn pair_conditions(filter: &DnsFilter, fts_ready: bool) -> Conditions {
    let mut c = Conditions::new();
    // Under a range, `p` is [`RANGE_PAIRS`]: its counts are those of the range.
    if filter.range.is_some() {
        c.push("p.rn > 0", []);
    }
    if filter.filters_protocols() {
        c.push(
            "instr(?, ',' || p.proto || ',') > 0",
            [Value::Text(filter.protocol_list())],
        );
    }
    if filter.errors_only {
        c.push(
            if filter.range.is_some() {
                "p.re > 0"
            } else {
                "p.errors > 0"
            },
            [],
        );
    }
    let mut search = Conditions::new();
    push_search(&mut search, &filter.search(fts_ready));
    if let Some(r) = filter.range
        && !search.is_empty()
    {
        r.push_point(&mut search, "m.ts");
    }
    c.push_group(
        "p.id IN (SELECT m.pair_id FROM dns_messages m WHERE ",
        search,
        ")",
    );
    c
}

/// Pair of the grouped table, with what `hosts` knows of both ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPairRow {
    pub id: i64,
    pub proto: String,
    pub client_ip: IpAddr,
    pub server_ip: IpAddr,
    pub messages: u64,
    pub errors: u64,
    pub names: u64,
    pub top_names: Vec<String>,
    pub first_ts: i64,
    pub last_ts: i64,
    pub client: EndpointInfo,
    pub server: EndpointInfo,
}

fn ip_at(r: &rusqlite::Row<'_>, col: usize) -> rusqlite::Result<IpAddr> {
    let text: String = r.get(col)?;
    text.parse().map_err(|e| conversion(col, e))
}

fn json_strings(text: Option<String>, col: usize) -> rusqlite::Result<Vec<String>> {
    match text {
        None => Ok(Vec::new()),
        Some(t) => serde_json::from_str(&t).map_err(|e| conversion(col, e)),
    }
}

const PAIR_FROM: &str = "dns_pairs p LEFT JOIN hosts hc ON hc.ip = p.client_ip \
    LEFT JOIN hosts hs ON hs.ip = p.server_ip";
const PAIR_SELECT: &str = "p.id, p.proto, p.client_ip, p.server_ip, p.messages, p.errors, \
    p.names, p.top_names, p.first_ts, p.last_ts, hc.country, hc.category, hc.names, \
    hs.country, hs.category, hs.names";

fn pair_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DnsPairRow> {
    Ok(DnsPairRow {
        id: r.get(0)?,
        proto: r.get(1)?,
        client_ip: ip_at(r, 2)?,
        server_ip: ip_at(r, 3)?,
        messages: u(r.get(4)?),
        errors: u(r.get(5)?),
        names: u(r.get(6)?),
        top_names: json_strings(r.get(7)?, 7)?,
        first_ts: r.get(8)?,
        last_ts: r.get(9)?,
        client: EndpointInfo {
            country: r.get(10)?,
            category: r.get(11)?,
            names: json_strings(r.get(12)?, 12)?,
        },
        server: EndpointInfo {
            country: r.get(13)?,
            category: r.get(14)?,
            names: json_strings(r.get(15)?, 15)?,
        },
    })
}

/// Pairs with their messages (`rn`) and errors (`re`) within the range, bound to (from, to,
/// from, to), by a probe of the covering index `(pair_id, ts, rcode, qname)` of each pair: 29 ms
/// for the 2 988 pairs of the bench over six days, where grouping the messages took 1.6 s. The
/// errors test `rcode`, never `is_error` (a VIRTUAL column: the index would not cover it, and
/// every message of the range was read, 1.3 s for /dns/servers over six days before P6.6b).
const RANGE_PAIRS: &str = "(SELECT p.*, \
    (SELECT count(*) FROM dns_messages m WHERE m.pair_id = p.id AND m.ts >= ? \
     AND m.ts < ?) AS rn, \
    (SELECT count(*) FROM dns_messages m WHERE m.pair_id = p.id AND m.ts >= ? \
     AND m.ts < ? AND m.rcode IS NOT NULL AND m.rcode <> 'NOERROR') AS re \
    FROM dns_pairs p)";

/// [`RANGE_PAIRS`] read from outside the range: the messages and errors of each pair (every
/// message of the pair, step `dns`) less those before and after the range, bound to (from, to,
/// from, to) as well. Same counts, fewer index entries read for a range that holds most of the
/// messages (the 9 300 pairs of a forged mDNS/LLMNR network over five of its six hours: 100 ms
/// read inside the range, 64 ms from outside, P6.6b).
const RANGE_PAIRS_OUTSIDE: &str = "(SELECT p.*, \
    p.messages - (SELECT count(*) FROM dns_messages m WHERE m.pair_id = p.id AND m.ts < ?) \
    - (SELECT count(*) FROM dns_messages m WHERE m.pair_id = p.id AND m.ts >= ?) AS rn, \
    p.errors - (SELECT count(*) FROM dns_messages m WHERE m.pair_id = p.id AND m.ts < ? \
     AND m.rcode IS NOT NULL AND m.rcode <> 'NOERROR') \
    - (SELECT count(*) FROM dns_messages m WHERE m.pair_id = p.id AND m.ts >= ? \
     AND m.rcode IS NOT NULL AND m.rcode <> 'NOERROR') AS re \
    FROM dns_pairs p)";

/// True when `range` holds more than half of the time span of the messages: the counts of the
/// pairs are then read from outside the range ([`RANGE_PAIRS_OUTSIDE`]). Two reads of the ends of
/// the time index.
fn mostly_inside(conn: &Connection, range: TimeRange) -> Result<bool> {
    let (first, last): (Option<i64>, Option<i64>) = conn.query_row(
        "SELECT (SELECT min(ts) FROM dns_messages), (SELECT max(ts) FROM dns_messages)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (Some(first), Some(last)) = (first, last) else {
        return Ok(false);
    };
    let end = last.saturating_add(1);
    let inside = range
        .to_ns()
        .min(end)
        .saturating_sub(range.from_ns().max(first))
        .max(0);
    Ok(inside.saturating_mul(2) > end.saturating_sub(first))
}

/// Pairs with their counts within `range`: [`RANGE_PAIRS`] or [`RANGE_PAIRS_OUTSIDE`], both
/// bound to [`range_values`].
fn range_pairs(conn: &Connection, range: TimeRange) -> Result<&'static str> {
    Ok(if mostly_inside(conn, range)? {
        RANGE_PAIRS_OUTSIDE
    } else {
        RANGE_PAIRS
    })
}

fn range_values(r: TimeRange) -> [Value; 4] {
    let [a, b] = r.values();
    [a.clone(), b.clone(), a, b]
}

/// One page of pairs, most messages first, and the number of pairs matching the filter.
/// Under a range, a pair is listed with the messages, errors, names and times of the range.
pub fn pairs_page(
    conn: &Connection,
    filter: &DnsFilter,
    request: &PageRequest,
) -> Result<(Page<DnsPairRow>, u64)> {
    let cond = pair_conditions(filter, FINALIZER.done(conn)?);
    let where_sql = cond.sql();
    let Some(range) = filter.range else {
        let query = Keyset {
            from: PAIR_FROM,
            select: PAIR_SELECT,
            sort: "p.messages",
            tiebreak: "p.id",
            descending: true,
            filter: where_sql.as_deref(),
        };
        let refs = cond.params();
        let page = keyset_page(conn, &query, &refs, request, pair_row)?;
        let total = count(conn, "dns_pairs p", where_sql.as_deref(), &refs)?;
        return Ok((page, total));
    };
    let pairs = range_pairs(conn, range)?;
    let from = format!(
        "{pairs} p LEFT JOIN hosts hc ON hc.ip = p.client_ip \
         LEFT JOIN hosts hs ON hs.ip = p.server_ip"
    );
    let query = Keyset {
        from: &from,
        select: RANGE_PAIR_SELECT,
        sort: "p.rn",
        tiebreak: "p.id",
        descending: true,
        filter: where_sql.as_deref(),
    };
    let bounds = range_values(range);
    let mut refs: Vec<&dyn ToSql> = bounds.iter().map(|v| v as &dyn ToSql).collect();
    refs.extend(cond.params());
    let mut page = keyset_page(conn, &query, &refs, request, pair_row)?;
    for row in &mut page.items {
        fill_range_pair(conn, row, range)?;
    }
    let total = count(conn, &format!("{pairs} p"), where_sql.as_deref(), &refs)?;
    Ok((page, total))
}

/// Columns of [`PAIR_SELECT`] with the counts of the range; names, top names and times are
/// filled by [`fill_range_pair`] for the rows of the page only.
const RANGE_PAIR_SELECT: &str = "p.id, p.proto, p.client_ip, p.server_ip, p.rn, p.re, \
    p.names, p.top_names, p.first_ts, p.last_ts, hc.country, hc.category, hc.names, \
    hs.country, hs.category, hs.names";

/// Distinct names, the [`TOP_NAMES`] most frequent ones and the first and last message
/// time of a pair within `range` (index `(pair_id, ts, rcode, qname)`).
fn fill_range_pair(conn: &Connection, row: &mut DnsPairRow, range: TimeRange) -> Result<()> {
    let (names, first, last): (i64, Option<i64>, Option<i64>) = conn
        .prepare_cached(
            "SELECT count(DISTINCT nullif(qname, '')), min(ts), max(ts) FROM dns_messages \
             WHERE pair_id = ?1 AND ts >= ?2 AND ts < ?3",
        )?
        .query_row(params![row.id, range.from_ns(), range.to_ns()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    row.names = u(names);
    row.first_ts = first.unwrap_or(row.first_ts);
    row.last_ts = last.unwrap_or(row.last_ts);
    row.top_names = conn
        .prepare_cached(
            "SELECT qname FROM dns_messages WHERE pair_id = ?1 AND ts >= ?2 AND ts < ?3 \
             AND qname <> '' GROUP BY qname ORDER BY count(*) DESC, qname LIMIT ?4",
        )?
        .query_map(
            params![
                row.id,
                range.from_ns(),
                range.to_ns(),
                i64::try_from(TOP_NAMES).unwrap_or(5)
            ],
            |r| r.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(())
}

fn count(conn: &Connection, from: &str, cond: Option<&str>, params: &[&dyn ToSql]) -> Result<u64> {
    let sql = match cond {
        Some(cond) => format!("SELECT count(*) FROM {from} WHERE {cond}"),
        None => format!("SELECT count(*) FROM {from}"),
    };
    let n: i64 = conn.query_row(&sql, params, |r| r.get(0))?;
    Ok(u(n))
}

/// A transaction as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessageRow {
    pub id: i64,
    pub pair_id: Option<i64>,
    pub ts: i64,
    pub flow_id: Option<i64>,
    pub transport: u8,
    pub proto: String,
    pub client_ip: String,
    pub client_port: u16,
    pub server_ip: String,
    pub server_port: u16,
    pub responder_ip: Option<String>,
    pub txid: u16,
    pub opcode: String,
    pub qname: String,
    pub qtype: String,
    pub nb_suffix: Option<u8>,
    pub flags: u16,
    pub rcode: Option<String>,
    pub latency_ns: Option<i64>,
    pub answers: Vec<DnsAnswerRow>,
    pub has_query: bool,
    pub has_response: bool,
}

const MESSAGE_SELECT: &str = "m.id, m.pair_id, m.ts, m.flow_id, m.transport, m.proto, \
    m.client_ip, m.client_port, m.server_ip, m.server_port, m.responder_ip, m.txid, m.opcode, \
    m.qname, m.qtype, m.nb_suffix, m.flags, m.rcode, m.latency_ns, m.answers, m.has_query, \
    m.has_response";

fn message_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DnsMessageRow> {
    let answers: String = r.get(19)?;
    Ok(DnsMessageRow {
        id: r.get(0)?,
        pair_id: r.get(1)?,
        ts: r.get(2)?,
        flow_id: r.get(3)?,
        transport: r.get(4)?,
        proto: r.get(5)?,
        client_ip: r.get(6)?,
        client_port: r.get(7)?,
        server_ip: r.get(8)?,
        server_port: r.get(9)?,
        responder_ip: r.get(10)?,
        txid: r.get(11)?,
        opcode: r.get(12)?,
        qname: r.get(13)?,
        qtype: r.get(14)?,
        nb_suffix: r.get(15)?,
        flags: r.get(16)?,
        rcode: r.get(17)?,
        latency_ns: r.get(18)?,
        answers: parse_answers(&answers).map_err(|e| conversion(19, e))?,
        has_query: r.get(20)?,
        has_response: r.get(21)?,
    })
}

/// One page of transactions in time order (of one pair when `pair` is set), and the number
/// of transactions matching the filter.
pub fn messages_page(
    conn: &Connection,
    pair: Option<i64>,
    filter: &DnsFilter,
    request: &PageRequest,
) -> Result<(Page<DnsMessageRow>, u64)> {
    let cond = message_conditions(filter, pair, FINALIZER.done(conn)?);
    let where_sql = cond.sql();
    let query = Keyset {
        from: "dns_messages m",
        select: MESSAGE_SELECT,
        sort: "m.ts",
        tiebreak: "m.id",
        descending: false,
        filter: where_sql.as_deref(),
    };
    let refs = cond.params();
    let page = keyset_page(conn, &query, &refs, request, message_row)?;
    // The errors of a wide range are counted through the covering index of the outcomes
    // (`+m.ts`: not the time index, which reads every message of the range; 265 ms instead of
    // 45 for 340 000 errors over five hours of an mDNS/LLMNR network, P6.6b).
    let scan = filter.errors_only
        && pair.is_none()
        && PointSql::new(conn, "dns_messages", "ts", filter.range)?.wide();
    let total = if scan {
        let c = message_conditions_with(filter, pair, FINALIZER.done(conn)?, true);
        count(conn, "dns_messages m", c.sql().as_deref(), &c.params())?
    } else {
        count(conn, "dns_messages m", where_sql.as_deref(), &refs)?
    };
    Ok((page, total))
}

/// A server (destination of queries) with its geolocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServerRow {
    pub ip: IpAddr,
    pub messages: u64,
    pub errors: u64,
    pub clients: u64,
    /// Protocols seen, sorted.
    pub protocols: Vec<String>,
    pub host: EndpointInfo,
}

/// One page of servers, most messages first (of the messages within `range` when set).
pub fn servers_page(
    conn: &Connection,
    request: &PageRequest,
    range: Option<TimeRange>,
) -> Result<(Page<DnsServerRow>, u64)> {
    let pairs = match range {
        Some(r) => range_pairs(conn, r)?,
        None => RANGE_PAIRS,
    };
    let from = match range {
        None => "(SELECT server_ip, sum(messages) AS messages, sum(errors) AS errors, \
               count(DISTINCT client_ip) AS clients, \
               (SELECT json_group_array(proto ORDER BY proto) FROM \
                 (SELECT DISTINCT proto FROM dns_pairs q WHERE q.server_ip = p.server_ip)) \
                 AS protocols \
               FROM dns_pairs p GROUP BY server_ip) s LEFT JOIN hosts h ON h.ip = s.server_ip"
            .to_owned(),
        Some(_) => format!(
            "(SELECT server_ip, sum(rn) AS messages, sum(re) AS errors, \
               count(DISTINCT client_ip) AS clients, \
               json_group_array(DISTINCT proto) AS protocols \
               FROM {pairs} p WHERE p.rn > 0 GROUP BY server_ip) s \
             LEFT JOIN hosts h ON h.ip = s.server_ip"
        ),
    };
    let query = Keyset {
        from: &from,
        select: "s.server_ip, s.messages, s.errors, s.clients, s.protocols, h.country, \
                 h.category, h.names",
        sort: "s.messages",
        tiebreak: "s.server_ip",
        descending: true,
        filter: None,
    };
    let bounds = range.map(range_values);
    let refs: Vec<&dyn ToSql> = bounds.iter().flatten().map(|v| v as &dyn ToSql).collect();
    let page = keyset_page(conn, &query, &refs, request, |r| {
        let mut protocols = json_strings(r.get(4)?, 4)?;
        protocols.sort();
        Ok(DnsServerRow {
            ip: ip_at(r, 0)?,
            messages: u(r.get(1)?),
            errors: u(r.get(2)?),
            clients: u(r.get(3)?),
            protocols,
            host: EndpointInfo {
                country: r.get(5)?,
                category: r.get(6)?,
                names: json_strings(r.get(7)?, 7)?,
            },
        })
    })?;
    let total_sql = match range {
        None => "SELECT count(DISTINCT server_ip) FROM dns_pairs".to_owned(),
        Some(_) => format!("SELECT count(DISTINCT server_ip) FROM {pairs} p WHERE p.rn > 0"),
    };
    let total: i64 = conn.query_row(&total_sql, refs.as_slice(), |r| r.get(0))?;
    Ok((page, u(total)))
}

#[cfg(test)]
mod tests;
