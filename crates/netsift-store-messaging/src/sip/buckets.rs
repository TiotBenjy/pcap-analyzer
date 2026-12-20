//! SIP message counters by time bucket (`2502_messaging_sip.sql`, step `sip` version 2, P6.5,
//! `docs/perf/sip.md`).
//!
//! The counters of [`super::stats`] counted every message of the range in the covering indexes
//! ending with `ts` (linear in the messages of the range). The step stores them by minute, hour
//! and day ([`WIDTHS`]); a range reads its whole days, the whole hours then the whole minutes of its
//! sides (at most five bucket ranges), and the rest from `sip_messages` (less than a minute on each
//! side through the index of `ts`, and the messages before 1970, never stored by bucket). The parts
//! are summed in SQL (memory bounded whatever the number of user agents). Same answers as the
//! count of the messages, checked by the tests.

use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, Statement, params_from_iter};

use super::{SipStatsRows, unsigned};
use crate::error::Result;
use crate::range::TimeRange;

/// Widths of the buckets in seconds, coarsest first: day, hour, minute. Each one divides the
/// previous one.
pub(crate) const WIDTHS: [i64; 3] = [86_400, 3_600, MINUTE];

/// The finest bucket, filled from the messages (seconds).
const MINUTE: i64 = 60;

const NS: i64 = 1_000_000_000;

/// Order of the messages of one status that puts first the one whose reason phrase is kept: a
/// phrase before none, the latest, then the greatest phrase (deterministic on equal times).
const LATEST_REASON: &str = "reason IS NULL, ts DESC, reason DESC";
/// [`LATEST_REASON`] over bucket rows (`rts`: time of the phrase of the row).
const LATEST_BUCKET: &str = "reason IS NULL, rts DESC, reason DESC";

/// End-of-import part of the step `sip`: the counters by bucket. Idempotent.
///
/// The messages by method and by user agent are read once each in the order of their covering
/// index (`(kind, method, ts)`, `(software, scanner, ts)`): within a group the buckets of every
/// width follow each other, so they are counted on the fly, without sort and in constant memory.
/// The statuses and the scanner messages are grouped by minute in SQL, then by hour and day from
/// the minutes. A status keeps one reason phrase: the one of its latest response with a phrase
/// ([`LATEST_REASON`]), with its time (`reason_ts`) so that coarser buckets and the reads pick the
/// latest again.
pub(crate) fn build(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DELETE FROM sip_bucket_methods; DELETE FROM sip_bucket_statuses; \
         DELETE FROM sip_bucket_agents; DELETE FROM sip_bucket_scanners;",
    )?;
    count_in_order(
        conn,
        "SELECT kind, method, ts FROM sip_messages WHERE +ts >= 0 ORDER BY kind, method, ts",
        "INSERT INTO sip_bucket_methods (width, bucket, kind, method, messages) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    count_in_order(
        conn,
        "SELECT software, scanner, ts FROM sip_messages WHERE software IS NOT NULL AND +ts >= 0 \
         ORDER BY software, scanner, ts",
        "INSERT INTO sip_bucket_agents (width, bucket, software, scanner, messages) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    conn.execute_batch(&format!(
        "INSERT INTO sip_bucket_statuses (width, bucket, status, reason, messages, reason_ts) \
         SELECT {MINUTE}, b, status, reason, n, rts FROM ( \
             SELECT ts / {m} AS b, status, reason, \
                    iif(reason IS NULL, NULL, ts) AS rts, count(*) OVER w AS n, \
                    row_number() OVER (w ORDER BY {LATEST_REASON}) AS rn \
             FROM sip_messages WHERE status IS NOT NULL AND +ts >= 0 \
             WINDOW w AS (PARTITION BY ts / {m}, status)) \
         WHERE rn = 1 ORDER BY 2, 3; \
         INSERT INTO sip_bucket_scanners (width, bucket, messages) \
         SELECT {MINUTE}, ts / {m}, count(*) FROM sip_messages \
         WHERE scanner IS NOT NULL AND +ts >= 0 GROUP BY 2 ORDER BY 2;",
        m = MINUTE * NS
    ))?;
    for pair in WIDTHS.windows(2).rev() {
        let [coarse, fine] = *pair else { continue };
        let k = coarse / fine;
        conn.execute_batch(&format!(
            "INSERT INTO sip_bucket_statuses (width, bucket, status, reason, messages, reason_ts) \
             SELECT {coarse}, b, status, reason, n, rts FROM ( \
                 SELECT bucket / {k} AS b, status, reason, rts, \
                        sum(messages) OVER w AS n, \
                        row_number() OVER (w ORDER BY {LATEST_BUCKET}) AS rn \
                 FROM (SELECT bucket, status, reason, messages, reason_ts AS rts \
                       FROM sip_bucket_statuses WHERE width = {fine}) \
                 WINDOW w AS (PARTITION BY bucket / {k}, status)) \
             WHERE rn = 1 ORDER BY 2, 3; \
             INSERT INTO sip_bucket_scanners (width, bucket, messages) \
             SELECT {coarse}, bucket / {k}, sum(messages) FROM sip_bucket_scanners \
             WHERE width = {fine} GROUP BY 2 ORDER BY 2;"
        ))?;
    }
    Ok(())
}

/// Counts the rows `(a, b, ts)` of `select`, ordered by `a`, `b`, `ts` (with `ts >= 0`), by `(a, b)`
/// and bucket of every width of [`WIDTHS`], inserted by `insert` (`?1` width, `?2` bucket, `?3` a,
/// `?4` b, `?5` count). One open bucket per width at a time.
fn count_in_order(conn: &Connection, select: &str, insert: &str) -> Result<()> {
    let mut insert = conn.prepare(insert)?;
    let mut stmt = conn.prepare(select)?;
    let mut rows = stmt.query([])?;
    // The current group, and the open bucket of each width: (bucket, rows).
    let mut group: Option<(Value, Value)> = None;
    let mut open = [(0_i64, 0_i64); WIDTHS.len()];
    while let Some(r) = rows.next()? {
        let (a, b) = (r.get_ref(0)?, r.get_ref(1)?);
        let ts: i64 = r.get(2)?;
        let same = group
            .as_ref()
            .is_some_and(|(ga, gb)| ValueRef::from(ga) == a && ValueRef::from(gb) == b);
        if !same {
            if let Some(g) = &group {
                flush(&mut insert, g, &mut open)?;
            }
            group = Some((r.get::<_, Value>(0)?, r.get::<_, Value>(1)?));
        }
        let Some(g) = &group else { continue };
        for (i, width) in WIDTHS.iter().enumerate() {
            let bucket = ts.div_euclid(width.saturating_mul(NS));
            let Some(slot) = open.get_mut(i) else {
                continue;
            };
            if slot.1 > 0 && slot.0 != bucket {
                insert.execute(rusqlite::params![width, slot.0, g.0, g.1, slot.1])?;
                slot.1 = 0;
            }
            slot.0 = bucket;
            slot.1 += 1;
        }
    }
    if let Some(g) = &group {
        flush(&mut insert, g, &mut open)?;
    }
    Ok(())
}

/// Inserts and closes the open buckets of `group`.
fn flush(
    insert: &mut Statement<'_>,
    group: &(Value, Value),
    open: &mut [(i64, i64)],
) -> Result<()> {
    for (width, slot) in WIDTHS.iter().zip(open.iter_mut()) {
        if slot.1 > 0 {
            insert.execute(rusqlite::params![width, slot.0, group.0, group.1, slot.1])?;
            slot.1 = 0;
        }
    }
    Ok(())
}

/// A range cut into bucket ranges `(width, first, end)` and the intervals `[from, to)` read from
/// the messages: together, exactly the messages of the range, each once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Parts {
    pub buckets: Vec<(i64, i64, i64)>,
    pub edges: Vec<(i64, i64)>,
}

/// [`Parts`] of `range` (`None`: every message).
pub(crate) fn parts(range: Option<TimeRange>) -> Parts {
    let mut out = Parts::default();
    match range {
        // Every day, and the messages before 1970.
        None => {
            out.buckets.push((WIDTHS[0], 0, i64::MAX));
            out.edges.push((i64::MIN, 0));
        }
        Some(r) => cut(r.from_ns(), r.to_ns(), 0, &mut out),
    }
    out
}

/// Cuts `[lo, hi)` at the level `level` of [`WIDTHS`]: its whole buckets, then each side at the
/// finer levels; what no bucket covers is read from the messages.
fn cut(lo: i64, hi: i64, level: usize, out: &mut Parts) {
    if lo >= hi {
        return;
    }
    let Some(&width) = WIDTHS.get(level) else {
        out.edges.push((lo, hi));
        return;
    };
    let w = width.saturating_mul(NS);
    let start = lo.max(0);
    let first = start
        .div_euclid(w)
        .saturating_add(i64::from(start.rem_euclid(w) != 0));
    let end = hi.max(0).div_euclid(w);
    if first >= end {
        cut(lo, hi, level + 1, out);
        return;
    }
    out.buckets.push((width, first, end));
    cut(lo, first.saturating_mul(w), level + 1, out);
    cut(end.saturating_mul(w), hi, level + 1, out);
}

/// The rows of the buckets and of the edges of `parts`, as `UNION ALL` of `stored` (selecting from
/// a bucket table) and `counted` (counting messages, ending with `WHERE` or `AND`, grouped by
/// `group`), with its parameters (numbered from 1).
fn union(parts: &Parts, stored: &str, counted: &str, group: &str) -> (String, Vec<Value>) {
    let mut selects = Vec::new();
    let mut values = Vec::new();
    for &(width, first, end) in &parts.buckets {
        let n = values.len();
        selects.push(format!(
            "{stored} WHERE width = ?{} AND bucket >= ?{} AND bucket < ?{}",
            n + 1,
            n + 2,
            n + 3
        ));
        values.extend([width, first, end].map(Value::Integer));
    }
    for &(from, to) in &parts.edges {
        let n = values.len();
        selects.push(format!(
            "{counted} ts >= ?{} AND ts < ?{}{group}",
            n + 1,
            n + 2
        ));
        values.extend([from, to].map(Value::Integer));
    }
    if selects.is_empty() {
        // An empty range: no row, same columns.
        selects.push(format!("{stored} WHERE 0"));
    }
    (selects.join(" UNION ALL "), values)
}

/// The message counters of [`super::stats`] (everything but the senders and the dialogs) from the
/// counters by bucket.
pub(crate) fn message_stats(
    conn: &Connection,
    limit: u32,
    range: Option<TimeRange>,
    out: &mut SipStatsRows,
) -> Result<()> {
    let p = parts(range);
    let (sql, values) = union(
        &p,
        "SELECT kind, method, messages AS n FROM sip_bucket_methods",
        "SELECT kind, method, count(*) AS n FROM sip_messages WHERE",
        " GROUP BY kind, method",
    );
    let kinds: Vec<(String, Option<String>, i64)> = conn
        .prepare_cached(&format!(
            "SELECT kind, method, sum(n) FROM ({sql}) GROUP BY kind, method"
        ))?
        .query_map(params_from_iter(&values), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    super::add_kinds(out, kinds, limit);

    let (sql, mut values) = union(
        &p,
        "SELECT status, reason, messages AS n, reason_ts AS rts FROM sip_bucket_statuses",
        "SELECT status, reason, count(*) AS n, iif(reason IS NULL, NULL, max(ts)) AS rts \
         FROM sip_messages WHERE status IS NOT NULL AND",
        " GROUP BY status, reason",
    );
    values.push(Value::Integer(i64::from(limit)));
    out.statuses = conn
        .prepare_cached(&format!(
            "SELECT status, reason, total FROM ( \
                 SELECT status, reason, sum(n) OVER w AS total, \
                        row_number() OVER (w ORDER BY {LATEST_BUCKET}) AS rn \
                 FROM ({sql}) WINDOW w AS (PARTITION BY status)) \
             WHERE rn = 1 ORDER BY total DESC, status LIMIT ?{}",
            values.len()
        ))?
        .query_map(params_from_iter(&values), |r| {
            Ok((
                r.get(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                unsigned(r.get(2)?),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;

    let (sql, values) = union(
        &p,
        "SELECT messages AS n FROM sip_bucket_scanners",
        "SELECT count(*) AS n FROM sip_messages WHERE scanner IS NOT NULL AND",
        "",
    );
    let scanners: i64 = conn
        .prepare_cached(&format!("SELECT coalesce(sum(n), 0) FROM ({sql})"))?
        .query_row(params_from_iter(&values), |r| r.get(0))?;
    out.scanner_messages = unsigned(scanners);

    let (sql, mut values) = union(
        &p,
        "SELECT software, scanner, messages AS n FROM sip_bucket_agents",
        "SELECT software, scanner, count(*) AS n FROM sip_messages WHERE software IS NOT NULL AND",
        " GROUP BY software, scanner",
    );
    values.push(Value::Integer(i64::from(limit)));
    let agents: Vec<(String, Option<String>, u64, i64)> = conn
        .prepare_cached(&format!(
            "SELECT software, scanner, total, count(*) OVER () FROM \
             (SELECT software, scanner, sum(n) AS total FROM ({sql}) GROUP BY software, scanner) \
             ORDER BY total DESC, software, scanner LIMIT ?{}",
            values.len()
        ))?
        .query_map(params_from_iter(&values), |r| {
            Ok((r.get(0)?, r.get(1)?, unsigned(r.get(2)?), r.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    super::add_agents(out, agents);
    Ok(())
}
