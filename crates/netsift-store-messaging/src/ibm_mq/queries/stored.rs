//! Queue managers and queues of the whole session, built by the step `ibm_mq`
//! (`2501_messaging_ibm_mq.sql`, P6.5, `docs/perf/ibm-mq.md`) and read by the lists without range.
//!
//! The step stores, per queue manager and per queue, the values the lists computed at read time
//! from `mq_connections` and `mq_objects` (same queries, same post-processing), so that both
//! paths give the same answers (checked by the tests). The queue manager search filters
//! connections before grouping them: it keeps the grouping of the connections.

use rusqlite::types::Value;
use rusqlite::{Connection, Row, ToSql, params};

use super::{
    GroupFilter, QUEUE_TOTALS, QmgrRaw, QueueEntry, QueueFilter, count, group_conditions,
    json_strings, qmgr_columns, qmgr_lists, qmgr_raw, queue_conditions, queue_cursor, queue_entry,
    queue_next, unsigned, where_sql,
};
use crate::error::Result;
use crate::query::{Page, PageRequest};
use crate::records::{conversion, sat};

/// End-of-import step `ibm_mq`: the tables `mq_queue_managers` and `mq_queues`, one grouped pass
/// over the connections then over the object rows (in the order of `mq_connections_qmgr` and
/// `mq_objects_name`, without sort). Idempotent.
pub(in crate::ibm_mq) fn build(conn: &Connection) -> Result<()> {
    conn.execute_batch("DELETE FROM mq_queue_managers; DELETE FROM mq_queues;")?;
    let mut insert = conn.prepare(
        "INSERT INTO mq_queue_managers (qkey, server_ip, server_port, qmgr, versions, channels, \
         channel_count, clients, connections, rejected, messages, first_ts, last_ts) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {} FROM mq_connections c GROUP BY {}",
        qmgr_columns(),
        super::QMGR_GROUP
    ))?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let (
            key,
            server,
            port,
            qmgr,
            versions,
            channels,
            distinct,
            clients,
            n,
            rejected,
            messages,
            first,
            last,
        ) = qmgr_raw(r)?;
        let (versions, channels) = qmgr_lists(versions, channels)?;
        insert.execute(params![
            key,
            server,
            port,
            qmgr,
            serde_json::to_string(&versions)?,
            serde_json::to_string(&channels)?,
            distinct,
            clients,
            n,
            rejected,
            messages,
            first,
            last,
        ])?;
    }
    let mut insert = conn.prepare(
        "INSERT INTO mq_queues (object_qmgr, object_name, object_type, connections, applications, \
         opens, puts, gets, put_bytes, get_bytes, failures, formats, first_ts, last_ts) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {QUEUE_TOTALS} FROM mq_objects o WHERE o.object_name != '' \
         GROUP BY o.object_qmgr, o.object_name"
    ))?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let q = queue_entry(r)?;
        insert.execute(params![
            q.qmgr,
            q.name,
            q.object_type,
            sat(q.connections),
            serde_json::to_string(&q.applications)?,
            sat(q.opens),
            sat(q.puts),
            sat(q.gets),
            sat(q.put_bytes),
            sat(q.get_bytes),
            sat(q.failures),
            serde_json::to_string(&q.formats)?,
            q.first_ts,
            q.last_ts,
        ])?;
    }
    Ok(())
}

/// The table serves the queue manager list: the step ran, no range, no search.
fn qmgrs_stored(conn: &Connection, filter: &GroupFilter) -> Result<bool> {
    Ok(group_conditions(filter).sql().is_none() && crate::ibm_mq::FINALIZER.done(conn)?)
}

/// The first `limit + 1` queue managers after `cursor`, `None` when the table does not serve the
/// list.
pub(super) fn queue_managers(
    conn: &Connection,
    filter: &GroupFilter,
    cursor: Option<&(i64, String)>,
    limit: u32,
) -> Result<Option<Vec<QmgrRaw>>> {
    if !qmgrs_stored(conn, filter)? {
        return Ok(None);
    }
    let after = if cursor.is_some() {
        " WHERE connections < ?1 OR (connections = ?1 AND qkey > ?2)"
    } else {
        ""
    };
    let sql = format!(
        "SELECT qkey, server_ip, server_port, qmgr, versions, channels, channel_count, clients, \
         connections, rejected, messages, first_ts, last_ts FROM mq_queue_managers{after} \
         ORDER BY connections DESC, qkey LIMIT {}",
        i64::from(limit) + 1
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let raws = match cursor {
        Some((n, key)) => stmt.query_map(params![n, key], qmgr_raw)?,
        None => stmt.query_map([], qmgr_raw)?,
    }
    .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(raws))
}

/// Number of queue managers, `None` when the table does not serve the list.
pub(super) fn count_queue_managers(conn: &Connection, filter: &GroupFilter) -> Result<Option<u64>> {
    if !qmgrs_stored(conn, filter)? {
        return Ok(None);
    }
    let n: i64 = conn.query_row("SELECT count(*) FROM mq_queue_managers", [], |r| r.get(0))?;
    Ok(Some(unsigned(n)))
}

/// The table serves the queue list: the step ran and no range (the search and the queue manager
/// filter are conditions on the key, columns of the table).
pub(in crate::ibm_mq) fn queues_stored(conn: &Connection, filter: &QueueFilter) -> Result<bool> {
    Ok(filter.range.is_none() && crate::ibm_mq::FINALIZER.done(conn)?)
}

/// A row of `mq_queues`.
fn stored_entry(r: &Row<'_>) -> rusqlite::Result<QueueEntry> {
    let formats: String = r.get(11)?;
    Ok(QueueEntry {
        qmgr: r.get(0)?,
        name: r.get(1)?,
        object_type: r.get(2)?,
        connections: unsigned(r.get(3)?),
        applications: json_strings(r.get(4)?, 4)?,
        opens: unsigned(r.get(5)?),
        puts: unsigned(r.get(6)?),
        gets: unsigned(r.get(7)?),
        put_bytes: unsigned(r.get(8)?),
        get_bytes: unsigned(r.get(9)?),
        failures: unsigned(r.get(10)?),
        formats: serde_json::from_str(&formats).map_err(|e| conversion(11, e))?,
        first_ts: r.get(12)?,
        last_ts: r.get(13)?,
    })
}

/// One page of queues from `mq_queues`, `None` when the table does not serve the list.
pub(super) fn queues_page(
    conn: &Connection,
    filter: &QueueFilter,
    request: &PageRequest,
) -> Result<Option<Page<QueueEntry>>> {
    if !queues_stored(conn, filter)? {
        return Ok(None);
    }
    let mut c = queue_conditions(filter);
    if let Some((q, n)) = queue_cursor(request)? {
        c.push(
            "(o.object_qmgr, o.object_name) > (?, ?)",
            [Value::Text(q), Value::Text(n)],
        );
    }
    let limit = request.effective_limit();
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let fetch = i64::from(limit) + 1;
    let mut all: Vec<&dyn ToSql> = c.params();
    all.push(&fetch);
    let mut items = conn
        .prepare(&format!(
            "SELECT o.object_qmgr, o.object_name, o.object_type, o.connections, o.applications, \
             o.opens, o.puts, o.gets, o.put_bytes, o.get_bytes, o.failures, o.formats, \
             o.first_ts, o.last_ts FROM mq_queues o{} \
             ORDER BY o.object_qmgr, o.object_name LIMIT ?",
            where_sql(&c)
        ))?
        .query_map(all.as_slice(), stored_entry)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let more = items.len() > take;
    items.truncate(take);
    let next_cursor = queue_next(&items, more)?;
    Ok(Some(Page { items, next_cursor }))
}

/// Number of queues from `mq_queues`, `None` when the table does not serve the list.
pub(super) fn count_queues(conn: &Connection, filter: &QueueFilter) -> Result<Option<u64>> {
    if !queues_stored(conn, filter)? {
        return Ok(None);
    }
    let c = queue_conditions(filter);
    Ok(Some(count(
        conn,
        &format!("SELECT count(*) FROM mq_queues o{}", where_sql(&c)),
        &c,
    )?))
}
