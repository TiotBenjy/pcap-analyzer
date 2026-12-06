//! Appending chunks to a finished session (P5.13, ADR-040).
//!
//! The engine reads what the session already holds ([`read_tail`]: chunk rows, statistics, next
//! frame index), checks the new chunks against it, then opens the session in
//! [`crate::OpenMode::Append`] and calls [`begin`] before its writer starts. From there on, the
//! session is written like an import: the writer drops the secondary indexes, the new records add
//! to the existing rows (each frame is analyzed once, so the additive upserts and counters such as
//! `mqtt.connections_unfollowed` cumulate exactly), and the end-of-import steps run again after the
//! last record because [`begin`] cleared their marker.
//!
//! Interruption: [`begin`] also removes [`NEXT_FRAME_KEY`], written back by the meta rows at the end
//! of the run. A session that lacks it (append or import stopped by a crash) gets its next frame
//! index from its rows ([`frame_floor`]), so that a later append never reuses a flow id; the chunk
//! rows of the interrupted run stay, so its files are never read twice.

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Result;
use crate::finalize::MARKER_KEY;
use crate::query::get_meta;
use crate::records::{CHUNK_COLUMNS, ChunkRow, ChunkStatus};

/// `meta` key of the global index of the next frame (frames already numbered in the session).
/// Written at the end of every import and append; absent while an append runs.
pub const NEXT_FRAME_KEY: &str = "import.next_frame";
/// `meta` key counting the appends started on the session.
pub const APPENDS_KEY: &str = "import.appends";
/// `meta` key present while an append writes the session (set by [`begin`], removed by [`end`]):
/// an opening of the session meanwhile ([`crate::Session::open_finished`]) must not run the
/// end-of-import steps, which the writer of the append runs once its last record is written.
pub const RUNNING_KEY: &str = "import.append_running";

/// True while an append writes the session (or after one stopped by a crash, until
/// [`end`]).
pub fn is_running(conn: &Connection) -> Result<bool> {
    Ok(get_meta(conn, RUNNING_KEY)?.is_some())
}

/// Ends an append (after its writer, which ran the steps), or clears what a crashed one left:
/// openings of the session run the pending end-of-import steps again (ADR-014).
pub fn end(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM meta WHERE key = ?1", [RUNNING_KEY])?;
    Ok(())
}

/// Statistics of the session (`stats.*` in `meta`), to which an append adds its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Totals {
    pub packets: u64,
    pub bytes_read: u64,
    pub captured_bytes: u64,
    pub chunks: u64,
    pub chunks_read: u64,
    pub anomalies: u64,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub duration_ms: u64,
}

/// What an append needs to know about the session it extends.
#[derive(Debug, Clone, PartialEq)]
pub struct Tail {
    /// Chunk rows, by id.
    pub chunks: Vec<ChunkRow>,
    /// Id of the first new chunk.
    pub next_chunk: u32,
    /// Global index of the first new frame: never below an index already used.
    pub next_frame: u64,
    /// True when `next_frame` was rebuilt from the rows ([`frame_floor`]): the previous run did
    /// not end normally (crash), or the session predates the key.
    pub recovered: bool,
    /// Latest packet time known to the session, unread chunks included (their start): new chunks
    /// must not start before it.
    pub last_ts: Option<i64>,
    /// Earliest packet time of the session.
    pub first_ts: Option<i64>,
    /// Chunk set label and naming (`import.group`, `import.group_kind`).
    pub group: Option<String>,
    pub group_kind: Option<String>,
    pub totals: Totals,
    /// Appends started before this one.
    pub appends: u64,
}

fn meta_u64(conn: &Connection, key: &str) -> Result<Option<u64>> {
    Ok(get_meta(conn, key)?.and_then(|v| v.parse::<u64>().ok()))
}

fn meta_i64(conn: &Connection, key: &str) -> Result<Option<i64>> {
    Ok(get_meta(conn, key)?.and_then(|v| v.parse::<i64>().ok()))
}

/// Reads what an append extends. Read-only.
pub fn read_tail(conn: &Connection) -> Result<Tail> {
    let chunks: Vec<ChunkRow> = conn
        .prepare(&format!("SELECT {CHUNK_COLUMNS} FROM chunks ORDER BY id"))?
        .query_map([], ChunkRow::from_row)?
        .collect::<rusqlite::Result<_>>()?;
    let next_chunk = chunks
        .iter()
        .map(|c| c.id.saturating_add(1))
        .max()
        .unwrap_or(0);
    let stats_packets = meta_u64(conn, "stats.packets")?;
    let appends = meta_u64(conn, APPENDS_KEY)?.unwrap_or(0);
    // A session imported before the key: `stats.packets` is the frame count if its import ended
    // (it is written with the last rows) and no append ever started on it.
    let known = match meta_u64(conn, NEXT_FRAME_KEY)? {
        Some(next) => Some(next),
        None if appends == 0 && get_meta(conn, "import.state")?.is_some() => stats_packets,
        None => None,
    };
    let (next_frame, recovered) = match known {
        Some(next) => (next, false),
        None => (frame_floor(conn)?.max(stats_packets.unwrap_or(0)), true),
    };
    let chunk_last = chunks
        .iter()
        .flat_map(|c| [c.first_ts, c.last_ts])
        .flatten()
        .max();
    let chunk_first = chunks.iter().filter_map(|c| c.first_ts).min();
    let first_ts = meta_i64(conn, "stats.first_ts")?;
    let last_ts = meta_i64(conn, "stats.last_ts")?;
    let mut latest = [chunk_last, last_ts].into_iter().flatten().max();
    if recovered {
        // The interrupted run may have analyzed packets that no chunk row accounts for yet.
        let seen: Option<i64> = conn.query_row(
            "SELECT max(t) FROM (SELECT max(last_ts) AS t FROM flows \
             UNION ALL SELECT max(last_ts) FROM hosts)",
            [],
            |r| r.get(0),
        )?;
        latest = latest.max(seen);
    }
    let read = |s: ChunkStatus| matches!(s, ChunkStatus::Ok | ChunkStatus::Truncated);
    let totals = Totals {
        packets: stats_packets.unwrap_or_else(|| chunks.iter().map(|c| c.packets).sum()),
        bytes_read: meta_u64(conn, "stats.bytes_read")?.unwrap_or(0),
        captured_bytes: meta_u64(conn, "stats.captured_bytes")?
            .unwrap_or_else(|| chunks.iter().map(|c| c.bytes).sum()),
        chunks: u64::try_from(chunks.len()).unwrap_or(u64::MAX),
        chunks_read: u64::try_from(chunks.iter().filter(|c| read(c.status)).count())
            .unwrap_or(u64::MAX),
        anomalies: match meta_u64(conn, "stats.anomalies")? {
            Some(n) => n,
            None => conn.query_row("SELECT count(*) FROM anomalies", [], |r| r.get(0))?,
        },
        first_ts: first_ts.or(chunk_first),
        last_ts: last_ts.or(chunk_last),
        duration_ms: meta_u64(conn, "stats.duration_ms")?.unwrap_or(0),
    };
    Ok(Tail {
        chunks,
        next_chunk,
        next_frame,
        recovered,
        last_ts: latest,
        first_ts: totals.first_ts,
        group: get_meta(conn, "import.group")?,
        group_kind: get_meta(conn, "import.group_kind")?,
        totals,
        appends,
    })
}

/// Lowest frame index that no row of the session can refer to: one past the largest flow id and
/// frame number stored (`flows.id`, every `flow_id` column, every `frame` or `*_frame` column).
/// Used when the next frame index is unknown (interrupted run). Scans unindexed columns: only
/// for that recovery.
pub fn frame_floor(conn: &Connection) -> Result<u64> {
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL%' \
             AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut floor = 0u64;
    for table in tables {
        let columns: Vec<String> = conn
            .prepare(&format!(
                "SELECT name FROM pragma_table_info({})",
                quote_text(&table)
            ))?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for column in columns {
            let frame_like = column == "flow_id"
                || column == "frame"
                || column.ends_with("_frame")
                || (table == "flows" && column == "id");
            if !frame_like {
                continue;
            }
            let max: Option<i64> = conn
                .query_row(
                    &format!(
                        "SELECT max({}) FROM {} WHERE typeof({0}) = 'integer'",
                        quote_ident(&column),
                        quote_ident(&table)
                    ),
                    [],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            if let Some(max) = max.and_then(|m| u64::try_from(m).ok()) {
                floor = floor.max(max.saturating_add(1));
            }
        }
    }
    Ok(floor)
}

/// Starts an append, in one transaction, before the writer opens: forgets the end-of-import steps
/// done (they run again over the whole session) and the next frame index (rewritten at the end of
/// the run: its absence marks an interrupted append), counts the append and marks it running
/// ([`RUNNING_KEY`], until [`end`]: openings meanwhile leave the steps to the writer). When the new chunks
/// hold a readable capture, the empty or unreadable chunks reported as the last ones of the session
/// are no longer the last (`"last": false`, as a single import of every chunk would report them).
pub fn begin(conn: &Connection, readable_follow: bool) -> Result<()> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| -> Result<()> {
        conn.execute(
            "DELETE FROM meta WHERE key IN (?1, ?2)",
            params![MARKER_KEY, NEXT_FRAME_KEY],
        )?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, '1') ON CONFLICT (key) DO UPDATE \
             SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)",
            [APPENDS_KEY],
        )?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, '1') \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [RUNNING_KEY],
        )?;
        if readable_follow {
            conn.execute(
                "UPDATE anomalies SET detail = json_set(detail, '$.last', json('false')) \
                 WHERE kind IN ('empty_chunk', 'unreadable_chunk') \
                 AND json_extract(detail, '$.last') = 1",
                [],
            )?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            conn.execute_batch("COMMIT")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn quote_text(name: &str) -> String {
    format!("'{}'", name.replace('\'', "''"))
}

#[cfg(test)]
mod tests;
