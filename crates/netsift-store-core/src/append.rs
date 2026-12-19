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
//! Incremental steps (P6.7): [`begin`] also records what the session held ([`AppendBase`]: first
//! frame and chunk of the append, largest rowid of every table) for each step done before it
//! (`meta` [`BASES_KEY`]). A step that has an incremental form ([`Finalizer::incremental`]) then
//! derives only what the rows above that base change, instead of its whole tables; the others
//! run again over the whole session. A step not done before the append (failed, new version,
//! interrupted earlier run) has no base of its own: it runs in full, or from the base of an
//! earlier append whose run it still owes (the older base bounds every row added since).
//!
//! Interruption: [`begin`] also removes [`NEXT_FRAME_KEY`], written back by the meta rows at the end
//! of the run. A session that lacks it (append or import stopped by a crash) gets its next frame
//! index from its rows ([`frame_floor`]), so that a later append never reuses a flow id; the chunk
//! rows of the interrupted run stay, so its files are never read twice.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Result;
use crate::finalize::{Finalizer, MARKER_KEY, finalizers_done};
use crate::query::get_meta;
use crate::records::{CHUNK_COLUMNS, ChunkRow, ChunkStatus};

/// `meta` key of the global index of the next frame (frames already numbered in the session).
/// Written at the end of every import and append; absent while an append runs.
pub const NEXT_FRAME_KEY: &str = "import.next_frame";
/// `meta` key of the bytes of extracted objects charged to the budget of the session
/// (`IngestOptions::max_blob_bytes` of the engine), cumulated over its import and appends (P6.7):
/// an append only stores what the session left.
pub const BLOB_BYTES_KEY: &str = "import.blob_bytes";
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
    /// Bytes of objects already charged to the budget of the session ([`BLOB_BYTES_KEY`]);
    /// `None` for a session imported before the key.
    pub blob_bytes: Option<u64>,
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
        blob_bytes: meta_u64(conn, BLOB_BYTES_KEY)?,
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
/// done (they run again after the last record) and the next frame index (rewritten at the end of
/// the run: its absence marks an interrupted append), counts the append and marks it running
/// ([`RUNNING_KEY`], until [`end`]: openings meanwhile leave the steps to the writer). The steps
/// done get the base of this append ([`AppendBase`], first frame `first_frame` and first chunk
/// `first_chunk`): their incremental form derives only what comes after it. When the new chunks
/// hold a readable capture, the empty or unreadable chunks reported as the last ones of the session
/// are no longer the last (`"last": false`, as a single import of every chunk would report them).
pub fn begin(
    conn: &Connection,
    readable_follow: bool,
    first_frame: u64,
    first_chunk: u32,
) -> Result<()> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| -> Result<()> {
        let done = finalizers_done(conn)?;
        // Steps still owed by an interrupted run (no next frame index: a crash) run in full: the
        // chunk rows of that run lack their statistics. The steps done since have a new base.
        let mut bases = if get_meta(conn, NEXT_FRAME_KEY)?.is_some() {
            Bases::read(conn)?
        } else {
            Bases::default()
        };
        if !done.is_empty() {
            bases.push(AppendBase::capture(conn, first_frame, first_chunk)?, done);
        }
        bases.write(conn)?;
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

// --- Incremental steps (P6.7) -----------------------------------------------------------------

/// `meta` key of the bases of the steps owed by appends (JSON: `bases`, the [`AppendBase`]s, and
/// `steps`, the index of the base of each step marker `id:version`). Written by [`begin`]; an entry
/// leaves when its step runs ([`forget_step`]), the key when no entry is left.
pub const BASES_KEY: &str = "import.append_bases";

/// What a session held when an append started: every row above these bounds was written by the
/// append (or by a later one). Rows are only added during an append (upserts keep the rowid of the
/// row they update), so the largest rowid of a table at the start splits it in two.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppendBase {
    /// Global index of the first frame of the append: flows from this id on are new.
    pub frame: u64,
    /// Session id of the first chunk of the append.
    pub chunk: u32,
    /// Largest rowid of every table with rowids (0 when empty), by table name.
    rowids: BTreeMap<String, i64>,
}

impl AppendBase {
    /// The base of a session about to take new rows: its current largest rowids.
    pub fn capture(conn: &Connection, frame: u64, chunk: u32) -> Result<Self> {
        let tables: Vec<(String, String)> = conn
            .prepare(
                "SELECT name, sql FROM sqlite_master WHERE type = 'table' \
                 AND name NOT LIKE 'sqlite_%' AND sql NOT LIKE 'CREATE VIRTUAL%' ORDER BY name",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut rowids = BTreeMap::new();
        for (table, sql) in tables {
            if sql.to_ascii_uppercase().contains("WITHOUT ROWID") {
                continue;
            }
            let max: i64 = conn.query_row(
                &format!(
                    "SELECT coalesce(max(rowid), 0) FROM {}",
                    quote_ident(&table)
                ),
                [],
                |r| r.get(0),
            )?;
            rowids.insert(table, max);
        }
        Ok(Self {
            frame,
            chunk,
            rowids,
        })
    }

    /// A base with the given largest rowids (tests of the incremental steps).
    pub fn with_rowids<'a>(
        frame: u64,
        chunk: u32,
        rowids: impl IntoIterator<Item = (&'a str, i64)>,
    ) -> Self {
        Self {
            frame,
            chunk,
            rowids: rowids.into_iter().map(|(t, n)| (t.to_owned(), n)).collect(),
        }
    }

    /// Largest rowid of `table` when the append started: its rows above it are new. `None` for a
    /// table not recorded (without rowid, or absent then): the caller derives the whole table.
    pub fn rowid(&self, table: &str) -> Option<i64> {
        self.rowids.get(table).copied()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "frame": self.frame,
            "chunk": self.chunk,
            "rowids": self.rowids,
        })
    }

    fn from_json(v: &serde_json::Value) -> Option<Self> {
        Some(Self {
            frame: v.get("frame")?.as_u64()?,
            chunk: u32::try_from(v.get("chunk")?.as_u64()?).ok()?,
            rowids: v
                .get("rowids")?
                .as_object()?
                .iter()
                .map(|(t, n)| Some((t.clone(), n.as_i64()?)))
                .collect::<Option<_>>()?,
        })
    }
}

/// Content of [`BASES_KEY`].
#[derive(Debug, Default)]
struct Bases {
    bases: Vec<AppendBase>,
    /// Step marker (`id:version`) -> index in `bases`.
    steps: BTreeMap<String, usize>,
}

impl Bases {
    /// The recorded bases; none when the key is absent or unreadable (the steps then run in full,
    /// which is always right).
    fn read(conn: &Connection) -> Result<Self> {
        let Some(raw) = get_meta(conn, BASES_KEY)? else {
            return Ok(Self::default());
        };
        let parsed = serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|v| {
                let bases = v
                    .get("bases")?
                    .as_array()?
                    .iter()
                    .map(AppendBase::from_json)
                    .collect::<Option<Vec<_>>>()?;
                let steps = v
                    .get("steps")?
                    .as_object()?
                    .iter()
                    .map(|(m, i)| {
                        let i = usize::try_from(i.as_u64()?)
                            .ok()
                            .filter(|i| *i < bases.len())?;
                        Some((m.clone(), i))
                    })
                    .collect::<Option<_>>()?;
                Some(Self { bases, steps })
            });
        Ok(parsed.unwrap_or_else(|| {
            tracing::warn!("unreadable bases of the incremental steps: they run in full");
            Self::default()
        }))
    }

    /// Gives `base` to the steps of `markers` (done before the append); the other entries keep
    /// theirs (steps still owed by an earlier append).
    fn push(&mut self, base: AppendBase, markers: Vec<String>) {
        self.bases.push(base);
        let index = self.bases.len() - 1;
        for marker in markers {
            self.steps.insert(marker, index);
        }
    }

    /// Writes the entries left (bases no step refers to are dropped), or removes the key.
    fn write(mut self, conn: &Connection) -> Result<()> {
        if self.steps.is_empty() {
            conn.execute("DELETE FROM meta WHERE key = ?1", [BASES_KEY])?;
            return Ok(());
        }
        let mut kept: Vec<AppendBase> = Vec::new();
        let mut moved: BTreeMap<usize, usize> = BTreeMap::new();
        for index in self.steps.values_mut() {
            let new = match moved.get(index) {
                Some(n) => *n,
                None => {
                    let Some(base) = self.bases.get(*index) else {
                        continue;
                    };
                    kept.push(base.clone());
                    moved.insert(*index, kept.len() - 1);
                    kept.len() - 1
                }
            };
            *index = new;
        }
        let value = serde_json::json!({
            "bases": kept.iter().map(AppendBase::to_json).collect::<Vec<_>>(),
            "steps": self.steps,
        });
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![BASES_KEY, value.to_string()],
        )?;
        Ok(())
    }
}

/// Base from which `step` may run incrementally: the step has an incremental form and its current
/// version was done when an append it still owes started. `None`: the step runs in full.
pub fn base_of(conn: &Connection, step: &Finalizer) -> Result<Option<AppendBase>> {
    if step.incremental.is_none() {
        return Ok(None);
    }
    let mut bases = Bases::read(conn)?;
    Ok(bases
        .steps
        .get(&step.marker())
        .and_then(|i| bases.bases.get_mut(*i))
        .map(std::mem::take))
}

/// Removes the entries of every version of step `id` (it ran), in the transaction of the step.
pub fn forget_step(conn: &Connection, id: &str) -> Result<()> {
    let mut bases = Bases::read(conn)?;
    let before = bases.steps.len();
    bases
        .steps
        .retain(|marker, _| marker.split(':').next() != Some(id));
    if bases.steps.len() != before {
        bases.write(conn)?;
    }
    Ok(())
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn quote_text(name: &str) -> String {
    format!("'{}'", name.replace('\'', "''"))
}

#[cfg(test)]
mod tests;
