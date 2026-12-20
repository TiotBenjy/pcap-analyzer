//! Extracted objects (`objects` table, migration `0700_objects.sql`, task P3.6): end-of-import
//! step, thumbnail bookkeeping and the queries of the Pictures and Documents views (format and
//! category of each object: [`crate::documents`], migration `2000_documents.sql`, P5.11).
//!
//! # Merge rules
//!
//! No shard writes this table. The end-of-import step [`finalize`] derives it from the
//! transactions whose response body was stored (`http_transactions.resp_sha256`) and from the FTP
//! transfers whose file was stored (`ftp_transfers.sha256`, `source` = `ftp`, `uri` = the path,
//! `flow_id` / `seq` = control flow and transfer) and from the SMB files stored complete
//! (`smb_files.sha256`, `source` = `smb`, `uri` = `\\server\share\path`, no host, `flow_id` /
//! `seq` = connection and file direction, P5.25): one row per digest, the first occurrence being
//! the smallest `(time, flow_id, seq)`, the count of occurrences and the last time aggregated over
//! every transaction and transfer. The result depends neither
//! on the arrival order of the transactions nor on the number of shards. The step is an upsert
//! that keeps the thumbnail columns (`width`, `height`, `thumb`) of rows already present, so a
//! replay never loses the generated thumbnails. Objects that are not images never get a thumbnail
//! (`thumb` = `none`). The step then classifies the rows not classified yet ([`classify_rows`]:
//! format, category, name mismatch, from bounded reads of their blob, ADR-039).

use std::net::IpAddr;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, ToSql, params};

use crate::documents;
use crate::error::Result;
use crate::query::EndpointInfo;
use crate::query::{Keyset, Page, PageRequest, keyset_page};
use crate::range::{TimeRange, query_ranged, query_row_ranged};
use crate::records::conversion;

/// Thumbnail states (`objects.thumb`).
pub mod thumb {
    /// Not generated yet.
    pub const PENDING: &str = "pending";
    /// `thumbs/<aa>/<sha256>.png` exists.
    pub const READY: &str = "ready";
    /// Never rasterized (SVG).
    pub const NONE: &str = "none";
    /// Not decodable within the limits (corrupt, truncated, too large).
    pub const FAILED: &str = "failed";
}

/// End-of-import step `objects` ([`finalize`]), registered in
/// `netsift_store::finalize::SESSION_FINALIZERS` (ADR-014, ADR-036).
pub const FINALIZER: crate::finalize::Finalizer = crate::finalize::Finalizer {
    id: "objects",
    // 2: format, category and mismatch of every object; no thumbnail for non-images (P5.11).
    version: 2,
    after: &["indexes"],
    // Nothing to unlist: a session imported before P3.6 never stored bodies, so its
    // `objects` stays "not analyzed" (ADR-013) rather than empty; one imported before P5.11
    // never stored HTTP documents, so its `documents` view stays "not analyzed" too.
    fills: &[],
    reads: &["http_transactions", "ftp_transfers", "smb_files"],
    run: finalize,
    // Over the whole session after an append (P6.7).
    incremental: None,
};

/// End-of-import step `objects` (ADR-014): one row per stored body, see the module
/// documentation.
pub fn finalize(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "INSERT INTO objects (sha256, size, mime, declared_type, thumb, occurrences, first_ts, \
             last_ts, flow_id, seq, client_ip, server_ip, server_port, host, uri, source) \
         SELECT sha, size, mime, declared, \
                CASE WHEN mime = 'image/svg+xml' OR mime NOT LIKE 'image/%' THEN 'none' \
                     ELSE 'pending' END, \
                n, first_ts, last_ts, flow_id, seq, client_ip, server_ip, server_port, host, uri, \
                source \
         FROM ( \
             SELECT *, count(*) OVER w AS n, max(first_ts) OVER w AS last_ts, \
                    row_number() OVER (PARTITION BY sha ORDER BY first_ts, flow_id, seq) AS rn \
             FROM ( \
                 SELECT t.resp_sha256 AS sha, t.resp_body_len AS size, t.resp_mime_magic AS mime, \
                        t.content_type AS declared, t.flow_id, t.seq, t.client_ip, t.server_ip, \
                        t.server_port, t.host, t.uri, 'http' AS source, \
                        coalesce(t.resp_ts, t.ts) AS first_ts \
                 FROM http_transactions AS t \
                 WHERE t.resp_sha256 IS NOT NULL AND t.resp_mime_magic IS NOT NULL \
                 UNION ALL \
                 SELECT f.sha256, f.bytes, f.mime, NULL, f.flow_id, f.seq, s.client_ip, \
                        s.server_ip, s.server_port, NULL, f.path, 'ftp', f.ts \
                 FROM ftp_transfers AS f JOIN ftp_sessions AS s ON s.flow_id = f.flow_id \
                 WHERE f.sha256 IS NOT NULL AND f.mime IS NOT NULL \
                 UNION ALL \
                 SELECT m.sha256, m.size, m.mime, NULL, m.flow_id, m.seq, m.client_ip, \
                        m.server_ip, m.server_port, NULL, \
                        CASE WHEN m.share IS NULL THEN m.path ELSE m.share || '\\' || m.path END, \
                        'smb', m.ts \
                 FROM smb_files AS m \
                 WHERE m.sha256 IS NOT NULL AND m.mime IS NOT NULL AND m.size IS NOT NULL \
             ) \
             WINDOW w AS (PARTITION BY sha) \
         ) WHERE rn = 1 \
         ORDER BY first_ts, flow_id, seq \
         ON CONFLICT (sha256) DO UPDATE SET \
             size = excluded.size, mime = excluded.mime, declared_type = excluded.declared_type, \
             occurrences = excluded.occurrences, first_ts = excluded.first_ts, \
             last_ts = excluded.last_ts, flow_id = excluded.flow_id, seq = excluded.seq, \
             client_ip = excluded.client_ip, server_ip = excluded.server_ip, \
             server_port = excluded.server_port, host = excluded.host, uri = excluded.uri, \
             source = excluded.source, \
             format = CASE WHEN objects.uri IS excluded.uri AND objects.mime IS excluded.mime \
                      THEN objects.format END, \
             category = CASE WHEN objects.uri IS excluded.uri AND objects.mime IS excluded.mime \
                        THEN objects.category END, \
             mismatch = CASE WHEN objects.uri IS excluded.uri AND objects.mime IS excluded.mime \
                        THEN objects.mismatch ELSE 0 END; \
         UPDATE objects SET thumb = 'none' WHERE thumb = 'pending' AND mime NOT LIKE 'image/%';",
    )?;
    unclassify_found(conn)?;
    classify_rows(conn)
}

/// Rows classified without their blob (`content_read = 0`) whose blob is now on disk (stored by
/// an append, or put back): their classification is cleared, for [`classify_rows`] to read it.
/// Only these rows are looked at (partial index), by keyset batches.
fn unclassify_found(conn: &Connection) -> Result<()> {
    let Some(blobs) = blobs_dir(conn) else {
        return Ok(());
    };
    let mut select = conn.prepare(
        "SELECT id, sha256 FROM objects WHERE content_read = 0 AND id > ?1 ORDER BY id LIMIT ?2",
    )?;
    let mut clear = conn.prepare(
        "UPDATE objects SET format = NULL, category = NULL, mismatch = 0, content_read = 1 \
         WHERE id = ?1",
    )?;
    let mut after = 0_i64;
    loop {
        let rows: Vec<(i64, String)> = select
            .query_map(params![after, CLASSIFY_BATCH], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let Some(last) = rows.last().map(|r| r.0) else {
            return Ok(());
        };
        for (id, sha256) in rows {
            let found = netsift_store_core::session::blob_relpath(&sha256)
                .is_some_and(|rel| blobs.join(rel).is_file());
            if found {
                clear.execute([id])?;
            }
        }
        after = last;
    }
}

/// Directory of the blobs of the session of `conn` (`blobs/` next to its database file), if the
/// connection is on a file.
fn blobs_dir(conn: &Connection) -> Option<std::path::PathBuf> {
    let db = conn.path().filter(|p| !p.is_empty())?;
    Some(
        std::path::Path::new(db)
            .parent()?
            .join(netsift_store_core::session::BLOBS_DIR),
    )
}

/// Format, category and mismatch of `mime` / `uri`, read from the blob `sha256` under `blobs`
/// when it can be opened (else from the type and the name alone).
pub fn classify_object(
    blobs: Option<&std::path::Path>,
    sha256: &str,
    mime: &str,
    uri: Option<&str>,
) -> documents::Classification {
    classify_reading(blobs, sha256, mime, uri).0
}

/// [`classify_object`], and whether the classification had what it needs: true for an image (told
/// by its sniffed type alone) or a blob that could be opened, false for a missing blob.
fn classify_reading(
    blobs: Option<&std::path::Path>,
    sha256: &str,
    mime: &str,
    uri: Option<&str>,
) -> (documents::Classification, bool) {
    let name = uri.map(documents::file_name);
    // An image is told by its sniffed type alone: no read.
    if mime.starts_with("image/") {
        return (documents::classify(mime, name, None), true);
    }
    let file = blobs
        .zip(netsift_store_core::session::blob_relpath(sha256))
        .and_then(|(dir, rel)| documents::FileSource::open(&dir.join(rel)).ok());
    match file {
        Some(mut f) => (documents::classify(mime, name, Some(&mut f)), true),
        None => (documents::classify(mime, name, None), false),
    }
}

/// Objects classified per batch by [`classify_rows`] (bounded memory, whatever the count).
const CLASSIFY_BATCH: u32 = 1000;

/// Classifies the objects whose `category` is still NULL (new rows of this step, rows whose first
/// occurrence changed, rows whose blob came back, or rows of a session imported before P5.11): the
/// images at once from their sniffed type (no read, no name mismatch), the others by keyset
/// batches from their blob ([`crate::documents`]); `content_read` tells whether the blob was there.
pub fn classify_rows(conn: &Connection) -> Result<()> {
    // Same formats as `documents::classify` gives to an image.
    conn.execute_batch(
        "UPDATE objects SET category = 'image', mismatch = 0, format = CASE mime \
             WHEN 'image/png' THEN 'png' WHEN 'image/jpeg' THEN 'jpeg' \
             WHEN 'image/gif' THEN 'gif' WHEN 'image/webp' THEN 'webp' \
             WHEN 'image/bmp' THEN 'bmp' WHEN 'image/x-icon' THEN 'ico' \
             WHEN 'image/svg+xml' THEN 'svg' WHEN 'image/tiff' THEN 'tiff' ELSE 'image' END \
         WHERE category IS NULL AND mime LIKE 'image/%';",
    )?;
    let blobs = blobs_dir(conn);
    let mut select = conn.prepare(
        "SELECT id, sha256, mime, uri FROM objects WHERE category IS NULL AND id > ?1 \
         ORDER BY id LIMIT ?2",
    )?;
    let mut update = conn.prepare(
        "UPDATE objects SET format = ?2, category = ?3, mismatch = ?4, content_read = ?5 \
         WHERE id = ?1",
    )?;
    let mut after = 0_i64;
    loop {
        let rows: Vec<(i64, String, String, Option<String>)> = select
            .query_map(params![after, CLASSIFY_BATCH], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let Some(last) = rows.last().map(|r| r.0) else {
            return Ok(());
        };
        for (id, sha256, mime, uri) in rows {
            let (c, read) = classify_reading(blobs.as_deref(), &sha256, &mime, uri.as_deref());
            update.execute(params![id, c.format, c.category.as_str(), c.mismatch, read])?;
        }
        after = last;
    }
}

/// One object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRow {
    pub id: i64,
    pub sha256: String,
    pub size: u64,
    pub mime: String,
    pub declared_type: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// See [`thumb`].
    pub thumb: String,
    pub occurrences: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub flow_id: i64,
    pub seq: u32,
    pub client_ip: IpAddr,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub host: Option<String>,
    /// Request target (HTTP), path (FTP) or UNC path (`\\server\share\path`, SMB).
    pub uri: Option<String>,
    /// `http`, `ftp` or `smb`.
    pub source: String,
    /// Format and category ([`crate::documents`]); `None` until the end-of-import step classified
    /// the row (session served read-only before its steps ran).
    pub format: Option<String>,
    pub category: Option<String>,
    /// The extension of the name and the content disagree.
    pub mismatch: bool,
    /// What the session knows about both ends (`hosts`).
    pub client: EndpointInfo,
    pub server: EndpointInfo,
}

pub(crate) const COLUMNS: &str = "o.id, o.sha256, o.size, o.mime, o.declared_type, o.width, o.height, \
                       o.thumb, o.occurrences, o.first_ts, o.last_ts, o.flow_id, o.seq, \
                       o.client_ip, o.server_ip, o.server_port, o.host, o.uri, \
                       hc.names, hc.category, hc.country, hv.names, hv.category, hv.country, \
                       o.source, o.format, o.category, o.mismatch";
/// `objects` with the hosts of both ends.
pub(crate) const FROM: &str = "objects AS o LEFT JOIN hosts AS hc ON hc.ip = o.client_ip \
                    LEFT JOIN hosts AS hv ON hv.ip = o.server_ip";

fn ip(raw: &str, col: usize) -> rusqlite::Result<IpAddr> {
    raw.parse().map_err(|e| conversion(col, e))
}

fn names(raw: Option<String>, col: usize) -> rusqlite::Result<Vec<String>> {
    raw.map_or_else(
        || Ok(Vec::new()),
        |raw| serde_json::from_str(&raw).map_err(|e| conversion(col, e)),
    )
}

fn unsigned(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

impl ObjectRow {
    pub(crate) fn from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let dim = |v: Option<i64>| v.and_then(|v| u32::try_from(v).ok());
        Ok(Self {
            id: r.get(0)?,
            sha256: r.get(1)?,
            size: unsigned(r.get(2)?),
            mime: r.get(3)?,
            declared_type: r.get(4)?,
            width: dim(r.get(5)?),
            height: dim(r.get(6)?),
            thumb: r.get(7)?,
            occurrences: unsigned(r.get(8)?),
            first_ts: r.get(9)?,
            last_ts: r.get(10)?,
            flow_id: r.get(11)?,
            seq: u32::try_from(r.get::<_, i64>(12)?).unwrap_or(u32::MAX),
            client_ip: ip(&r.get::<_, String>(13)?, 13)?,
            server_ip: ip(&r.get::<_, String>(14)?, 14)?,
            server_port: u16::try_from(r.get::<_, i64>(15)?).unwrap_or(0),
            host: r.get(16)?,
            uri: r.get(17)?,
            client: EndpointInfo {
                names: names(r.get(18)?, 18)?,
                category: r.get(19)?,
                country: r.get(20)?,
            },
            server: EndpointInfo {
                names: names(r.get(21)?, 21)?,
                category: r.get(22)?,
                country: r.get(23)?,
            },
            source: r.get(24)?,
            format: r.get(25)?,
            category: r.get(26)?,
            mismatch: r.get::<_, i64>(27)? != 0,
        })
    }
}

/// Which objects a list or statistics concern.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ObjectKind {
    /// Every object.
    #[default]
    All,
    /// Images (the Pictures view).
    Images,
    /// Everything but images (the Documents view).
    Documents,
}

impl ObjectKind {
    /// Condition on `o.mime`, written out (never a parameter) so that the planner sees it.
    const fn sql(self) -> &'static str {
        match self {
            Self::All => "1",
            Self::Images => "o.mime LIKE 'image/%'",
            Self::Documents => "o.mime NOT LIKE 'image/%'",
        }
    }
}

/// Filters of the object list (all optional, combined with AND).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectFilter {
    pub kind: ObjectKind,
    /// Exact detected type (`image/png`).
    pub mime: Option<String>,
    /// Exact host.
    pub host: Option<String>,
    /// Text in the host or the request target (or path), or hexadecimal prefix of the digest.
    pub q: Option<String>,
    /// Size bounds, in bytes (inclusive).
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    /// Exact category (`archive`, [`documents::Category`]).
    pub category: Option<String>,
    /// Exact format (`docx`).
    pub format: Option<String>,
    /// Exact origin (`http`, `ftp`, `smb`).
    pub source: Option<String>,
    /// Only objects whose name and content disagree.
    pub mismatch_only: bool,
    /// Only objects carried by at least one transaction whose time (`ts`) is within this range;
    /// their occurrences and times are then those of the range.
    pub range: Option<TimeRange>,
}

/// Sort key of the object list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ObjectSort {
    /// Order of first appearance.
    #[default]
    Time,
    Size,
}

/// Conditions of [`ObjectFilter`] (after its [`ObjectKind`]), parameters `?1` to `?10`.
const FILTER: &str = "(?1 IS NULL OR o.mime = ?1) \
     AND (?2 IS NULL OR o.host = ?2) \
     AND (?3 IS NULL OR o.host LIKE ?3 ESCAPE '\\' OR o.uri LIKE ?3 ESCAPE '\\' \
          OR (?4 IS NOT NULL AND o.sha256 LIKE ?4)) \
     AND (?5 IS NULL OR o.size >= ?5) \
     AND (?6 IS NULL OR o.size <= ?6) \
     AND (?7 IS NULL OR o.category = ?7) \
     AND (?8 IS NULL OR o.format = ?8) \
     AND (?9 IS NULL OR o.source = ?9) \
     AND (?10 = 0 OR o.mismatch = 1)";

/// Objects carried by a transaction, an FTP transfer or an SMB file of the range (`?11`, `?12`),
/// for a page: correlated look-ups (indexes `(resp_sha256, ts)` and `(sha256, ts)`) that stop
/// with the page.
const RANGE_PAGE_FILTER: &str = "(EXISTS (SELECT 1 FROM http_transactions t \
    WHERE t.resp_sha256 = o.sha256 AND t.ts >= ?11 AND t.ts < ?12) \
    OR EXISTS (SELECT 1 FROM ftp_transfers f WHERE f.sha256 = o.sha256 \
    AND f.ts >= ?11 AND f.ts < ?12) \
    OR EXISTS (SELECT 1 FROM smb_files m WHERE m.sha256 = o.sha256 \
    AND m.ts >= ?11 AND m.ts < ?12))";

/// Same objects for a count or statistics, which read them all: the digests of the range
/// (`from`, `to`: the placeholders of its bounds) are gathered once (indexes on `ts`), then each
/// object is a lookup in that set rather than two correlated sub-queries (P5.8,
/// `docs/perf/ftp.md`). The set only keeps the digests of the `kind` (the type sniffed by the
/// transaction is the type of its object, which is the content of the first one), so that the
/// documents do not look through every image of the range (P5.11, `docs/perf/documents.md`).
fn range_digests(kind: ObjectKind, from: &str, to: &str, column: &str) -> String {
    let (http, ftp, smb) = match kind {
        ObjectKind::All => ("", "", ""),
        ObjectKind::Images => (
            " AND t.resp_mime_magic LIKE 'image/%'",
            " AND f.mime LIKE 'image/%'",
            " AND m.mime LIKE 'image/%'",
        ),
        ObjectKind::Documents => (
            " AND t.resp_mime_magic NOT LIKE 'image/%'",
            " AND f.mime NOT LIKE 'image/%'",
            " AND m.mime NOT LIKE 'image/%'",
        ),
    };
    format!(
        "{column} IN (SELECT t.resp_sha256 FROM http_transactions t \
         WHERE t.ts >= {from} AND t.ts < {to} AND t.resp_sha256 IS NOT NULL{http} \
         UNION ALL SELECT f.sha256 FROM ftp_transfers f \
         WHERE f.ts >= {from} AND f.ts < {to} AND f.sha256 IS NOT NULL{ftp} \
         UNION ALL SELECT m.sha256 FROM smb_files m \
         WHERE m.ts >= {from} AND m.ts < {to} AND m.sha256 IS NOT NULL{smb})"
    )
}

/// How the objects of a range are found (picked in `objects_page`, `count_objects` and `stats`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeForm {
    /// Correlated look-ups per object, which stop with a page ([`RANGE_PAGE_FILTER`]).
    Exists,
    /// Every digest of the range gathered once, whatever its type: the objects of the
    /// correlated look-ups, for a page of a narrow range.
    PageDigests,
    /// The digests of the range gathered once ([`range_digests`]), probed per object.
    Digests,
    /// The same, the objects read whole in the order of a covering index (`+o.sha256`): a range
    /// holds most of them, a search of each digest would read them one by one.
    DigestsScan,
}

/// Transactions, FTP transfers and SMB files of a range beyond which a page finds its objects in
/// order rather than sorting the objects of the range ([`range_holds`]).
const NARROW_ROWS: i64 = 20_000;

/// True when the range holds at least `rows` transactions, FTP transfers and SMB files (counts
/// bounded by it, on the indexes of `ts`).
fn range_holds(conn: &Connection, range: TimeRange, rows: i64) -> Result<bool> {
    let n: i64 = conn
        .prepare_cached(
            "SELECT (SELECT count(*) FROM (SELECT 1 FROM http_transactions \
                     WHERE ts >= ?1 AND ts < ?2 LIMIT ?3)) \
                  + (SELECT count(*) FROM (SELECT 1 FROM ftp_transfers \
                     WHERE ts >= ?1 AND ts < ?2 LIMIT ?3)) \
                  + (SELECT count(*) FROM (SELECT 1 FROM smb_files \
                     WHERE ts >= ?1 AND ts < ?2 LIMIT ?3))",
        )?
        .query_row(params![range.from_ns(), range.to_ns(), rows], |r| r.get(0))?;
    Ok(n >= rows)
}

/// True when a page of `range` sorts the objects of the range ([`NARROW_ROWS`]).
fn narrow_page(conn: &Connection, range: TimeRange) -> Result<bool> {
    Ok(!range_holds(conn, range, NARROW_ROWS)?)
}

/// True when a count or the statistics of `range` read every object: the range holds as many
/// transfers as half the objects, whose digests would be searched one by one.
fn scan_objects(conn: &Connection, range: TimeRange) -> Result<bool> {
    let objects: i64 = conn.query_row("SELECT count(*) FROM objects", [], |r| r.get(0))?;
    let half = objects / 2;
    Ok(half > 0 && range_holds(conn, range, half)?)
}

/// [`FILTER`] and its values, plus the range when set, in the form `form`.
fn filter_sql(f: &ObjectFilter, form: RangeForm) -> (String, Vec<Value>) {
    let mut values = filter_params(f).to_vec();
    let base = format!("{} AND {FILTER}", f.kind.sql());
    match f.range {
        None => (base, values),
        Some(r) => {
            values.extend(r.values());
            let range = match form {
                RangeForm::Exists => RANGE_PAGE_FILTER.to_owned(),
                RangeForm::PageDigests => range_digests(ObjectKind::All, "?11", "?12", "o.sha256"),
                RangeForm::Digests => range_digests(f.kind, "?11", "?12", "o.sha256"),
                RangeForm::DigestsScan => range_digests(f.kind, "?11", "?12", "+o.sha256"),
            };
            (format!("{base} AND {range}"), values)
        }
    }
}

/// Occurrences and first and last times of an object within `range`.
fn fill_range(conn: &Connection, row: &mut ObjectRow, range: TimeRange) -> Result<()> {
    let (n, first, last): (i64, Option<i64>, Option<i64>) = conn
        .prepare_cached(
            "SELECT count(*), min(t), max(t) FROM ( \
                 SELECT coalesce(resp_ts, ts) AS t FROM http_transactions \
                 WHERE resp_sha256 = ?1 AND ts >= ?2 AND ts < ?3 \
                 UNION ALL \
                 SELECT ts FROM ftp_transfers WHERE sha256 = ?1 AND ts >= ?2 AND ts < ?3 \
                 UNION ALL \
                 SELECT ts FROM smb_files WHERE sha256 = ?1 AND ts >= ?2 AND ts < ?3)",
        )?
        .query_row(params![row.sha256, range.from_ns(), range.to_ns()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    row.occurrences = unsigned(n);
    row.first_ts = first.unwrap_or(row.first_ts);
    row.last_ts = last.unwrap_or(row.last_ts);
    Ok(())
}

/// `%text%` with the LIKE wildcards of `text` escaped.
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

fn size_value(v: Option<u64>) -> Value {
    v.map_or(Value::Null, |v| {
        Value::Integer(i64::try_from(v).unwrap_or(i64::MAX))
    })
}

/// `prefix%` when `q` looks like the start of a hexadecimal digest (at least 6 digits).
fn digest_prefix(q: Option<&str>) -> Option<String> {
    let q = q.map(str::trim)?;
    (q.len() >= 6 && q.len() <= 64 && q.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("{}%", q.to_ascii_lowercase()))
}

fn filter_params(f: &ObjectFilter) -> [Value; 10] {
    let text = |v: &Option<String>| v.clone().map_or(Value::Null, Value::Text);
    [
        text(&f.mime),
        text(&f.host),
        like_pattern(f.q.as_deref()).map_or(Value::Null, Value::Text),
        digest_prefix(f.q.as_deref()).map_or(Value::Null, Value::Text),
        size_value(f.min_size),
        size_value(f.max_size),
        text(&f.category),
        text(&f.format),
        text(&f.source),
        Value::Integer(i64::from(f.mismatch_only)),
    ]
}

/// One page of objects (`descending`: newest or largest first).
pub fn objects_page(
    conn: &Connection,
    filter: &ObjectFilter,
    sort: ObjectSort,
    descending: bool,
    request: &PageRequest,
) -> Result<Page<ObjectRow>> {
    // A narrow range gathers its few digests (P6.6a: the correlated look-ups walked every object
    // before the range, in order of appearance); a wide one finds a page among its first objects.
    let form = match filter.range {
        Some(r) if narrow_page(conn, r)? => RangeForm::PageDigests,
        _ => RangeForm::Exists,
    };
    page_with(conn, filter, sort, descending, request, form)
}

/// [`objects_page`] with the range in the form `form`.
fn page_with(
    conn: &Connection,
    filter: &ObjectFilter,
    sort: ObjectSort,
    descending: bool,
    request: &PageRequest,
    form: RangeForm,
) -> Result<Page<ObjectRow>> {
    let (where_sql, values) = filter_sql(filter, form);
    let query = Keyset {
        from: FROM,
        select: COLUMNS,
        sort: match sort {
            ObjectSort::Time => "o.id",
            ObjectSort::Size => "o.size",
        },
        tiebreak: "o.id",
        descending,
        filter: Some(&where_sql),
    };
    let params: Vec<&dyn ToSql> = values.iter().map(|v| v as &dyn ToSql).collect();
    let mut page = keyset_page(conn, &query, &params, request, ObjectRow::from_row)?;
    if let Some(r) = filter.range {
        for row in &mut page.items {
            fill_range(conn, row, r)?;
        }
    }
    Ok(page)
}

/// Number of objects matching `filter`.
pub fn count_objects(conn: &Connection, filter: &ObjectFilter) -> Result<u64> {
    let form = match filter.range {
        Some(r) if scan_objects(conn, r)? => RangeForm::DigestsScan,
        _ => RangeForm::Digests,
    };
    count_with(conn, filter, form)
}

/// [`count_objects`] with the range in the form `form`.
fn count_with(conn: &Connection, filter: &ObjectFilter, form: RangeForm) -> Result<u64> {
    let (where_sql, values) = filter_sql(filter, form);
    let sql = format!("SELECT count(*) FROM objects AS o WHERE {where_sql}");
    let n: i64 = conn.query_row(&sql, rusqlite::params_from_iter(values.iter()), |r| {
        r.get(0)
    })?;
    Ok(unsigned(n))
}

/// One object by hex SHA-256.
pub fn object(conn: &Connection, sha256: &str) -> Result<Option<ObjectRow>> {
    let sql = format!("SELECT {COLUMNS} FROM {FROM} WHERE o.sha256 = ?1");
    Ok(conn
        .query_row(&sql, [sha256], ObjectRow::from_row)
        .optional()?)
}

/// Figures of the Pictures and Documents views and the options of their filters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectStats {
    /// Distinct objects and their total size.
    pub count: u64,
    pub bytes: u64,
    /// Transactions, FTP transfers and SMB files that carried them.
    pub occurrences: u64,
    /// Objects per detected type, most frequent first.
    pub types: Vec<(String, u64)>,
    /// Hosts with the most objects (at most `top_hosts`), most frequent first.
    pub hosts: Vec<(String, u64)>,
    /// Objects per category, per format and per origin, most frequent first (unclassified rows
    /// are not counted by category nor format).
    pub categories: Vec<(String, u64)>,
    pub formats: Vec<(String, u64)>,
    pub sources: Vec<(String, u64)>,
    /// Objects whose name and content disagree.
    pub mismatches: u64,
}

/// Statistics over the objects of `kind`, of those carried by a transaction of `range` when set
/// (occurrences: the transactions of the range).
pub fn stats(
    conn: &Connection,
    kind: ObjectKind,
    top_hosts: u32,
    range: Option<TimeRange>,
) -> Result<ObjectStats> {
    let wide = match range {
        Some(r) => scan_objects(conn, r)?,
        None => false,
    };
    stats_with(conn, kind, top_hosts, range, wide)
}

/// [`stats`], every object read when `wide` ([`scan_objects`]).
fn stats_with(
    conn: &Connection,
    kind: ObjectKind,
    top_hosts: u32,
    range: Option<TimeRange>,
    wide: bool,
) -> Result<ObjectStats> {
    let kind_sql = kind.sql();
    // A range of most objects reads them whole in the covering indexes of the figures and of the
    // hosts (migration 2700), probing the digests of the range; another one searches its digests.
    let column = if wide { "+o.sha256" } else { "o.sha256" };
    let in_range = range.map_or_else(String::new, |_| {
        format!(" AND {}", range_digests(kind, "?98", "?99", column))
    });
    // One pass over the objects for every figure but the hosts: per (type, category, format,
    // origin), aggregated here (a few dozen groups).
    let groups: Vec<GroupRow> = query_ranged(
        conn,
        &format!(
            "SELECT o.mime, o.category, o.format, o.source, count(*), coalesce(sum(o.size), 0), \
                    coalesce(sum(o.occurrences), 0), coalesce(sum(o.mismatch), 0) \
             FROM objects o WHERE {kind_sql}{in_range} GROUP BY 1, 2, 3, 4"
        ),
        &[],
        range,
        |r| {
            Ok(GroupRow {
                mime: r.get(0)?,
                category: r.get(1)?,
                format: r.get(2)?,
                source: r.get(3)?,
                count: unsigned(r.get(4)?),
                bytes: unsigned(r.get(5)?),
                occurrences: unsigned(r.get(6)?),
                mismatches: unsigned(r.get(7)?),
            })
        },
    )?;
    let mut st = ObjectStats::default();
    let mut tally = [
        std::collections::BTreeMap::<String, u64>::new(),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    ];
    for g in groups {
        st.count += g.count;
        st.bytes += g.bytes;
        st.occurrences += g.occurrences;
        st.mismatches += g.mismatches;
        let keys = [Some(g.mime), g.category, g.format, Some(g.source)];
        for (map, key) in tally.iter_mut().zip(keys) {
            if let Some(key) = key {
                *map.entry(key).or_default() += g.count;
            }
        }
    }
    let [types, categories, formats, sources] = tally.map(|m| {
        let mut v: Vec<(String, u64)> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    });
    st.types = types.into_iter().take(64).collect();
    st.categories = categories;
    st.formats = formats.into_iter().take(64).collect();
    st.sources = sources;
    if range.is_some() {
        st.occurrences = unsigned(query_row_ranged(
            conn,
            &format!(
                "SELECT (SELECT count(*) FROM http_transactions t \
                         JOIN objects o ON o.sha256 = t.resp_sha256 \
                         WHERE t.ts >= ?98 AND t.ts < ?99 AND {kind_sql}) \
                      + (SELECT count(*) FROM ftp_transfers f JOIN objects o ON o.sha256 = f.sha256 \
                         WHERE f.ts >= ?98 AND f.ts < ?99 AND {kind_sql}) \
                      + (SELECT count(*) FROM smb_files m JOIN objects o ON o.sha256 = m.sha256 \
                         WHERE m.ts >= ?98 AND m.ts < ?99 AND {kind_sql})"
            ),
            &[],
            range,
            |r| r.get(0),
        )?);
    }
    let limit = i64::from(top_hosts);
    st.hosts = query_ranged(
        conn,
        &format!(
            "SELECT o.host, count(*) AS n FROM objects o \
             WHERE o.host IS NOT NULL AND {kind_sql}{in_range} \
             GROUP BY o.host ORDER BY n DESC, o.host LIMIT ?1"
        ),
        &[&limit],
        range,
        |r| Ok((r.get::<_, String>(0)?, unsigned(r.get(1)?))),
    )?;
    Ok(st)
}

/// One group of [`stats`].
struct GroupRow {
    mime: String,
    category: Option<String>,
    format: Option<String>,
    source: String,
    count: u64,
    bytes: u64,
    occurrences: u64,
    mismatches: u64,
}

/// An object waiting for its thumbnail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingThumb {
    pub id: i64,
    pub sha256: String,
    pub size: u64,
    pub mime: String,
}

/// Up to `limit` objects whose thumbnail is still [`thumb::PENDING`], in order of appearance,
/// after the object `after_id` (keyset: pass the last `id` of the previous batch, 0 first).
pub fn pending_thumbs(conn: &Connection, after_id: i64, limit: u32) -> Result<Vec<PendingThumb>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, sha256, size, mime FROM objects WHERE thumb = 'pending' AND id > ?1 \
         ORDER BY id LIMIT ?2",
    )?;
    let rows = stmt
        .query_map(params![after_id, limit], |r| {
            Ok(PendingThumb {
                id: r.get(0)?,
                sha256: r.get(1)?,
                size: unsigned(r.get(2)?),
                mime: r.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Objects whose thumbnail is still [`thumb::PENDING`].
pub fn count_pending_thumbs(conn: &Connection) -> Result<u64> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM objects WHERE thumb = 'pending'",
        [],
        |r| r.get(0),
    )?;
    Ok(unsigned(n))
}

/// Outcome of the thumbnail of one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThumbUpdate {
    pub sha256: String,
    /// [`thumb::READY`] or [`thumb::FAILED`].
    pub state: &'static str,
    /// Dimensions of the decoded image.
    pub width: Option<u32>,
    pub height: Option<u32>,
}

/// Records thumbnail outcomes, in one transaction.
pub fn set_thumbs(conn: &mut Connection, updates: &[ThumbUpdate]) -> Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt =
            tx.prepare("UPDATE objects SET thumb = ?2, width = ?3, height = ?4 WHERE sha256 = ?1")?;
        for u in updates {
            stmt.execute(params![u.sha256, u.state, u.width, u.height])?;
        }
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests;
