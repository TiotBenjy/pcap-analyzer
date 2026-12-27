//! Sessions and import API contract, shared by the backend (task P2.1) and the Captures view
//! (task P2.3). Frozen before both tasks start: change it only by agreement.
//!
//! JSON conventions (ADR-008):
//! - timestamps are **microseconds** since the Unix epoch, UTC (`*_us`), so that they stay exact
//!   as JavaScript numbers (nanoseconds would exceed 2^53); the database keeps nanoseconds;
//! - identifiers that may exceed 2^53 (flow ids, ...) are strings; session ids are ULID strings;
//! - byte and packet counters are plain numbers;
//! - field names are `snake_case`; enums are lowercase strings.
//!
//! Routes (prefix `/api/v1`, bearer token required):
//!
//! | Method | Path | Body | Response |
//! |---|---|---|---|
//! | GET | `/sessions` | | `Page<SessionSummary>` |
//! | GET | `/sessions/{id}` | | `SessionSummary` |
//! | PATCH | `/sessions/{id}` | `RenameRequest` | `SessionSummary` |
//! | DELETE | `/sessions/{id}` | | 204 (never touches the source captures) |
//! | POST | `/sessions/import/scan` | `ScanRequest` | `ScanResponse` |
//! | POST | `/sessions/import` | `ImportRequest` | `ImportResponse` (202) |
//! | POST | `/sessions/{id}/cancel` | | 202 |
//! | POST | `/sessions/{id}/watch` | `WatchRequest` | `WatchInfo` (202, ADR-041) |
//! | DELETE | `/sessions/{id}/watch` | | 204 |
//! | POST | `/sessions/{id}/watch/finish` | | `WatchInfo` (202, ADR-054) |
//! | GET | `/sessions/{id}/events` | | SSE stream of `ImportEvent` (event name = variant tag) |
//! | GET | `/sessions/{id}/chunks` | | `Page<ChunkInfo>` |
//! | GET | `/sessions/{id}/anomalies` | | `Page<AnomalyInfo>` |
//! | GET | `/fs/browse?path=` | | `BrowseResponse` (dev web mode, allowed roots only) |
//!
//! List endpoints accept `?limit=` (default 100, max 1000) and `?cursor=` (opaque).
//! The SSE stream must be readable with `fetch` (the UI cannot use `EventSource`, which cannot
//! send the `Authorization` header); events are `event: <tag>\ndata: <json>\n\n`.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// One page of a keyset-paginated list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Opaque cursor for the next page, `null` on the last page.
    pub next_cursor: Option<String>,
    /// Total number of items when cheap to compute, otherwise `null`.
    pub total_estimate: Option<u64>,
}

/// Session lifecycle state (mirrors the catalog).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum SessionState {
    Importing,
    Ready,
    Incomplete,
    Failed,
}

/// Row of the sessions table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SessionSummary {
    /// ULID.
    pub id: String,
    pub name: String,
    /// Source paths as given at import (files or folders).
    pub sources: Vec<String>,
    pub created_us: i64,
    pub state: SessionState,
    /// Short reason for `failed` / `incomplete`, never containing secrets.
    pub state_detail: Option<String>,
    /// Captured period (first and last packet), `null` while unknown.
    pub first_ts_us: Option<i64>,
    pub last_ts_us: Option<i64>,
    /// Total size of the source files read.
    pub source_bytes: u64,
    pub packets: u64,
    pub chunk_count: u32,
    pub anomaly_count: u32,
    /// Folder watch of the session (ADR-041), absent when none was started since the server
    /// started (or after it was stopped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub watch: Option<WatchInfo>,
    /// Problem type (`urn:netsift:problem:<kind>`, as in the error responses) of a finished
    /// session (`ready`, `incomplete`) whose database this server cannot read: `session-too-new`,
    /// `session-upgrade-needed`, `session-upgrade-failed`, `session-busy` or `internal`. Its
    /// figures are then zero and its data routes answer that problem. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub problem: Option<String>,
    /// A finished session analyzed by an older version that lacks analyses of this one (P7.13,
    /// ADR-069): what a re-analysis (`POST /sessions/{id}/reanalyze`) would fill. Absent for a
    /// session up to date, being imported, failed or unreadable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub outdated: Option<AnalysisStatus>,
    /// `true` while a re-analysis of the session runs in this server (ADR-069): its progress is
    /// the event stream of the session, which stays readable meanwhile. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reanalyzing: Option<bool>,
}

/// What a session analyzed by an older version lacks (`SessionSummary::outdated`, ADR-069).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct AnalysisStatus {
    /// Version of NetSift that analyzed the session, `null` when it did not record it.
    pub version: Option<String>,
    /// Modules never analyzed (ids of the overview modules: `ftp`, `mqtt`...), sorted.
    pub modules: Vec<String>,
    /// Analyses missing from the modules that ran (codes: `starttls`, `tls_sessions`,
    /// `analyzers`, `other`...), in the order of the versions that added them.
    pub features: Vec<String>,
}

/// A chunk of the session that a re-analysis cannot read again as it was (problem
/// `urn:netsift:problem:reanalyze-sources`, member `chunks`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ReanalyzeSource {
    /// Chunk id in the session.
    pub chunk: u32,
    /// File name (never the path).
    pub name: String,
    /// `missing` (missing or unreadable) or `modified` (size, modification time or first 64 KiB).
    pub problem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct RenameRequest {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ScanRequest {
    /// File or folder, as seen by the backend (absolute path).
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
}

/// Naming pattern that produced a group (`docs/CHUNKED_CAPTURES.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum GroupPattern {
    Dumpcap,
    DumpcapNameTimeNum,
    TcpdumpC,
    CommonPrefix,
    Folder,
    SingleFile,
}

/// Anomaly as returned by the API (scan preview or stored row).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct AnomalyInfo {
    /// Stored row id as a string, `null` when not stored yet (scan previews, `warning` events).
    pub id: Option<String>,
    /// Stable machine code (`missing_sequence`, `time_gap`, `overlap`, `duplicate`, ...).
    pub code: String,
    /// Index of the chunk concerned in its group, when any.
    pub chunk: Option<u32>,
    pub ts_us: Option<i64>,
    /// Structured details (gap duration, missing numbers, ...). Shape depends on `code`. A read
    /// reason keeps its English text in `detail.reason`, a technical detail (ADR-068).
    #[ts(type = "Record<string, unknown>")]
    pub detail: serde_json::Value,
    /// Why a record, a chunk or a file could not be read (`skipped_record`, `read_error`,
    /// `unreadable_chunk`), translated by the UI. `null` for other codes and for reasons this build
    /// does not know (sessions created before ADR-068, or by a later version): the UI then shows
    /// `detail.reason`.
    pub reason: Option<ReadReasonInfo>,
}

/// Stable code of a read reason (ADR-068), `netsift_capture::ReadReason::code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ReadReasonCode {
    PcapHeaderTruncated,
    PcapBadMagic,
    RecordTooLong,
    TimestampOutOfRange,
    SectionHeaderTruncated,
    PcapngBadMagic,
    SectionHeaderBadLength,
    PcapngVersionUnsupported,
    SectionTrailerMismatch,
    BlockBadLength,
    BlockTooLarge,
    BlockTrailerMismatch,
    TooManyInterfaces,
    InterfaceBlockTooShort,
    PacketBlockTooShort,
    CapturedLengthExceedsBlock,
    SimplePacketBlockTooShort,
    SimplePacketWithoutTimestamp,
    InterfaceUndescribed,
    StreamCorrupt,
    StreamUnsupported,
    StreamCutShort,
    WarningLimit,
    IoError,
    NotACapture,
    EmptyFile,
    FileTooShort,
}

/// Read reason of an anomaly: its code and the parameters of its translation (`len`, `limit`,
/// `block_type`, `interface`, `major`: numbers; `codec`: `gzip`, `zstd` or `lz4`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ReadReasonInfo {
    pub code: ReadReasonCode,
    #[ts(type = "Record<string, number | string>")]
    pub params: serde_json::Map<String, serde_json::Value>,
}

/// One detected chunk set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ScanGroup {
    /// Index to pass back in `ImportRequest::group_ids`.
    pub id: u32,
    pub pattern: GroupPattern,
    /// Common file name prefix (empty for `folder`).
    pub prefix: String,
    pub file_count: u32,
    pub total_bytes: u64,
    pub first_ts_us: Option<i64>,
    pub last_ts_us: Option<i64>,
    /// Continuity problems detectable before import (missing numbers, duplicates, gaps).
    pub anomalies: Vec<AnomalyInfo>,
}

/// File of the scanned folder that belongs to no group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ScanSkippedFile {
    pub name: String,
    /// `empty`, `too_short`, `unrecognized`, `unreadable`, `not_regular`.
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ScanResponse {
    pub path: String,
    pub groups: Vec<ScanGroup>,
    pub skipped: Vec<ScanSkippedFile>,
    /// True when the inventory stopped at its file limit.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ImportRequest {
    pub path: String,
    /// Groups to import as one session. Empty: the only group (error if several).
    /// Several ids: merged into one session.
    #[serde(default)]
    pub group_ids: Vec<u32>,
    /// Session name; default: folder or file name.
    pub name: Option<String>,
    #[serde(default)]
    pub recursive: bool,
    /// Watch the folder once imported (ADR-041): the import reads its closed chunks only (the
    /// newest file is left to the watch), then the new chunks are appended as they are closed.
    /// Needs a folder holding one chunk set, without `recursive` nor `group_ids`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub watch: Option<WatchOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ImportResponse {
    pub session_id: String,
}

/// Chunks to append to an existing session (`POST /sessions/{id}/append`, ADR-040). Answered
/// by an [`ImportResponse`]; the progress is the event stream of the session, as for an import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct AppendRequest {
    pub path: String,
    /// Groups of the input to append, as for an import. Empty: the only group.
    #[serde(default)]
    pub group_ids: Vec<u32>,
    #[serde(default)]
    pub recursive: bool,
}

/// Settings of a folder watch (ADR-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct WatchOptions {
    /// Minimal delay between two appends, in seconds (5 to 86 400, default 60): each append runs
    /// the end-of-import steps again over the whole session.
    #[serde(default)]
    pub interval_s: Option<u32>,
    /// Seconds a closed file must keep the same size and modification time before it is read
    /// (0 to 3 600, default 0).
    #[serde(default)]
    pub settle_s: Option<u32>,
}

/// Starts watching a folder for a `ready` or `incomplete` session (`POST /sessions/{id}/watch`,
/// ADR-041): its new closed chunks are appended as they appear (ADR-040).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct WatchRequest {
    /// Folder, as seen by the backend (absolute path).
    pub path: String,
    #[serde(default)]
    pub interval_s: Option<u32>,
    #[serde(default)]
    pub settle_s: Option<u32>,
}

/// Why a watch stopped on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct WatchProblem {
    /// `folder-unavailable`, `too-many-files`, `multiple-groups`, `cancelled`, `append-failed`,
    /// `session-gone`, or `append-<code>` for a refused chunk (`overlap`, `earlier`, `modified`,
    /// `linktype`, `not-appendable`).
    pub code: String,
    /// File concerned (a name, never a path), when one is.
    pub file: Option<String>,
}

/// State of the folder watch of a session (ADR-041).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct WatchInfo {
    /// Folder watched.
    pub path: String,
    /// False once the watch stopped on an error (`error`) or with the server.
    pub active: bool,
    pub interval_s: u32,
    pub settle_s: u32,
    pub started_us: i64,
    /// Last listing of the folder.
    pub last_pass_us: Option<i64>,
    /// End of the last append.
    pub last_append_us: Option<i64>,
    pub appends: u32,
    /// Chunk files read by the appends of the watch.
    pub chunks_added: u32,
    /// New files waiting for the next append.
    pub pending: u32,
    /// Newest file of the folder, not read while the capture tool may write it.
    pub open_file: Option<String>,
    /// An append of the watch is running (the session is `importing`).
    pub appending: bool,
    /// The watch was asked to finish (`POST .../watch/finish`, ADR-054): it appends the last
    /// files, the one the capture tool wrote last included once unchanged, then ends. With
    /// `active` false and no `error`: finished.
    pub finishing: bool,
    pub error: Option<WatchProblem>,
}

/// Import progress snapshot (event `progress`, at most a few per second).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ImportProgress {
    pub bytes_done: u64,
    pub bytes_total: u64,
    /// 0-based index of the chunk being read.
    pub chunk_index: u32,
    pub chunk_count: u32,
    pub chunk_name: String,
    pub packets: u64,
    /// Read throughput, bytes per second.
    pub rate_bps: f64,
    /// Estimated remaining seconds, `null` when unknown.
    pub eta_s: Option<f64>,
    /// `reading`, `finishing` (last rows written), `finalizing` (end-of-import steps).
    pub phase: String,
    /// End-of-import step running (`finalizing` only): `indexes`, `timeseries`, `dns`,
    /// `servers`, `objects`, `http`, `network`..., then `thumbnails` (images of the session,
    /// last); `null` otherwise and after the last step.
    pub step: Option<String>,
    /// End-of-import steps finished (`finalizing` only, else 0).
    pub steps_done: u32,
    /// End-of-import steps to run (`finalizing` only, else 0).
    pub steps_total: u32,
    /// Continuity anomalies found so far, including those not sent as `warning` events
    /// (at most 200 per import, 10 per code and chunk).
    pub warnings_found: u64,
}

/// Events of `GET /sessions/{id}/events`. The SSE event name is the `type` tag.
/// A client connecting after the end immediately receives the final `done` or `failed`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export)]
pub enum ImportEvent {
    Progress(ImportProgress),
    Warning(AnomalyInfo),
    /// Import ended; `state` is `ready` or `incomplete` (cancelled).
    Done {
        state: SessionState,
        packets: u64,
        flows: u64,
        anomalies: u32,
        duration_s: f64,
    },
    Failed {
        message: String,
        /// `true` for a re-analysis cancelled (ADR-069): the session is unchanged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        cancelled: Option<bool>,
    },
}

/// Compression of a chunk file, detected from its content (never from its name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum ChunkCodec {
    None,
    Gzip,
    Zstd,
    Lz4,
}

/// Chunk of a session (sources tab and coverage timeline).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ChunkInfo {
    /// Index in the session's chunk set (reading order basis).
    pub id: u32,
    /// Sequence number parsed from the file name, when any.
    pub seq: Option<i64>,
    pub path: String,
    /// `pcap`, `pcapng`.
    pub format: String,
    /// Compression of the file; `null` when it is not known: file not recognized as a capture,
    /// or compressed chunk of a session imported before the codec was recorded whose name has no
    /// known suffix (`.gz`, `.zst`, `.lz4`).
    pub codec: Option<ChunkCodec>,
    pub linktypes: Vec<u32>,
    pub first_ts_us: Option<i64>,
    pub last_ts_us: Option<i64>,
    pub packets: u64,
    pub bytes: u64,
    /// `ok`, `truncated`, `duplicate`, `skipped`.
    pub state: String,
}

/// Entry of the dev-mode folder browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct FsEntry {
    pub name: String,
    pub is_dir: bool,
    /// File size (0 for folders).
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct BrowseResponse {
    /// Absolute path listed (always inside an allowed root).
    pub path: String,
    /// Parent folder, `null` at an allowed root.
    pub parent: Option<String>,
    /// Allowed roots, for the breadcrumb.
    pub roots: Vec<String>,
    /// Folders first, then files, each sorted by name.
    pub entries: Vec<FsEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_tagged_snake_case() {
        let e = ImportEvent::Failed {
            message: "x".into(),
            cancelled: None,
        };
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({"type": "failed", "message": "x"})
        );
        let e = ImportEvent::Failed {
            message: "x".into(),
            cancelled: Some(true),
        };
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({"type": "failed", "message": "x", "cancelled": true})
        );
        let s = serde_json::to_value(SessionState::Incomplete).unwrap();
        assert_eq!(s, "incomplete");
        let p = serde_json::to_value(GroupPattern::DumpcapNameTimeNum).unwrap();
        assert_eq!(p, "dumpcap_name_time_num");
    }
}
