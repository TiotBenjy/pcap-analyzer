//! Conversions between store rows and contract DTOs (nanoseconds -> microseconds, ADR-008).

use netsift_store_core::query::AnomalyEntry;
use netsift_store_core::{AnomalyRow, ChunkCodec as StoredCodec, ChunkRow, ChunkStatus};
use serde_json::Value;

use crate::contract::{AnomalyInfo, ChunkCodec, ChunkInfo, ReadReasonInfo, SessionState};

/// Nanoseconds to microseconds (floor, also for dates before 1970).
pub fn us(ns: i64) -> i64 {
    ns.div_euclid(1_000)
}

pub fn state(s: netsift_store_core::SessionState) -> SessionState {
    match s {
        netsift_store_core::SessionState::Importing => SessionState::Importing,
        netsift_store_core::SessionState::Ready => SessionState::Ready,
        netsift_store_core::SessionState::Incomplete => SessionState::Incomplete,
        netsift_store_core::SessionState::Failed => SessionState::Failed,
    }
}

/// Anomaly details: every integer member named `*_ns` becomes `*_us` (timestamps and
/// durations stay exact as JavaScript numbers). Other members are kept as they are.
pub fn detail(value: Value) -> Value {
    let Value::Object(map) = value else {
        return value;
    };
    map.into_iter()
        .map(|(key, v)| match (key.strip_suffix("_ns"), v.as_i64()) {
            (Some(stem), Some(ns)) => (format!("{stem}_us"), Value::from(us(ns))),
            _ => (key, v),
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

pub fn chunk(row: ChunkRow) -> ChunkInfo {
    ChunkInfo {
        id: row.id,
        seq: row.seq,
        path: row.path,
        format: row
            .format
            .map_or_else(|| "unknown".to_owned(), |f| f.as_str().to_owned()),
        codec: row.codec.map(|c| match c {
            StoredCodec::None => ChunkCodec::None,
            StoredCodec::Gzip => ChunkCodec::Gzip,
            StoredCodec::Zstd => ChunkCodec::Zstd,
            StoredCodec::Lz4 => ChunkCodec::Lz4,
        }),
        linktypes: row.linktypes,
        first_ts_us: row.first_ts.map(us),
        last_ts_us: row.last_ts.map(us),
        packets: row.packets,
        // Size on disk: known for every member (captured bytes are 0 for unread files).
        bytes: row.file_size,
        state: match row.status {
            ChunkStatus::Ok => "ok",
            ChunkStatus::Truncated => "truncated",
            ChunkStatus::Duplicate => "duplicate",
            ChunkStatus::Ignored => "skipped",
        }
        .to_owned(),
    }
}

pub fn anomaly(entry: AnomalyEntry) -> AnomalyInfo {
    let (detail, reason) = split_reason(detail(entry.detail));
    AnomalyInfo {
        id: Some(entry.id.to_string()),
        code: entry.kind,
        chunk: entry.chunk_id,
        ts_us: entry.ts.map(us),
        detail,
        reason,
    }
}

/// Anomaly of a scan preview (not stored yet).
pub fn anomaly_preview(row: AnomalyRow, fallback_ts: Option<i64>) -> AnomalyInfo {
    let (detail, reason) = split_reason(detail(row.detail));
    AnomalyInfo {
        id: None,
        code: row.kind,
        chunk: row.chunk_id,
        ts_us: row.ts.or(fallback_ts).map(us),
        detail,
        reason,
    }
}

/// Takes the read reason (`reason_code`, `reason_params`, ADR-068) out of anomaly details. A code
/// this build does not know, or details stored before ADR-068, give no reason: the English text
/// (`reason`) stays in the details for the UI to show.
fn split_reason(value: Value) -> (Value, Option<ReadReasonInfo>) {
    let Value::Object(mut map) = value else {
        return (value, None);
    };
    let code = map.remove("reason_code");
    let params = map.remove("reason_params");
    let reason = code.and_then(|code| {
        let code = serde_json::from_value(code).ok()?;
        let params = match params {
            Some(Value::Object(params)) => params,
            _ => serde_json::Map::new(),
        };
        Some(ReadReasonInfo { code, params })
    });
    (Value::Object(map), reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nanoseconds_become_microseconds() {
        assert_eq!(us(1_700_000_000_123_456_789), 1_700_000_000_123_456);
        assert_eq!(us(-1), -1);
        let d =
            detail(serde_json::json!({"gap_ns": 7_000_000_999_i64, "previous": 3, "reason": "x"}));
        assert_eq!(
            d,
            serde_json::json!({"gap_us": 7_000_000, "previous": 3, "reason": "x"})
        );
        assert_eq!(detail(Value::Null), Value::Null);
    }

    #[test]
    fn read_reasons_leave_the_details_and_unknown_codes_fall_back_to_the_text() {
        let row = |detail: Value| AnomalyRow {
            kind: "skipped_record".to_owned(),
            chunk_id: Some(0),
            ts: None,
            detail,
        };
        let known = anomaly_preview(
            row(serde_json::json!({
                "offset": 96,
                "reason": "record length 9 exceeds the 8 byte limit",
                "reason_code": "record_too_long",
                "reason_params": { "len": 9, "limit": 8 },
            })),
            None,
        );
        assert_eq!(
            known.detail,
            serde_json::json!({"offset": 96, "reason": "record length 9 exceeds the 8 byte limit"})
        );
        let reason = known.reason.unwrap();
        assert_eq!(reason.code, crate::contract::ReadReasonCode::RecordTooLong);
        assert_eq!(reason.params["len"], 9);
        // A later version's code: the text remains.
        let later = anomaly_preview(
            row(serde_json::json!({"reason": "new", "reason_code": "from_the_future"})),
            None,
        );
        assert_eq!(later.reason, None);
        assert_eq!(later.detail, serde_json::json!({"reason": "new"}));
        // Stored before ADR-068.
        let old = anomaly_preview(row(serde_json::json!({"reason": "bad length"})), None);
        assert_eq!(old.reason, None);
        assert_eq!(old.detail["reason"], "bad length");
    }
}
