//! Period, volume, traffic over time and per protocol, source files and anomalies.

use netsift_store::query::{get_meta, read_in_time_order};
use netsift_store::traffic::{self, BucketPlan};
use netsift_store::{Connection, range as store_range};

use super::{Window, count, counts, file_name, label, unsigned};
use crate::Result;
use crate::model::{
    AnomalyLine, ChunkLine, Count, MAX_ANOMALIES, MAX_FILES, ProtocolSeries, SERIES_POINTS,
    SERIES_PROTOCOLS, Sources, TrafficData, Volume,
};

/// Protocol labels kept in the chart before `other`.
const PROTOCOLS_SHOWN: usize = 7;
const NS_PER_SEC: i64 = 1_000_000_000;

fn meta_i64(conn: &Connection, key: &str) -> Result<Option<i64>> {
    Ok(get_meta(conn, key)?.and_then(|v| v.parse().ok()))
}

/// First and last packet of the session (end-of-import statistics, else the chunks).
pub fn session_period(conn: &Connection) -> Result<(Option<i64>, Option<i64>)> {
    let (chunk_first, chunk_last): (Option<i64>, Option<i64>) =
        conn.query_row("SELECT min(first_ts), max(last_ts) FROM chunks", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    Ok((
        meta_i64(conn, "stats.first_ts")?.or(chunk_first),
        meta_i64(conn, "stats.last_ts")?.or(chunk_last),
    ))
}

pub fn volume(conn: &Connection, w: Window) -> Result<Volume> {
    let whole = Window::new(None);
    let chunks = count(conn, "SELECT count(*) FROM chunks", whole)?;
    let anomalies = count(conn, "SELECT count(*) FROM anomalies", whole)?;
    Ok(match w.range {
        None => {
            let (bytes, ts_packets) = traffic::traffic_totals(conn)?;
            let packets = meta_i64(conn, "stats.packets")?
                .map(unsigned)
                .filter(|p| *p > 0)
                .unwrap_or(ts_packets);
            Volume {
                packets,
                bytes,
                flows: count(conn, "SELECT count(*) FROM flows", whole)?,
                hosts: count(conn, "SELECT count(*) FROM hosts", whole)?,
                public_hosts: count(
                    conn,
                    "SELECT count(*) FROM hosts WHERE category = 'public'",
                    whole,
                )?,
                chunks,
                anomalies,
            }
        }
        Some(range) => {
            let (bytes, packets) = traffic::traffic_totals_in(conn, range)?;
            Volume {
                packets,
                bytes,
                flows: store_range::count_active_flows(conn, range)?,
                hosts: store_range::count_active_hosts(conn, range)?,
                public_hosts: count(
                    conn,
                    "SELECT count(*) FROM hosts WHERE category = 'public' \
                     AND first_ts < ?2 AND last_ts >= ?1",
                    w,
                )?,
                chunks,
                anomalies,
            }
        }
    })
}

/// Bytes over time (at most [`SERIES_POINTS`] buckets) and per protocol over the period.
pub fn traffic(
    conn: &Connection,
    w: Window,
    first: Option<i64>,
    last: Option<i64>,
) -> Result<Option<TrafficData>> {
    let Some((first_s, last_s)) = traffic::traffic_bounds(conn)? else {
        return Ok(None);
    };
    let (mut from_s, mut to_s) = (first_s, last_s);
    if let Some(r) = w.range {
        from_s = from_s.max(r.from_ns().div_euclid(NS_PER_SEC));
        to_s = to_s.min(r.to_ns().saturating_sub(1).div_euclid(NS_PER_SEC));
    } else if let Some((a, b)) = first.zip(last) {
        from_s = from_s.min(a.div_euclid(NS_PER_SEC));
        to_s = to_s.max(b.div_euclid(NS_PER_SEC));
    }
    if to_s < from_s {
        return Ok(None);
    }
    let plan = BucketPlan::new(from_s, to_s, SERIES_POINTS)?;
    let mut bytes = vec![0u64; usize::try_from(plan.points).unwrap_or(0)];
    let mut per_proto: Vec<Count> = Vec::new();
    // Bytes per bucket of each protocol label (labels are few: the protocols of the session).
    let mut per_bucket: Vec<Vec<u64>> = Vec::new();
    for b in traffic::resample(conn, &plan)? {
        let index = usize::try_from(b.index).ok().filter(|i| *i < bytes.len());
        if let Some(slot) = index.and_then(|i| bytes.get_mut(i)) {
            *slot = slot.saturating_add(b.bytes);
        }
        let slot = if let Some(p) = per_proto.iter().position(|c| c.label == b.proto) {
            p
        } else {
            per_proto.push(Count::new(b.proto, 0));
            per_bucket.push(vec![0; bytes.len()]);
            per_proto.len() - 1
        };
        if let Some(c) = per_proto.get_mut(slot) {
            c.value = c.value.saturating_add(b.bytes);
        }
        if let Some(v) = index.and_then(|i| per_bucket.get_mut(slot)?.get_mut(i)) {
            *v = v.saturating_add(b.bytes);
        }
    }
    let mut order: Vec<usize> = (0..per_proto.len()).collect();
    order.sort_by(|a, b| {
        let (a, b) = (per_proto.get(*a), per_proto.get(*b));
        let value = |c: Option<&Count>| c.map_or(0, |c| c.value);
        let label = |c: Option<&Count>| c.map(|c| c.label.clone()).unwrap_or_default();
        value(b)
            .cmp(&value(a))
            .then_with(|| label(a).cmp(&label(b)))
    });
    let mut series: Vec<ProtocolSeries> = Vec::new();
    let mut rest = vec![0u64; bytes.len()];
    for (rank, i) in order.iter().enumerate() {
        let (Some(c), Some(values)) = (per_proto.get(*i), per_bucket.get(*i)) else {
            continue;
        };
        if c.value == 0 {
            continue;
        }
        if rank < SERIES_PROTOCOLS && c.label != "other" {
            series.push(ProtocolSeries {
                label: c.label.clone(),
                bytes: values.clone(),
            });
        } else {
            for (r, v) in rest.iter_mut().zip(values) {
                *r = r.saturating_add(*v);
            }
        }
    }
    if rest.iter().any(|v| *v > 0) {
        series.push(ProtocolSeries {
            label: "other".to_owned(),
            bytes: rest,
        });
    }
    per_proto.sort_by(|a, b| b.value.cmp(&a.value).then_with(|| a.label.cmp(&b.label)));
    if per_proto.len() > PROTOCOLS_SHOWN + 1 {
        let rest: u64 = per_proto
            .iter()
            .skip(PROTOCOLS_SHOWN)
            .map(|c| c.value)
            .fold(0, u64::saturating_add);
        per_proto.truncate(PROTOCOLS_SHOWN);
        per_proto.push(Count::new("other", rest));
    }
    Ok(Some(TrafficData {
        start_s: plan.start_s,
        step_s: plan.step_s,
        bytes,
        protocols: per_proto,
        series,
    }))
}

pub fn sources(conn: &Connection) -> Result<Sources> {
    let whole = Window::new(None);
    let mut files = Vec::new();
    {
        let mut stmt = conn.prepare(&format!(
            "SELECT seq, path, format, \
             CASE WHEN codec IS NULL AND compressed <> 0 THEN 'compressed' ELSE codec END, \
             status, packets, file_size, first_ts, last_ts, head_hash FROM chunks ORDER BY id LIMIT {MAX_FILES}"
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            files.push(ChunkLine {
                seq: r.get(0)?,
                name: file_name(&label(r, 1)?),
                format: r.get(2)?,
                codec: r.get(3)?,
                status: r.get(4)?,
                packets: unsigned(r.get(5)?),
                file_size: unsigned(r.get(6)?),
                first_ns: r.get(7)?,
                last_ns: r.get(8)?,
                head_hash: r.get(9)?,
            });
        }
    }
    let mut anomaly_examples = Vec::new();
    {
        let mut stmt = conn.prepare(&format!(
            "SELECT a.kind, a.ts, c.path FROM anomalies a LEFT JOIN chunks c ON c.id = a.chunk_id \
             ORDER BY a.ts IS NULL, a.ts, a.id LIMIT {MAX_ANOMALIES}"
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let path: Option<String> = r.get(2)?;
            anomaly_examples.push(AnomalyLine {
                kind: r.get(0)?,
                ts_ns: r.get(1)?,
                file: path.as_deref().map(file_name),
            });
        }
    }
    let link_types = traffic::linktypes(conn)?;
    Ok(Sources {
        chunks: count(conn, "SELECT count(*) FROM chunks", whole)?,
        chunks_read: count(
            conn,
            "SELECT count(*) FROM chunks WHERE status IN ('ok', 'truncated')",
            whole,
        )?,
        file_bytes: count(conn, "SELECT sum(file_size) FROM chunks", whole)?,
        statuses: counts(
            conn,
            "SELECT status, count(*) FROM chunks GROUP BY status ORDER BY 2 DESC, 1",
            whole,
        )?,
        link_types,
        read_in_time_order: read_in_time_order(conn)?,
        files,
        anomalies: counts(
            conn,
            "SELECT kind, count(*) FROM anomalies GROUP BY kind ORDER BY 2 DESC, 1 LIMIT 50",
            whole,
        )?,
        anomaly_examples,
    })
}
