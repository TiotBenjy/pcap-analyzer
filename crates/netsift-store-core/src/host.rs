//! Activity of one host in the tables of a group (host page, P5.12, `docs/specs/hosts.md`,
//! ADR-043): how many records of a protocol name the host in one role, with how many peers, and
//! when. Every group describes its rows with [`ActivitySpec`] and counts them with [`activity`].

use std::net::IpAddr;

use rusqlite::Connection;

use crate::error::Result;
use crate::range::{TimeRange, query_row_ranged};

/// Where the records of one protocol and role of a host are, and how to count them. Every field is
/// a constant SQL fragment of the caller (column names), never input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivitySpec {
    /// Sidebar id of the view that details these records (`dns`, `mqtt`...).
    pub view: &'static str,
    /// Protocol label (`dns`, `http`, `mqtt`...).
    pub protocol: &'static str,
    /// Role of the host: `client`, `server` or `sender`.
    pub role: &'static str,
    /// What is counted: `messages`, `transactions`, `sessions`, `connections`, `dialogs`,
    /// `announcements`, `bindings`.
    pub unit: &'static str,
    pub table: &'static str,
    /// Column holding the address of the host in this role (indexed when the table is large).
    pub ip: &'static str,
    /// Column of the other side (distinct peers).
    pub peer: &'static str,
    /// Count expression (`count(*)`, or a sum for folded rows).
    pub count: &'static str,
    /// Start and end columns of a record (the same column for a point record).
    pub first: &'static str,
    pub last: &'static str,
    /// Extra condition (` AND ...`), or empty.
    pub filter: &'static str,
}

/// Counted activity of one [`ActivitySpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostActivity {
    pub view: &'static str,
    pub protocol: &'static str,
    pub role: &'static str,
    pub unit: &'static str,
    pub count: u64,
    pub peers: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Counts the records of `spec` that name `ip`, whose span overlaps `range` (a point record when
/// its timestamp is inside); `None` when there is none.
pub fn activity(
    conn: &Connection,
    spec: &ActivitySpec,
    ip: IpAddr,
    range: Option<TimeRange>,
) -> Result<Option<HostActivity>> {
    let ranged = range.map_or_else(String::new, |_| {
        format!(" AND {} < ?99 AND {} >= ?98", spec.first, spec.last)
    });
    let sql = format!(
        "SELECT {count}, count(DISTINCT {peer}), min({first}), max({last}) FROM {table} \
         WHERE {ip} = ?1{filter}{ranged}",
        count = spec.count,
        peer = spec.peer,
        first = spec.first,
        last = spec.last,
        table = spec.table,
        ip = spec.ip,
        filter = spec.filter,
    );
    let text = ip.to_string();
    let (count, peers, first, last): (Option<i64>, i64, Option<i64>, Option<i64>) =
        query_row_ranged(conn, &sql, &[&text], range, |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
    let count = count.and_then(|c| u64::try_from(c).ok()).unwrap_or(0);
    let (Some(first_ts), Some(last_ts)) = (first, last) else {
        return Ok(None);
    };
    if count == 0 {
        return Ok(None);
    }
    Ok(Some(HostActivity {
        view: spec.view,
        protocol: spec.protocol,
        role: spec.role,
        unit: spec.unit,
        count,
        peers: u64::try_from(peers).unwrap_or(0),
        first_ts,
        last_ts,
    }))
}

/// [`activity`] of every spec, in their order, the ones without records left out.
pub fn activities(
    conn: &Connection,
    specs: &[ActivitySpec],
    ip: IpAddr,
    range: Option<TimeRange>,
) -> Result<Vec<HostActivity>> {
    let mut out = Vec::new();
    for spec in specs {
        if let Some(a) = activity(conn, spec, ip, range)? {
            out.push(a);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrate::migrate;
    use crate::schema::SESSION_SCHEMA;

    const SPEC: ActivitySpec = ActivitySpec {
        view: "connections",
        protocol: "tcp",
        role: "client",
        unit: "connections",
        table: "flows",
        ip: "src_ip",
        peer: "dst_ip",
        count: "count(*)",
        first: "first_ts",
        last: "last_ts",
        filter: " AND transport = 6",
    };

    #[test]
    fn counts_records_peers_and_span_in_the_range() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &SESSION_SCHEMA).unwrap();
        for (id, dst, first, last, transport) in [
            (1, "10.0.0.2", 10, 20, 6),
            (2, "10.0.0.3", 30, 40, 6),
            (3, "10.0.0.3", 50, 60, 6),
            (4, "10.0.0.4", 70, 80, 17),
        ] {
            conn.execute(
                "INSERT INTO flows (id, transport, src_ip, dst_ip, first_ts, last_ts) \
                 VALUES (?1, ?2, '10.0.0.1', ?3, ?4, ?5)",
                rusqlite::params![id, transport, dst, first, last],
            )
            .unwrap();
        }
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let a = activity(&conn, &SPEC, ip, None).unwrap().unwrap();
        assert_eq!((a.count, a.peers, a.first_ts, a.last_ts), (3, 2, 10, 60));
        let a = activity(&conn, &SPEC, ip, TimeRange::new(35, 51))
            .unwrap()
            .unwrap();
        assert_eq!((a.count, a.peers, a.first_ts, a.last_ts), (2, 1, 30, 60));
        assert_eq!(
            activity(&conn, &SPEC, ip, TimeRange::new(100, 200)).unwrap(),
            None
        );
        assert_eq!(
            activities(&conn, &[SPEC], "10.0.0.2".parse().unwrap(), None).unwrap(),
            []
        );
    }
}
