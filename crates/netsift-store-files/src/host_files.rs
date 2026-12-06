//! Section « Fichiers » of the host page (P5.12, `docs/specs/hosts.md`, ADR-043): the extracted
//! files that one host received or sent, and its SMB and FTP sessions, read from the tables of the
//! files group by address.
//!
//! `objects` (one row per content, first occurrence) and the session tables are small next to the
//! flows: they are read whole, under a range by overlap of their span (ADR-030).

use std::net::IpAddr;

use rusqlite::Connection;

use crate::error::Result;
use crate::objects::{COLUMNS, FROM, ObjectRow};
use crate::range::{TimeRange, and_overlap, query_ranged, query_row_ranged};
use netsift_store_core::host::{ActivitySpec, HostActivity, activities};

/// Most recent files listed.
pub const RECENT: u32 = 10;

/// SMB sessions and announcements, FTP sessions of one host.
pub const ACTIVITY: &[ActivitySpec] = &[
    ActivitySpec {
        view: "smb",
        protocol: "smb",
        role: "client",
        unit: "sessions",
        table: "smb_sessions",
        ip: "client_ip",
        peer: "server_ip",
        count: "count(*)",
        first: "first_ts",
        last: "last_ts",
        filter: "",
    },
    ActivitySpec {
        view: "smb",
        protocol: "smb",
        role: "server",
        unit: "sessions",
        table: "smb_sessions",
        ip: "server_ip",
        peer: "client_ip",
        count: "count(*)",
        first: "first_ts",
        last: "last_ts",
        filter: "",
    },
    ActivitySpec {
        view: "smb",
        protocol: "netbios",
        role: "sender",
        unit: "announcements",
        table: "smb_announces",
        ip: "src_ip",
        peer: "dst_name",
        count: "sum(announce_count)",
        first: "first_ts",
        last: "last_ts",
        filter: "",
    },
    ActivitySpec {
        view: "ftp",
        protocol: "ftp",
        role: "client",
        unit: "sessions",
        table: "ftp_sessions",
        ip: "client_ip",
        peer: "server_ip",
        count: "count(*)",
        first: "first_ts",
        last: "last_ts",
        filter: "",
    },
    ActivitySpec {
        view: "ftp",
        protocol: "ftp",
        role: "server",
        unit: "sessions",
        table: "ftp_sessions",
        ip: "server_ip",
        peer: "client_ip",
        count: "count(*)",
        first: "first_ts",
        last: "last_ts",
        filter: "",
    },
];

/// What the files group knows about one host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostFiles {
    /// Extracted images whose transfer involved the host (client or server).
    pub images: u64,
    /// Other extracted files (Documents).
    pub others: u64,
    /// Size of all of them.
    pub bytes: u64,
    /// The [`RECENT`] most recent, first seen last first.
    pub recent: Vec<ObjectRow>,
    pub activity: Vec<HostActivity>,
}

/// Files and file-sharing sessions of `ip`, over `range` when given.
pub fn host_files(conn: &Connection, ip: IpAddr, range: Option<TimeRange>) -> Result<HostFiles> {
    let text = ip.to_string();
    let overlap = and_overlap(range, "o.first_ts", "o.last_ts");
    let (images, others, bytes): (Option<i64>, Option<i64>, i64) = query_row_ranged(
        conn,
        &format!(
            "SELECT sum(o.mime LIKE 'image/%'), sum(o.mime NOT LIKE 'image/%'), \
             CAST(min(total(o.size), 9223372036854775807.0) AS INTEGER) FROM objects o \
             WHERE (o.client_ip = ?1 OR o.server_ip = ?1){overlap}"
        ),
        &[&text],
        range,
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let recent = query_ranged(
        conn,
        &format!(
            "SELECT {COLUMNS} FROM {FROM} WHERE (o.client_ip = ?1 OR o.server_ip = ?1){overlap} \
             ORDER BY o.first_ts DESC, o.id DESC LIMIT {RECENT}"
        ),
        &[&text],
        range,
        ObjectRow::from_row,
    )?;
    let count = |v: Option<i64>| v.and_then(|v| u64::try_from(v).ok()).unwrap_or(0);
    Ok(HostFiles {
        images: count(images),
        others: count(others),
        bytes: u64::try_from(bytes).unwrap_or(0),
        recent,
        activity: activities(conn, ACTIVITY, ip, range)?,
    })
}

#[cfg(test)]
mod tests {
    use rusqlite::params;

    use super::*;
    use crate::migrate::migrate;
    use crate::schema::SESSION_SCHEMA;

    const HOST: &str = "192.168.1.10";

    fn db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &SESSION_SCHEMA).unwrap();
        conn
    }

    fn object(conn: &Connection, id: i64, mime: &str, client: &str, server: &str, ts: i64) {
        conn.execute(
            "INSERT INTO objects (id, sha256, size, mime, occurrences, first_ts, last_ts, flow_id, \
             seq, client_ip, server_ip, server_port, uri, source) \
             VALUES (?1, printf('%064d', ?1), 100 * ?1, ?2, 1, ?6, ?6, ?1, 0, ?3, ?4, 80, ?5, 'http')",
            params![id, mime, client, server, format!("/file{id}"), ts],
        )
        .unwrap();
    }

    #[test]
    fn files_of_either_side_and_sessions() {
        let conn = db();
        object(&conn, 1, "image/png", HOST, "10.0.0.1", 10);
        object(&conn, 2, "application/pdf", HOST, "10.0.0.1", 20);
        object(&conn, 3, "application/zip", "10.0.0.2", HOST, 30);
        object(&conn, 4, "image/gif", "10.0.0.2", "10.0.0.3", 40);
        conn.execute(
            "INSERT INTO smb_sessions (flow_id, client_ip, server_ip, first_ts, last_ts) \
             VALUES (1, ?1, '10.0.0.5', 5, 50), (2, ?1, '10.0.0.5', 60, 70)",
            [HOST],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO smb_announces (src_ip, server_name, dst_name, announce_count, first_ts, \
             last_ts) VALUES (?1, 'LAPTOP', 'WORKGROUP<1d>', 12, 0, 100)",
            [HOST],
        )
        .unwrap();

        let f = host_files(&conn, HOST.parse().unwrap(), None).unwrap();
        assert_eq!((f.images, f.others, f.bytes), (1, 2, 600));
        let ids: Vec<i64> = f.recent.iter().map(|o| o.id).collect();
        assert_eq!(ids, [3, 2, 1]);
        let rows: Vec<_> = f
            .activity
            .iter()
            .map(|a| (a.protocol, a.role, a.count, a.peers))
            .collect();
        assert_eq!(
            rows,
            [("smb", "client", 2, 1), ("netbios", "sender", 12, 1)]
        );

        let f = host_files(&conn, HOST.parse().unwrap(), TimeRange::new(15, 25)).unwrap();
        assert_eq!((f.images, f.others, f.bytes), (0, 1, 200));
        assert_eq!(f.activity[0].count, 1);
        let none = host_files(&conn, "10.9.9.9".parse().unwrap(), None).unwrap();
        assert_eq!(none, HostFiles::default());
    }
}
