//! Hosts, conversations, flows, servers and open ports.
//!
//! Over the whole session, the tables folded at the end of the import answer (`host_traffic`,
//! `conversations`); over a range, the flows that overlap it are summed (one scan, grouped by
//! SQLite: memory bounded by the number of hosts or pairs, as in the range databases of ADR-030).

use netsift_store::Connection;

use super::{Window, count, endpoint, label, text, top, transport_name, unsigned};
use crate::Result;
use crate::model::{ConversationLine, FlowLine, HostLine, HostsData, PortLine, ServerLine, TOP_N};

/// Flow overlaps the period.
const FLOW_OVERLAP: &str = "first_ts < ?2 AND last_ts >= ?1";

pub fn hosts(conn: &Connection, w: Window) -> Result<HostsData> {
    let top_hosts = top_hosts(conn, w)?;
    Ok(HostsData {
        categories: top(
            conn,
            "SELECT coalesce(category, ''), count(*) FROM hosts \
             WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            w,
        )?,
        countries: top(
            conn,
            "SELECT country, count(*) FROM hosts WHERE country IS NOT NULL AND country <> '' \
             AND first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            w,
        )?,
        top_hosts,
        conversations: conversations(conn, w)?,
        flows: flows(conn, w)?,
        app_protocols: top(
            conn,
            &format!(
                "SELECT coalesce(app_proto, ''), count(*) FROM flows WHERE {FLOW_OVERLAP} GROUP BY 1"
            ),
            w,
        )?,
        servers: servers(conn, w)?,
        open_ports: open_ports(conn, w)?,
        open_port_count: count(
            conn,
            "SELECT count(*) FROM open_ports WHERE first_ts < ?2 AND last_ts >= ?1",
            w,
        )?,
    })
}

/// First name, country and category of an address (`hosts`, primary key).
fn host_info(
    conn: &Connection,
    ip: &str,
) -> Result<(Option<String>, Option<String>, Option<String>)> {
    let mut stmt = conn.prepare_cached(
        "SELECT (SELECT value FROM json_each(names) LIMIT 1), country, category FROM hosts \
         WHERE ip = ?1",
    )?;
    let mut rows = stmt.query([ip])?;
    Ok(match rows.next()? {
        Some(r) => (text(r, 0)?, text(r, 1)?, text(r, 2)?),
        None => (None, None, None),
    })
}

fn top_hosts(conn: &Connection, w: Window) -> Result<Vec<HostLine>> {
    let sql = if w.range.is_none() {
        format!(
            "SELECT ip, bytes_sent, bytes_received FROM host_traffic \
             ORDER BY bytes_sent + bytes_received DESC, ip LIMIT {TOP_N}"
        )
    } else {
        format!(
            "SELECT ip, sum(sent), sum(received) FROM ( \
               SELECT src_ip AS ip, bytes_fwd AS sent, bytes_rev AS received FROM flows WHERE {FLOW_OVERLAP} \
               UNION ALL \
               SELECT dst_ip, bytes_rev, bytes_fwd FROM flows WHERE {FLOW_OVERLAP}) \
             GROUP BY ip ORDER BY sum(sent) + sum(received) DESC, ip LIMIT {TOP_N}"
        )
    };
    let mut out = Vec::new();
    let mut stmt = conn.prepare(&sql)?;
    let rows: Vec<(String, i64, i64)> = if w.range.is_none() {
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?
    } else {
        stmt.query_map([w.from, w.to], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    for (ip, sent, received) in rows {
        let (name, country, category) = host_info(conn, &ip)?;
        out.push(HostLine {
            ip,
            name,
            country,
            category,
            bytes_sent: unsigned(sent),
            bytes_received: unsigned(received),
        });
    }
    Ok(out)
}

fn conversations(conn: &Connection, w: Window) -> Result<Vec<ConversationLine>> {
    let sql = if w.range.is_none() {
        format!(
            "SELECT src_ip, dst_ip, bytes_total, packets_total, flows FROM conversations \
             ORDER BY bytes_total DESC, id LIMIT {TOP_N}"
        )
    } else {
        format!(
            "SELECT src_ip, dst_ip, sum(bytes_total), sum(packets_total), count(*) FROM flows \
             WHERE {FLOW_OVERLAP} GROUP BY src_ip, dst_ip \
             ORDER BY 3 DESC, 1, 2 LIMIT {TOP_N}"
        )
    };
    let mut stmt = conn.prepare(&sql)?;
    let map = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ConversationLine> {
        Ok(ConversationLine {
            client: label(r, 0)?,
            server: label(r, 1)?,
            bytes: unsigned(r.get(2)?),
            packets: unsigned(r.get(3)?),
            flows: unsigned(r.get(4)?),
        })
    };
    let out = if w.range.is_none() {
        stmt.query_map([], map)?.collect::<rusqlite::Result<_>>()?
    } else {
        stmt.query_map([w.from, w.to], map)?
            .collect::<rusqlite::Result<_>>()?
    };
    Ok(out)
}

fn flows(conn: &Connection, w: Window) -> Result<Vec<FlowLine>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT id, transport, src_ip, src_port, dst_ip, dst_port, app_proto, bytes_total, \
         packets_total, first_ts, last_ts FROM flows WHERE {FLOW_OVERLAP} \
         ORDER BY bytes_total DESC, id LIMIT {TOP_N}"
    ))?;
    let out = stmt
        .query_map([w.from, w.to], |r| {
            Ok(FlowLine {
                id: unsigned(r.get(0)?),
                transport: transport_name(r.get(1)?),
                client: endpoint(&label(r, 2)?, r.get(3)?),
                server: endpoint(&label(r, 4)?, r.get(5)?),
                app_proto: text(r, 6)?,
                bytes: unsigned(r.get(7)?),
                packets: unsigned(r.get(8)?),
                first_ns: r.get(9)?,
                last_ns: r.get(10)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}

/// Infrastructure servers (Servers view roles) active in the period, at most [`TOP_N`] per role.
fn servers(conn: &Connection, w: Window) -> Result<Vec<ServerLine>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT role, ip FROM ( \
           SELECT role, ip, sum(count) AS n, \
                  row_number() OVER (PARTITION BY role ORDER BY sum(count) DESC, ip) AS k \
           FROM server_evidence WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY role, ip) \
         WHERE k <= {TOP_N} ORDER BY role, k"
    ))?;
    let rows: Vec<(String, String)> = stmt
        .query_map([w.from, w.to], |r| Ok((label(r, 0)?, label(r, 1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::with_capacity(rows.len());
    for (role, ip) in rows {
        let (name, _, _) = host_info(conn, &ip)?;
        out.push(ServerLine { role, ip, name });
    }
    Ok(out)
}

fn open_ports(conn: &Connection, w: Window) -> Result<Vec<PortLine>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT ip, transport, port, service, detected, banner FROM open_ports \
         WHERE first_ts < ?2 AND last_ts >= ?1 \
         ORDER BY port, transport, ip LIMIT {}",
        TOP_N * 2
    ))?;
    let out = stmt
        .query_map([w.from, w.to], |r| {
            Ok(PortLine {
                ip: label(r, 0)?,
                transport: transport_name(r.get(1)?),
                port: u16::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                service: text(r, 3)?,
                detected: text(r, 4)?,
                banner: text(r, 5)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}
