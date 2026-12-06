//! Indicators: public addresses, domain names, TLS fingerprints, certificates and extracted files.

use netsift_store::Connection;
use netsift_store::query::table_analyzed;

use super::{Window, label, text, top, unsigned};
use crate::Result;
use crate::model::{CertificateLine, Count, FileLine, Indicators, IpIndicator, TOP_N};

/// `top` when `table` was analyzed, else empty.
fn top_if(conn: &Connection, table: &str, sql: &str, w: Window) -> Result<Vec<Count>> {
    if table_analyzed(conn, table)? {
        top(conn, sql, w)
    } else {
        Ok(Vec::new())
    }
}

pub fn read(conn: &Connection, w: Window) -> Result<Indicators> {
    Ok(Indicators {
        public_ips: public_ips(conn, w)?,
        dns_names: top_if(
            conn,
            "dns_messages",
            "SELECT lower(qname), count(*) FROM dns_messages \
             WHERE proto = 'dns' AND qname <> '' AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            w,
        )?,
        server_names: top_if(
            conn,
            "tls_sessions",
            "SELECT lower(sni), count(*) FROM tls_sessions \
             WHERE sni IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            w,
        )?,
        http_hosts: top_if(
            conn,
            "http_transactions",
            "SELECT lower(host), count(*) FROM http_transactions \
             WHERE host IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            w,
        )?,
        ja3: top_if(
            conn,
            "tls_sessions",
            "SELECT ja3_hash, count(*) FROM tls_sessions \
             WHERE ja3_hash IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            w,
        )?,
        ja4: top_if(
            conn,
            "tls_sessions",
            "SELECT ja4, count(*) FROM tls_sessions \
             WHERE ja4 IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            w,
        )?,
        certificates: certificates(conn, w)?,
        files: files(conn, w)?,
    })
}

/// Public addresses by bytes of the flows that overlap the period.
fn public_ips(conn: &Connection, w: Window) -> Result<Vec<IpIndicator>> {
    let sql = format!(
        "SELECT h.ip, h.country, (SELECT value FROM json_each(h.names) LIMIT 1), t.bytes \
         FROM (SELECT ip, sum(b) AS bytes FROM ( \
                 SELECT src_ip AS ip, bytes_total AS b FROM flows WHERE first_ts < ?2 AND last_ts >= ?1 \
                 UNION ALL \
                 SELECT dst_ip, bytes_total FROM flows WHERE first_ts < ?2 AND last_ts >= ?1) \
               GROUP BY ip) t \
         JOIN hosts h ON h.ip = t.ip WHERE h.category = 'public' \
         ORDER BY t.bytes DESC, h.ip LIMIT {TOP_N}"
    );
    let mut stmt = conn.prepare(&sql)?;
    let out = stmt
        .query_map([w.from, w.to], |r| {
            Ok(IpIndicator {
                ip: label(r, 0)?,
                country: text(r, 1)?,
                name: text(r, 2)?,
                bytes: unsigned(r.get(3)?),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}

/// Leaf certificates of the TLS sessions of the period, by sessions.
fn certificates(conn: &Connection, w: Window) -> Result<Vec<CertificateLine>> {
    if !table_analyzed(conn, "tls_sessions")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT s.leaf_sha256, c.subject_cn, c.issuer_cn, c.not_after, count(*) \
         FROM tls_sessions s LEFT JOIN tls_certificates c ON c.sha256 = s.leaf_sha256 \
         WHERE s.leaf_sha256 IS NOT NULL AND s.ts >= ?1 AND s.ts < ?2 \
         GROUP BY s.leaf_sha256 ORDER BY 5 DESC, 1 LIMIT {TOP_N}"
    ))?;
    let out = stmt
        .query_map([w.from, w.to], |r| {
            Ok(CertificateLine {
                sha256: label(r, 0)?,
                subject: text(r, 1)?,
                issuer: text(r, 2)?,
                not_after_ns: r.get(3)?,
                sessions: unsigned(r.get(4)?),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}

/// Extracted documents of the period (images excepted), largest first, with the last segment of
/// their URL or path as a name.
fn files(conn: &Connection, w: Window) -> Result<Vec<FileLine>> {
    if !table_analyzed(conn, "documents")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT sha256, uri, format, size FROM documents \
         WHERE first_ts < ?2 AND last_ts >= ?1 ORDER BY size DESC, sha256 LIMIT {TOP_N}"
    ))?;
    let out = stmt
        .query_map([w.from, w.to], |r| {
            let uri = label(r, 1)?;
            let path = uri.split(['?', '#']).next().unwrap_or_default();
            let name = path
                .rsplit('/')
                .find(|s| !s.is_empty())
                .map(crate::model::bounded);
            Ok(FileLine {
                sha256: label(r, 0)?,
                name,
                format: text(r, 2)?,
                size: unsigned(r.get(3)?),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}
