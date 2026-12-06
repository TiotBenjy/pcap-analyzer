//! Section « DNS et web » of the host page (P5.12, `docs/specs/hosts.md`, ADR-043): what one host
//! asked and answered over DNS, HTTP and TLS, read from the tables of the web group by address.
//!
//! Every query reads one host through an index that starts with its address (`dns_messages_pairing`,
//! `dns_messages_responder`, `http_transactions_client` / `_server`, `tls_sessions_client` /
//! `_server_ip`), point records filtered by their timestamp under a range (ADR-030). The names that
//! resolve to the address are found through the full-text index of the answers (`dns_fts`), bounded
//! to the most recent [`MAX_RESOLVED_ROWS`] answers.

use std::net::IpAddr;

use rusqlite::Connection;

use crate::error::Result;
use crate::range::{TimeRange, query_ranged, query_row_ranged};
use netsift_store_core::host::{ActivitySpec, HostActivity, activities};

/// Entries of each top list.
pub const TOP: u32 = 10;
/// Names listed as resolving to the address.
pub const MAX_RESOLVED: u32 = 20;
/// Answers examined for them, most recent first.
pub const MAX_RESOLVED_ROWS: u32 = 2_000;

/// DNS (all of `dns_messages`: DNS, mDNS, LLMNR, NBNS), HTTP and TLS records of one host.
pub const ACTIVITY: &[ActivitySpec] = &[
    ActivitySpec {
        view: "dns",
        protocol: "dns",
        role: "client",
        unit: "messages",
        table: "dns_messages",
        ip: "client_ip",
        peer: "server_ip",
        count: "count(*)",
        first: "ts",
        last: "ts",
        filter: " AND has_query = 1",
    },
    ActivitySpec {
        view: "dns",
        protocol: "dns",
        role: "server",
        unit: "messages",
        table: "dns_messages",
        ip: "coalesce(responder_ip, server_ip)",
        peer: "client_ip",
        count: "count(*)",
        first: "ts",
        last: "ts",
        filter: " AND proto IN ('dns', 'mdns', 'llmnr', 'nbns') AND has_response = 1",
    },
    ActivitySpec {
        view: "http",
        protocol: "http",
        role: "client",
        unit: "transactions",
        table: "http_transactions",
        ip: "client_ip",
        peer: "server_ip",
        count: "count(*)",
        first: "ts",
        last: "ts",
        filter: "",
    },
    ActivitySpec {
        view: "http",
        protocol: "http",
        role: "server",
        unit: "transactions",
        table: "http_transactions",
        ip: "server_ip",
        peer: "client_ip",
        count: "count(*)",
        first: "ts",
        last: "ts",
        filter: "",
    },
    ActivitySpec {
        view: "tls",
        protocol: "tls",
        role: "client",
        unit: "sessions",
        table: "tls_sessions",
        ip: "client_ip",
        peer: "server_ip",
        count: "count(*)",
        first: "ts",
        last: "ts",
        filter: "",
    },
    ActivitySpec {
        view: "tls",
        protocol: "tls",
        role: "server",
        unit: "sessions",
        table: "tls_sessions",
        ip: "server_ip",
        peer: "client_ip",
        count: "count(*)",
        first: "ts",
        last: "ts",
        filter: "",
    },
];

/// A name asked by the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedName {
    pub name: String,
    pub count: u64,
    pub errors: u64,
    /// Query types, sorted (`A`, `AAAA`...).
    pub types: Vec<String>,
}

/// A name whose answer gave the address of the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedName {
    pub name: String,
    /// `dns`, `mdns`, `llmnr` or `nbns`.
    pub proto: String,
    /// Answers seen (among those examined).
    pub count: u64,
}

/// A value and how many records carry it (HTTP host, TLS server name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub name: String,
    pub count: u64,
}

/// Everything the web group knows about one host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostWeb {
    /// Queries sent by the host.
    pub dns_queries: u64,
    /// Distinct names asked.
    pub dns_names: u64,
    /// Queries answered with an error (or never answered).
    pub dns_errors: u64,
    /// The [`TOP`] names asked the most.
    pub asked: Vec<AskedName>,
    /// Names resolving to the address.
    pub resolved: Vec<ResolvedName>,
    /// The [`TOP`] HTTP hosts asked by the host as a client.
    pub http_requested: Vec<Named>,
    /// The [`TOP`] HTTP hosts served by the host.
    pub http_served: Vec<Named>,
    /// The [`TOP`] TLS server names asked by the host as a client.
    pub tls_requested: Vec<Named>,
    /// The [`TOP`] TLS server names served by the host.
    pub tls_served: Vec<Named>,
    pub activity: Vec<HostActivity>,
}

fn u64_of(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// ` AND <col> >= ?98 AND <col> < ?99` under a range.
fn point(range: Option<TimeRange>, col: &str) -> String {
    range.map_or_else(String::new, |_| {
        format!(" AND {col} >= ?98 AND {col} < ?99")
    })
}

/// What the web group knows about `ip`, over `range` when given.
pub fn host_web(conn: &Connection, ip: IpAddr, range: Option<TimeRange>) -> Result<HostWeb> {
    let text = ip.to_string();
    let mut out = HostWeb::default();
    let ts = point(range, "ts");

    let (queries, names, errors): (i64, i64, Option<i64>) = query_row_ranged(
        conn,
        &format!(
            "SELECT count(*), count(DISTINCT qname), sum(is_error) \
             FROM dns_messages WHERE client_ip = ?1 AND has_query = 1{ts}"
        ),
        &[&text],
        range,
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    out.dns_queries = u64_of(queries);
    out.dns_names = u64_of(names);
    out.dns_errors = u64_of(errors.unwrap_or(0));
    out.asked = query_ranged(
        conn,
        &format!(
            "SELECT qname, count(*), sum(is_error), group_concat(DISTINCT qtype) \
             FROM dns_messages WHERE client_ip = ?1 AND has_query = 1 AND qname <> ''{ts} \
             GROUP BY qname ORDER BY 2 DESC, qname LIMIT {TOP}"
        ),
        &[&text],
        range,
        |r| {
            let types: Option<String> = r.get(3)?;
            let mut types: Vec<String> = types
                .unwrap_or_default()
                .split(',')
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
                .collect();
            types.sort_unstable();
            Ok(AskedName {
                name: r.get(0)?,
                count: u64_of(r.get(1)?),
                errors: u64_of(r.get::<_, Option<i64>>(2)?.unwrap_or(0)),
                types,
            })
        },
    )?;
    out.resolved = resolved(conn, &text, range)?;

    let top = |table: &str, ip_col: &str, value: &str| -> Result<Vec<Named>> {
        query_ranged(
            conn,
            &format!(
                "SELECT {value}, count(*) FROM {table} \
                 WHERE {ip_col} = ?1 AND {value} IS NOT NULL AND {value} <> ''{ts} \
                 GROUP BY {value} ORDER BY 2 DESC, {value} LIMIT {TOP}"
            ),
            &[&text],
            range,
            |r| {
                Ok(Named {
                    name: r.get(0)?,
                    count: u64_of(r.get(1)?),
                })
            },
        )
    };
    out.http_requested = top("http_transactions", "client_ip", "host")?;
    out.http_served = top("http_transactions", "server_ip", "host")?;
    out.tls_requested = top("tls_sessions", "client_ip", "sni")?;
    out.tls_served = top("tls_sessions", "server_ip", "sni")?;
    out.activity = activities(conn, ACTIVITY, ip, range)?;
    Ok(out)
}

/// Names whose A, AAAA or NB answers give `text`, by number of answers.
fn resolved(conn: &Connection, text: &str, range: Option<TimeRange>) -> Result<Vec<ResolvedName>> {
    // A phrase on the column of the answer values (trigram: case-insensitive substring); the
    // JSON check keeps exact values only ("10.0.0.1" also matches "10.0.0.10").
    let phrase = format!("answers_text : \"{}\"", text.replace('"', ""));
    let ts = point(range, "m.ts");
    query_ranged(
        conn,
        &format!(
            "SELECT json_extract(a.value, '$.n') AS name, m.proto, count(*) \
             FROM (SELECT rowid AS id FROM dns_fts WHERE dns_fts MATCH ?1 \
                   ORDER BY rowid DESC LIMIT {MAX_RESOLVED_ROWS}) hit \
             JOIN dns_messages m ON m.id = hit.id, json_each(m.answers) a \
             WHERE json_extract(a.value, '$.v') = ?2 \
               AND json_extract(a.value, '$.t') IN ('A', 'AAAA', 'NB'){ts} \
             GROUP BY name, m.proto HAVING name IS NOT NULL AND name <> '' \
             ORDER BY 3 DESC, name, m.proto LIMIT {MAX_RESOLVED}"
        ),
        &[&phrase, &text],
        range,
        |r| {
            Ok(ResolvedName {
                name: r.get(0)?,
                proto: r.get(1)?,
                count: u64_of(r.get(2)?),
            })
        },
    )
}

#[cfg(test)]
mod tests;
