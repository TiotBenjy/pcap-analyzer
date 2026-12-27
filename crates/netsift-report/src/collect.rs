//! Reads the report model from a session: one step per part (volume, traffic, findings, sources,
//! hosts, each protocol, indicators, credentials), progress after each step, cancellation checked
//! between steps and inside long queries (the caller interrupts the connection, see
//! [`crate::generate`]).
//!
//! Every query is bounded (`LIMIT`, aggregates) and takes the period as its first two parameters,
//! `?1` (start, inclusive) and `?2` (end, exclusive), in nanoseconds; the whole session is
//! `[i64::MIN, i64::MAX)`. Semantics of ADR-030: a point record by its timestamp, a folded item
//! (flow, session, binding) when its span overlaps the period. Source files and anomalies are
//! never filtered.

pub(crate) mod credentials;
mod indicators;
pub(crate) mod modules;
mod overview;
mod traffic;

use std::path::PathBuf;

use netsift_store::{Connection, TimeRange};
use rusqlite::Statement;

use crate::model::{Count, Period, Report, TOP_N};
use crate::options::{ReportOptions, Section};
use crate::{CancelFlag, Progress, ReportError, Result};

/// What the catalog knows about the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInput {
    pub id: String,
    pub name: String,
    pub state: String,
    pub sources: Vec<PathBuf>,
}

/// Period of the queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub from: i64,
    pub to: i64,
    pub range: Option<TimeRange>,
}

impl Window {
    pub fn new(range: Option<TimeRange>) -> Self {
        match range {
            Some(r) => Self {
                from: r.from_ns(),
                to: r.to_ns(),
                range,
            },
            None => Self {
                from: i64::MIN,
                to: i64::MAX,
                range: None,
            },
        }
    }
}

/// Period conditions written by the queries of this crate, the longest first. Over the whole
/// session they are always true and are removed from the text before it is prepared: left in,
/// they lead SQLite to scan a table through a time index (one lookup per row) instead of reading
/// it in order, several times slower on millions of flows.
const PERIOD_TERMS: [&str; 4] = [
    "s.ts >= ?1 AND s.ts < ?2",
    "m.ts >= ?1 AND m.ts < ?2",
    "first_ts < ?2 AND last_ts >= ?1",
    "ts >= ?1 AND ts < ?2",
];

/// The query for the period: as written under a range, without its period conditions over the
/// whole session (they become `1`, and the statement then has no placeholder).
pub(crate) fn sql_for(sql: &str, w: Window) -> std::borrow::Cow<'_, str> {
    if w.range.is_some() || !PERIOD_TERMS.iter().any(|t| sql.contains(t)) {
        return std::borrow::Cow::Borrowed(sql);
    }
    let mut s = sql.to_owned();
    for t in PERIOD_TERMS {
        s = s.replace(t, "1");
    }
    std::borrow::Cow::Owned(s)
}

/// Binds the period to the first placeholders the statement has (`?1`, then `?2`).
fn bind<'s>(stmt: &'s mut Statement<'_>, w: Window) -> rusqlite::Result<rusqlite::Rows<'s>> {
    let all = [w.from, w.to];
    let n = stmt.parameter_count().min(all.len());
    let params: Vec<&dyn rusqlite::ToSql> = all
        .iter()
        .take(n)
        .map(|v| v as &dyn rusqlite::ToSql)
        .collect();
    stmt.query(params.as_slice())
}

pub(crate) fn unsigned(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// One integer (`NULL` reads 0).
pub(crate) fn count(conn: &Connection, sql: &str, w: Window) -> Result<u64> {
    let mut stmt = conn.prepare(&sql_for(sql, w))?;
    let mut rows = bind(&mut stmt, w)?;
    Ok(match rows.next()? {
        Some(row) => unsigned(row.get::<_, Option<i64>>(0)?.unwrap_or(0)),
        None => 0,
    })
}

/// `(label, count)` rows, as many as the query returns (it carries its own `LIMIT`). A `NULL`
/// label reads as empty (rendered as "unknown").
pub(crate) fn counts(conn: &Connection, sql: &str, w: Window) -> Result<Vec<Count>> {
    let mut stmt = conn.prepare(&sql_for(sql, w))?;
    let mut rows = bind(&mut stmt, w)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let label = label(row, 0)?;
        let value = unsigned(row.get::<_, Option<i64>>(1)?.unwrap_or(0));
        out.push(Count::new(crate::model::bounded(&label), value));
    }
    Ok(out)
}

/// Calls `f` on each row of a query for the period, without keeping them (streamed: a caller
/// that keeps a bounded part of the rows uses bounded memory).
pub(crate) fn for_each(
    conn: &Connection,
    sql: &str,
    w: Window,
    mut f: impl FnMut(&rusqlite::Row<'_>) -> Result<()>,
) -> Result<()> {
    let mut stmt = conn.prepare(&sql_for(sql, w))?;
    let mut rows = bind(&mut stmt, w)?;
    while let Some(row) = rows.next()? {
        f(row)?;
    }
    Ok(())
}

/// Rows of a query for the period, mapped one by one (the query bounds them with its `LIMIT`).
pub(crate) fn rows<T>(
    conn: &Connection,
    sql: &str,
    w: Window,
    mut map: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut out = Vec::new();
    for_each(conn, sql, w, |row| {
        out.push(map(row)?);
        Ok(())
    })?;
    Ok(out)
}

/// A grouped top list: `sql` ends with its `GROUP BY`; sorted by count then label, [`TOP_N`] rows.
pub(crate) fn top(conn: &Connection, sql: &str, w: Window) -> Result<Vec<Count>> {
    counts(conn, &format!("{sql} ORDER BY 2 DESC, 1 LIMIT {TOP_N}"), w)
}

/// Text of a column of any type (`NULL`: empty).
pub(crate) fn label(row: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<String> {
    use rusqlite::types::ValueRef;
    Ok(match row.get_ref(i)? {
        ValueRef::Null => String::new(),
        ValueRef::Integer(n) => n.to_string(),
        ValueRef::Real(f) => f.to_string(),
        ValueRef::Text(t) | ValueRef::Blob(t) => String::from_utf8_lossy(t).into_owned(),
    })
}

/// Optional text column, cut to the bounded length.
pub(crate) fn text(row: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<Option<String>> {
    let s = label(row, i)?;
    Ok((!s.is_empty()).then(|| crate::model::bounded(&s)))
}

/// `ip` or `ip:port` (`[ip]:port` for IPv6).
pub(crate) fn endpoint(ip: &str, port: Option<i64>) -> String {
    match port {
        Some(p) if p > 0 => {
            if ip.contains(':') {
                format!("[{ip}]:{p}")
            } else {
                format!("{ip}:{p}")
            }
        }
        _ => ip.to_owned(),
    }
}

/// Name of a file of a path, never the path (a report may leave the machine).
pub(crate) fn file_name(path: &str) -> String {
    let name = path
        .rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or(path);
    crate::model::bounded(name)
}

pub(crate) fn transport_name(proto: i64) -> String {
    match proto {
        6 => "TCP".to_owned(),
        17 => "UDP".to_owned(),
        1 => "ICMP".to_owned(),
        58 => "ICMPv6".to_owned(),
        n => format!("IP {n}"),
    }
}

fn session_meta(session: &SessionInput) -> crate::model::SessionMeta {
    crate::model::SessionMeta {
        id: session.id.clone(),
        name: crate::model::bounded(&session.name),
        state: session.state.clone(),
        sources: session
            .sources
            .iter()
            .take(crate::model::MAX_FILES)
            .map(|p| file_name(&p.to_string_lossy()))
            .collect(),
    }
}

/// Builds the report.
pub(crate) fn build(
    conn: &Connection,
    session: &SessionInput,
    options: &ReportOptions,
    generator: &str,
    cancel: &CancelFlag,
    progress: &mut dyn FnMut(Progress),
) -> Result<Report> {
    let w = Window::new(options.range);
    let sections = options.effective_sections();
    let module_specs: Vec<&modules::Spec> = modules::SPECS
        .iter()
        .filter(|s| options.has(s.module.section()))
        .collect();
    let has = |s: Section| sections.contains(&s);
    let total = 4
        + u32::from(has(Section::Sources))
        + u32::from(has(Section::Traffic) && options.kind == crate::ReportKind::Technical)
        + u32::try_from(module_specs.len()).unwrap_or(0)
        + u32::from(has(Section::Indicators))
        + u32::from(has(Section::Credentials));
    let mut done = 0u32;
    let mut step = |progress: &mut dyn FnMut(Progress)| -> Result<()> {
        if cancel.is_cancelled() {
            return Err(ReportError::Cancelled);
        }
        done += 1;
        progress(Progress {
            done: done.min(total),
            total,
        });
        Ok(())
    };

    let (session_first_ns, session_last_ns) = overview::session_period(conn)?;
    let volume = overview::volume(conn, w)?;
    step(progress)?;
    let traffic = overview::traffic(conn, w, session_first_ns, session_last_ns)?;
    step(progress)?;
    let findings = crate::rules::evaluate(conn, w)?;
    step(progress)?;
    let observed = modules::observed(conn, w)?;
    step(progress)?;
    let sources = if has(Section::Sources) {
        let s = overview::sources(conn)?;
        step(progress)?;
        Some(s)
    } else {
        None
    };
    let hosts = if has(Section::Traffic) && options.kind == crate::ReportKind::Technical {
        let h = traffic::hosts(conn, w)?;
        step(progress)?;
        Some(h)
    } else {
        None
    };
    let mut module_data = Vec::with_capacity(module_specs.len());
    for spec in module_specs {
        module_data.push(modules::read(conn, spec, w)?);
        step(progress)?;
    }
    let indicators = if has(Section::Indicators) {
        let i = indicators::read(conn, w)?;
        step(progress)?;
        Some(i)
    } else {
        None
    };
    let credentials = if has(Section::Credentials) {
        let c = credentials::read(conn, w, options.show_credentials)?;
        step(progress)?;
        Some(c)
    } else {
        None
    };

    Ok(Report {
        kind: options.kind,
        lang: options.lang,
        generator: generator.to_owned(),
        generated_at_ns: options.generated_at_ns,
        session: session_meta(session),
        period: Period {
            session_first_ns,
            session_last_ns,
            range_from_ns: options.range.map(TimeRange::from_ns),
            range_to_ns: options.range.map(TimeRange::to_ns),
        },
        sections,
        show_credentials: options.show_credentials,
        volume,
        traffic,
        findings,
        observed,
        sources,
        hosts,
        modules: module_data,
        indicators,
        credentials,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(endpoint("10.0.0.1", Some(80)), "10.0.0.1:80");
        assert_eq!(endpoint("fe80::1", Some(443)), "[fe80::1]:443");
        assert_eq!(endpoint("10.0.0.1", Some(0)), "10.0.0.1");
        assert_eq!(file_name("/a/b/c.pcapng"), "c.pcapng");
        assert_eq!(file_name("C:\\x\\y.pcap"), "y.pcap");
        assert_eq!(file_name("/a/dir/"), "dir");
        assert_eq!(transport_name(6), "TCP");
        assert_eq!(transport_name(47), "IP 47");
    }

    #[test]
    fn period_terms_are_dropped_over_the_whole_session() {
        let sql = "SELECT 1 FROM t s WHERE a = 1 AND s.ts >= ?1 AND s.ts < ?2 \
                   UNION SELECT 1 FROM f WHERE first_ts < ?2 AND last_ts >= ?1 AND ts >= ?1 AND ts < ?2";
        assert_eq!(
            sql_for(sql, Window::new(None)),
            "SELECT 1 FROM t s WHERE a = 1 AND 1 UNION SELECT 1 FROM f WHERE 1 AND 1"
        );
        let ranged = Window::new(TimeRange::new(1, 2));
        assert_eq!(sql_for(sql, ranged), sql);
        assert_eq!(sql_for("SELECT 1", Window::new(None)), "SELECT 1");
    }
}
