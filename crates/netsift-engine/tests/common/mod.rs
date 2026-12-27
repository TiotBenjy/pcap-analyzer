//! Helpers shared by the engine test binaries: every table of a session as sorted lines, and the
//! difference between two such dumps.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use netsift_store::{Catalog, OpenMode, Session, SessionId};

/// Meta keys that describe the runs rather than the content.
const RUN_META: &[&str] = &[
    "stats.duration_ms",
    "import.source",
    "import.shards",
    "import.appends",
    // Objects charged to the budget: two shards storing the same new content at once both pay.
    "import.blob_bytes",
    // What the import ran with (ADR-069): its own identifier and the time of its schema.
    "import.run_id",
    "import.schema_ns",
];

/// Every table of a session, one sorted line per row (`quote()` of each column), without what
/// depends on the order or the time of the writes: surrogate ids (`INTEGER PRIMARY KEY id` of every
/// table but `flows`, whose id is the frame index of the flow, ADR-022) and the columns that refer
/// to them (or the key of the row referred to: the pair of a DNS message), random public ids of
/// credentials, file locations of the chunks, metadata of the runs. The search indexes (FTS5) are
/// checked against their content tables by [`check_search_indexes`].
pub fn dump(catalog: &Catalog, id: &SessionId) -> BTreeMap<String, Vec<String>> {
    // The check writes nothing, but FTS5 takes its commands on a writable connection only.
    check_search_indexes(&catalog.open_session(id, OpenMode::ReadWrite).unwrap());
    let session = catalog.open_session(id, OpenMode::ReadOnly).unwrap();
    dump_session(&session)
}

pub fn dump_session(session: &Session) -> BTreeMap<String, Vec<String>> {
    let conn = session.conn();
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
             AND name <> 'schema_migrations' AND sql NOT LIKE 'CREATE VIRTUAL%' \
             AND name NOT IN (SELECT name || suffix FROM sqlite_master, \
                 (SELECT '_data' AS suffix UNION SELECT '_idx' UNION SELECT '_content' \
                  UNION SELECT '_docsize' UNION SELECT '_config') \
                 WHERE sql LIKE 'CREATE VIRTUAL%') ORDER BY name",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut out = BTreeMap::new();
    for table in tables {
        let columns: Vec<(String, String, i64)> = conn
            .prepare(&format!(
                "SELECT name, type, pk FROM pragma_table_xinfo('{table}') WHERE hidden = 0"
            ))
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let kept: Vec<String> = columns
            .iter()
            .filter(|(name, ty, pk)| {
                let surrogate = name == "id" && ty == "INTEGER" && *pk == 1 && table != "flows";
                let refers = table == "http_headers" && name == "transaction_id";
                // Random by design (ADR-019), or a property of the copy of the file.
                let volatile = (table == "credentials" && name == "id")
                    || (table == "chunks" && name == "mtime_ns");
                !surrogate && !refers && !volatile
            })
            .map(|(name, _, _)| {
                if table == "chunks" && name == "path" {
                    // File name only: the sets are written in different folders.
                    "quote(replace(path, rtrim(path, replace(path, '/', '')), ''))".to_owned()
                } else if table == "dns_messages" && name == "pair_id" {
                    // The pair referred to, by its key: pair ids are surrogates (a pair created by
                    // an append comes after the existing ones, P6.7).
                    "quote((SELECT p.proto || ' ' || p.client_ip || ' ' || p.server_ip \
                     FROM dns_pairs p WHERE p.id = dns_messages.pair_id))"
                        .to_owned()
                } else {
                    format!("quote(\"{name}\")")
                }
            })
            .collect();
        if kept.is_empty() {
            continue;
        }
        let mut sql = format!("SELECT {} FROM \"{table}\"", kept.join(" || '|' || "));
        if table == "meta" {
            let skipped: Vec<String> = RUN_META.iter().map(|k| format!("'{k}'")).collect();
            write!(sql, " WHERE key NOT IN ({})", skipped.join(", ")).unwrap();
        }
        let mut rows: Vec<String> = conn
            .prepare(&sql)
            .unwrap()
            .query_map([], |r| r.get::<_, Option<String>>(0))
            .unwrap()
            .map(|r| r.unwrap().unwrap_or_default())
            .collect();
        rows.sort();
        out.insert(table, rows);
    }
    out
}

/// Checks every search index (FTS5 with a content table) against its content table: an index
/// built from part of the rows, or that still holds a deleted row, fails (`integrity-check` with
/// rank 1). Returns the tables checked.
pub fn check_search_indexes(session: &Session) -> Vec<String> {
    let conn = session.conn();
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' \
             AND sql LIKE 'CREATE VIRTUAL TABLE%fts5%content%' ORDER BY name",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for table in &tables {
        conn.execute(
            &format!("INSERT INTO \"{table}\" (\"{table}\", rank) VALUES ('integrity-check', 1)"),
            [],
        )
        .unwrap_or_else(|e| panic!("{table}: {e}"));
    }
    tables
}

/// Tables that differ, with the rows found on one side only.
pub fn diff(
    expected: &BTreeMap<String, Vec<String>>,
    actual: &BTreeMap<String, Vec<String>>,
) -> String {
    let mut s = String::new();
    for (table, rows) in expected {
        let other = actual.get(table).cloned().unwrap_or_default();
        if *rows == other {
            continue;
        }
        writeln!(s, "# {table}").unwrap();
        for r in rows.iter().filter(|r| !other.contains(r)) {
            writeln!(s, "- {r}").unwrap();
        }
        for r in other.iter().filter(|r| !rows.contains(r)) {
            writeln!(s, "+ {r}").unwrap();
        }
    }
    s
}
