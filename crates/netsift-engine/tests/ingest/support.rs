//! Helpers shared by the end-to-end import tests: traffic, imports, table renderings.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use netsift_engine::{CancelToken, IngestOptions, IngestReport, ingest};
use netsift_fixtures::scenarios::{Kind, generate};
use netsift_fixtures::{Encoding, Naming, Packet, SplitBy, SplitOptions, split_to_dir};
use netsift_store::{Catalog, OpenMode, Session, SessionState};

/// Mixed traffic (NBNS, DNS v4/v6, HTTP with an image, TLS, SMB browser, SNMP, FTP), 8 rounds
/// one second apart.
pub fn traffic() -> Vec<Packet> {
    generate(Kind::Demo, 8, 7)
}

/// Comparable content of the tables produced by the analyzers, one line per row.
#[derive(Debug, PartialEq, Eq)]
pub struct Tables {
    pub timeseries: Vec<String>,
    pub hosts: Vec<String>,
    pub flows: Vec<String>,
}

impl Tables {
    pub fn render(&self) -> String {
        let mut s = String::new();
        for (name, rows) in [
            ("timeseries", &self.timeseries),
            ("hosts", &self.hosts),
            ("flows", &self.flows),
        ] {
            writeln!(s, "# {name} ({} rows)", rows.len()).unwrap();
            for r in rows {
                s.push_str(r);
                s.push('\n');
            }
        }
        s
    }
}

pub fn rows(session: &Session, sql: &str) -> Vec<String> {
    let mut stmt = session.conn().prepare(sql).unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

pub fn tables(catalog: &Catalog, report: &IngestReport) -> Tables {
    let session = catalog
        .open_session(&report.session, OpenMode::ReadOnly)
        .unwrap();
    let conn = &session;
    Tables {
        timeseries: rows(
            conn,
            "SELECT bucket_s || ' ' || proto || ' bytes=' || bytes || ' packets=' || packets \
             FROM timeseries ORDER BY bucket_s, proto",
        ),
        hosts: rows(
            conn,
            "SELECT ip || ' macs=' || macs || ' names=' || names || ' country=' || \
             coalesce(country, '-') || ' category=' || coalesce(category, '-') || ' ' || \
             first_ts || '..' || last_ts FROM hosts ORDER BY ip",
        ),
        flows: rows(
            conn,
            "SELECT id || ' ' || transport || ' ' || src_ip || ':' || src_port || ' -> ' || \
             dst_ip || ':' || dst_port || ' ' || first_ts || '..' || last_ts || \
             ' fwd=' || packets_fwd || '/' || bytes_fwd || ' rev=' || packets_rev || '/' || \
             bytes_rev || ' app=' || coalesce(app_proto, '-') || ' tcp=' || \
             coalesce(tcp_state, '-') FROM flows ORDER BY id",
        ),
    }
}

pub fn scalar(catalog: &Catalog, report: &IngestReport, sql: &str) -> i64 {
    let session = catalog
        .open_session(&report.session, OpenMode::ReadOnly)
        .unwrap();
    session.conn().query_row(sql, [], |r| r.get(0)).unwrap()
}

pub fn n(v: usize) -> i64 {
    i64::try_from(v).unwrap()
}

pub fn options(shards: usize) -> IngestOptions {
    IngestOptions {
        shards: Some(shards),
        ..IngestOptions::default()
    }
}

pub fn run(catalog: &Catalog, input: &Path, options: &IngestOptions) -> IngestReport {
    ingest(catalog, input, options, &CancelToken::new(), &mut |_| {}).unwrap()
}

pub fn state(catalog: &Catalog, report: &IngestReport) -> SessionState {
    catalog.get(&report.session).unwrap().unwrap().state
}

/// Writes `packets` as chunks of at most 16 KiB.
pub fn split(
    dir: &Path,
    packets: &[Packet],
    naming: Naming,
    encodings: Vec<Encoding>,
) -> Vec<PathBuf> {
    let opts = SplitOptions::new(SplitBy::Size(16 * 1024), naming).with_encodings(encodings);
    split_to_dir(dir, packets, &opts).unwrap().1
}
