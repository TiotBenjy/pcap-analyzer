//! Appending chunks to a session (P5.13, ADR-040): importing A then appending B gives the session
//! that importing A and B at once gives, table by table; refusals; cancellation and interrupted
//! runs.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use netsift_capture::chunkset::Opener;
use netsift_capture::{CaptureError, CaptureInfo, PacketSource, RawPacket, ReadWarning, reader};

use netsift_engine::{
    APPEND_FAILED_DETAIL, AppendRefusal, AppendReport, CancelToken, EngineError, IngestOptions,
    IngestReport, append, ingest,
};
use netsift_fixtures::scenarios::{Kind, generate};
use netsift_fixtures::{Naming, Packet, Scenario, SplitBy, SplitOptions, split_to_dir};
use netsift_store::query::get_meta;
use netsift_store::{Catalog, OpenMode, Session, SessionId, SessionState};
use tempfile::TempDir;

const SEC: i64 = 1_000_000_000;
/// Pause between two captures of the same traffic: longer than every state that outlives a flow
/// (TCP timeout 300 s, MQTT-SN sessions asleep for an hour, deadline 1.5 h, inheritance window
/// 1 h, ADR-038), so that nothing continues from one capture to the other.
const GAP: i64 = 7_200 * SEC;

fn options(shards: usize) -> IngestOptions {
    IngestOptions {
        shards: Some(shards),
        ..IngestOptions::default()
    }
}

fn import(catalog: &Catalog, input: &Path, shards: usize) -> IngestReport {
    import_with(catalog, input, &options(shards))
}

fn import_with(catalog: &Catalog, input: &Path, options: &IngestOptions) -> IngestReport {
    ingest(catalog, input, options, &CancelToken::new(), &mut |_| {}).unwrap()
}

fn add(catalog: &Catalog, id: &SessionId, input: &Path, shards: usize) -> AppendReport {
    add_with(catalog, id, input, &options(shards))
}

fn add_with(
    catalog: &Catalog,
    id: &SessionId,
    input: &Path,
    options: &IngestOptions,
) -> AppendReport {
    append(
        catalog,
        id,
        input,
        options,
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap()
}

fn refusal(catalog: &Catalog, id: &SessionId, input: &Path) -> AppendRefusal {
    match append(
        catalog,
        id,
        input,
        &options(2),
        &CancelToken::new(),
        &mut |_| {},
    ) {
        Err(EngineError::AppendRefused(r)) => r,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// `packets` moved `by` nanoseconds later.
fn shifted(packets: Vec<Packet>, by: i64) -> Vec<Packet> {
    packets
        .into_iter()
        .map(|p| Packet {
            ts_ns: p.ts_ns + by,
            ..p
        })
        .collect()
}

/// Writes `packets` as dumpcap chunks into `dir`, a new file at each index of `at`.
fn chunks(dir: &Path, packets: &[Packet], at: Vec<usize>) -> Vec<PathBuf> {
    let opts = SplitOptions::new(SplitBy::At(at), Naming::Dumpcap);
    split_to_dir(dir, packets, &opts).unwrap().1
}

fn copy(files: &[PathBuf], dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    for f in files {
        std::fs::copy(f, dir.join(f.file_name().unwrap())).unwrap();
    }
}

/// Meta keys that describe the runs rather than the content.
const RUN_META: &[&str] = &[
    "stats.duration_ms",
    "import.source",
    "import.shards",
    "import.appends",
];

/// Every table of a session, one sorted line per row (`quote()` of each column), without what
/// depends on the order or the time of the writes: surrogate ids (`INTEGER PRIMARY KEY id` of every
/// table but `flows`, whose id is the frame index of the flow, ADR-022) and the columns that refer
/// to them, random public ids of credentials, file locations of the chunks, metadata of the runs.
fn dump(catalog: &Catalog, id: &SessionId) -> BTreeMap<String, Vec<String>> {
    let session = catalog.open_session(id, OpenMode::ReadOnly).unwrap();
    dump_session(&session)
}

fn dump_session(session: &Session) -> BTreeMap<String, Vec<String>> {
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

/// Tables that differ, with the rows found on one side only.
fn diff(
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

fn meta(catalog: &Catalog, id: &SessionId, key: &str) -> Option<String> {
    let session = catalog.open_session(id, OpenMode::ReadOnly).unwrap();
    get_meta(session.conn(), key).unwrap()
}

fn state(catalog: &Catalog, id: &SessionId) -> SessionState {
    catalog.get(id).unwrap().unwrap().state
}

/// Traffic of every analyzer: demo rounds (NBNS, DNS, HTTP, TLS, SMB, SNMP, FTP) and the
/// showcases of the other views (ARP, Ethernet, SSDP, SIP, Telnet, MQTT, MQTT-SN, IBM MQ, servers,
/// credentials, FTP transfers, images).
fn capture() -> Vec<Packet> {
    let mut packets = first_half(7);
    let span = packets.last().unwrap().ts_ns - packets[0].ts_ns;
    packets.extend(shifted(second_half(7), span + SEC));
    packets
}

/// Demo rounds and the ARP, Ethernet, SSDP, SIP and Telnet showcases.
fn first_half(seed: u64) -> Vec<Packet> {
    let mut sc = Scenario::new().with_seed(seed);
    for round in 0..2 {
        if round > 0 {
            sc.advance(SEC);
        }
        Kind::Demo.append_to(&mut sc);
    }
    let showcases: [fn(&mut Scenario); 5] = [
        |sc| {
            netsift_fixtures::arp::arp_showcase(sc);
        },
        netsift_fixtures::ethernet::ethernet_showcase,
        |sc| {
            netsift_fixtures::ssdp::ssdp_showcase(sc);
        },
        |sc| {
            netsift_fixtures::sip::sip_showcase(sc);
        },
        netsift_fixtures::telnet::telnet_showcase,
    ];
    for show in showcases {
        sc.advance(SEC);
        show(&mut sc);
    }
    sorted(sc)
}

/// The MQTT, MQTT-SN, IBM MQ, servers (DHCP, NTP, Kerberos, LDAP), credentials and FTP showcases and
/// the image gallery: hosts, names and objects that [`first_half`] does not have.
fn second_half(seed: u64) -> Vec<Packet> {
    let mut sc = Scenario::new().with_seed(seed);
    let showcases: [fn(&mut Scenario); 6] = [
        netsift_fixtures::mqtt::mqtt_showcase,
        netsift_fixtures::mqtt_sn::mqtt_sn_showcase,
        netsift_fixtures::ibm_mq::ibm_mq_showcase,
        netsift_fixtures::servers::servers_showcase,
        netsift_fixtures::credentials::credentials_showcase,
        |sc| {
            netsift_fixtures::ftp::ftp_showcase(sc);
        },
    ];
    for show in showcases {
        show(&mut sc);
        sc.advance(SEC);
    }
    netsift_fixtures::images::gallery(&mut sc);
    sorted(sc)
}

fn sorted(sc: Scenario) -> Vec<Packet> {
    let mut packets = sc.into_packets();
    packets.sort_by_key(|p| p.ts_ns);
    packets
}

/// Two captures of the same traffic, the second one starting [`GAP`] after the end of the
/// first: no flow nor session continues from one to the other.
fn two_captures() -> (Vec<Packet>, Vec<Packet>) {
    let a = capture();
    let span = a.last().unwrap().ts_ns - a.first().unwrap().ts_ns;
    let b = shifted(a.clone(), span + GAP);
    (a, b)
}

#[test]
fn importing_a_then_appending_b_equals_importing_both() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (a, b) = two_captures();
    let all: Vec<Packet> = a.iter().chain(&b).cloned().collect();
    let n = a.len();
    let full = tmp.path().join("full");
    let files = chunks(&full, &all, vec![n / 2, n, n + b.len() / 2]);
    assert_eq!(files.len(), 4);

    let reference = import(&catalog, &full, 3);
    assert_eq!(reference.state, SessionState::Ready);
    let expected = dump(&catalog, &reference.session);
    // Every analyzer wrote rows: the comparison covers them all.
    for table in [
        "arp_messages",
        "credentials",
        "dns_pairs",
        "eth_macs",
        "ftp_transfers",
        "http_transactions",
        "mqtt_connections",
        "mqttsn_sessions",
        "mq_connections",
        "network_hosts",
        "objects",
        "server_roles",
        "dhcp_messages",
        "sip_dialogs",
        "smb_announces",
        "ssdp_messages",
        "telnet_sessions",
        "tls_sessions",
        "timeseries_hour",
    ] {
        assert!(
            expected.get(table).is_some_and(|rows| !rows.is_empty()),
            "{table} is empty"
        );
    }

    for shards in [1, 3, 7] {
        // A folder that grows: the first two chunks, then all four (the first two are skipped).
        let growing = tmp.path().join(format!("growing-{shards}"));
        copy(&files[..2], &growing);
        let first = import(&catalog, &growing, shards);
        assert_eq!(first.packets, n as u64);
        copy(&files[2..], &growing);
        let added = add(&catalog, &first.session, &growing, shards);
        assert_eq!(added.chunks_skipped, 2);
        assert_eq!(added.first_chunk, 2);
        assert_eq!(added.first_frame, n as u64);
        assert!(!added.recovered);
        assert_eq!(added.report.state, SessionState::Ready);
        assert_eq!(added.report.packets, b.len() as u64);
        assert_eq!(added.report.chunks_read, 2);
        assert_eq!(added.report.flows, reference.flows);
        assert_eq!(state(&catalog, &first.session), SessionState::Ready);
        let actual = dump(&catalog, &first.session);
        assert!(
            actual == expected,
            "{shards} shards:\n{}",
            diff(&expected, &actual)
        );
        let info = catalog.get(&first.session).unwrap().unwrap();
        assert_eq!(info.source_bytes, reference_bytes(&files));
        assert_eq!(
            meta(&catalog, &first.session, "import.appends").as_deref(),
            Some("1")
        );
    }

    // The new chunks alone, from another folder: same session.
    let first_part = tmp.path().join("first");
    let second_part = tmp.path().join("second");
    copy(&files[..2], &first_part);
    copy(&files[2..], &second_part);
    let first = import(&catalog, &first_part, 2);
    let added = add(&catalog, &first.session, &second_part, 2);
    assert_eq!(added.chunks_skipped, 0);
    let actual = dump(&catalog, &first.session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
    let info = catalog.get(&first.session).unwrap().unwrap();
    assert_eq!(info.sources.len(), 2);
}

fn reference_bytes(files: &[PathBuf]) -> u64 {
    files
        .iter()
        .map(|f| std::fs::metadata(f).unwrap().len())
        .sum()
}

/// `n` MQTT connections left open (no FIN), so that one shard follows 16 and counts the others
/// in `mqtt.connections_unfollowed`.
fn open_mqtt_connections(n: u8) -> Vec<Packet> {
    use netsift_fixtures::mqtt::wire::{ConnectSpec, Mqtt};
    use netsift_fixtures::mqtt::{PORT, mqtt_hosts};
    use netsift_fixtures::scenario::TcpOptions;
    let mut sc = Scenario::new().with_seed(3);
    for i in 0..n {
        let client = netsift_fixtures::Host::v4([2, 0, 0, 0, 1, i], [192, 168, 7, i + 1]);
        let mut s = sc.tcp_open(client, mqtt_hosts::broker(), &TcpOptions::new(PORT));
        s.client_send(&ConnectSpec::v311(&format!("node-{i}")).encode());
        s.server_send(&Mqtt::V311.connack(false, 0, None));
        sc.advance(SEC / 10);
    }
    sc.into_packets()
}

#[test]
fn additive_counters_cumulate_once_per_frame() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let a = open_mqtt_connections(40);
    let b = shifted(a.clone(), 900 * SEC);
    let all: Vec<Packet> = a.iter().chain(&b).cloned().collect();
    let full = tmp.path().join("full");
    let files = chunks(&full, &all, vec![a.len()]);
    let mut opts = options(1);
    opts.analyzers.config_mut().messaging.mqtt.max_connections = 16;
    let reference = import_with(&catalog, &full, &opts);
    let expected = meta(&catalog, &reference.session, "mqtt.connections_unfollowed");
    assert_eq!(expected.as_deref(), Some("48"));

    let first_part = tmp.path().join("first");
    let second_part = tmp.path().join("second");
    copy(&files[..1], &first_part);
    copy(&files[1..], &second_part);
    let first = import_with(&catalog, &first_part, &opts);
    assert_eq!(
        meta(&catalog, &first.session, "mqtt.connections_unfollowed").as_deref(),
        Some("24")
    );
    add_with(&catalog, &first.session, &second_part, &opts);
    assert_eq!(
        meta(&catalog, &first.session, "mqtt.connections_unfollowed"),
        expected
    );
    // Given again, the chunks are skipped: nothing is counted twice.
    assert_eq!(
        refusal(&catalog, &first.session, &second_part),
        AppendRefusal::NothingNew
    );
    assert_eq!(
        meta(&catalog, &first.session, "mqtt.connections_unfollowed"),
        expected
    );
}

fn scalar(catalog: &Catalog, id: &SessionId, sql: &str) -> i64 {
    let session = catalog.open_session(id, OpenMode::ReadOnly).unwrap();
    session.conn().query_row(sql, [], |r| r.get(0)).unwrap()
}

fn index_names(catalog: &Catalog, id: &SessionId) -> Vec<String> {
    let session = catalog.open_session(id, OpenMode::ReadOnly).unwrap();
    session
        .conn()
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn flows_across_the_junction_are_split_in_two() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    // One continuous capture cut in the middle: NBNS (same 5-tuple every second) and the
    // exchanges in progress continue in the second part.
    let all = generate(Kind::Demo, 6, 7);
    let cut = all.len() / 2 + 3;
    let boundary = all[cut].ts_ns;
    let full = tmp.path().join("full");
    let files = chunks(&full, &all, vec![cut]);
    let reference = import(&catalog, &full, 2);
    let across = scalar(
        &catalog,
        &reference.session,
        &format!(
            "SELECT count(*) FROM flows WHERE first_ts < {boundary} AND last_ts >= {boundary}"
        ),
    );
    assert!(across > 0, "the cut must cross flows");

    let first_part = tmp.path().join("first");
    let second_part = tmp.path().join("second");
    copy(&files[..1], &first_part);
    copy(&files[1..], &second_part);
    let first = import(&catalog, &first_part, 2);
    let added = add(&catalog, &first.session, &second_part, 2);
    let id = &first.session;
    // Each flow active on both sides becomes two flows: the first one ends with the session, the
    // second one starts at the first new frame of its 5-tuple (an id from `first_frame` on).
    assert_eq!(
        added.report.flows,
        reference.flows + u64::try_from(across).unwrap()
    );
    let reopened = scalar(
        &catalog,
        id,
        &format!(
            "SELECT count(*) FROM flows WHERE id >= {} AND first_ts = {boundary}",
            added.first_frame
        ),
    );
    assert!(reopened > 0);
    // Per-packet aggregates are those of a single import.
    let expected = dump(&catalog, &reference.session);
    let actual = dump(&catalog, id);
    for table in ["timeseries", "timeseries_minute", "timeseries_hour"] {
        assert_eq!(actual[table], expected[table], "{table}");
    }
    assert_eq!(
        meta(&catalog, id, "stats.packets"),
        meta(&catalog, &reference.session, "stats.packets")
    );
}

#[test]
fn refused_appends_leave_the_session_untouched() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let a = generate(Kind::Demo, 3, 7);
    let span = a.last().unwrap().ts_ns - a[0].ts_ns;
    let dir = tmp.path().join("a");
    let files = chunks(&dir, &a, vec![a.len() / 2]);
    let first = import(&catalog, &dir, 2);
    let id = &first.session;
    let before = dump(&catalog, id);
    let indexes = index_names(&catalog, id);

    let capture = |name: &str, packets: &[Packet]| {
        let path = tmp.path().join(name);
        netsift_fixtures::write_file(&path, packets, &netsift_fixtures::Encoding::pcapng())
            .unwrap();
        path
    };
    // Every chunk already there, from the same folder or from a copy.
    assert_eq!(refusal(&catalog, id, &dir), AppendRefusal::NothingNew);
    assert_eq!(refusal(&catalog, id, &files[1]), AppendRefusal::NothingNew);
    let copies = tmp.path().join("copies");
    copy(&files, &copies);
    assert_eq!(refusal(&catalog, id, &copies), AppendRefusal::NothingNew);
    // Before the session, or starting inside it.
    let earlier = capture(
        "earlier.pcapng",
        &shifted(a.clone(), -10 * span - 100 * SEC),
    );
    assert_eq!(
        refusal(&catalog, id, &earlier),
        AppendRefusal::Earlier {
            name: "earlier.pcapng".into()
        }
    );
    let inside = capture("inside.pcapng", &shifted(a.clone(), span / 2));
    assert_eq!(
        refusal(&catalog, id, &inside),
        AppendRefusal::Overlap {
            name: "inside.pcapng".into()
        }
    );
    // Raw IP only, after the session: another capture.
    let raw: Vec<Packet> = shifted(a.clone(), span + GAP)
        .into_iter()
        .filter(|p| p.data.get(12..14) == Some(&[0x08, 0x00]))
        .map(|p| Packet {
            linktype: netsift_fixtures::LINKTYPE_RAW,
            data: p.data[14..].to_vec(),
            ..p
        })
        .collect();
    let raw = capture("raw.pcapng", &raw);
    assert_eq!(
        refusal(&catalog, id, &raw),
        AppendRefusal::Linktype {
            session: vec![1],
            chunks: vec![101]
        }
    );
    // A chunk read into the session and modified since.
    let mut bytes = std::fs::read(&files[1]).unwrap();
    bytes.extend_from_slice(&[0; 16]);
    std::fs::write(&files[1], bytes).unwrap();
    assert_eq!(
        refusal(&catalog, id, &dir),
        AppendRefusal::Modified {
            name: files[1].file_name().unwrap().to_string_lossy().into_owned()
        }
    );
    // Only ready and incomplete sessions take chunks.
    let later = capture("later.pcapng", &shifted(a.clone(), span + GAP));
    for state in [SessionState::Importing, SessionState::Failed] {
        catalog.set_state(id, state, None).unwrap();
        assert_eq!(
            refusal(&catalog, id, &later),
            AppendRefusal::NotAppendable { state }
        );
    }
    catalog.set_state(id, SessionState::Ready, None).unwrap();

    assert_eq!(dump(&catalog, id), before);
    assert_eq!(index_names(&catalog, id), indexes);
    assert_eq!(state(&catalog, id), SessionState::Ready);
    assert_eq!(catalog.get(id).unwrap().unwrap().sources.len(), 1);
    // The valid capture is still accepted afterwards.
    let added = add(&catalog, id, &later, 2);
    assert_eq!(added.report.state, SessionState::Ready);
    assert_eq!(
        index_names(&catalog, id),
        indexes,
        "deferred indexes restored"
    );
    assert_eq!(meta(&catalog, id, "import.appends").as_deref(), Some("1"));
}

/// Source wrapper that cancels the run once `LIMIT` packets have been read.
struct CancelAfter {
    inner: Box<dyn PacketSource>,
    read: Arc<AtomicU64>,
    cancel: CancelToken,
}

impl PacketSource for CancelAfter {
    fn info(&self) -> &CaptureInfo {
        self.inner.info()
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let packet = self.inner.next_packet()?;
        if packet.is_some() && self.read.fetch_add(1, Ordering::SeqCst) + 1 >= 100 {
            self.cancel.cancel();
        }
        Ok(packet)
    }

    fn bytes_read(&self) -> u64 {
        self.inner.bytes_read()
    }

    fn warnings(&self) -> &[ReadWarning] {
        self.inner.warnings()
    }
}

#[test]
fn a_cancelled_append_keeps_what_it_read() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (a, b) = two_captures();
    let first_part = tmp.path().join("first");
    let second_part = tmp.path().join("second");
    chunks(&first_part, &a, vec![a.len() / 2]);
    let opts =
        SplitOptions::new(SplitBy::Packets(b.len() / 6), Naming::Dumpcap).with_prefix("later");
    split_to_dir(&second_part, &b, &opts).unwrap();
    let first = import(&catalog, &first_part, 2);
    let id = &first.session;
    let indexes = index_names(&catalog, id);

    let cancel = CancelToken::new();
    let opener: Arc<Opener> = {
        let cancel = cancel.clone();
        let read = Arc::new(AtomicU64::new(0));
        Arc::new(move |path: &Path| {
            Ok(Box::new(CancelAfter {
                inner: reader::open(path)?,
                read: read.clone(),
                cancel: cancel.clone(),
            }) as Box<dyn PacketSource>)
        })
    };
    let opts = IngestOptions {
        opener: Some(opener),
        ..options(2)
    };
    let mut calls = 0;
    let added = append(&catalog, id, &second_part, &opts, &cancel, &mut |_| {
        calls += 1;
    })
    .unwrap();
    assert!(calls > 0);
    assert_eq!(added.report.state, SessionState::Incomplete);
    assert!(added.report.packets > 0 && added.report.packets < b.len() as u64);
    assert_eq!(state(&catalog, id), SessionState::Incomplete);
    // Consistent session: next frame after what was read, steps done, indexes back.
    assert_eq!(
        meta(&catalog, id, "import.next_frame"),
        Some((added.first_frame + added.report.packets).to_string())
    );
    assert_eq!(
        meta(&catalog, id, "stats.packets"),
        Some((a.len() as u64 + added.report.packets).to_string())
    );
    assert_eq!(
        meta(&catalog, id, "import.state").as_deref(),
        Some("incomplete")
    );
    let session = catalog.open_session(id, OpenMode::ReadOnly).unwrap();
    assert!(netsift_store::finalize::finalizers_complete(session.conn()).unwrap());
    drop(session);
    assert_eq!(index_names(&catalog, id), indexes);
    // Its chunks are in the session: never read twice.
    assert_eq!(
        refusal(&catalog, id, &second_part),
        AppendRefusal::NothingNew
    );
}

#[test]
fn an_append_that_failed_leaves_the_session_browsable_and_appendable() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let a = generate(Kind::Demo, 3, 7);
    let span = a.last().unwrap().ts_ns - a[0].ts_ns;
    let b = shifted(a.clone(), span + GAP);
    let c = shifted(a.clone(), 2 * (span + GAP));
    let write = |name: &str, packets: &[Packet]| {
        let path = tmp.path().join(name);
        netsift_fixtures::write_file(&path, packets, &netsift_fixtures::Encoding::pcapng())
            .unwrap();
        path
    };
    let first = import(&catalog, &write("a.pcapng", &a), 2);
    let id = &first.session;
    let failing = IngestOptions {
        shards: Some(2),
        record_batch: 1,
        fail_writer_after_records: Some(20),
        ..IngestOptions::default()
    };
    let b_file = write("b.pcapng", &b);
    let err = append(
        &catalog,
        id,
        &b_file,
        &failing,
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::ImportFailed { .. }), "{err}");
    let info = catalog.get(id).unwrap().unwrap();
    assert_eq!(info.state, SessionState::Incomplete);
    assert_eq!(info.state_detail.as_deref(), Some(APPEND_FAILED_DETAIL));

    // The frames of the failed run are numbered (its last rows were written): the next append
    // starts after them, and after every flow id.
    let floor = scalar(&catalog, id, "SELECT max(id) + 1 FROM flows");
    let flows_before = scalar(&catalog, id, "SELECT count(*) FROM flows");
    let added = add(&catalog, id, &write("c.pcapng", &c), 2);
    assert!(added.first_frame >= u64::try_from(floor).unwrap());
    assert_eq!(added.report.state, SessionState::Incomplete);
    let new_flows = scalar(
        &catalog,
        id,
        &format!(
            "SELECT count(*) FROM flows WHERE id >= {}",
            added.first_frame
        ),
    );
    assert!(new_flows > 0);
    assert_eq!(
        scalar(&catalog, id, "SELECT count(*) FROM flows"),
        flows_before + new_flows
    );
    // `b.pcapng` is listed: never read again.
    assert_eq!(refusal(&catalog, id, &b_file), AppendRefusal::NothingNew);
}

#[test]
fn an_append_stopped_by_a_crash_is_recovered_from_the_rows() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let a = generate(Kind::Demo, 3, 7);
    let span = a.last().unwrap().ts_ns - a[0].ts_ns;
    let b = shifted(a.clone(), span + GAP);
    let path = tmp.path().join("a.pcapng");
    netsift_fixtures::write_file(&path, &a, &netsift_fixtures::Encoding::pcapng()).unwrap();
    let first = import(&catalog, &path, 2);
    let id = &first.session;
    // A crash right after an append started and wrote a flow, before its last rows.
    {
        let session = catalog.open_session(id, OpenMode::Append).unwrap();
        netsift_store::append::begin(session.conn(), true).unwrap();
        session
            .conn()
            .execute(
                "INSERT INTO flows (id, transport, src_ip, dst_ip, first_ts, last_ts) \
                 VALUES (?1, 17, '10.9.9.9', '10.9.9.8', ?2, ?2)",
                [
                    i64::try_from(a.len()).unwrap() + 40,
                    a.last().unwrap().ts_ns + SEC,
                ],
            )
            .unwrap();
    }
    catalog
        .set_state(id, SessionState::Importing, None)
        .unwrap();
    assert_eq!(
        netsift_engine::recover_interrupted(&catalog).unwrap(),
        vec![id.clone()]
    );
    assert_eq!(meta(&catalog, id, "import.append_running"), None);

    let later = tmp.path().join("b.pcapng");
    netsift_fixtures::write_file(&later, &b, &netsift_fixtures::Encoding::pcapng()).unwrap();
    let added = add(&catalog, id, &later, 2);
    assert!(added.recovered);
    assert_eq!(added.first_frame, a.len() as u64 + 41);
    assert_eq!(added.report.state, SessionState::Incomplete);
    let session = catalog.open_session(id, OpenMode::ReadOnly).unwrap();
    assert!(netsift_store::finalize::finalizers_complete(session.conn()).unwrap());
}

#[test]
fn findings_at_the_junction_are_those_of_a_single_import() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    // Three captures `GAP` apart; the chunk of the middle one is lost (ring buffer).
    let (a, b) = two_captures();
    let span = b.last().unwrap().ts_ns - a[0].ts_ns;
    let c = shifted(a.clone(), span + GAP);
    let all: Vec<Packet> = a.iter().chain(&b).chain(&c).cloned().collect();
    let full = tmp.path().join("full");
    let files = chunks(&full, &all, vec![a.len(), a.len() + b.len()]);
    std::fs::remove_file(&files[1]).unwrap();
    let reference = import(&catalog, &full, 2);
    let expected = dump(&catalog, &reference.session);
    let kinds = |d: &BTreeMap<String, Vec<String>>| -> Vec<String> {
        d["anomalies"]
            .iter()
            .map(|r| r.split('|').next().unwrap().to_owned())
            .collect()
    };
    assert_eq!(kinds(&expected), ["'missing_sequence'", "'time_gap'"]);

    let first_part = tmp.path().join("first");
    let third_part = tmp.path().join("third");
    copy(&files[..1], &first_part);
    copy(&files[2..], &third_part);
    let first = import(&catalog, &first_part, 2);
    let added = add(&catalog, &first.session, &third_part, 2);
    assert_eq!(added.report.anomalies, 2);
    let actual = dump(&catalog, &first.session);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}

#[test]
fn chunks_bringing_new_hosts_names_and_objects_equal_a_single_import() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    // B has hosts, DNS and DHCP names, credentials and extracted objects that A has not.
    let a = first_half(3);
    let span = a.last().unwrap().ts_ns - a[0].ts_ns;
    let b = shifted(second_half(5), span + GAP);
    let all: Vec<Packet> = a.iter().chain(&b).cloned().collect();
    let full = tmp.path().join("full");
    let files = chunks(&full, &all, vec![a.len()]);
    let reference = import(&catalog, &full, 3);
    let expected = dump(&catalog, &reference.session);
    for table in [
        "dhcp_messages",
        "objects",
        "credentials",
        "mqtt_connections",
    ] {
        assert!(!expected[table].is_empty(), "{table} is empty");
    }

    let first_part = tmp.path().join("first");
    let second_part = tmp.path().join("second");
    copy(&files[..1], &first_part);
    copy(&files[1..], &second_part);
    let first = import(&catalog, &first_part, 3);
    let id = &first.session;
    let before = dump(&catalog, id);
    assert_eq!(before["dhcp_messages"], Vec::<String>::new());
    for table in ["hosts", "objects", "credentials", "dns_messages"] {
        assert!(before[table].len() < expected[table].len(), "{table}");
    }
    add(&catalog, id, &second_part, 3);
    let actual = dump(&catalog, id);
    assert!(actual == expected, "{}", diff(&expected, &actual));
}

/// Source wrapper that opens the session like a view would, once, while the append reads.
struct OpenDuring {
    inner: Box<dyn PacketSource>,
    opened: Arc<std::sync::Mutex<Option<(PathBuf, bool)>>>,
}

impl PacketSource for OpenDuring {
    fn info(&self) -> &CaptureInfo {
        self.inner.info()
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let mut opened = self.opened.lock().unwrap();
        if let Some((dir, false)) = opened.clone() {
            // The steps are pending: an opening must not run them before the writer ends.
            let session = Session::open_finished(
                &dir,
                netsift_store::Upgrade::Apply,
                netsift_store::finalize::SESSION_FINALIZERS,
            )
            .unwrap();
            assert!(!netsift_store::finalize::finalizers_complete(session.conn()).unwrap());
            *opened = Some((dir, true));
        }
        drop(opened);
        self.inner.next_packet()
    }

    fn bytes_read(&self) -> u64 {
        self.inner.bytes_read()
    }

    fn warnings(&self) -> &[ReadWarning] {
        self.inner.warnings()
    }
}

#[test]
fn a_session_opened_during_an_append_keeps_its_steps_for_the_writer() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let (a, b) = two_captures();
    let all: Vec<Packet> = a.iter().chain(&b).cloned().collect();
    let full = tmp.path().join("full");
    let files = chunks(&full, &all, vec![a.len()]);
    let reference = import(&catalog, &full, 2);
    let expected = dump(&catalog, &reference.session);

    let first_part = tmp.path().join("first");
    let second_part = tmp.path().join("second");
    copy(&files[..1], &first_part);
    copy(&files[1..], &second_part);
    let first = import(&catalog, &first_part, 2);
    let id = &first.session;
    let opened = Arc::new(std::sync::Mutex::new(Some((
        catalog.session_dir(id),
        false,
    ))));
    let opener: Arc<Opener> = {
        let opened = Arc::clone(&opened);
        Arc::new(move |path: &Path| {
            Ok(Box::new(OpenDuring {
                inner: reader::open(path)?,
                opened: Arc::clone(&opened),
            }) as Box<dyn PacketSource>)
        })
    };
    let opts = IngestOptions {
        opener: Some(opener),
        ..options(2)
    };
    add_with(&catalog, id, &second_part, &opts);
    assert_eq!(opened.lock().unwrap().as_ref().map(|o| o.1), Some(true));
    // The steps ran over the whole session, once the writer was done.
    let actual = dump(&catalog, id);
    assert!(actual == expected, "{}", diff(&expected, &actual));
    assert_eq!(meta(&catalog, id, "import.append_running"), None);
}
