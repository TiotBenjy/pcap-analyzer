//! IBM MQ: connections, operations, objects, secrets and the channel of TLS sessions are the same
//! on any shard count and chunking.

use netsift_engine::IngestReport;
use netsift_fixtures::{Encoding, Naming, Scenario, write_file};
use netsift_store::{Catalog, OpenMode};
use tempfile::TempDir;

use crate::support::{options, rows, run, scalar, split, traffic};

/// IBM MQ connections are followed by the shard of their TCP connection: connections, stored
/// operations (compared by `(flow_id, seq)`, never by `id`, which depends on the order of the
/// shards' writes), object aggregates, secrets and `tls_sessions.mq_channel` are the same with
/// one file or chunks, and with 1, 4 or 7 shards.
#[test]
fn ibm_mq_tables_are_the_same_on_any_shard_count_and_chunking() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut sc = Scenario::new();
    netsift_fixtures::ibm_mq::ibm_mq_showcase(&mut sc);
    let mut packets = traffic();
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);

    let single = tmp.path().join("ibm_mq.pcapng");
    write_file(&single, &packets, &Encoding::pcapng()).unwrap();
    let reference = run(&catalog, &single, &options(1));
    let dir = tmp.path().join("chunks");
    split(&dir, &packets, Naming::Dumpcap, vec![Encoding::pcap()]);

    let dump = |report: &IngestReport| {
        let session = catalog
            .open_session(&report.session, OpenMode::ReadOnly)
            .unwrap();
        let mut out = rows(
            &session,
            "SELECT flow_id || ' ' || client_ip || ' -> ' || server_ip || ':' || server_port || ' ' \
             || kind || ' ' || coalesce(channel, '-') || ' ' || coalesce(qmgr, '-') || ' ' || \
             coalesce(user_id, '-') || ' ' || coalesce(login, '-') || ' ' || end_kind || ' ' || \
             calls || ' ' || puts || '/' || gets || ' ' || put_bytes || ' ' || stored_operations \
             || ' ' || bytes_c2s || '/' || bytes_s2c || ' ' || partial || ' ' || \
             coalesce(platform, '-') || ' ' || other_segments FROM mq_connections ORDER BY flow_id",
        );
        out.extend(rows(
            &session,
            "SELECT flow_id || ' ' || seq || ' ' || ts || ' ' || coalesce(reply_ts, '-') || ' ' || \
             call || ' ' || coalesce(call_name, '-') || ' ' || coalesce(object_name, '-') || ' ' || \
             coalesce(object_source, '-') || ' ' || coalesce(rc, '-') || ' ' || \
             coalesce(msg_dir, '-') || ' ' || coalesce(msg_len, '-') || ' ' || \
             coalesce(msg_seen, '-') || ' ' || coalesce(excerpt_text, '-') \
             FROM mq_operations ORDER BY flow_id, seq",
        ));
        out.extend(rows(
            &session,
            "SELECT flow_id || ' ' || object_qmgr || ' ' || object_name || ' ' || opens || ' ' || \
             puts || ' ' || gets || ' ' || put_bytes || ' ' || formats FROM mq_objects \
             ORDER BY flow_id, object_qmgr, object_name",
        ));
        out.extend(rows(
            &session,
            "SELECT flow_id || ' ' || password FROM mq_connect_secrets ORDER BY flow_id",
        ));
        out.extend(rows(
            &session,
            "SELECT id || ' ' || coalesce(mq_channel, '-') FROM tls_sessions ORDER BY id",
        ));
        out
    };
    let want = dump(&reference);
    assert_eq!(
        scalar(&catalog, &reference, "SELECT count(*) FROM mq_connections"),
        16
    );
    assert!(want.iter().any(|l| l.ends_with(" TO.QM2")), "{want:?}");
    assert!(
        want.iter()
            .any(|l| l.contains("MQPUT ORDERS.BULK handle 0 put 2600 2600")),
        "{want:?}"
    );
    for shards in [1, 4, 7] {
        let chunked = run(&catalog, &dir, &options(shards));
        assert_eq!(dump(&chunked), want, "{shards} shards");
    }
    // Credentials of IBM MQ: 11 user ID data and 2 security parameters in the showcase; the
    // repeated refusals with different passwords stay apart.
    assert_eq!(
        scalar(
            &catalog,
            &reference,
            "SELECT count(*) FROM credentials WHERE protocol = 'ibm-mq'"
        ),
        13
    );
}
