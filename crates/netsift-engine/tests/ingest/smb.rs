//! SMB: a session cut between chunks, and the files it carries, are the same on any shard count.

use std::fmt::Write as _;

use netsift_engine::IngestReport;
use netsift_fixtures::proto::netbios::HostAnnouncement;
use netsift_fixtures::scenario::SmbNtlm;
use netsift_fixtures::scenarios::hosts;
use netsift_fixtures::{
    Encoding, Naming, Scenario, SplitBy, SplitOptions, split_to_dir, write_file,
};
use netsift_store::{Catalog, OpenMode};
use tempfile::TempDir;

use crate::support::{options, rows, run};

/// Rendered `smb_announces` and `smb_sessions` tables, for cross-run comparisons.
fn smb_tables(catalog: &Catalog, report: &IngestReport) -> String {
    let session = catalog
        .open_session(&report.session, OpenMode::ReadOnly)
        .unwrap();
    let mut s = String::new();
    for r in rows(
        &session,
        "SELECT src_ip || ' ' || server_name || ' ' || dst_name || ' ' || os_label || ' n=' || \
         announce_count || ' ' || first_ts || '..' || last_ts FROM smb_announces \
         ORDER BY src_ip, server_name, dst_name",
    ) {
        writeln!(s, "announce {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT flow_id || ' ' || client_ip || ':' || client_port || ' -> ' || server_ip || ':' \
         || server_port || ' ' || protocol || ' ' || coalesce(dialect, '-') || ' ' || signing || \
         ' ' || coalesce(account, '-') || ' ' || coalesce(domain, '-') || ' ' || \
         coalesce(ntlm_phase, '-') FROM smb_sessions ORDER BY flow_id",
    ) {
        writeln!(s, "session {r}").unwrap();
    }
    s
}

#[test]
fn smb_session_across_chunks_is_the_same_on_any_shard_count() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut sc = Scenario::new();
    sc.smb_host_announcement(
        hosts::file_server(),
        hosts::broadcast(),
        &HostAnnouncement::default(),
    );
    sc.smb_ntlm(
        hosts::workstation(),
        hosts::file_server(),
        &SmbNtlm::v2("alice", "CORP"),
    );
    let packets = sc.into_packets();

    // Single file.
    let file = tmp.path().join("smb.pcap");
    write_file(&file, &packets, &Encoding::pcap()).unwrap();
    let single = run(&catalog, &file, &options(1));

    // Two packets per chunk, so the TCP session is cut between files.
    let dir = tmp.path().join("chunks");
    let opts = SplitOptions::new(SplitBy::Packets(2), Naming::Dumpcap);
    split_to_dir(&dir, &packets, &opts).unwrap();
    let one = run(&catalog, &dir, &options(1));
    let four = run(&catalog, &dir, &options(4));

    let reference = smb_tables(&catalog, &single);
    assert!(reference.contains("authenticate"), "{reference}");
    assert_eq!(smb_tables(&catalog, &one), reference);
    assert_eq!(smb_tables(&catalog, &four), reference);
}

/// Rendered `smb_files`, the SMB objects and the encrypted counters, for cross-run comparisons.
fn smb_file_tables(catalog: &Catalog, report: &IngestReport) -> String {
    let session = catalog
        .open_session(&report.session, OpenMode::ReadOnly)
        .unwrap();
    let mut s = String::new();
    for r in rows(
        &session,
        "SELECT flow_id || ' ' || seq || ' ' || direction || ' ' || coalesce(share, '-') || ' ' || \
         path || ' ' || coalesce(size, '-') || ' ' || bytes || ' ' || status || ' ' || closed || \
         ' ' || ts || '..' || end_ts || ' ' || coalesce(sha256, '-') || ' ' || \
         coalesce(mime, '-') FROM smb_files ORDER BY flow_id, seq",
    ) {
        writeln!(s, "file {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT id || ' ' || sha256 || ' ' || size || ' ' || mime || ' ' || uri || ' ' || \
         occurrences || ' ' || format || ' ' || category || ' ' || thumb FROM objects \
         WHERE source = 'smb' ORDER BY id",
    ) {
        writeln!(s, "object {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT flow_id || ' ' || encrypted FROM smb_sessions WHERE encrypted > 0 \
         ORDER BY flow_id",
    ) {
        writeln!(s, "encrypted {r}").unwrap();
    }
    s
}

#[test]
fn smb_files_are_the_same_across_chunks_and_shard_counts() {
    use netsift_fixtures::smb_files::{SMB_IMAGES, SMB_OBJECTS, SMB_PARTIAL, smb_files_showcase};
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut sc = Scenario::new();
    smb_files_showcase(&mut sc);
    let packets = sc.into_packets();

    let file = tmp.path().join("smb-files.pcap");
    write_file(&file, &packets, &Encoding::pcap()).unwrap();
    let single = run(&catalog, &file, &options(1));
    let reference = smb_file_tables(&catalog, &single);
    let objects = reference
        .lines()
        .filter(|l| l.starts_with("object "))
        .count();
    assert_eq!(objects, SMB_OBJECTS, "{reference}");
    let images = reference
        .lines()
        .filter(|l| l.starts_with("object ") && l.contains(" image/"))
        .count();
    assert_eq!(images, SMB_IMAGES, "{reference}");
    let incomplete = reference
        .lines()
        .filter(|l| l.contains(" partial ") || l.contains(" failed "))
        .count();
    assert_eq!(incomplete, SMB_PARTIAL, "{reference}");
    assert!(reference.contains("encrypted "), "{reference}");

    // Chunks of 64 KiB: large reads and writes are cut between files.
    let dir = tmp.path().join("chunks");
    let opts = SplitOptions::new(SplitBy::Size(64 * 1024), Naming::Dumpcap);
    split_to_dir(&dir, &packets, &opts).unwrap();
    for shards in [1, 4, 7] {
        let report = run(&catalog, &dir, &options(shards));
        assert_eq!(
            smb_file_tables(&catalog, &report),
            reference,
            "{shards} shards"
        );
    }
}
