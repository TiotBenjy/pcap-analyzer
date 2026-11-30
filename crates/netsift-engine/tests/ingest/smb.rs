//! SMB: a session cut between chunks is the same on any shard count.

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
