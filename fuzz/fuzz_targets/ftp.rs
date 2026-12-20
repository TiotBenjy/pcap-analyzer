//! FTP control and data connections paired by the `ftp` analyzer (ADR-032), with its budgets: a
//! settings byte, then interleaved TCP connections ([`netsift_fuzz::connections`]) read by a flow
//! table like a capture. Settings bits: 0, a retention budget of 8 KiB (else 256 KiB); 1, objects
//! of 2 KiB at most (else 64 KiB); 2, one control session followed at a time (else 4); 3, one
//! data connection (else 4).
//!
//! Checks the bookkeeping of the shared retention budget (never more given back than taken, all
//! of it back at the end) and the records: one session per control flow, its transfers before
//! it, a data connection never paired with its own control, objects only for complete transfers.
#![no_main]

use std::collections::{HashMap, HashSet};

use libfuzzer_sys::fuzz_target;
use netsift_analyze::ftp::{FtpAnalyzer, FtpConfig, FtpRecord};
use netsift_analyze::{Analyzer, FilesConfig, FilesRecord, Record, lift};
use netsift_fuzz::Sink;
use netsift_fuzz::connections::drive;

fuzz_target!(|data: &[u8]| {
    let Some((&settings, rest)) = data.split_first() else {
        return;
    };
    let bit = |i: u8| settings & (1 << i) != 0;
    let ftp = FtpConfig {
        max_retained_bytes: if bit(0) { 8 << 10 } else { 256 << 10 },
        object_max_bytes: if bit(1) { 2 << 10 } else { 64 << 10 },
        max_controls: if bit(2) { 1 } else { 4 },
        max_data_flows: if bit(3) { 1 } else { 4 },
        ..FtpConfig::default()
    }
    .with_fresh_budget();
    let (budget, total) = (ftp.budget.clone(), ftp.max_retained_bytes);
    let (controls, data_flows) = (ftp.controls.clone(), ftp.data_flows.clone());
    let mut files = FilesConfig::default();
    files.ftp = ftp;
    let mut analyzers: Vec<Box<dyn Analyzer<Record>>> = vec![lift(FtpAnalyzer::new(&files))];

    let mut sink = Sink::default();
    drive(&mut analyzers, rest, &mut sink, || {
        assert!(budget.remaining() <= total, "more given back than taken");
    });
    for b in [&budget, &controls, &data_flows] {
        assert_eq!(b.surplus(), 0, "more given back than taken");
    }
    assert_eq!(budget.remaining(), total, "retention budget not given back");
    assert_eq!(
        controls.remaining(),
        controls.total(),
        "control slots not given back"
    );
    assert_eq!(
        data_flows.remaining(),
        data_flows.total(),
        "data slots not given back"
    );
    if sink.dropped > 0 {
        return;
    }

    let mut sessions = HashSet::new();
    let mut transfers = HashSet::new();
    let mut lines: HashMap<_, u32> = HashMap::new();
    for r in &sink.records {
        let Record::Files(FilesRecord::Ftp(r)) = r else {
            panic!("unexpected record {r:?}");
        };
        match r {
            FtpRecord::Line(l) => {
                assert!(!sessions.contains(&l.flow_id), "line after its session");
                let next = lines.entry(l.flow_id).or_insert(0);
                assert_eq!(l.seq, *next, "transcript order");
                *next += 1;
            }
            FtpRecord::Transfer(t) => {
                assert!(!sessions.contains(&t.flow_id), "transfer after its session");
                assert!(transfers.insert((t.flow_id, t.seq)), "transfer twice");
                assert_ne!(t.data_flow, Some(t.flow_id), "control paired with itself");
                if let Some(blob) = &t.object {
                    assert!(!t.truncated && t.restart_offset.is_none());
                    assert_eq!(blob.size, t.bytes);
                    assert!(blob.size <= files.ftp.object_max_bytes as u64);
                }
            }
            FtpRecord::Session(s) => {
                assert!(sessions.insert(s.flow_id), "session twice");
                assert_eq!(s.lines, lines.get(&s.flow_id).copied().unwrap_or(0));
            }
        }
    }
    for (flow, _) in &transfers {
        assert!(sessions.contains(flow), "transfer without its session");
    }
});
