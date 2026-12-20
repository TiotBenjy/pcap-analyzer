//! Integration tests of chunk sets on synthetic captures written by `netsift-fixtures`
//! (see the "Tests obligatoires" list of `docs/CHUNKED_CAPTURES.md`).

use std::fs;
use std::path::Path;

use netsift_capture::chunkset::{
    self, Anomaly, AnomalyKind, ChunkGroup, ChunkSetSource, ContinuityConfig, EntryKind, GroupKind,
    Grouping, InventoryOptions, MemberStatus, ReadOptions,
};
use netsift_capture::{PacketSource, ReadWarning, reader};
use netsift_fixtures::anomaly::{
    create_empty_file, duplicate_chunk, mixed_encodings, remove_chunk, truncate_last_packet,
    two_interface_traffic, write_overlapping_sets, write_two_prefixes,
};
use netsift_fixtures::scenarios::{Kind, generate};
use netsift_fixtures::writer::PcapOptions;
use netsift_fixtures::{
    Encoding, FileFormat, LINKTYPE_RAW, Naming, Packet, SplitBy, SplitOptions, split_to_dir,
    write_file,
};
use tempfile::TempDir;

const SEC: i64 = 1_000_000_000;

/// (timestamp, linktype, bytes) of a packet, the identity compared across readings.
type Seen = (i64, u32, Vec<u8>);

/// File name of a tcpdump `-G` chunk from its first timestamp.
type Namer = fn(i64) -> String;

fn traffic() -> Vec<Packet> {
    generate(Kind::Demo, 6, 7)
}

fn expected(packets: &[Packet]) -> Vec<Seen> {
    packets
        .iter()
        .map(|p| (p.ts_ns, p.linktype, p.data.clone()))
        .collect()
}

fn drain(source: &mut dyn PacketSource) -> Vec<Seen> {
    let mut out = Vec::new();
    while let Some(p) = source.next_packet().unwrap() {
        out.push((p.ts_ns, p.linktype, p.data.to_vec()));
    }
    out
}

fn grouping(dir: &Path, recursive: bool) -> Grouping {
    let options = InventoryOptions {
        recursive,
        ..InventoryOptions::default()
    };
    chunkset::group(&chunkset::inventory(dir, &options).unwrap())
}

/// The only group of `dir`.
fn only_group(dir: &Path) -> ChunkGroup {
    let mut grouping = grouping(dir, false);
    assert_eq!(grouping.groups.len(), 1, "{:#?}", grouping.groups);
    grouping.groups.remove(0)
}

/// Reads a whole group; returns the packets, the source (anomalies, stats) after the end.
fn read(group: &ChunkGroup) -> (Vec<Seen>, ChunkSetSource) {
    let mut source = ChunkSetSource::new(group, ReadOptions::default());
    let packets = drain(&mut source);
    assert!(source.is_finished());
    assert_eq!(source.bytes_read(), source.total_bytes());
    (packets, source)
}

fn codes(anomalies: &[Anomaly]) -> Vec<(Option<u32>, &'static str)> {
    anomalies.iter().map(|a| (a.chunk, a.kind.code())).collect()
}

fn names(group: &ChunkGroup) -> Vec<&str> {
    group
        .members
        .iter()
        .map(|m| m.entry.name.as_str())
        .collect()
}

fn split(dir: &Path, packets: &[Packet], opts: &SplitOptions) -> Vec<std::path::PathBuf> {
    split_to_dir(dir, packets, opts).unwrap().1
}

#[test]
fn split_set_reads_like_the_single_file() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let single = tmp.path().join("single.pcapng");
    write_file(&single, &packets, &Encoding::pcapng()).unwrap();
    let reference = drain(reader::open(&single).unwrap().as_mut());
    assert_eq!(reference, expected(&packets));

    let cases = [
        (SplitBy::Size(4096), Naming::Dumpcap),
        (SplitBy::Duration(SEC), Naming::DumpcapNameTimeNum),
        (SplitBy::Packets(7), Naming::Editcap),
        (SplitBy::Size(3000), Naming::TcpdumpC),
    ];
    for (i, (by, naming)) in cases.into_iter().enumerate() {
        let dir = tmp.path().join(format!("case{i}"));
        let paths = split(&dir, &packets, &SplitOptions::new(by.clone(), naming));
        assert!(paths.len() > 3, "{by:?} gives several chunks");
        let group = only_group(&dir);
        let kind = match naming {
            Naming::Dumpcap | Naming::Editcap => GroupKind::Dumpcap,
            Naming::DumpcapNameTimeNum => GroupKind::DumpcapNameTimeNum,
            Naming::TcpdumpC | Naming::TcpdumpRing { .. } => GroupKind::TcpdumpRotation,
            Naming::TcpdumpG(_) => GroupKind::CommonPrefix,
        };
        assert_eq!(group.kind, kind);
        assert_eq!(group.members.len(), paths.len());
        let (seen, source) = read(&group);
        assert_eq!(seen, reference, "{by:?} {naming:?}");
        assert_eq!(source.anomalies(), &[], "{by:?} {naming:?}");
        let sizes: u64 = paths.iter().map(|p| fs::metadata(p).unwrap().len()).sum();
        assert_eq!(source.total_bytes(), sizes);
        // Chunk ids follow the file order and every chunk has its packets.
        let counts: Vec<u64> = source.chunk_stats().map(|s| s.packets).collect();
        assert!(counts.iter().all(|&n| n > 0));
        assert_eq!(counts.iter().sum::<u64>(), packets.len() as u64);
    }
}

#[test]
fn chunk_ids_follow_group_order() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![10, 20]), Naming::Dumpcap);
    split(tmp.path(), &packets, &opts);
    let group = only_group(tmp.path());
    let mut source = ChunkSetSource::new(&group, ReadOptions::default());
    let mut ids = Vec::new();
    while let Some(p) = source.next_packet().unwrap() {
        ids.push(p.chunk_id);
    }
    assert_eq!(ids.iter().filter(|&&c| c == 0).count(), 10);
    assert_eq!(ids.iter().filter(|&&c| c == 1).count(), 10);
    assert_eq!(ids.iter().filter(|&&c| c == 2).count(), packets.len() - 20);
    assert!(ids.is_sorted());
}

#[test]
fn numbering_beyond_99999_is_sorted_numerically() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::Packets(8), Naming::Dumpcap).with_start_number(99_997);
    let paths = split(tmp.path(), &packets, &opts);
    assert!(paths.len() >= 5);
    // On disk (lexicographic) the 6-digit names sort first: the files are "out of order".
    let mut on_disk: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    on_disk.sort();
    assert!(on_disk[0].starts_with("capture_100000_"));

    let group = only_group(tmp.path());
    let seqs: Vec<_> = group.members.iter().map(|m| m.seq.unwrap()).collect();
    let wanted: Vec<u64> = (99_997..99_997 + paths.len() as u64).collect();
    assert_eq!(seqs, wanted);
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    assert_eq!(source.anomalies(), &[]);
}

#[test]
fn missing_chunk_is_reported_and_the_rest_is_read() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![10, 20, 30]), Naming::Dumpcap);
    let paths = split(tmp.path(), &packets, &opts);
    remove_chunk(&paths[2]).unwrap();

    let group = only_group(tmp.path());
    let (seen, source) = read(&group);
    let mut kept = packets[..20].to_vec();
    kept.extend_from_slice(&packets[30..]);
    assert_eq!(seen, expected(&kept));
    assert_eq!(
        source.anomalies()[0],
        Anomaly {
            chunk: Some(2),
            kind: AnomalyKind::MissingSequence { first: 3, last: 3 },
        }
    );
}

#[test]
fn time_gap_is_reported() {
    let mut packets = traffic();
    for p in &mut packets[25..] {
        p.ts_ns += 60 * SEC;
    }
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![25]), Naming::Dumpcap);
    split(tmp.path(), &packets, &opts);
    let group = only_group(tmp.path());
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    let gap = packets[25].ts_ns - packets[24].ts_ns;
    assert_eq!(
        source.anomalies(),
        &[Anomaly {
            chunk: Some(1),
            kind: AnomalyKind::TimeGap {
                previous: 0,
                gap_ns: gap,
                threshold_ns: 5 * SEC,
            },
        }]
    );
    // A larger fixed threshold silences it.
    let options = ReadOptions {
        continuity: ContinuityConfig {
            gap: chunkset::GapThreshold::Fixed { ns: 120 * SEC },
        },
        ..ReadOptions::default()
    };
    let mut source = ChunkSetSource::new(&group, options);
    drain(&mut source);
    assert_eq!(source.anomalies(), &[]);
}

#[test]
fn duplicate_chunks_are_ignored() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![10, 20]), Naming::Dumpcap);
    let paths = split(tmp.path(), &packets, &opts);
    // Same name in a sub-directory (recursive import of a folder holding a copy).
    let sub = tmp.path().join("copy");
    fs::create_dir(&sub).unwrap();
    fs::copy(&paths[1], sub.join(paths[1].file_name().unwrap())).unwrap();

    let mut grouping = grouping(tmp.path(), true);
    assert_eq!(grouping.groups.len(), 1);
    let group = grouping.groups.remove(0);
    assert_eq!(group.members.len(), 4);
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    assert_eq!(codes(source.anomalies()), vec![(Some(2), "duplicate")]);
    assert_eq!(group.members[2].status, MemberStatus::Duplicate { of: 1 });

    // Copy under another name in a plain folder of unrelated names.
    let flat = TempDir::new().unwrap();
    let single = flat.path().join("trace.pcapng");
    write_file(&single, &packets, &Encoding::pcapng()).unwrap();
    duplicate_chunk(&single, "trace (copy).pcapng").unwrap();
    let group = only_group(flat.path());
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    assert_eq!(codes(source.anomalies()), vec![(Some(1), "duplicate")]);
}

#[test]
fn truncated_last_packet_is_dropped_cleanly() {
    let packets = traffic();
    for encoding in [
        Encoding::pcap(),
        Encoding::pcapng(),
        Encoding::pcapng().gz(),
        Encoding::pcapng().zst(),
        Encoding::pcap().lz4(),
    ] {
        let tmp = TempDir::new().unwrap();
        let opts = SplitOptions::new(SplitBy::At(vec![15]), Naming::Dumpcap)
            .with_encoding(encoding.clone());
        let paths = split(tmp.path(), &packets, &opts);
        truncate_last_packet(paths.last().unwrap()).unwrap();
        let group = only_group(tmp.path());
        let (seen, source) = read(&group);
        assert_eq!(
            seen,
            expected(&packets[..packets.len() - 1]),
            "{encoding:?}"
        );
        assert_eq!(
            codes(source.anomalies()),
            vec![(Some(1), "truncated_tail")],
            "{encoding:?}"
        );
        assert!(matches!(
            source.warnings(),
            [ReadWarning::TruncatedTail { .. }]
        ));
    }
}

#[test]
fn empty_and_short_files_never_fail_the_set() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![15]), Naming::Dumpcap);
    let paths = split(tmp.path(), &packets, &opts);
    // The file being written when the folder was copied, and a stray short file.
    create_empty_file(tmp.path(), "capture_00003_20991231235959.pcapng").unwrap();
    fs::write(tmp.path().join("notes.txt"), b"hi").unwrap();
    // A header-only capture (dumpcap just rotated).
    let header_only = tmp.path().join("capture_00004_20991231235959.pcapng");
    write_file(&header_only, &[], &Encoding::pcapng()).unwrap();

    let inventory = chunkset::inventory(tmp.path(), &InventoryOptions::default()).unwrap();
    let kinds: Vec<_> = inventory
        .entries
        .iter()
        .map(|e| match &e.kind {
            EntryKind::Capture(m) => format!("capture first_ts={}", m.first_ts.is_some()),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            "capture first_ts=true",
            "capture first_ts=true",
            "Empty",
            "capture first_ts=false",
            "TooShort",
        ]
    );
    assert_eq!(inventory.rejected().count(), 2);

    let grouping = chunkset::group(&inventory);
    assert_eq!(grouping.groups.len(), 1);
    assert_eq!(grouping.ungrouped.len(), 1);
    let group = &grouping.groups[0];
    assert_eq!(names(group).len(), 4);
    assert_eq!(group.members[2].status, MemberStatus::Skipped);
    let (seen, source) = read(group);
    assert_eq!(seen, expected(&packets));
    assert_eq!(
        source.anomalies(),
        &[Anomaly {
            chunk: Some(2),
            kind: AnomalyKind::EmptyChunk { last: false },
        }]
    );
    let sizes: u64 = paths
        .iter()
        .chain([&header_only])
        .map(|p| fs::metadata(p).unwrap().len())
        .sum();
    assert_eq!(source.total_bytes(), sizes);
}

#[test]
fn empty_last_file_is_flagged_as_last() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![15]), Naming::TcpdumpC);
    split(tmp.path(), &packets, &opts);
    create_empty_file(tmp.path(), "capture.pcapng2").unwrap();
    let group = only_group(tmp.path());
    assert_eq!(group.kind, GroupKind::TcpdumpRotation);
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    assert_eq!(
        source.anomalies(),
        &[Anomaly {
            chunk: Some(2),
            kind: AnomalyKind::EmptyChunk { last: true },
        }]
    );
}

#[test]
fn mixed_pcap_pcapng_and_compressed_in_one_set() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let opts =
        SplitOptions::new(SplitBy::Packets(6), Naming::Dumpcap).with_encodings(mixed_encodings());
    let paths = split(tmp.path(), &packets, &opts);
    assert!(paths.len() >= 5);
    let group = only_group(tmp.path());
    let formats: Vec<_> = group
        .members
        .iter()
        .map(|m| {
            let info = &m.entry.capture().unwrap().info;
            (info.format, info.compressed())
        })
        .collect();
    assert!(formats.contains(&(netsift_capture::CaptureFormat::Pcap, true)));
    assert!(formats.contains(&(netsift_capture::CaptureFormat::PcapNg, true)));
    assert!(formats.contains(&(netsift_capture::CaptureFormat::Pcap, false)));
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    assert!(source.info().compressed());
    // Same link type and snaplen everywhere: no change reported.
    assert_eq!(source.anomalies(), &[]);
}

#[test]
fn two_prefixes_give_two_groups() {
    let a = generate(Kind::Dns, 4, 1);
    let b = generate(Kind::Http, 4, 2);
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::Packets(5), Naming::Dumpcap);
    write_two_prefixes(tmp.path(), ("site-a", &a), ("site-b", &b), &opts).unwrap();
    let grouping = grouping(tmp.path(), false);
    let labels: Vec<_> = grouping
        .groups
        .iter()
        .map(|g| (g.kind, g.label.as_str()))
        .collect();
    assert_eq!(
        labels,
        vec![
            (GroupKind::Dumpcap, "site-a"),
            (GroupKind::Dumpcap, "site-b")
        ]
    );
    let (seen_a, _) = read(&grouping.groups[0]);
    let (seen_b, _) = read(&grouping.groups[1]);
    assert_eq!(seen_a, expected(&a));
    assert_eq!(seen_b, expected(&b));
}

#[test]
fn overlapping_sets_are_merged_in_timestamp_order() {
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::Packets(9), Naming::Dumpcap);
    write_overlapping_sets(tmp.path(), 12, &opts).unwrap();
    let grouping = grouping(tmp.path(), false);
    assert_eq!(grouping.groups.len(), 2);
    let merged = ChunkGroup::merge(grouping.groups);
    assert_eq!(merged.kind, GroupKind::Merged);

    let (a, b) = two_interface_traffic(12);
    let mut all: Vec<Packet> = a.iter().chain(&b).cloned().collect();
    all.sort_by_key(|p| p.ts_ns);
    let (seen, source) = read(&merged);
    assert_eq!(seen.len(), a.len() + b.len());
    assert!(seen.windows(2).all(|w| w[0].0 <= w[1].0));
    assert_eq!(seen, expected(&all));
    assert!(
        source
            .anomalies()
            .iter()
            .all(|x| matches!(x.kind, AnomalyKind::Overlap { .. }))
    );
    assert_ne!(source.anomalies().len(), 0);
}

#[test]
fn overlapping_chunks_of_one_set_are_merged() {
    // Two interfaces captured into consecutive files of the same set.
    let (a, b) = two_interface_traffic(10);
    let packets: Vec<Packet> = a.iter().chain(&b).cloned().collect();
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![a.len()]), Naming::Dumpcap);
    split(tmp.path(), &packets, &opts);
    let group = only_group(tmp.path());
    let (seen, source) = read(&group);
    let mut sorted = packets.clone();
    sorted.sort_by_key(|p| p.ts_ns);
    assert_eq!(seen, expected(&sorted));
    assert_eq!(codes(source.anomalies()), vec![(Some(1), "overlap")]);
}

#[test]
fn timestamps_going_backwards_are_kept_and_reported() {
    let mut packets = traffic();
    packets[5].ts_ns = packets[3].ts_ns - 1000;
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![20]), Naming::Dumpcap)
        .with_encoding(Encoding::pcap_ns());
    split(tmp.path(), &packets, &opts);
    let group = only_group(tmp.path());
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    // Reported by the reader, and by the merged output check (delivered in file order).
    assert_eq!(
        codes(source.anomalies()),
        vec![(Some(0), "timestamp_backwards"), (None, "out_of_order")]
    );
}

#[test]
fn linktype_and_snaplen_changes_are_accepted() {
    let mut packets = traffic();
    for p in &mut packets[20..] {
        p.linktype = LINKTYPE_RAW;
    }
    let small_snaplen = Encoding::from(FileFormat::Pcap(PcapOptions {
        snaplen: 65_535,
        ..PcapOptions::default()
    }));
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![10, 20]), Naming::Dumpcap).with_encodings(vec![
        Encoding::pcap(),
        small_snaplen,
        Encoding::pcap(),
    ]);
    split(tmp.path(), &packets, &opts);
    let group = only_group(tmp.path());
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    assert_eq!(
        codes(source.anomalies()),
        vec![
            (Some(1), "snaplen_change"),
            (Some(2), "linktype_change"),
            (Some(2), "snaplen_change"),
        ]
    );
    assert_eq!(source.info().linktypes, vec![1, LINKTYPE_RAW]);
}

#[test]
fn inventory_options_and_rejected_files() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let top = tmp.path().join("top.pcap");
    write_file(&top, &packets, &Encoding::pcap()).unwrap();
    fs::write(tmp.path().join("README.md"), b"not a capture at all").unwrap();
    // pcap magic but truncated global header: unreadable, not fatal.
    fs::write(
        tmp.path().join("cut.pcap"),
        [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0],
    )
    .unwrap();
    let sub = tmp.path().join("nested");
    fs::create_dir(&sub).unwrap();
    write_file(&sub.join("deep.pcapng"), &packets, &Encoding::pcapng()).unwrap();

    let flat = chunkset::inventory(tmp.path(), &InventoryOptions::default()).unwrap();
    let found: Vec<_> = flat.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(found, vec!["README.md", "cut.pcap", "top.pcap"]);
    assert!(matches!(flat.entries[0].kind, EntryKind::Unrecognized));
    assert!(matches!(flat.entries[1].kind, EntryKind::Unreadable { .. }));
    let top_entry = &flat.entries[2];
    assert_eq!(top_entry.size, fs::metadata(&top).unwrap().len());
    assert!(top_entry.mtime_ns.is_some());
    assert_eq!(top_entry.first_ts(), Some(packets[0].ts_ns));
    let meta = top_entry.capture().unwrap();
    assert_eq!(meta.info.linktypes, vec![1]);
    assert_eq!(meta.info.snaplen, Some(262_144));
    assert_eq!(meta.scan, None);
    assert_eq!(top_entry.fingerprint.unwrap().to_hex().len(), 64);

    let deep = chunkset::inventory(
        tmp.path(),
        &InventoryOptions {
            recursive: true,
            full_scan: true,
            ..InventoryOptions::default()
        },
    )
    .unwrap();
    assert_eq!(deep.entries.len(), 4);
    let scanned = deep
        .entries
        .iter()
        .find(|e| e.name == "deep.pcapng")
        .unwrap();
    let scan = scanned.capture().unwrap().scan.as_ref().unwrap();
    assert_eq!(scan.packets, packets.len() as u64);
    assert_eq!(scan.last_ts, Some(packets.last().unwrap().ts_ns));
    // Fallback groups are per directory.
    let grouping = chunkset::group(&deep);
    assert_eq!(grouping.groups.len(), 2);
    assert_eq!(grouping.ungrouped.len(), 2);

    // A file path inventories that file only.
    let one = chunkset::inventory(&top, &InventoryOptions::default()).unwrap();
    assert_eq!(one.entries.len(), 1);
    assert!(
        chunkset::inventory(&tmp.path().join("missing"), &InventoryOptions::default()).is_err()
    );
}

/// Links to files inside the inventoried folder are inventoried; links that lead out of it are
/// skipped with a walk error, never opened, whether they are absolute, relative, nested or reached
/// through a linked folder (P7.3).
#[cfg(unix)]
#[test]
fn inventory_does_not_follow_links_out_of_the_folder() {
    use std::os::unix::fs::symlink;
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    write_file(&outside.join("secret.pcap"), &packets, &Encoding::pcap()).unwrap();
    let dir = tmp.path().join("caps");
    let sub = dir.join("sub");
    fs::create_dir_all(&sub).unwrap();
    write_file(&dir.join("a.pcap"), &packets, &Encoding::pcap()).unwrap();
    symlink(dir.join("a.pcap"), dir.join("b.pcap")).unwrap();
    symlink("../a.pcap", sub.join("c.pcap")).unwrap();
    symlink(outside.join("secret.pcap"), dir.join("d.pcap")).unwrap();
    symlink("../outside/secret.pcap", dir.join("e.pcap")).unwrap();
    symlink("../../outside/secret.pcap", sub.join("f.pcap")).unwrap();
    // A link inside the folder to a link that leads out of it.
    symlink("d.pcap", dir.join("g.pcap")).unwrap();
    // Links to folders are never followed, inside or out.
    symlink(&outside, dir.join("linked-dir")).unwrap();
    symlink(&sub, dir.join("sub-link")).unwrap();

    let options = InventoryOptions {
        recursive: true,
        ..InventoryOptions::default()
    };
    for root in [dir.clone(), {
        let via = tmp.path().join("via");
        symlink(&dir, &via).unwrap();
        via
    }] {
        let inv = chunkset::inventory(&root, &options).unwrap();
        let found: Vec<_> = inv.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(found, ["a.pcap", "b.pcap", "c.pcap"], "{}", root.display());
        assert!(inv.entries.iter().all(|e| e.capture().is_some()));
        let mut skipped: Vec<_> = inv
            .walk_errors
            .iter()
            .map(|e| {
                assert_eq!(e.reason, chunkset::LINK_OUTSIDE);
                e.path.file_name().unwrap().to_string_lossy().into_owned()
            })
            .collect();
        skipped.sort();
        assert_eq!(skipped, ["d.pcap", "e.pcap", "f.pcap", "g.pcap"]);
    }
    // A link given as the input itself is the user's choice: it is read.
    let one = chunkset::inventory(&dir.join("d.pcap"), &InventoryOptions::default()).unwrap();
    assert_eq!(one.entries.len(), 1);
    assert!(one.entries[0].capture().is_some());
}

/// A file whose name Windows reserves for a device (`COM1.pcap`, created on a share from another
/// system) would open the device once joined to the folder path: skipped on Windows, read
/// elsewhere, where it is an ordinary name.
#[test]
fn files_named_like_a_device_are_skipped_on_windows_only() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let dir = netsift_capture::path::canonicalize(tmp.path()).unwrap();
    write_file(&dir.join("a.pcap"), &packets, &Encoding::pcap()).unwrap();
    // Only the verbatim form names such a file on Windows.
    let device = if cfg!(windows) {
        std::path::PathBuf::from(format!(r"\\?\{}\COM1.pcap", dir.display()))
    } else {
        dir.join("COM1.pcap")
    };
    write_file(&device, &packets, &Encoding::pcap()).unwrap();
    let inv = chunkset::inventory(&dir, &InventoryOptions::default()).unwrap();
    let found: Vec<_> = inv.entries.iter().map(|e| e.name.as_str()).collect();
    if cfg!(windows) {
        assert_eq!(found, ["a.pcap"]);
        assert_eq!(inv.walk_errors.len(), 1);
        assert_eq!(inv.walk_errors[0].reason, chunkset::DEVICE_NAME);
    } else {
        assert_eq!(found, ["COM1.pcap", "a.pcap"]);
        assert_eq!(inv.walk_errors.len(), 0);
    }
}

#[test]
fn full_scan_previews_timing_anomalies() {
    let mut packets = traffic();
    for p in &mut packets[25..] {
        p.ts_ns += 60 * SEC;
    }
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![25]), Naming::Dumpcap);
    let paths = split(tmp.path(), &packets, &opts);
    truncate_last_packet(&paths[1]).unwrap();
    let options = InventoryOptions {
        full_scan: true,
        ..InventoryOptions::default()
    };
    let inventory = chunkset::inventory(tmp.path(), &options).unwrap();
    let group = chunkset::group(&inventory).groups.remove(0);
    let preview = group.anomalies(&ContinuityConfig::default());
    assert_eq!(
        codes(&preview),
        vec![(Some(1), "truncated_tail"), (Some(1), "time_gap")]
    );
    // The import finds the same anomalies.
    let (_, source) = read(&group);
    assert_eq!(codes(source.anomalies()), codes(&preview));
}

/// Writes `packets` split at `cuts` into tcpdump `-G` style files named by `name(first_ts)`.
fn write_rotated_by_time(
    dir: &Path,
    packets: &[Packet],
    cuts: &[usize],
    name: impl Fn(i64) -> String,
) {
    let mut bounds = vec![0];
    bounds.extend_from_slice(cuts);
    bounds.push(packets.len());
    for w in bounds.windows(2) {
        let part = &packets[w[0]..w[1]];
        write_file(&dir.join(name(part[0].ts_ns)), part, &Encoding::pcap()).unwrap();
    }
}

#[test]
fn tcpdump_time_rotation_names_without_extension() {
    let mut packets = traffic();
    // Chunks one day apart, so that a per-day split of the names would show.
    for (i, p) in packets.iter_mut().enumerate() {
        p.ts_ns += i64::try_from(i / 10).unwrap() * 86_400 * SEC;
    }
    let formats: [(&str, Namer); 3] = [
        ("%Y%m%d%H%M%S", |ts| {
            format!("cap-{}", netsift_fixtures::time::compact_timestamp(ts))
        }),
        ("%Y%m%d-%H%M%S", |ts| {
            let c = netsift_fixtures::time::compact_timestamp(ts);
            format!("cap-{}-{}", &c[..8], &c[8..])
        }),
        ("%s", |ts| format!("cap-{}", ts / SEC)),
    ];
    for (label, name) in formats {
        let tmp = TempDir::new().unwrap();
        write_rotated_by_time(tmp.path(), &packets, &[10, 20, 30], name);
        let group = only_group(tmp.path());
        assert_eq!(group.kind, GroupKind::CommonPrefix, "{label}");
        assert_eq!(group.label, "cap", "{label}");
        assert_eq!(group.members.len(), 4, "{label}");
        assert!(group.members.iter().all(|m| m.seq.is_none()), "{label}");
        let (seen, source) = read(&group);
        assert_eq!(seen, expected(&packets), "{label}");
        // No sequence check on timestamps, and one day between chunks is a gap.
        assert_eq!(
            codes(source.anomalies()),
            vec![
                (Some(1), "time_gap"),
                (Some(2), "time_gap"),
                (Some(3), "time_gap")
            ],
            "{label}"
        );
    }
}

#[test]
fn tcpdump_time_and_size_rotation_reads_like_the_single_file() {
    // tcpdump -G 60 -C 1 -w 'cap-%H%M.pcap' (-z zstd on the last one): every period numbers its
    // own -C files from the bare name; the last period has a single file.
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let bounds = [8, 16, 24, 32, 40];
    let files = [
        "cap-1200.pcap",
        "cap-1200.pcap1",
        "cap-1200.pcap2",
        "cap-1201.pcap",
        "cap-1201.pcap1",
        "cap-1202.pcap.zst",
    ];
    let mut cuts = vec![0];
    cuts.extend(bounds);
    cuts.push(packets.len());
    for (w, name) in cuts.windows(2).zip(files) {
        let encoding = match Path::new(name).extension() {
            Some(ext) if ext == "zst" => Encoding::pcap().zst(),
            _ => Encoding::pcap(),
        };
        write_file(&tmp.path().join(name), &packets[w[0]..w[1]], &encoding).unwrap();
    }
    let group = only_group(tmp.path());
    assert_eq!(group.kind, GroupKind::CommonPrefix);
    assert_eq!(group.label, "cap");
    assert_eq!(names(&group), files.to_vec());
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    assert_eq!(source.anomalies(), &[]);
}

#[test]
fn compressed_chunk_sets_read_like_the_single_file() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let single = tmp.path().join("single.pcapng");
    write_file(&single, &packets, &Encoding::pcapng()).unwrap();
    let reference = drain(reader::open(&single).unwrap().as_mut());
    let cases = [
        (Naming::Dumpcap, Encoding::pcapng().zst(), ".pcapng.zst"),
        (
            Naming::DumpcapNameTimeNum,
            Encoding::pcap().lz4(),
            ".pcap.lz4",
        ),
        (Naming::TcpdumpC, Encoding::pcap_ns().zst(), ".zst"),
        (Naming::Editcap, Encoding::pcapng().lz4(), ".pcapng.lz4"),
    ];
    for (i, (naming, encoding, suffix)) in cases.into_iter().enumerate() {
        let dir = tmp.path().join(format!("case{i}"));
        let opts = SplitOptions::new(SplitBy::Packets(9), naming).with_encoding(encoding);
        let paths = split(&dir, &packets, &opts);
        assert!(paths.len() > 3);
        let group = only_group(&dir);
        let kind = match naming {
            Naming::Dumpcap | Naming::Editcap => GroupKind::Dumpcap,
            Naming::DumpcapNameTimeNum => GroupKind::DumpcapNameTimeNum,
            Naming::TcpdumpC | Naming::TcpdumpRing { .. } => GroupKind::TcpdumpRotation,
            Naming::TcpdumpG(_) => GroupKind::CommonPrefix,
        };
        assert_eq!(group.kind, kind, "{naming:?}");
        assert!(
            names(&group).iter().all(|n| n.ends_with(suffix)),
            "{:?}",
            names(&group)
        );
        // Ordered by the number in the name, which the suffix does not hide.
        let seqs: Vec<_> = group.members.iter().map(|m| m.seq).collect();
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
        let (seen, source) = read(&group);
        assert_eq!(seen, reference, "{naming:?}");
        assert_eq!(source.anomalies(), &[], "{naming:?}");
        assert!(source.info().compressed());
        // Progress counts the compressed bytes of the files.
        let sizes: u64 = paths.iter().map(|p| fs::metadata(p).unwrap().len()).sum();
        assert_eq!(source.total_bytes(), sizes);
    }
}

#[test]
fn compressed_chunk_cut_short_is_reported_and_the_rest_is_read() {
    let packets = traffic();
    for encoding in [Encoding::pcapng().zst(), Encoding::pcap().lz4()] {
        let tmp = TempDir::new().unwrap();
        let opts = SplitOptions::new(SplitBy::At(vec![15, 30]), Naming::Dumpcap)
            .with_encoding(encoding.clone());
        let paths = split(tmp.path(), &packets, &opts);
        // The last file was being compressed when the folder was copied.
        let last = paths.last().unwrap();
        let bytes = fs::read(last).unwrap();
        fs::write(last, &bytes[..bytes.len() / 2]).unwrap();
        let group = only_group(tmp.path());
        let mut source = ChunkSetSource::new(&group, ReadOptions::default());
        let seen = drain(&mut source);
        assert!(source.is_finished());
        // Every packet of the complete chunks, then whatever the cut one released.
        assert!(seen.len() >= 30, "{encoding:?}: {}", seen.len());
        assert_eq!(seen[..], expected(&packets)[..seen.len()], "{encoding:?}");
        let kinds: Vec<_> = codes(source.anomalies());
        assert!(
            kinds == vec![(Some(2), "truncated_tail")]
                || kinds == vec![(Some(2), "unreadable_chunk")],
            "{encoding:?}: {kinds:?}"
        );
    }
}

#[test]
fn compressed_copy_next_to_the_original_is_read_once() {
    let packets = traffic();
    for (full_scan, compressed) in [
        (false, Encoding::pcap().gz()),
        (true, Encoding::pcap().gz()),
        (false, Encoding::pcap().zst()),
        (true, Encoding::pcap().lz4()),
    ] {
        let tmp = TempDir::new().unwrap();
        let plain = tmp.path().join("cap.pcap");
        write_file(&plain, &packets, &Encoding::pcap()).unwrap();
        let copy = format!("cap.{}", compressed.extension());
        write_file(&tmp.path().join(&copy), &packets, &compressed).unwrap();
        let options = InventoryOptions {
            full_scan,
            ..InventoryOptions::default()
        };
        let inventory = chunkset::inventory(tmp.path(), &options).unwrap();
        let mut grouping = chunkset::group(&inventory);
        assert_eq!(grouping.groups.len(), 1);
        let group = grouping.groups.remove(0);
        assert_eq!(names(&group), vec!["cap.pcap", copy.as_str()]);
        assert_eq!(group.members[1].status, MemberStatus::Duplicate { of: 0 });
        let (seen, source) = read(&group);
        assert_eq!(seen, expected(&packets));
        assert_eq!(source.total_bytes(), fs::metadata(&plain).unwrap().len());
        assert_eq!(codes(source.anomalies()), vec![(Some(1), "duplicate")]);
    }
}

#[test]
fn tcpdump_ring_wrap_around_is_read_in_time_order() {
    let packets = traffic();
    let tmp = TempDir::new().unwrap();
    let opts = SplitOptions::new(SplitBy::At(vec![10, 20]), Naming::TcpdumpC);
    let paths = split(tmp.path(), &packets, &opts);
    // After the ring wrapped, the newest data sits in the first file name.
    let tmp_name = tmp.path().join("swap");
    fs::rename(&paths[0], &tmp_name).unwrap();
    fs::rename(&paths[1], &paths[0]).unwrap();
    fs::rename(&paths[2], &paths[1]).unwrap();
    fs::rename(&tmp_name, &paths[2]).unwrap();

    let group = only_group(tmp.path());
    assert_eq!(group.kind, GroupKind::TcpdumpRotation);
    let (seen, source) = read(&group);
    assert_eq!(seen, expected(&packets));
    assert_eq!(source.anomalies(), &[]);
}

#[test]
fn inventory_is_bounded() {
    let tmp = TempDir::new().unwrap();
    for i in 0..5 {
        fs::write(tmp.path().join(format!("f{i}")), b"x").unwrap();
    }
    let options = InventoryOptions {
        max_files: 3,
        ..InventoryOptions::default()
    };
    let inventory = chunkset::inventory(tmp.path(), &options).unwrap();
    assert_eq!(inventory.entries.len(), 3);
    assert!(inventory.limit_reached);
    let all = chunkset::inventory(tmp.path(), &InventoryOptions::default()).unwrap();
    assert_eq!(all.entries.len(), 5);
    assert!(!all.limit_reached);
}

#[cfg(unix)]
#[test]
fn special_files_are_skipped_without_being_opened() {
    let tmp = TempDir::new().unwrap();
    let fifo = tmp.path().join("pipe.pcap");
    let status = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !status.is_ok_and(|s| s.success()) {
        return; // mkfifo unavailable: nothing to test.
    }
    write_file(&tmp.path().join("ok.pcap"), &traffic(), &Encoding::pcap()).unwrap();
    let inventory = chunkset::inventory(tmp.path(), &InventoryOptions::default()).unwrap();
    let found: Vec<_> = inventory.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(found, vec!["ok.pcap"]);
    assert_eq!(inventory.walk_errors.len(), 1);
    assert_eq!(inventory.walk_errors[0].path, fifo);
    // The FIFO given as the root path is skipped as well (opening it would block).
    let root = chunkset::inventory(&fifo, &InventoryOptions::default()).unwrap();
    assert_eq!(root.entries, vec![]);
    assert_eq!(root.walk_errors.len(), 1);
}
