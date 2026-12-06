//! Tests of the SMB2/3 file extraction (`files`, the streaming framing of `analyzer`).

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use netsift_dissect::Decoded;
use netsift_fixtures::proto::smb::{self, Head, RELATED_FILE};
use netsift_fixtures::smb_files::{self, SmbClient, paths, smb_hosts};
use netsift_fixtures::{Packet, Scenario};
use netsift_flow::{
    Direction, Endpoint, FlowConfig, FlowCtx, FlowId, FlowKey, FlowSink, FlowTable, PacketCtx,
    StreamCtx,
};
use sha2::{Digest as _, Sha256};

use super::{SmbAnalyzer, SmbConfig};
use crate::FilesConfig;
use crate::analyzer::{Analyzer, BlobRef, RecordSink};
use crate::ftp::RetentionBudget;
use crate::record::{FilesRecord, SmbFile, SmbFileDirection, SmbFileStatus, SmbRecord};

/// Records and the blobs stored through `put_object`.
#[derive(Default)]
struct Out {
    records: Vec<FilesRecord>,
    blobs: Vec<(BlobRef, Vec<u8>)>,
}

impl RecordSink<FilesRecord> for Out {
    fn emit(&mut self, record: FilesRecord) {
        self.records.push(record);
    }

    fn put_blob(&mut self, data: &[u8]) -> Option<BlobRef> {
        let blob = BlobRef {
            sha256: Sha256::digest(data).into(),
            size: data.len() as u64,
        };
        self.blobs.push((blob, data.to_vec()));
        Some(blob)
    }
}

impl Out {
    fn files(&self) -> Vec<&SmbFile> {
        let mut files: Vec<&SmbFile> = self
            .records
            .iter()
            .filter_map(|r| match r {
                FilesRecord::Smb(SmbRecord::File(f)) => Some(f.as_ref()),
                _ => None,
            })
            .collect();
        files.sort_by_key(|f| (f.flow_id, f.seq));
        files
    }

    fn file(&self, path: &str, direction: SmbFileDirection) -> &SmbFile {
        self.files()
            .into_iter()
            .find(|f| f.path == path && f.direction == direction)
            .unwrap_or_else(|| panic!("no {direction:?} of {path}"))
    }

    fn content(&self, f: &SmbFile) -> Option<&[u8]> {
        let blob = f.object?;
        self.blobs
            .iter()
            .find(|(b, _)| *b == blob)
            .map(|(_, d)| d.as_slice())
    }

    fn encrypted(&self) -> u64 {
        self.records
            .iter()
            .filter_map(|r| match r {
                FilesRecord::Smb(SmbRecord::Session(s)) => Some(s.encrypted),
                _ => None,
            })
            .sum()
    }
}

struct Sink<'a> {
    analyzer: &'a mut SmbAnalyzer,
    out: Out,
}

impl FlowSink for Sink<'_> {
    fn on_packet(&mut self, ctx: &PacketCtx, pkt: &Decoded<'_>) {
        self.analyzer.on_packet(ctx, pkt, &mut self.out);
    }
    fn on_stream(&mut self, ctx: &StreamCtx, dir: Direction, data: &[u8]) {
        self.analyzer.on_stream(ctx, dir, data, &mut self.out);
    }
    fn on_flow_end(&mut self, ctx: &FlowCtx) {
        self.analyzer.on_flow_end(ctx, &mut self.out);
    }
}

fn run_with(config: &FilesConfig, packets: &[Packet]) -> (Out, SmbAnalyzer) {
    let mut analyzer = SmbAnalyzer::new(config);
    let mut table = FlowTable::new(FlowConfig::default());
    let mut sink = Sink {
        analyzer: &mut analyzer,
        out: Out::default(),
    };
    for (frame, p) in packets.iter().enumerate() {
        let wire_len = u32::try_from(p.data.len()).unwrap();
        table.process(
            p.ts_ns,
            0,
            frame as u64,
            p.linktype,
            wire_len,
            &p.data,
            &mut sink,
        );
    }
    table.finish(&mut sink);
    let mut out = sink.out;
    analyzer.finish(&mut out);
    (out, analyzer)
}

fn showcase() -> Vec<Packet> {
    let mut sc = Scenario::new();
    smb_files::smb_files_showcase(&mut sc);
    sc.into_packets()
}

/// One line per file record, for snapshots.
fn render(out: &Out) -> String {
    let mut s = String::new();
    for f in out.files() {
        writeln!(
            s,
            "{} {} {}\\{} size={:?} bytes={} {} closed={} mime={} sha256={}",
            f.seq,
            f.direction.as_str(),
            f.share.as_deref().unwrap_or("-"),
            f.path,
            f.size,
            f.bytes,
            f.status.as_str(),
            f.closed,
            f.mime.as_deref().unwrap_or("-"),
            f.object
                .map_or_else(|| "-".to_owned(), |b| b.to_hex()[..16].to_owned()),
        )
        .unwrap();
    }
    writeln!(s, "encrypted messages: {}", out.encrypted()).unwrap();
    s
}

#[test]
fn showcase_files_are_rebuilt() {
    let (out, analyzer) = run_with(&FilesConfig::default(), &showcase());
    let complete = |path: &str, dir: SmbFileDirection, content: &[u8]| {
        let f = out.file(path, dir);
        assert_eq!(f.status, SmbFileStatus::Complete, "{path}");
        assert_eq!(f.size, Some(content.len() as u64), "{path}");
        assert_eq!(out.content(f), Some(content), "{path}");
        assert!(f.closed, "{path}");
        assert_eq!(f.share.as_deref(), Some(smb_files::SHARE));
    };
    complete(
        paths::REPORT,
        SmbFileDirection::Read,
        &smb_files::board_report(),
    );
    complete(
        paths::SITE_PLAN,
        SmbFileDirection::Read,
        &smb_files::site_plan(),
    );
    complete(
        paths::BACKUP,
        SmbFileDirection::Write,
        &smb_files::backup_archive(),
    );
    complete(
        paths::BADGE,
        SmbFileDirection::Write,
        &smb_files::badge_photo(),
    );
    complete(
        paths::OFFER,
        SmbFileDirection::Read,
        &smb_files::offer_letter(),
    );
    assert_eq!(out.out_blobs(), smb_files::SMB_OBJECTS);

    let partial = out.file(paths::DATASET, SmbFileDirection::Read);
    assert_eq!(partial.status, SmbFileStatus::Partial);
    assert_eq!(partial.bytes, 64 * 1024);
    assert_eq!(partial.object, None);
    let refused = out.file(paths::REFUSED, SmbFileDirection::Write);
    assert_eq!(refused.status, SmbFileStatus::Failed);
    assert_eq!(refused.object, None);

    // The encrypted session is counted, nothing is read from it.
    assert!(out.encrypted() >= 6, "{}", out.encrypted());
    let laptop = smb_hosts::laptop().ip;
    assert!(out.files().iter().all(|f| f.client.ip != laptop));

    // Everything given back.
    assert_eq!(analyzer.open_files, 0);
    assert_eq!(
        analyzer.config.budget.remaining(),
        analyzer.config.max_retained_bytes
    );
    insta::assert_snapshot!(render(&out));
}

impl Out {
    fn out_blobs(&self) -> usize {
        self.blobs.len()
    }
}

#[test]
fn showcase_is_independent_of_the_segment_size() {
    let reference = render(&run_with(&FilesConfig::default(), &showcase()).0);
    for mss in [96u16, 536, 9000] {
        let mut sc = Scenario::new();
        let mut c = SmbClient::connect_with_mss(&mut sc, mss);
        c.read_file(paths::REPORT, &smb_files::board_report());
        let plan = smb_files::site_plan();
        c.read_file_out_of_order(paths::SITE_PLAN, &plan, 64 * 1024, &[1, 0, 2]);
        c.write_file(paths::BACKUP, &smb_files::backup_archive());
        c.finish();
        let out = run_with(&FilesConfig::default(), &sc.into_packets()).0;
        for (path, dir) in [
            (paths::REPORT, SmbFileDirection::Read),
            (paths::SITE_PLAN, SmbFileDirection::Read),
            (paths::BACKUP, SmbFileDirection::Write),
        ] {
            let f = out.file(path, dir);
            assert_eq!(f.status, SmbFileStatus::Complete, "{path} mss {mss}");
            let line = f.object.unwrap().to_hex();
            assert!(reference.contains(&line[..16]), "{path} mss {mss}");
        }
    }
}

// ---- direct framing harness --------------------------------------------------------------------

fn key() -> FlowKey {
    FlowKey {
        proto: 6,
        client: Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            port: 50_000,
        },
        server: Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            port: 445,
        },
    }
}

/// Drives one SMB flow by hand: requests to the server, responses to the client.
struct Direct {
    analyzer: SmbAnalyzer,
    out: Out,
    /// Feeds each call cut in pieces of this size.
    piece: usize,
}

const SESSION: u64 = 9;

impl Direct {
    fn new(config: &FilesConfig) -> Self {
        Self {
            analyzer: SmbAnalyzer::new(config),
            out: Out::default(),
            piece: usize::MAX,
        }
    }

    fn feed(&mut self, dir: Direction, gap: u64, data: &[u8]) {
        let mut first = true;
        for chunk in data.chunks(self.piece.max(1)) {
            let ctx = StreamCtx {
                ts_ns: 10,
                chunk_id: 0,
                frame: 0,
                id: FlowId::from_first_frame(1),
                key: key(),
                gap_before: if first { gap } else { 0 },
            };
            first = false;
            self.analyzer.on_stream(&ctx, dir, chunk, &mut self.out);
        }
    }

    fn request(&mut self, msg: &[u8]) {
        self.feed(Direction::ToServer, 0, &smb::nbss(msg));
    }

    fn response(&mut self, msg: &[u8]) {
        self.feed(Direction::ToClient, 0, &smb::nbss(msg));
    }

    /// Tree connect to `\\S\share` (tree 1, `share_type`).
    fn tree(&mut self, share_type: u8) {
        self.request(&smb::tree_connect_request(
            Head::new(1, 0, SESSION),
            "\\\\S\\share",
        ));
        self.response(&smb::tree_connect_response(
            Head::new(1, 1, SESSION),
            share_type,
        ));
    }

    fn open(&mut self, m: u64, name: &str, file: smb::FileId, size: u64) {
        self.request(&smb::create_request(Head::new(m, 1, SESSION), name, 1));
        self.response(&smb::create_response(
            Head::new(m, 1, SESSION),
            file,
            size,
            false,
        ));
    }

    fn read(&mut self, m: u64, file: smb::FileId, offset: u64, data: &[u8]) {
        let len = u32::try_from(data.len()).unwrap();
        self.request(&smb::read_request(
            Head::new(m, 1, SESSION),
            file,
            offset,
            len,
        ));
        self.response(&smb::read_response(Head::new(m, 1, SESSION), data));
    }

    fn close(&mut self, m: u64, file: smb::FileId, size: Option<u64>) {
        self.request(&smb::close_request(Head::new(m, 1, SESSION), file));
        self.response(&smb::close_response(Head::new(m, 1, SESSION), size));
    }

    fn finish(mut self) -> (Out, SmbAnalyzer) {
        let ctx = FlowCtx {
            id: FlowId::from_first_frame(1),
            key: key(),
            first_ts_ns: 1,
            last_ts_ns: 20,
            to_server: netsift_flow::DirStats::default(),
            to_client: netsift_flow::DirStats::default(),
            tcp_state: None,
            end: netsift_flow::EndReason::EndOfCapture,
        };
        self.analyzer.on_flow_end(&ctx, &mut self.out);
        (self.out, self.analyzer)
    }
}

fn content(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from(i.wrapping_mul(131) % 251).unwrap())
        .collect()
}

const FILE: smb::FileId = (7, 8);

#[test]
fn large_reads_are_streamed_whatever_the_cut() {
    let data = content(300_000);
    for piece in [1usize, 7, 1460, 65_536, usize::MAX] {
        let mut d = Direct::new(&FilesConfig::default());
        d.piece = piece;
        d.tree(1);
        d.open(2, "big.bin", FILE, data.len() as u64);
        d.read(3, FILE, 0, &data[..200_000]);
        d.read(4, FILE, 200_000, &data[200_000..]);
        d.close(5, FILE, None);
        let (out, analyzer) = d.finish();
        let f = out.file("big.bin", SmbFileDirection::Read);
        assert_eq!(f.status, SmbFileStatus::Complete, "piece {piece}");
        assert_eq!(out.content(f), Some(data.as_slice()), "piece {piece}");
        assert_eq!(analyzer.buffered, 0);
    }
}

#[test]
fn repeated_and_overlapping_reads_still_complete() {
    let data = content(10_000);
    let mut d = Direct::new(&FilesConfig::default());
    d.tree(1);
    d.open(2, "a.bin", FILE, 10_000);
    d.read(3, FILE, 4000, &data[4000..]);
    d.read(4, FILE, 0, &data[..6000]);
    d.read(5, FILE, 0, &data[..6000]);
    d.close(6, FILE, Some(10_000));
    let (out, _) = d.finish();
    let f = out.file("a.bin", SmbFileDirection::Read);
    assert_eq!(f.status, SmbFileStatus::Complete);
    assert_eq!(f.bytes, 18_000);
    assert_eq!(out.content(f), Some(data.as_slice()));
}

#[test]
fn a_gap_in_a_large_read_makes_the_file_partial_and_the_next_one_is_read() {
    let data = content(150_000);
    let mut d = Direct::new(&FilesConfig::default());
    d.tree(1);
    d.open(2, "lost.bin", FILE, 150_000);
    d.request(&smb::read_request(
        Head::new(3, 1, SESSION),
        FILE,
        0,
        150_000,
    ));
    let resp = smb::nbss(&smb::read_response(Head::new(3, 1, SESSION), &data));
    d.feed(Direction::ToClient, 0, &resp[..50_000]);
    d.feed(Direction::ToClient, 10_000, &resp[60_000..]);
    d.close(4, FILE, None);
    let other = (9, 9);
    d.open(5, "next.txt", other, 5);
    d.read(6, other, 0, b"hello");
    d.close(7, other, None);
    let (out, analyzer) = d.finish();
    assert_eq!(
        out.file("lost.bin", SmbFileDirection::Read).status,
        SmbFileStatus::Partial
    );
    let next = out.file("next.txt", SmbFileDirection::Read);
    assert_eq!(next.status, SmbFileStatus::Complete);
    assert_eq!(out.content(next), Some(&b"hello"[..]));
    assert_eq!(
        analyzer.config.budget.remaining(),
        analyzer.config.max_retained_bytes
    );
}

#[test]
fn compound_create_write_close_lands_in_the_new_file() {
    let mut d = Direct::new(&FilesConfig::default());
    d.tree(1);
    d.request(&smb::compound(&[
        smb::create_request(Head::new(2, 1, SESSION), "new.txt", 5),
        smb::write_request(
            Head::new(3, 1, SESSION).related(),
            RELATED_FILE,
            0,
            b"written",
        ),
        smb::close_request(Head::new(4, 1, SESSION).related(), RELATED_FILE),
    ]));
    d.response(&smb::compound(&[
        smb::create_response(Head::new(2, 1, SESSION), FILE, 0, false),
        smb::write_response(Head::new(3, 1, SESSION).related(), 7),
        smb::close_response(Head::new(4, 1, SESSION).related(), Some(7)),
    ]));
    let (out, _) = d.finish();
    let f = out.file("new.txt", SmbFileDirection::Write);
    assert_eq!(f.status, SmbFileStatus::Complete);
    assert!(f.closed);
    assert_eq!(out.content(f), Some(&b"written"[..]));
}

#[test]
fn an_interim_pending_response_keeps_the_read_waiting() {
    let mut d = Direct::new(&FilesConfig::default());
    d.tree(1);
    d.open(2, "slow.txt", FILE, 4);
    d.request(&smb::read_request(Head::new(3, 1, SESSION), FILE, 0, 4));
    let mut interim =
        smb::error_response(Head::new(3, 0, SESSION).with_status(smb::STATUS_PENDING), 8);
    interim[16] |= 0x02; // async
    d.response(&interim);
    let mut last = smb::read_response(Head::new(3, 0, SESSION), b"data");
    last[16] |= 0x02;
    d.response(&last);
    d.close(4, FILE, None);
    let (out, _) = d.finish();
    assert_eq!(
        out.file("slow.txt", SmbFileDirection::Read).status,
        SmbFileStatus::Complete
    );
}

#[test]
fn a_write_short_of_the_final_size_is_partial() {
    let mut d = Direct::new(&FilesConfig::default());
    d.tree(1);
    d.open(2, "doc.txt", FILE, 0);
    d.request(&smb::write_request(
        Head::new(3, 1, SESSION),
        FILE,
        0,
        b"half",
    ));
    d.response(&smb::write_response(Head::new(3, 1, SESSION), 4));
    d.close(4, FILE, Some(8));
    let (out, _) = d.finish();
    let f = out.file("doc.txt", SmbFileDirection::Write);
    assert_eq!(f.status, SmbFileStatus::Partial);
    assert_eq!(f.size, Some(8));
}

#[test]
fn a_file_left_open_is_emitted_at_the_end_of_the_flow() {
    let mut d = Direct::new(&FilesConfig::default());
    d.tree(1);
    d.open(2, "open.txt", FILE, 5);
    d.read(3, FILE, 0, b"abcde");
    let (out, analyzer) = d.finish();
    let f = out.file("open.txt", SmbFileDirection::Read);
    assert_eq!(f.status, SmbFileStatus::Complete);
    assert!(!f.closed);
    assert_eq!(analyzer.open_files, 0);
}

#[test]
fn pipes_directories_and_unknown_files_are_not_followed() {
    let mut d = Direct::new(&FilesConfig::default());
    d.tree(2); // IPC$-like pipe share
    d.open(2, "srvsvc", FILE, 0);
    d.read(3, FILE, 0, b"rpc bytes");
    d.close(4, FILE, None);
    let (out, _) = d.finish();
    assert_eq!(out.files().len(), 0);

    let mut d = Direct::new(&FilesConfig::default());
    d.tree(1);
    d.request(&smb::create_request(Head::new(2, 1, SESSION), "dir", 1));
    d.response(&smb::create_response(
        Head::new(2, 1, SESSION),
        FILE,
        0,
        true,
    ));
    d.read(3, FILE, 0, b"listing");
    // A file opened before the capture: its id was never answered.
    d.read(4, (1, 1), 0, b"unknown");
    let (out, analyzer) = d.finish();
    assert_eq!(out.files().len(), 0);
    assert_eq!(analyzer.open_files, 0);
}

#[test]
fn a_file_without_tree_connect_has_no_share() {
    let mut d = Direct::new(&FilesConfig::default());
    d.open(2, "x.txt", FILE, 3);
    d.read(3, FILE, 0, b"xyz");
    d.close(4, FILE, None);
    let (out, _) = d.finish();
    let f = out.file("x.txt", SmbFileDirection::Read);
    assert_eq!(f.share, None);
    assert_eq!(f.status, SmbFileStatus::Complete);
}

fn config(edit: impl FnOnce(&mut SmbConfig)) -> FilesConfig {
    let mut c = FilesConfig::default();
    edit(&mut c.smb);
    c.smb.budget = Arc::new(RetentionBudget::new(c.smb.max_retained_bytes));
    c
}

#[test]
fn size_memory_and_open_file_bounds() {
    // Larger than the largest object: counted, never buffered.
    let mut d = Direct::new(&config(|c| c.object_max_bytes = 1000));
    d.tree(1);
    d.open(2, "huge.bin", FILE, 5000);
    d.read(3, FILE, 0, &content(5000));
    d.close(4, FILE, None);
    let (out, _) = d.finish();
    let f = out.file("huge.bin", SmbFileDirection::Read);
    assert_eq!(f.status, SmbFileStatus::TooLarge);
    assert_eq!(f.bytes, 5000);

    // Shared budget spent.
    let mut d = Direct::new(&config(|c| c.max_retained_bytes = 1000));
    d.tree(1);
    d.open(2, "big.bin", FILE, 5000);
    d.read(3, FILE, 0, &content(5000));
    d.close(4, FILE, None);
    let (out, analyzer) = d.finish();
    assert_eq!(
        out.file("big.bin", SmbFileDirection::Read).status,
        SmbFileStatus::Memory
    );
    assert_eq!(analyzer.config.budget.remaining(), 1000);

    // One open file at a time.
    let mut d = Direct::new(&config(|c| c.max_open_files = 1));
    d.tree(1);
    d.open(2, "one.txt", FILE, 1);
    d.open(3, "two.txt", (2, 2), 1);
    d.read(4, FILE, 0, b"1");
    d.read(5, (2, 2), 0, b"2");
    let (out, analyzer) = d.finish();
    assert_eq!(out.files().len(), 1);
    assert_eq!(out.files()[0].path, "one.txt");
    assert_eq!(analyzer.open_files, 0);
}

#[test]
fn shards_share_the_open_files_and_get_a_fresh_budget() {
    let mut c = SmbConfig::default();
    let first = Arc::clone(&c.budget);
    c.for_import(4);
    assert_eq!(c.max_open_files, 1024);
    assert!(!Arc::ptr_eq(&first, &c.budget));
    c.for_import(1000);
    assert_eq!(c.max_open_files, 16);
}

#[test]
fn hostile_streams_never_panic_and_release_everything() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let valid = {
        let mut v = smb::nbss(&smb::create_request(Head::new(2, 1, SESSION), "f", 1));
        v.extend(smb::nbss(&smb::create_response(
            Head::new(2, 1, SESSION),
            FILE,
            70_000,
            false,
        )));
        v.extend(smb::nbss(&smb::read_request(
            Head::new(3, 1, SESSION),
            FILE,
            0,
            70_000,
        )));
        v.extend(smb::nbss(&smb::read_response(
            Head::new(3, 1, SESSION),
            &content(70_000),
        )));
        v
    };
    for round in 0..200 {
        let mut d = Direct::new(&config(|c| c.max_pdu = 256));
        d.piece = 1 + usize::try_from(next() % 3000).unwrap();
        let mut data = valid.clone();
        for _ in 0..(round % 20) {
            let at = usize::try_from(next() % data.len() as u64).unwrap();
            data[at] = next().to_le_bytes()[0];
        }
        let cut = usize::try_from(next() % data.len() as u64).unwrap();
        d.feed(Direction::ToServer, 0, &data[..cut]);
        d.feed(Direction::ToClient, next() % 3, &data[cut..]);
        d.feed(Direction::ToClient, 0, &data);
        let (_, analyzer) = d.finish();
        assert_eq!(analyzer.open_files, 0);
        assert_eq!(
            analyzer.config.budget.remaining(),
            analyzer.config.max_retained_bytes
        );
    }
}

#[test]
fn a_flood_of_bad_frames_is_realigned_in_linear_time_and_memory() {
    // `00 00 00 04 'SMB'` then a frame of unknown type, over and over: each one forces a
    // realignment, which must not copy nor rescan the rest of the segment.
    let mut flood = Vec::new();
    while flood.len() < 64 * 1024 {
        flood.extend_from_slice(b"\x00\x00\x00\x04\xfeSMB\x01\x00\x00\x00");
    }
    let mut d = Direct::new(&FilesConfig::default());
    let started = std::time::Instant::now();
    d.feed(Direction::ToClient, 0, &flood);
    let elapsed = started.elapsed();
    assert!(d.analyzer.buffered <= 16, "{}", d.analyzer.buffered);
    assert!(elapsed < std::time::Duration::from_secs(1), "{elapsed:?}");
    // The stream is still read after the flood.
    d.tree(1);
    d.open(2, "after.txt", FILE, 5);
    d.read(3, FILE, 0, b"after");
    d.close(4, FILE, None);
    let (out, _) = d.finish();
    assert_eq!(
        out.file("after.txt", SmbFileDirection::Read).status,
        SmbFileStatus::Complete
    );
}

#[test]
fn a_start_cut_between_two_segments_is_found() {
    let mut d = Direct::new(&FilesConfig::default());
    d.feed(Direction::ToServer, 3, b"junkjunk");
    let mut req = smb::nbss(&smb::tree_connect_request(
        Head::new(1, 0, SESSION),
        "\\\\S\\share",
    ));
    req.insert(0, 0x01);
    // The start is cut after its third byte.
    d.feed(Direction::ToServer, 0, &req[..4]);
    d.feed(Direction::ToServer, 0, &req[4..]);
    d.response(&smb::tree_connect_response(Head::new(1, 1, SESSION), 1));
    d.open(2, "x.txt", FILE, 1);
    d.read(3, FILE, 0, b"x");
    d.close(4, FILE, None);
    let (out, _) = d.finish();
    assert_eq!(
        out.file("x.txt", SmbFileDirection::Read).share.as_deref(),
        Some("\\\\S\\share")
    );
}

#[test]
fn a_header_rewritten_after_the_body_keeps_the_last_write() {
    // Like an archiver: a placeholder header, the body, then the real header written again.
    let mut d = Direct::new(&FilesConfig::default());
    d.tree(1);
    d.open(2, "archive.zip", FILE, 0);
    let writes: [(u64, u64, &[u8]); 3] = [
        (3, 0, b"PK\x03\x04????"),
        (4, 8, b"body-bytes"),
        (5, 0, b"PK\x03\x04CRC!"),
    ];
    for (m, offset, data) in writes {
        d.request(&smb::write_request(
            Head::new(m, 1, SESSION),
            FILE,
            offset,
            data,
        ));
        d.response(&smb::write_response(Head::new(m, 1, SESSION), 8));
    }
    d.close(6, FILE, Some(18));
    let (out, analyzer) = d.finish();
    let f = out.file("archive.zip", SmbFileDirection::Write);
    assert_eq!(f.status, SmbFileStatus::Complete);
    assert_eq!(out.content(f), Some(&b"PK\x03\x04CRC!body-bytes"[..]));
    assert_eq!(
        analyzer.config.budget.remaining(),
        analyzer.config.max_retained_bytes
    );
}

#[test]
fn an_end_of_file_refused_by_the_server_is_ignored() {
    let mut d = Direct::new(&FilesConfig::default());
    d.tree(1);
    d.open(2, "f.txt", FILE, 0);
    d.request(&smb::set_end_of_file(Head::new(3, 1, SESSION), FILE, 100));
    d.response(&smb::error_response(
        Head::new(3, 1, SESSION).with_status(smb::STATUS_ACCESS_DENIED),
        0x0011,
    ));
    d.request(&smb::write_request(
        Head::new(4, 1, SESSION),
        FILE,
        0,
        b"four",
    ));
    d.response(&smb::write_response(Head::new(4, 1, SESSION), 4));
    d.request(&smb::close_request(Head::new(5, 1, SESSION), FILE));
    d.response(&smb::close_response(Head::new(5, 1, SESSION), None));
    let (out, _) = d.finish();
    let f = out.file("f.txt", SmbFileDirection::Write);
    assert_eq!((f.status, f.size), (SmbFileStatus::Complete, Some(4)));
}

#[test]
fn a_message_id_reused_before_the_create_answer_frees_the_open() {
    let mut d = Direct::new(&config(|c| c.max_open_files = 1));
    d.tree(1);
    d.request(&smb::create_request(
        Head::new(2, 1, SESSION),
        "lost.txt",
        1,
    ));
    // Same message id, another request: the open waiting for its answer is dropped.
    d.request(&smb::read_request(Head::new(2, 1, SESSION), (9, 9), 0, 4));
    assert_eq!(d.analyzer.open_files, 0);
    d.open(3, "next.txt", FILE, 4);
    d.read(4, FILE, 0, b"next");
    let (out, _) = d.finish();
    assert_eq!(out.files().len(), 1);
    assert_eq!(out.files()[0].path, "next.txt");
}

#[test]
fn named_pipes_on_an_unknown_tree_are_not_files() {
    let mut d = Direct::new(&FilesConfig::default());
    // Known pipe name, tree never seen.
    d.open(2, "srvsvc", FILE, 0);
    d.read(3, FILE, 0, b"rpc reply");
    // Unknown name, but answered like a pipe (no times).
    d.request(&smb::create_request(
        Head::new(4, 1, SESSION),
        "custompipe",
        1,
    ));
    d.response(&smb::create_response_pipe(Head::new(4, 1, SESSION), (2, 2)));
    d.read(5, (2, 2), 0, b"more rpc");
    let (out, analyzer) = d.finish();
    assert_eq!(out.files().len(), 0);
    assert_eq!(analyzer.open_files, 0);
}
