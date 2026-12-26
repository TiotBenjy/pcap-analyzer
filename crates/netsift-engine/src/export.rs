//! "Save PCAP": export of a whole session, a time range or one flow to a pcapng file
//! (`docs/specs/export-pcap.md`, ADR-021).
//!
//! The source chunks are read again with the import's own chunk-set reader
//! ([`ChunkSetSource`]): same order (k-way merge by timestamp, ties by chunk then offset), same
//! duplicate handling (duplicate and ignored chunks are never read). Only the chunks whose time
//! span (`chunks.first_ts..=last_ts`) intersects the request are opened; each of them is first
//! checked against what the import recorded (size, modification time, SHA-256 of the first
//! 64 KiB), and checked again once read, so that a file replaced or modified meanwhile never
//! yields a silently different export.
//!
//! Two steps, so that a caller can report source errors synchronously and run the long part
//! elsewhere: [`plan_export`] (database reads and source checks, fast) then [`ExportPlan::run`]
//! (streaming read and write, bounded memory, cancellable). The file is written as
//! `<dest>.part` and renamed to `<dest>` only when complete; the partial file is removed on
//! error and on cancellation.
//!
//! Flow selection: packets of both directions of the 5-tuple of the `flows` row, between its
//! first and last timestamps, with the same decoding as the flow table (`netsift_dissect`).
//! IP fragments: a first fragment (offset 0) carries the ports and is matched like any packet;
//! the following fragments of the same datagram (source, destination, identification) are
//! included when their first fragment was. Since the flow table dates a reassembled datagram by
//! its last fragment, the first fragments of a flow can precede `first_ts`: fragments are
//! accepted up to [`FRAGMENT_SLACK_NS`] before it. A fragment between the flow's two hosts that
//! arrives before its first fragment is held, with the packets of the flow read after it, until
//! that first fragment says whether the datagram is the flow's (kept in read order) or not
//! (dropped); held at most [`FRAGMENT_SLACK_NS`] (the reassembly timeout), and at most 4,096
//! fragments and 16 MiB at once (beyond, such a fragment is left out).
//!
//! ICMP errors about the flow (`ICMPv4` destination unreachable, source quench, redirect, time
//! exceeded, parameter problem; `ICMPv6` types 1 to 4), whose quoted datagram has the flow's
//! protocol and endpoints in either direction, are included up to [`ICMP_SLACK_NS`] after the
//! flow's last packet (a port unreachable answers the last datagram). The flow table counts them
//! in an ICMP flow: they are in the export of both.
//!
//! The flow is found by its 5-tuple and time span, never by recomputing its id. Limit: two
//! successive flows with the same 5-tuple whose spans overlap (port reused at once, identical
//! timestamps) cannot be told apart: exporting either gives the packets of both. Telling them
//! apart needs the frame index of each packet read, which the export cannot recompute when it
//! skips the chunks outside the window (the import's merge numbers the packets of every chunk).
//!
//! Timestamps going backwards: [`ChunkSetSource`] delivers each file in file order, so when the
//! import did not read the packets in timestamp order (`read_in_time_order`: `out_of_order`,
//! `timestamp_backwards` or `merge_fanout_limit` anomaly, truncated anomaly list, or no
//! end-of-import statistics), the read never stops early and a flow has no lower time bound
//! (its `first_ts` is the time of its first packet *read*, not the smallest): the chunk window
//! and the 5-tuple select the packets, which may then include an earlier flow with the same
//! 5-tuple in the chunks read.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use netsift_analyze::dissect::{self, Transport, decode_transport};
use netsift_capture::chunkset::{
    AnomalyKind, ChunkGroup, ChunkMember, ChunkSetSource, EntryKind, GroupKind, InventoryEntry,
    MemberStatus, ReadOptions, probe_file,
};
use netsift_capture::writer::{PcapNgWriter, WriteError};
use netsift_capture::{CaptureError, PacketSource, RawPacket, ReadWarning};
use netsift_store::query::{PageRequest, chunks_page, flow_by_id, read_in_time_order};
use netsift_store::{ChunkRow, ChunkStatus, FlowRow, Session, StoreError};

use crate::options::CancelToken;

/// How long before a flow's first timestamp its IP fragments are still accepted: the flow
/// table's defragmentation timeout (`FlowConfig::defrag_timeout_ns`, 30 s).
pub const FRAGMENT_SLACK_NS: i64 = 30_000_000_000;
/// Suffix of the file being written.
pub const PART_SUFFIX: &str = ".part";
/// How long after a flow's last timestamp an ICMP error about it is still included.
pub const ICMP_SLACK_NS: i64 = 5_000_000_000;
/// Fragmented datagrams of a flow being followed at once (bounded memory).
const MAX_FRAGMENT_KEYS: usize = 4096;
/// Fragments held while waiting for their first fragment, and their bytes (bounded memory):
/// beyond, a fragment that arrives before its first fragment is left out.
const MAX_HELD_PACKETS: usize = 4096;
const MAX_HELD_BYTES: usize = 16 * 1024 * 1024;
/// Bytes of every packet waiting in a flow export's queue (held fragments and the packets behind
/// them, [`QUEUED_OVERHEAD`] each): beyond, the oldest datagrams held are left out until what was
/// read from the oldest one still held on fits (`FlowFilter::relieve`). The queue holds at most
/// this once emptied of what can be written, and this plus one packet before.
const MAX_QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// Cost of a queued packet besides its bytes.
const QUEUED_OVERHEAD: usize = 64;
/// Minimum time between two progress callbacks.
const PROGRESS_EVERY: Duration = Duration::from_millis(200);
/// Write buffer of the output file.
const WRITE_BUFFER: usize = 1024 * 1024;
/// Chunk rows read per query.
const CHUNK_PAGE: u32 = 1000;

/// What to export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// Every packet of the session.
    Session,
    /// Packets with `from_ns <= ts <= to_ns`.
    Range { from_ns: i64, to_ns: i64 },
    /// Packets of the flow with this `flows.id`.
    Flow { id: u64 },
}

/// Progress of [`ExportPlan::run`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportProgress {
    /// Bytes read from the source files (compressed size for `.gz`).
    pub bytes_read: u64,
    /// Size of the source files to read.
    pub bytes_total: u64,
    pub packets: u64,
    pub bytes_written: u64,
}

/// Result of a successful export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportReport {
    pub packets: u64,
    /// Size of the file.
    pub bytes_written: u64,
    /// Source chunks read.
    pub chunks_read: usize,
    /// Read errors met in the sources (a chunk that stops early, a record skipped): the file
    /// may lack packets. The import met the same errors on the same files.
    pub read_errors: u64,
}

/// Errors of [`plan_export`] and [`ExportPlan::run`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExportError {
    #[error("flow {0} not found")]
    FlowNotFound(u64),
    #[error("the end of the range is before its start")]
    InvalidRange,
    /// `name` is the file name only (the full path is in the session's `chunks` table).
    #[error("source file {name} is missing or unreadable")]
    SourceMissing { chunk: u32, name: String },
    #[error("source file {name} changed since the import ({what})")]
    SourceModified {
        chunk: u32,
        name: String,
        what: &'static str,
    },
    #[error("{} already exists", .0.display())]
    DestinationExists(PathBuf),
    #[error("export cancelled")]
    Cancelled,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("cannot read the sources: {0}")]
    Read(#[from] CaptureError),
    #[error("cannot write the export: {0}")]
    Write(#[from] WriteError),
    #[error("cannot write the export: {0}")]
    Io(#[from] io::Error),
}

/// A checked export, ready to run.
pub struct ExportPlan {
    group: ChunkGroup,
    /// Chunks to read, checked again after reading.
    needed: Vec<ChunkRow>,
    /// Inclusive bounds of the packet timestamps read.
    window: (i64, i64),
    filter: Option<FlowFilter>,
    /// The import read the packets in timestamp order (`read_in_time_order`): the read may stop
    /// at the first packet after the window.
    ordered: bool,
}

impl std::fmt::Debug for ExportPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportPlan")
            .field("chunks", &self.needed.len())
            .field("window", &self.window)
            .field("flow", &self.filter.is_some())
            .field("ordered", &self.ordered)
            .finish_non_exhaustive()
    }
}

/// Reads what `selection` needs from the session database and checks the source chunks.
pub fn plan_export(session: &Session, selection: &Selection) -> Result<ExportPlan, ExportError> {
    let ordered = read_in_time_order(session.conn())?;
    let (window, filter) = match *selection {
        Selection::Session => ((i64::MIN, i64::MAX), None),
        Selection::Range { from_ns, to_ns } => {
            if to_ns < from_ns {
                return Err(ExportError::InvalidRange);
            }
            ((from_ns, to_ns), None)
        }
        Selection::Flow { id } => {
            let flow = flow_by_id(session.conn(), id)?.ok_or(ExportError::FlowNotFound(id))?;
            let filter = FlowFilter::new(&flow, ordered);
            // Out of order, a packet of the flow can be older than `first_ts` (the time of the
            // first packet read, not the smallest): no lower bound then.
            let from = if ordered {
                flow.first_ts.saturating_sub(FRAGMENT_SLACK_NS)
            } else {
                i64::MIN
            };
            (
                (from, flow.last_ts.saturating_add(ICMP_SLACK_NS)),
                Some(filter),
            )
        }
    };
    let rows = all_chunks(session)?;
    let mut members = Vec::with_capacity(rows.len());
    let mut needed = Vec::new();
    for row in rows {
        if is_needed(&row, window) {
            let entry = check(&row)?;
            members.push(ChunkMember {
                entry,
                seq: None,
                status: MemberStatus::Active,
            });
            needed.push(row);
        } else {
            members.push(placeholder(&row));
        }
    }
    // Built directly, without `ChunkGroup::new`: the members keep the order of the import.
    let group = ChunkGroup {
        kind: GroupKind::Merged,
        label: String::new(),
        members,
    };
    Ok(ExportPlan {
        group,
        needed,
        window,
        filter,
        ordered,
    })
}

impl ExportPlan {
    /// Size of the source files to read (the denominator of the progress).
    pub fn total_bytes(&self) -> u64 {
        self.group.total_bytes()
    }

    /// Number of source chunks to read.
    pub fn chunks(&self) -> usize {
        self.needed.len()
    }

    /// Writes the export to `dest` (through `<dest>.part`). `progress` is called at most every
    /// 200 ms, and once at the end. On error or cancellation nothing is left on disk.
    pub fn run(
        mut self,
        dest: &Path,
        cancel: &CancelToken,
        progress: &mut dyn FnMut(&ExportProgress),
    ) -> Result<ExportReport, ExportError> {
        if dest.exists() {
            return Err(ExportError::DestinationExists(dest.to_path_buf()));
        }
        let part = part_path(dest);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
            .map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => ExportError::DestinationExists(part.clone()),
                _ => ExportError::Io(e),
            })?;
        let mut guard = PartGuard {
            path: part.clone(),
            armed: true,
        };
        let application = format!("NetSift {}", env!("CARGO_PKG_VERSION"));
        let mut writer =
            PcapNgWriter::new(BufWriter::with_capacity(WRITE_BUFFER, file), &application)?;
        let mut source = ChunkSetSource::new(&self.group, ReadOptions::default());
        let total = source.total_bytes();
        let (from, to) = self.window;
        let mut last_report = Instant::now();
        loop {
            if cancel.is_cancelled() {
                return Err(ExportError::Cancelled);
            }
            // Before any `continue`: skipped packets move the progress too.
            if last_report.elapsed() >= PROGRESS_EVERY {
                last_report = Instant::now();
                progress(&ExportProgress {
                    bytes_read: source.bytes_read().min(total),
                    bytes_total: total,
                    packets: writer.packets(),
                    bytes_written: writer.bytes_written(),
                });
            }
            let Some(packet) = source.next_packet()? else {
                break;
            };
            if packet.ts_ns > to {
                // In timestamp order, nothing later can be in range. Otherwise (a file whose
                // timestamps go backwards), an older packet may still come.
                if self.ordered {
                    break;
                }
                continue;
            }
            if packet.ts_ns < from {
                continue;
            }
            match self.filter.as_mut() {
                None => write(&mut writer, &packet)?,
                Some(filter) => {
                    filter.offer(packet);
                    while let Some(p) = filter.ready() {
                        write(&mut writer, &p)?;
                    }
                }
            }
        }
        if let Some(filter) = self.filter.as_mut() {
            filter.finish();
            while let Some(p) = filter.ready() {
                write(&mut writer, &p)?;
            }
        }
        let report = ExportReport {
            packets: writer.packets(),
            bytes_written: writer.bytes_written(),
            chunks_read: self.needed.len(),
            read_errors: read_errors(&source),
        };
        let file = writer
            .into_inner()?
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        drop(file);
        // A source replaced or modified while it was read would give a different export.
        for row in &self.needed {
            if cancel.is_cancelled() {
                return Err(ExportError::Cancelled);
            }
            check(row)?;
        }
        if dest.exists() {
            return Err(ExportError::DestinationExists(dest.to_path_buf()));
        }
        fs::rename(&part, dest)?;
        guard.armed = false;
        sync_parent(dest);
        progress(&ExportProgress {
            bytes_read: total,
            bytes_total: total,
            packets: report.packets,
            bytes_written: report.bytes_written,
        });
        Ok(report)
    }
}

/// Writes `packet` with the snaplen of its interface.
fn write<W: io::Write>(writer: &mut PcapNgWriter<W>, packet: &RawPacket) -> Result<(), WriteError> {
    writer.write_packet(
        packet.linktype,
        snaplen(packet),
        packet.ts_ns,
        packet.orig_len,
        &packet.data,
    )
}

/// Snaplen written for the interface of `packet`: that of its source interface, every interface
/// of a pcapng chunk included, or 0 (unknown) when the packet holds more bytes than it allows (a
/// malformed source).
fn snaplen(packet: &RawPacket) -> u32 {
    let fits = u32::try_from(packet.data.len()).is_ok_and(|l| l <= packet.snaplen);
    if packet.snaplen == 0 || fits {
        packet.snaplen
    } else {
        0
    }
}

/// Read errors of the sources: chunks that stopped early and records skipped.
fn read_errors(source: &ChunkSetSource) -> u64 {
    let n = source
        .anomalies()
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                AnomalyKind::ReadError { .. }
                    | AnomalyKind::Read(ReadWarning::SkippedRecord { .. })
            )
        })
        .count();
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `<dest>.part`.
pub fn part_path(dest: &Path) -> PathBuf {
    let mut name = dest.file_name().unwrap_or_default().to_os_string();
    name.push(PART_SUFFIX);
    dest.with_file_name(name)
}

/// Removes the `*.pcapng.part` files of `dir` left by an interrupted export (crash, kill).
/// Returns how many were removed. Call it at startup, before any export runs.
pub fn remove_orphan_parts(dir: &Path) -> usize {
    let Ok(listing) = fs::read_dir(dir) else {
        return 0;
    };
    let suffix = format!(".pcapng{PART_SUFFIX}");
    listing
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| e.file_name().to_string_lossy().ends_with(&suffix))
        .filter(|e| fs::remove_file(e.path()).is_ok())
        .count()
}

/// Removes the partial file unless the export completed.
struct PartGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for PartGuard {
    fn drop(&mut self) {
        if self.armed
            && let Err(e) = fs::remove_file(&self.path)
            && e.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!("cannot remove the partial export: {e}");
        }
    }
}

/// Best effort: makes the rename durable (not supported for directories on Windows).
fn sync_parent(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

fn all_chunks(session: &Session) -> Result<Vec<ChunkRow>, StoreError> {
    let mut rows = Vec::new();
    let mut request = PageRequest::first(CHUNK_PAGE);
    loop {
        let page = chunks_page(session.conn(), &request)?;
        rows.extend(page.items);
        match page.next_cursor {
            Some(cursor) => request.cursor = Some(cursor),
            None => return Ok(rows),
        }
    }
}

/// True when the chunk was read by the import and its time span meets `window`. A chunk whose
/// end is unknown (import interrupted before reading it) is kept when it starts in time.
fn is_needed(row: &ChunkRow, (from, to): (i64, i64)) -> bool {
    let read =
        matches!(row.status, ChunkStatus::Ok | ChunkStatus::Truncated) && row.format.is_some();
    let Some(first) = row.first_ts else {
        return false;
    };
    read && first <= to && row.last_ts.is_none_or(|last| last >= from)
}

fn file_name(row: &ChunkRow) -> String {
    Path::new(&row.path)
        .file_name()
        .map_or_else(|| row.path.clone(), |n| n.to_string_lossy().into_owned())
}

/// Probes the source file of `row` and compares it with what the import recorded.
fn check(row: &ChunkRow) -> Result<InventoryEntry, ExportError> {
    let entry = probe_file(Path::new(&row.path));
    let name = file_name(row);
    let modified = |what| ExportError::SourceModified {
        chunk: row.id,
        name: name.clone(),
        what,
    };
    if matches!(entry.kind, EntryKind::Unreadable { .. }) {
        return Err(ExportError::SourceMissing {
            chunk: row.id,
            name,
        });
    }
    if entry.size != row.file_size {
        return Err(modified("size"));
    }
    if row.mtime_ns.is_some() && entry.mtime_ns != row.mtime_ns {
        return Err(modified("modification time"));
    }
    if row.head_hash.is_some() && entry.fingerprint.map(|f| f.to_hex()) != row.head_hash {
        return Err(modified("content"));
    }
    if entry.capture().is_none() {
        return Err(modified("content"));
    }
    Ok(entry)
}

/// Member that keeps the chunk numbering of the import but is never opened.
fn placeholder(row: &ChunkRow) -> ChunkMember {
    ChunkMember {
        entry: InventoryEntry {
            path: PathBuf::from(&row.path),
            name: file_name(row),
            size: row.file_size,
            mtime_ns: row.mtime_ns,
            fingerprint: None,
            kind: EntryKind::Unrecognized,
        },
        seq: None,
        status: MemberStatus::Skipped,
    }
}

/// Identity of a fragmented datagram: (source, destination, identification).
type FragKey = (IpAddr, IpAddr, u32);

/// A packet read for a flow export, in read order.
struct Queued {
    packet: RawPacket,
    /// A fragment held until its first fragment says whether it belongs to the flow: its group
    /// in [`FlowFilter::groups`].
    held: Option<u64>,
}

/// The fragments of one datagram held in a flow export's queue.
struct Group {
    key: FragKey,
    /// Its packets still in the queue.
    left: usize,
    /// Bytes of those packets while not settled.
    bytes: usize,
    /// The last fragment is among them.
    last: bool,
    /// Time of its first packet.
    first_ts: i64,
    /// [`FlowFilter::pushed`] before its first packet.
    start: u64,
    /// Settled: kept (`true`) or dropped. Its packets are kept or dropped when they reach the
    /// front of the queue, so that settling a datagram never walks the queue.
    keep: Option<bool>,
}

/// What [`FlowFilter::classify`] says of a packet.
#[derive(Clone, Copy)]
enum Verdict {
    Take,
    Skip,
    /// A fragment of the flow's hosts and protocol whose first fragment was not seen yet; `bool`:
    /// it is the last fragment.
    Hold(FragKey, bool),
}

/// Packets of one flow, both directions (see the module documentation). Packets come out in
/// read order ([`Self::ready`]): behind a held fragment, the packets taken wait for it.
struct FlowFilter {
    proto: u8,
    a: (IpAddr, u16),
    b: (IpAddr, u16),
    first_ts: i64,
    last_ts: i64,
    /// Packets older than `first_ts` are rejected (only when the session was read in order).
    strict_start: bool,
    /// Fragmented datagrams whose first fragment matched: (source, destination, id).
    fragments: HashSet<FragKey>,
    queue: VecDeque<Queued>,
    /// Group of the fragments of each datagram held in `queue` and not settled yet.
    held: HashMap<FragKey, u64>,
    /// Groups with packets in `queue`, settled or not.
    groups: HashMap<u64, Group>,
    /// Groups not settled, oldest first (ids of groups settled since are skipped, and dropped
    /// from the front after each packet).
    unsettled: VecDeque<u64>,
    next_group: u64,
    /// Cost of every packet ever queued: what was queued from a group's first packet on, still in
    /// the queue or not, is `pushed - start`.
    pushed: u64,
    /// Packets and bytes of the groups not settled.
    held_packets: usize,
    held_bytes: usize,
    /// Cost of everything in `queue`, settled groups included (see [`MAX_QUEUE_BYTES`]).
    queue_bytes: usize,
}

/// Cost of a queued packet in [`FlowFilter::queue_bytes`].
fn queued_cost(packet: &RawPacket) -> usize {
    packet.data.len().saturating_add(QUEUED_OVERHEAD)
}

impl FlowFilter {
    fn new(flow: &FlowRow, strict_start: bool) -> Self {
        Self::for_tuple(
            flow.transport,
            ((flow.src_ip, flow.src_port), (flow.dst_ip, flow.dst_port)),
            (flow.first_ts, flow.last_ts),
            strict_start,
        )
    }

    fn for_tuple(
        proto: u8,
        (a, b): ((IpAddr, u16), (IpAddr, u16)),
        (first_ts, last_ts): (i64, i64),
        strict_start: bool,
    ) -> Self {
        Self {
            proto,
            a,
            b,
            first_ts,
            last_ts,
            strict_start,
            fragments: HashSet::new(),
            queue: VecDeque::new(),
            held: HashMap::new(),
            groups: HashMap::new(),
            unsettled: VecDeque::new(),
            next_group: 0,
            pushed: 0,
            held_packets: 0,
            held_bytes: 0,
            queue_bytes: 0,
        }
    }

    fn tuple(&self, src: (IpAddr, u16), dst: (IpAddr, u16)) -> bool {
        (src == self.a && dst == self.b) || (src == self.b && dst == self.a)
    }

    fn hosts(&self, src: IpAddr, dst: IpAddr) -> bool {
        (src == self.a.0 && dst == self.b.0) || (src == self.b.0 && dst == self.a.0)
    }

    /// Takes the next packet read. Afterwards, once [`Self::ready`] has given every packet it
    /// can, the queue costs at most [`MAX_QUEUE_BYTES`] (see [`Self::relieve`]), and at most that
    /// plus the packet just read before.
    fn offer(&mut self, packet: RawPacket) {
        self.expire(packet.ts_ns);
        let verdict = self.classify(&packet);
        self.enqueue(verdict, packet);
        self.relieve();
        while self
            .unsettled
            .front()
            .is_some_and(|id| self.groups.get(id).is_none_or(|g| g.keep.is_some()))
        {
            self.unsettled.pop_front();
        }
    }

    /// Queues `packet` according to `verdict`.
    fn enqueue(&mut self, verdict: Verdict, packet: RawPacket) {
        match verdict {
            Verdict::Skip => {}
            Verdict::Take => {
                self.push(Queued { packet, held: None });
            }
            Verdict::Hold(key, last) => {
                let len = packet.data.len();
                if self.held_packets >= MAX_HELD_PACKETS
                    || self.held_bytes.saturating_add(len) > MAX_HELD_BYTES
                {
                    return;
                }
                self.held_packets += 1;
                self.held_bytes = self.held_bytes.saturating_add(len);
                let id = if let Some(&id) = self.held.get(&key) {
                    id
                } else {
                    let id = self.next_group;
                    self.next_group = self.next_group.wrapping_add(1);
                    self.held.insert(key, id);
                    self.unsettled.push_back(id);
                    id
                };
                let group = self.groups.entry(id).or_insert(Group {
                    key,
                    left: 0,
                    bytes: 0,
                    last: false,
                    first_ts: packet.ts_ns,
                    start: self.pushed,
                    keep: None,
                });
                group.left += 1;
                group.bytes = group.bytes.saturating_add(len);
                group.last |= last;
                self.push(Queued {
                    packet,
                    held: Some(id),
                });
            }
        }
    }

    fn push(&mut self, q: Queued) {
        let cost = queued_cost(&q.packet);
        self.queue_bytes = self.queue_bytes.saturating_add(cost);
        self.pushed = self
            .pushed
            .saturating_add(u64::try_from(cost).unwrap_or(u64::MAX));
        self.queue.push_back(q);
    }

    /// Past [`MAX_QUEUE_BYTES`], the oldest datagrams still held are left out (as if their first
    /// fragment never matched) until what was queued from the oldest one still held on is within
    /// the bound, or none is held: since [`Self::ready`] gives every packet up to the oldest
    /// datagram still held (the whole queue when none is), the queue is then within the bound once
    /// emptied that far. The packets before that datagram do not keep it held.
    fn relieve(&mut self) {
        if self.queue_bytes <= MAX_QUEUE_BYTES {
            return;
        }
        let bound = u64::try_from(MAX_QUEUE_BYTES).unwrap_or(u64::MAX);
        while let Some(&id) = self.unsettled.front() {
            if let Some(g) = self.groups.get(&id)
                && g.keep.is_none()
                && self.pushed.saturating_sub(g.start) <= bound
            {
                return;
            }
            self.unsettled.pop_front();
            self.settle(id, false);
        }
    }

    /// Applies the outcome of the settled groups at the front of the queue: their packets become
    /// ordinary packets (kept) or leave the queue (dropped).
    fn settle_front(&mut self) {
        loop {
            let Some(front) = self.queue.front_mut() else {
                return;
            };
            let Some(id) = front.held else {
                return;
            };
            let Some(group) = self.groups.get_mut(&id) else {
                front.held = None; // never happens: kept rather than lost
                return;
            };
            let Some(keep) = group.keep else {
                return;
            };
            group.left = group.left.saturating_sub(1);
            if group.left == 0 {
                self.groups.remove(&id);
            }
            if keep {
                front.held = None;
                return;
            }
            if let Some(q) = self.queue.pop_front() {
                self.queue_bytes = self.queue_bytes.saturating_sub(queued_cost(&q.packet));
            }
        }
    }

    /// The next packet to write, in read order, if no held fragment is before it.
    fn ready(&mut self) -> Option<RawPacket> {
        self.settle_front();
        if self.queue.front().is_some_and(|q| q.held.is_none()) {
            let q = self.queue.pop_front()?;
            self.queue_bytes = self.queue_bytes.saturating_sub(queued_cost(&q.packet));
            Some(q.packet)
        } else {
            None
        }
    }

    /// End of the read: the fragments still held are not the flow's.
    fn finish(&mut self) {
        let groups = std::mem::take(&mut self.groups);
        self.queue.retain_mut(|q| match q.held.take() {
            None => true,
            Some(id) => groups.get(&id).is_some_and(|g| g.keep == Some(true)),
        });
        self.queue_bytes = self.queue.iter().map(|q| queued_cost(&q.packet)).sum();
        self.held.clear();
        self.unsettled.clear();
        self.held_packets = 0;
        self.held_bytes = 0;
    }

    /// Drops the datagrams held since longer than the reassembly timeout of the flow table:
    /// they can no longer be completed.
    fn expire(&mut self, now: i64) {
        while let Some(&id) = self.unsettled.front() {
            let expired = match self.groups.get(&id) {
                Some(g) if g.keep.is_none() => g.first_ts.saturating_add(FRAGMENT_SLACK_NS) < now,
                _ => true, // already settled: skipped
            };
            if !expired {
                return;
            }
            self.unsettled.pop_front();
            self.settle(id, false);
        }
    }

    /// Settles the held fragments of `key`: kept (their first fragment matched) or dropped.
    /// False when none was held.
    fn unhold(&mut self, key: FragKey, keep: bool) -> bool {
        match self.held.get(&key) {
            Some(&id) => {
                self.settle(id, keep);
                true
            }
            None => false,
        }
    }

    /// Settles group `id` if it is not yet: its packets are kept or dropped when they reach the
    /// front of the queue ([`Self::settle_front`]), so that settling never walks the queue.
    fn settle(&mut self, id: u64, keep: bool) {
        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        if group.keep.is_some() {
            return;
        }
        group.keep = Some(keep);
        self.held_packets = self.held_packets.saturating_sub(group.left);
        self.held_bytes = self.held_bytes.saturating_sub(group.bytes);
        group.bytes = 0;
        let key = group.key;
        if self.held.get(&key) == Some(&id) {
            self.held.remove(&key);
        }
        if keep && group.last {
            self.fragments.remove(&key);
        }
    }

    fn classify(&mut self, packet: &RawPacket) -> Verdict {
        let decoded = dissect::decode(packet.linktype, &packet.data);
        let Some(ip) = decoded.ip().copied() else {
            return Verdict::Skip;
        };
        let too_early = self.strict_start && packet.ts_ns < self.first_ts;
        let Some(fragment) = ip.fragment else {
            if decoded.error.is_some() || too_early {
                return Verdict::Skip;
            }
            // Same conditions as the flow table: decoded without error, ports or 0.
            let (sport, dport) = decoded.ports().unwrap_or((0, 0));
            if ip.protocol == self.proto
                && packet.ts_ns <= self.last_ts
                && self.tuple((ip.src, sport), (ip.dst, dport))
            {
                return Verdict::Take;
            }
            // An ICMP error about the flow, a little after its last packet at most.
            let quoted = decoded
                .transport
                .and_then(|t| quoted_tuple(&t, decoded.payload));
            return match quoted {
                Some((proto, src, dst))
                    if proto == self.proto
                        && packet.ts_ns <= self.last_ts.saturating_add(ICMP_SLACK_NS)
                        && self.tuple(src, dst) =>
                {
                    Verdict::Take
                }
                _ => Verdict::Skip,
            };
        };
        if fragment.next_header != self.proto || packet.ts_ns > self.last_ts {
            return Verdict::Skip;
        }
        let key = (ip.src, ip.dst, fragment.id);
        if fragment.is_first() {
            let (sport, dport) = match decode_transport(fragment.next_header, decoded.ip_payload) {
                Ok(Some((Transport::Tcp(t), _))) => (t.src_port, t.dst_port),
                Ok(Some((Transport::Udp(u), _))) => (u.src_port, u.dst_port),
                _ => (0, 0),
            };
            if !self.tuple((ip.src, sport), (ip.dst, dport)) {
                self.unhold(key, false);
                return Verdict::Skip;
            }
            if fragment.more && self.fragments.len() < MAX_FRAGMENT_KEYS {
                self.fragments.insert(key);
            }
            self.unhold(key, true);
            Verdict::Take
        } else if self.fragments.contains(&key) {
            if !fragment.more {
                // Last fragment: the datagram is complete.
                self.fragments.remove(&key);
            }
            Verdict::Take
        } else if self.hosts(ip.src, ip.dst) && self.fragments.len() < MAX_FRAGMENT_KEYS {
            // Before its first fragment (datagrams sent out of order): held until it comes.
            Verdict::Hold(key, !fragment.more)
        } else {
            Verdict::Skip
        }
    }
}

/// Protocol, source and destination of a quoted datagram.
type Quoted = (u8, (IpAddr, u16), (IpAddr, u16));

/// Protocol and endpoints of the datagram quoted by an ICMP error (destination unreachable,
/// source quench, redirect, time exceeded, parameter problem: RFC 792) or an `ICMPv6` error
/// (types 1 to 4: RFC 4443 section 2.4): its IP header and at least its first 8 bytes, which
/// hold the ports of TCP and UDP. Ports 0 for another protocol, as in the flow table; `None` for
/// a quote too short, of a non-first fragment, or of another IP version than the error's.
fn quoted_tuple(transport: &Transport, quoted: &[u8]) -> Option<Quoted> {
    let v4 = match transport {
        Transport::Icmpv4(i) if matches!(i.icmp_type, 3 | 4 | 5 | 11 | 12) => true,
        Transport::Icmpv6(i) if (1..=4).contains(&i.icmp_type) => false,
        _ => return None,
    };
    let byte = |i: usize| quoted.get(i).copied();
    let (proto, src, dst, ports_at) = if v4 {
        let first = byte(0)?;
        let header = usize::from(first & 0x0F) * 4;
        if first >> 4 != 4 || header < 20 {
            return None;
        }
        // Fragment offset: only a first fragment quotes the ports.
        if u16::from_be_bytes([byte(6)?, byte(7)?]) & 0x1FFF != 0 {
            return None;
        }
        let src: [u8; 4] = quoted.get(12..16)?.try_into().ok()?;
        let dst: [u8; 4] = quoted.get(16..20)?.try_into().ok()?;
        (byte(9)?, IpAddr::from(src), IpAddr::from(dst), header)
    } else {
        if byte(0)? >> 4 != 6 {
            return None;
        }
        let src: [u8; 16] = quoted.get(8..24)?.try_into().ok()?;
        let dst: [u8; 16] = quoted.get(24..40)?.try_into().ok()?;
        (byte(6)?, IpAddr::from(src), IpAddr::from(dst), 40)
    };
    let (sport, dport) = if matches!(proto, 6 | 17) {
        let p = quoted.get(ports_at..ports_at.checked_add(4)?)?;
        (
            u16::from_be_bytes([*p.first()?, *p.get(1)?]),
            u16::from_be_bytes([*p.get(2)?, *p.get(3)?]),
        )
    } else {
        (0, 0)
    };
    Some((proto, (src, sport), (dst, dport)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmp_errors_quote_their_datagram() {
        use netsift_analyze::dissect::IcmpInfo;
        let icmp = |icmp_type| IcmpInfo {
            icmp_type,
            code: 0,
            id: None,
            sequence: None,
        };
        let mut v4 = vec![
            0x45, 0, 0, 40, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        v4.extend([0x17, 0x70, 0x00, 0x35, 0, 8, 0, 0]);
        let tuple = (
            17,
            ("10.0.0.1".parse().unwrap(), 6000),
            ("10.0.0.2".parse().unwrap(), 53),
        );
        assert_eq!(quoted_tuple(&Transport::Icmpv4(icmp(3)), &v4), Some(tuple));
        assert_eq!(quoted_tuple(&Transport::Icmpv4(icmp(11)), &v4), Some(tuple));
        // An echo reply quotes nothing; an ICMPv6 error does not quote IPv4.
        assert_eq!(quoted_tuple(&Transport::Icmpv4(icmp(0)), &v4), None);
        assert_eq!(quoted_tuple(&Transport::Icmpv6(icmp(1)), &v4), None);
        // A quote too short for the ports, of a non-first fragment, or of a bad header length.
        assert_eq!(quoted_tuple(&Transport::Icmpv4(icmp(3)), &v4[..22]), None);
        let mut later = v4.clone();
        later[7] = 16;
        assert_eq!(quoted_tuple(&Transport::Icmpv4(icmp(3)), &later), None);
        let mut short = v4.clone();
        short[0] = 0x44;
        assert_eq!(quoted_tuple(&Transport::Icmpv4(icmp(3)), &short), None);
        // Another protocol: ports 0.
        let mut gre = v4.clone();
        gre[9] = 47;
        assert_eq!(
            quoted_tuple(&Transport::Icmpv4(icmp(3)), &gre).map(|t| (t.1.1, t.2.1)),
            Some((0, 0))
        );
        // IPv6: next header 6, ports after the fixed header.
        let mut v6 = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
        v6.extend([0x20, 0x01, 0x0d, 0xb8].iter().chain(&[0; 11]).chain(&[1]));
        v6.extend([0x20, 0x01, 0x0d, 0xb8].iter().chain(&[0; 11]).chain(&[2]));
        v6.extend([0x9c, 0x40, 0x00, 0x50, 0, 0, 0, 0]);
        let got = quoted_tuple(&Transport::Icmpv6(icmp(1)), &v6).unwrap();
        assert_eq!((got.0, got.1.1, got.2.1), (6, 40_000, 80));
        assert_eq!(got.2.0, "2001:db8::2".parse::<IpAddr>().unwrap());
        for n in 0..v6.len() {
            let _ = quoted_tuple(&Transport::Icmpv6(icmp(1)), &v6[..n]);
        }
    }

    /// An orphan fragment of the flow's hosts followed by many packets of the flow: the queue
    /// stays bounded, the fragment is left out and every packet is written, in order.
    #[test]
    fn a_held_fragment_does_not_hold_the_queue_unbounded() {
        use netsift_fixtures::craft::{self, FragSpec};
        use netsift_fixtures::scenarios::hosts;
        let (ws, srv) = (hosts::workstation(), hosts::tls_server());
        let whole = craft::udp_frame(&ws, &srv, 6100, 7100, &[1u8; 300]);
        let payload = craft::ip_payload(&whole).unwrap().to_vec();
        let tail = craft::fragment_frames(&whole, 0x5151, &FragSpec::even(&payload, 128))
            .pop()
            .unwrap();
        let raw = |i: i64, data: &[u8]| RawPacket {
            ts_ns: i,
            chunk_id: 0,
            offset: 0,
            linktype: 1,
            orig_len: u32::try_from(data.len()).unwrap(),
            snaplen: 0,
            data: data.to_vec().into(),
        };
        let mut filter = FlowFilter::for_tuple(
            17,
            ((ws.ip, 6100), (srv.ip, 7100)),
            (0, i64::MAX / 2),
            false,
        );
        filter.offer(raw(0, &tail));
        let packet = craft::udp_frame(&ws, &srv, 6100, 7100, &[2u8; 1400]);
        let (mut written, mut peak) = (0usize, 0usize);
        for i in 1..20_000 {
            filter.offer(raw(i, &packet));
            peak = peak.max(filter.queue_bytes);
            while let Some(p) = filter.ready() {
                assert_eq!(p.data.len(), packet.len());
                written += 1;
            }
        }
        filter.finish();
        while filter.ready().is_some() {
            written += 1;
        }
        assert_eq!(written, 19_999);
        assert!(
            peak <= MAX_QUEUE_BYTES + packet.len() + QUEUED_OVERHEAD,
            "{peak}"
        );
        assert_eq!((filter.queue_bytes, filter.held_packets), (0, 0));
    }

    /// Datagrams settled behind a held fragment, kept or dropped in turn: each is settled without
    /// walking the queue, and the packets still come out in read order, the dropped ones left
    /// out.
    #[test]
    fn datagrams_settled_behind_a_held_fragment_keep_the_read_order() {
        use netsift_fixtures::craft::{self, FragSpec};
        use netsift_fixtures::scenarios::hosts;
        let (ws, srv) = (hosts::workstation(), hosts::tls_server());
        let frags = |sport: u16, id: u32| {
            let whole = craft::udp_frame(&ws, &srv, sport, 7100, &[1u8; 300]);
            let payload = craft::ip_payload(&whole).unwrap().to_vec();
            craft::fragment_frames(&whole, id, &FragSpec::even(&payload, 128))
        };
        let raw = |i: usize, data: &[u8]| RawPacket {
            ts_ns: i64::try_from(i).unwrap(),
            chunk_id: 0,
            offset: 0,
            linktype: 1,
            orig_len: u32::try_from(data.len()).unwrap(),
            snaplen: 0,
            data: data.to_vec().into(),
        };
        let mut filter = FlowFilter::for_tuple(
            17,
            ((ws.ip, 6100), (srv.ip, 7100)),
            (0, i64::MAX / 2),
            false,
        );
        let front = frags(6100, 1);
        let (mut read, mut expected) = (Vec::new(), Vec::new());
        read.extend(front[1..].iter().cloned());
        expected.extend(front[1..].iter().cloned());
        for i in 0..2_000u32 {
            let mine = i % 2 == 0;
            let f = frags(if mine { 6100 } else { 6101 }, 100 + i);
            let between = craft::udp_frame(&srv, &ws, 7100, 6100, &i.to_be_bytes());
            read.extend(f[1..].iter().cloned());
            read.push(between.clone());
            read.push(f[0].clone());
            if mine {
                expected.extend(f[1..].iter().cloned());
            }
            expected.push(between);
            if mine {
                expected.push(f[0].clone());
            }
        }
        read.push(front[0].clone());
        expected.push(front[0].clone());
        let mut written = Vec::new();
        for (i, data) in read.iter().enumerate() {
            filter.offer(raw(i, data));
            while let Some(p) = filter.ready() {
                written.push(p.data.to_vec());
            }
            if i + 1 < read.len() {
                assert_eq!(written.len(), 0);
            }
        }
        assert!(written == expected, "{} written", written.len());
        assert_eq!(
            (
                filter.queue.len(),
                filter.queue_bytes,
                filter.held_packets,
                filter.held_bytes
            ),
            (0, 0, 0, 0)
        );
        assert!(filter.held.is_empty() && filter.groups.is_empty());
    }

    /// An orphan fragment at the front that is never settled (constant timestamps), then, over and
    /// over, the tail fragments of a datagram between the flow's hosts and its first fragment on
    /// other ports, and never a packet of the flow: the dropped fragments waiting behind the
    /// orphan stay within the queue bound.
    #[test]
    fn datagrams_dropped_behind_an_orphan_stay_bounded() {
        use netsift_fixtures::craft::{self, FragSpec};
        use netsift_fixtures::scenarios::hosts;
        let (ws, srv) = (hosts::workstation(), hosts::tls_server());
        let frags = |sport: u16, id: u32| {
            let whole = craft::udp_frame(&ws, &srv, sport, 7100, &[1u8; 1400]);
            let payload = craft::ip_payload(&whole).unwrap().to_vec();
            craft::fragment_frames(&whole, id, &FragSpec::even(&payload, 200))
        };
        let raw = |data: &[u8]| RawPacket {
            ts_ns: 0,
            chunk_id: 0,
            offset: 0,
            linktype: 1,
            orig_len: u32::try_from(data.len()).unwrap(),
            snaplen: 0,
            data: data.to_vec().into(),
        };
        let mut filter = FlowFilter::for_tuple(
            17,
            ((ws.ip, 6100), (srv.ip, 7100)),
            (0, i64::MAX / 2),
            false,
        );
        let orphan = frags(6100, 1);
        filter.offer(raw(&orphan[1]));
        let (mut peak, mut most) = (0usize, 0usize);
        for i in 0..40_000u32 {
            let f = frags(6101, 2 + i);
            for tail in &f[1..] {
                filter.offer(raw(tail));
            }
            filter.offer(raw(&f[0]));
            assert!(filter.ready().is_none());
            peak = peak.max(filter.queue_bytes);
            most = most.max(filter.groups.len());
        }
        let largest = orphan[1].len() + QUEUED_OVERHEAD;
        assert!(peak <= MAX_QUEUE_BYTES + largest, "{peak}");
        assert!(
            most * QUEUED_OVERHEAD <= MAX_QUEUE_BYTES + largest,
            "{most}"
        );
        // The orphan was given up so that the queue could shrink.
        assert!(filter.queue.len() * QUEUED_OVERHEAD <= MAX_QUEUE_BYTES + largest);
        assert!(filter.held_packets <= MAX_HELD_PACKETS);
    }

    /// Raw packet `index` of a filter test: read at `ts_ns`, its index in `offset`.
    fn indexed(index: usize, ts_ns: i64, data: &[u8]) -> RawPacket {
        RawPacket {
            ts_ns,
            chunk_id: 0,
            offset: u64::try_from(index).unwrap(),
            linktype: 1,
            orig_len: u32::try_from(data.len()).unwrap(),
            snaplen: 0,
            data: data.to_vec().into(),
        }
    }

    /// A packet of the flow padded to `len` bytes (trailing bytes after the IP datagram).
    fn padded(frame: Vec<u8>, len: usize) -> Vec<u8> {
        let mut frame = frame;
        frame.resize(len.max(frame.len()), 0);
        frame
    }

    /// Orphan fragments of distinct datagrams, each followed by a small packet of the flow, then
    /// large packets of the flow (constant timestamps): the queue never holds much more than its
    /// bound, though every orphan sits before a packet that could be written.
    #[test]
    fn orphans_between_packets_of_the_flow_stay_bounded() {
        use netsift_fixtures::craft::{self, FragSpec};
        use netsift_fixtures::scenarios::hosts;
        let (ws, srv) = (hosts::workstation(), hosts::tls_server());
        let mut filter = FlowFilter::for_tuple(
            17,
            ((ws.ip, 6100), (srv.ip, 7100)),
            (0, i64::MAX / 2),
            false,
        );
        let small = craft::udp_frame(&ws, &srv, 6100, 7100, b"small");
        let big = padded(
            craft::udp_frame(&srv, &ws, 7100, 6100, &[3u8; 1000]),
            1 << 20,
        );
        let mut read = Vec::new();
        for i in 0..MAX_HELD_PACKETS {
            let whole = craft::udp_frame(&ws, &srv, 6100, 7100, &[1u8; 300]);
            let payload = craft::ip_payload(&whole).unwrap().to_vec();
            let id = u32::try_from(i).unwrap();
            let tail = craft::fragment_frames(&whole, id, &FragSpec::even(&payload, 128))
                .pop()
                .unwrap();
            read.push(tail);
            read.push(small.clone());
        }
        read.extend(std::iter::repeat_n(big.clone(), 40));
        let (mut written, mut peak) = (0usize, 0usize);
        for (i, data) in read.iter().enumerate() {
            filter.offer(indexed(i, 0, data));
            peak = peak.max(filter.queue_bytes);
            while filter.ready().is_some() {
                written += 1;
            }
            assert!(
                filter.queue_bytes <= MAX_QUEUE_BYTES,
                "{i}: {}",
                filter.queue_bytes
            );
        }
        assert!(
            peak <= MAX_QUEUE_BYTES + big.len() + QUEUED_OVERHEAD,
            "{peak}"
        );
        // Every packet of the flow is written; the orphans given up are not.
        filter.finish();
        while filter.ready().is_some() {
            written += 1;
        }
        assert_eq!(written, MAX_HELD_PACKETS + 40);
    }

    /// Small seeded generator (xorshift64*), so that the interleavings are reproducible.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
        }
    }

    /// Seeded interleavings of orphan fragments, fragments held then kept or dropped, first
    /// fragments in and out of the flow, small and large packets of the flow, packets of other
    /// flows, with constant or advancing timestamps: after every packet the bounds hold, and the
    /// packets come out in read order, once each, every packet of the flow among them.
    #[test]
    fn seeded_interleavings_keep_the_bounds_and_the_order() {
        use netsift_fixtures::craft::{self, FragSpec};
        use netsift_fixtures::scenarios::hosts;
        let (ws, srv, other) = (
            hosts::workstation(),
            hosts::tls_server(),
            hosts::web_server(),
        );
        let datagram = |sport: u16, id: u32, size: usize| {
            let whole = craft::udp_frame(&ws, &srv, sport, 7100, &vec![5u8; size]);
            let payload = craft::ip_payload(&whole).unwrap().to_vec();
            craft::fragment_frames(&whole, id, &FragSpec::even(&payload, 256))
        };
        for (seed, constant) in [(1u64, true), (7, false), (0x5eed, true), (42, false)] {
            let mut rng = Rng(seed);
            let mut filter = FlowFilter::for_tuple(
                17,
                ((ws.ip, 6100), (srv.ip, 7100)),
                (0, i64::MAX / 2),
                false,
            );
            // Datagrams in progress: fragments still to read, first fragment last.
            let mut open: Vec<Vec<Vec<u8>>> = Vec::new();
            let (mut ts, mut next_id) = (0i64, 0u32);
            let (mut written, mut takes) = (Vec::new(), Vec::new());
            let mut largest = 0usize;
            for i in 0..30_000usize {
                if !constant {
                    ts += if rng.below(500) == 0 {
                        40_000_000_000
                    } else {
                        1_000_000
                    };
                }
                let data = match rng.below(100) {
                    0..=24 => {
                        // A new datagram, in the flow or not, or an orphan (no first fragment).
                        next_id += 1;
                        let sport = if rng.below(2) == 0 { 6100 } else { 6101 };
                        let mut f = datagram(sport, next_id, 300 + rng.below(1500));
                        if rng.below(4) == 0 {
                            f.remove(0);
                        } else {
                            f.rotate_left(1);
                        }
                        let first = f.remove(0);
                        if !f.is_empty() {
                            open.push(f);
                        }
                        first
                    }
                    25..=59 if !open.is_empty() => {
                        let at = rng.below(open.len());
                        let f = open[at].remove(0);
                        if open[at].is_empty() {
                            open.swap_remove(at);
                        }
                        f
                    }
                    60..=84 => {
                        takes.push(i);
                        craft::udp_frame(&srv, &ws, 7100, 6100, &[7u8; 40])
                    }
                    85..=89 => {
                        takes.push(i);
                        let len = 1000 + rng.below(512 * 1024);
                        padded(craft::udp_frame(&ws, &srv, 6100, 7100, &[8u8; 100]), len)
                    }
                    _ => craft::udp_frame(&ws, &other, 6100, 7100, b"elsewhere"),
                };
                largest = largest.max(data.len() + QUEUED_OVERHEAD);
                filter.offer(indexed(i, ts, &data));
                assert!(
                    filter.queue_bytes <= MAX_QUEUE_BYTES + largest,
                    "{seed} {i}"
                );
                while let Some(p) = filter.ready() {
                    written.push(p.offset);
                }
                assert!(filter.queue_bytes <= MAX_QUEUE_BYTES, "{seed} {i}");
                assert!(filter.held_packets <= MAX_HELD_PACKETS, "{seed} {i}");
                assert!(filter.held_bytes <= MAX_HELD_BYTES, "{seed} {i}");
                assert!(
                    filter.groups.len() * QUEUED_OVERHEAD <= MAX_QUEUE_BYTES + largest,
                    "{seed} {i}"
                );
                assert!(filter.unsettled.len() <= filter.groups.len(), "{seed} {i}");
            }
            filter.finish();
            while let Some(p) = filter.ready() {
                written.push(p.offset);
            }
            assert!(written.windows(2).all(|w| w[0] < w[1]), "{seed}");
            let written: HashSet<u64> = written.into_iter().collect();
            assert!(
                takes
                    .iter()
                    .all(|&i| written.contains(&u64::try_from(i).unwrap())),
                "{seed}"
            );
            assert!(written.len() > takes.len(), "{seed}: no fragment written");
        }
    }

    /// pcapng (little endian, Ethernet) whose packets carry `options` bytes of options each.
    fn pcapng_with_options(frames: &[Vec<u8>], options: usize) -> Vec<u8> {
        fn block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
            let total = u32::try_from(body.len() + 12).unwrap();
            out.extend(kind.to_le_bytes());
            out.extend(total.to_le_bytes());
            out.extend(body);
            out.extend(total.to_le_bytes());
        }
        let mut out = Vec::new();
        let mut shb = 0x1a2b_3c4du32.to_le_bytes().to_vec();
        shb.extend([1, 0, 0, 0]);
        shb.extend((-1i64).to_le_bytes());
        block(&mut out, 0x0a0d_0d0a, &shb);
        block(&mut out, 1, &[1, 0, 0, 0, 0, 0, 0, 0]);
        for (i, frame) in frames.iter().enumerate() {
            let len = u32::try_from(frame.len()).unwrap();
            let mut body = Vec::new();
            body.extend(0u32.to_le_bytes());
            body.extend(0u32.to_le_bytes());
            body.extend(u32::try_from(i).unwrap().to_le_bytes());
            body.extend(len.to_le_bytes());
            body.extend(len.to_le_bytes());
            body.extend(frame);
            while body.len() % 4 != 0 {
                body.push(0);
            }
            // Comments of zeros (`opt_comment`), then `opt_endofopt`.
            let mut left = options;
            while left > 0 {
                let n = left.min(65_532);
                body.extend(1u16.to_le_bytes());
                body.extend(u16::try_from(n).unwrap().to_le_bytes());
                body.resize(body.len() + n, 0);
                left -= n;
            }
            body.extend([0; 4]);
            block(&mut out, 6, &body);
        }
        out
    }

    /// Packets read from blocks full of options, queued behind a held fragment: what the queue
    /// really keeps alive stays close to what it counts (the reader copies the packet data out
    /// of such blocks), never the blocks.
    #[test]
    fn packets_queued_behind_a_held_fragment_do_not_keep_their_blocks() {
        use netsift_fixtures::craft::{self, FragSpec};
        use netsift_fixtures::scenarios::hosts;
        let (ws, srv) = (hosts::workstation(), hosts::tls_server());
        let whole = craft::udp_frame(&ws, &srv, 6100, 7100, &[1u8; 300]);
        let payload = craft::ip_payload(&whole).unwrap().to_vec();
        let tail = craft::fragment_frames(&whole, 0x5151, &FragSpec::even(&payload, 128))
            .pop()
            .unwrap();
        let packet = craft::udp_frame(&ws, &srv, 6100, 7100, &[2u8; 18]);
        let mut frames = vec![tail];
        frames.extend(std::iter::repeat_n(packet, 300));
        let options = 64 * 1024;
        let file = pcapng_with_options(&frames, options);
        let mut source = netsift_capture::reader::from_reader(io::Cursor::new(file)).unwrap();
        let mut filter = FlowFilter::for_tuple(
            17,
            ((ws.ip, 6100), (srv.ip, 7100)),
            (0, i64::MAX / 2),
            false,
        );
        while let Some(p) = source.next_packet().unwrap() {
            filter.offer(p);
            assert!(filter.ready().is_none());
        }
        assert_eq!((filter.queue.len(), filter.held_packets), (301, 1));
        let counted = filter.queue_bytes;
        // Each buffer is unique once its block is gone: its capacity from the data on is what
        // the packet keeps alive.
        let kept: usize = std::mem::take(&mut filter.queue)
            .into_iter()
            .map(|q| {
                q.packet
                    .data
                    .try_into_mut()
                    .map_or(usize::MAX, |m| m.capacity())
            })
            .sum();
        assert!(kept <= 2 * counted, "{kept} kept for {counted} counted");
        assert!(kept < options, "{kept}");
    }

    #[test]
    fn part_path_appends_the_suffix() {
        assert_eq!(
            part_path(Path::new("/x/a.pcapng")),
            PathBuf::from("/x/a.pcapng.part")
        );
    }

    #[test]
    fn orphan_parts_are_removed_and_nothing_else() {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["a.pcapng.part", "b.pcapng", "c.part", "d.pcapng.part"] {
            fs::write(tmp.path().join(name), b"x").unwrap();
        }
        assert_eq!(remove_orphan_parts(tmp.path()), 2);
        let mut left: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["b.pcapng", "c.part"]);
        assert_eq!(remove_orphan_parts(&tmp.path().join("missing")), 0);
    }
}
