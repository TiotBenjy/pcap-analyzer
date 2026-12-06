//! Files read and written over one SMB2/3 connection (`docs/specs/smb.md`, ADR-042).
//!
//! The tracker follows, per connection:
//! - `TREE_CONNECT`: share path of each tree id (pipes and printers are not followed);
//! - `CREATE`: name, tree and, once answered, file id and size of each open file;
//! - `READ` / `WRITE`: data placed at its offset in the read or the write side of the file
//!   ([`Segments`]), whatever the order and the number of requests in flight (credits);
//! - `SET_INFO` (end of file) and `CLOSE` (final size when the client asks for it), after which
//!   each side that carried data is emitted as an [`SmbFile`], its content stored as an object when
//!   it covers the file from 0 to its size.
//!
//! Requests are paired with their responses by `MessageId` (a `READ` response does not repeat
//! its file nor its offset); an interim `STATUS_PENDING` keeps the request waiting. In a compound
//! chain, a related message names the file of the previous `CREATE` by a placeholder id: the open
//! file is created at the `CREATE` request, keyed by its message id until the response gives its
//! file id, so a `CREATE` + `WRITE` + `CLOSE` chain lands in the right file.
//!
//! Bounds: open files of every connection of the shard ([`SmbConfig::max_open_files`]), requests
//! in flight per connection ([`MAX_PENDING`]), trees per connection ([`MAX_TREES`]), file size
//! ([`SmbConfig::object_max_bytes`]), data held by every shard together (the shared budget).
//! Files opened before the capture began (no `CREATE` seen) are not followed.

use std::collections::HashMap;

use netsift_dissect::smb2::{self, DataSpan, FileId, command, share_type, status};
use netsift_flow::{Endpoint, FlowId};

use super::SmbConfig;
use super::segments::Segments;
use crate::analyzer::RecordSink;
use crate::record::{FilesRecord, SmbFile, SmbFileDirection, SmbFileStatus, SmbRecord};

/// Requests waiting for their response, per connection.
pub const MAX_PENDING: usize = 1024;
/// Trees remembered per connection.
pub const MAX_TREES: usize = 64;
/// `TreeId` of a related message that takes the tree of the previous one.
const RELATED_TREE: u32 = u32::MAX;

/// What a request or a data message refers to: an answered open (file id), or an open still
/// waiting for its `CREATE` response (message id of the `CREATE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRef {
    Id(FileId),
    Create(u64),
}

/// Where the data of a `READ` response or a `WRITE` request goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub file: FileRef,
    pub direction: SmbFileDirection,
    /// Offset in the file of the first data byte.
    pub offset: u64,
}

/// What the tracker needs from the analyzer for one call.
pub struct Ctx<'a> {
    pub config: &'a SmbConfig,
    /// Open files of every connection of the shard.
    pub open_files: &'a mut usize,
    pub out: &'a mut dyn RecordSink<FilesRecord>,
    pub flow_id: FlowId,
    pub client: Endpoint,
    pub server: Endpoint,
    pub ts: i64,
}

#[derive(Debug)]
struct Tree {
    path: String,
    kind: u8,
}

#[derive(Debug)]
enum Pending {
    Tree { path: String },
    Create,
    Read { file: FileRef, offset: u64 },
    Write { file: FileRef },
    Close { file: FileRef },
    SetEof { file: FileRef, size: u64 },
}

/// Named pipes of the usual RPC services (MS-RPCE over SMB), never files.
const PIPE_NAMES: [&str; 16] = [
    "atsvc",
    "browser",
    "epmapper",
    "eventlog",
    "initshutdown",
    "lsarpc",
    "lsass",
    "netdfs",
    "netlogon",
    "ntsvcs",
    "samr",
    "spoolss",
    "srvsvc",
    "svcctl",
    "winreg",
    "wkssvc",
];

/// A name that designates a well-known named pipe (`srvsvc`, `\PIPE\lsarpc`...).
fn is_pipe_name(name: &str) -> bool {
    let base = name.rsplit('\\').next().unwrap_or(name);
    PIPE_NAMES.iter().any(|p| base.eq_ignore_ascii_case(p))
}

/// Why a side was given up before the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    TooLarge,
    Memory,
    Failed,
}

/// One direction of an open file.
#[derive(Debug, Default)]
struct Side {
    segments: Segments,
    bytes: u64,
    first_ts: Option<i64>,
    last_ts: i64,
    /// End of the furthest byte received.
    end: u64,
    fault: Option<Fault>,
}

impl Side {
    /// `latest`: the bytes replace those already held (written data: the last write wins).
    fn add(&mut self, at: u64, data: &[u8], ts: i64, config: &SmbConfig, latest: bool) {
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.bytes = self.bytes.saturating_add(len);
        self.first_ts.get_or_insert(ts);
        self.last_ts = self.last_ts.max(ts);
        if self.fault.is_some() || data.is_empty() {
            return;
        }
        let end = at.saturating_add(len);
        self.end = self.end.max(end);
        let max = u64::try_from(config.object_max_bytes).unwrap_or(u64::MAX);
        if end > max {
            self.give_up(Fault::TooLarge, config);
            return;
        }
        let kept = if latest {
            self.segments.insert_latest(at, data, &config.budget)
        } else {
            self.segments.insert(at, data, &config.budget)
        };
        if !kept {
            self.give_up(Fault::Memory, config);
        }
    }

    fn give_up(&mut self, fault: Fault, config: &SmbConfig) {
        if self.fault.is_none() || fault == Fault::Failed {
            self.fault = Some(fault);
        }
        self.segments.release(&config.budget);
    }
}

/// One open file.
#[derive(Debug)]
struct OpenFile {
    /// Order of the `CREATE` on the connection.
    seq: u32,
    /// Message id of the `CREATE` (related compound messages refer to it).
    create_msg: u64,
    share: Option<String>,
    path: String,
    /// Size when opened (`CREATE` response).
    opened_size: Option<u64>,
    /// Size set since (`SET_INFO`) or reported by the `CLOSE` response.
    final_size: Option<u64>,
    closed_ts: Option<i64>,
    read: Side,
    write: Side,
}

impl OpenFile {
    fn side(&mut self, direction: SmbFileDirection) -> &mut Side {
        match direction {
            SmbFileDirection::Read => &mut self.read,
            SmbFileDirection::Write => &mut self.write,
        }
    }

    fn release(&mut self, config: &SmbConfig) {
        self.read.segments.release(&config.budget);
        self.write.segments.release(&config.budget);
    }
}

/// See the module documentation.
#[derive(Debug, Default)]
pub struct Files {
    trees: HashMap<u32, Tree>,
    pending: HashMap<u64, Pending>,
    /// Opens waiting for their `CREATE` response, by message id.
    opening: HashMap<u64, OpenFile>,
    open: HashMap<FileId, OpenFile>,
    next_seq: u32,
    /// Tree and file of the previous request of the current compound chain.
    chain_tree: u32,
    chain_file: Option<FileRef>,
}

impl Files {
    /// A new PDU starts: a related request can only refer to the messages of its own chain.
    pub fn pdu_start(&mut self) {
        self.chain_tree = 0;
        self.chain_file = None;
    }

    /// One whole SMB2 message.
    pub fn message(&mut self, msg: &[u8], cx: &mut Ctx<'_>) {
        let Some(h) = smb2::header(msg) else {
            return;
        };
        if matches!(h.command, command::READ | command::WRITE) {
            if let Some((span, target)) = self.data_target(msg, cx)
                && let Some(data) = span.end().and_then(|end| msg.get(span.offset..end))
            {
                self.data(&target, 0, data, cx);
            }
            return;
        }
        if h.is_response() {
            self.response(&h, msg, cx);
        } else {
            self.request(&h, msg, cx);
        }
    }

    fn request(&mut self, h: &smb2::Header, msg: &[u8], cx: &mut Ctx<'_>) {
        let tree = if h.is_related() && h.tree_id == RELATED_TREE {
            self.chain_tree
        } else {
            h.tree_id
        };
        self.chain_tree = tree;
        match h.command {
            command::TREE_CONNECT => {
                if let Some(path) = smb2::tree_connect_request(msg) {
                    self.wait(h.message_id, Pending::Tree { path }, cx);
                }
            }
            command::CREATE => self.create_request(h, tree, msg, cx),
            command::CLOSE => {
                if let Some(file) = smb2::close_request(msg).map(|id| self.file_ref(id)) {
                    self.chain_file = Some(file);
                    self.wait(h.message_id, Pending::Close { file }, cx);
                }
            }
            command::SET_INFO => {
                if let Some((id, size)) = smb2::set_end_of_file(msg) {
                    let file = self.file_ref(id);
                    self.chain_file = Some(file);
                    self.wait(h.message_id, Pending::SetEof { file, size }, cx);
                }
            }
            _ => {}
        }
    }

    fn create_request(&mut self, h: &smb2::Header, tree: u32, msg: &[u8], cx: &mut Ctx<'_>) {
        self.chain_file = Some(FileRef::Create(h.message_id));
        let Some(create) = smb2::create_request(msg) else {
            return;
        };
        let share = match self.trees.get(&tree) {
            Some(t) if t.kind != share_type::DISK => return,
            Some(t) => Some(t.path.clone()),
            // Tree not seen: maybe `IPC$`, so well-known pipe names are not files.
            None if is_pipe_name(&create.name) => return,
            None => None,
        };
        if create.is_directory()
            || *cx.open_files >= cx.config.max_open_files
            || !self.wait(h.message_id, Pending::Create, cx)
        {
            return;
        }
        let file = OpenFile {
            seq: self.next_seq,
            create_msg: h.message_id,
            share,
            path: create.name,
            opened_size: None,
            final_size: None,
            closed_ts: None,
            read: Side::default(),
            write: Side::default(),
        };
        self.next_seq = self.next_seq.saturating_add(1);
        *cx.open_files = cx.open_files.saturating_add(1);
        if let Some(mut old) = self.opening.insert(h.message_id, file) {
            old.release(cx.config);
            *cx.open_files = cx.open_files.saturating_sub(1);
        }
    }

    fn response(&mut self, h: &smb2::Header, msg: &[u8], cx: &mut Ctx<'_>) {
        if h.status == status::PENDING && h.is_async() {
            return;
        }
        let Some(pending) = self.pending.remove(&h.message_id) else {
            return;
        };
        let ok = h.status == status::SUCCESS;
        match (pending, h.command) {
            (Pending::Tree { path }, command::TREE_CONNECT) if ok => {
                if let Some(kind) = smb2::tree_connect_response(msg)
                    && (self.trees.len() < MAX_TREES || self.trees.contains_key(&h.tree_id))
                {
                    self.trees.insert(h.tree_id, Tree { path, kind });
                }
            }
            (Pending::Create, command::CREATE) => self.create_response(h, ok, msg, cx),
            (Pending::SetEof { file, size }, command::SET_INFO) if ok => {
                if let Some(f) = self.locate(file) {
                    f.final_size = Some(size);
                }
            }
            (Pending::Close { file }, command::CLOSE) if ok => {
                let size = smb2::close_response(msg).flatten();
                if let Some(mut f) = self.take(file) {
                    if size.is_some() {
                        f.final_size = size;
                    }
                    f.closed_ts = Some(cx.ts);
                    emit(f, cx);
                }
            }
            // A `CREATE` answered by another command: forget the open.
            (Pending::Create, _) => {
                if let Some(mut f) = self.opening.remove(&h.message_id) {
                    f.release(cx.config);
                    *cx.open_files = cx.open_files.saturating_sub(1);
                }
            }
            _ => {}
        }
    }

    fn create_response(&mut self, h: &smb2::Header, ok: bool, msg: &[u8], cx: &mut Ctx<'_>) {
        let Some(mut f) = self.opening.remove(&h.message_id) else {
            return;
        };
        // On a tree not seen, what looks like a named pipe is not followed.
        let unknown_tree = f.share.is_none();
        let answer = smb2::create_response(msg)
            .filter(|r| ok && !r.is_directory() && !(unknown_tree && r.looks_like_pipe()));
        let Some(answer) = answer else {
            f.release(cx.config);
            *cx.open_files = cx.open_files.saturating_sub(1);
            return;
        };
        f.opened_size = Some(answer.end_of_file);
        let max = u64::try_from(cx.config.object_max_bytes).unwrap_or(u64::MAX);
        if answer.end_of_file > max {
            f.read.give_up(Fault::TooLarge, cx.config);
        }
        if let Some(old) = self.open.insert(answer.file_id, f) {
            // A file id reused without a close seen: the old open ends here.
            emit(old, cx);
        }
    }

    /// For a `READ` response or a `WRITE` request (whole, or the head of a large one): where its
    /// data is in the message and which file it goes to. Registers the `WRITE` as waiting for its
    /// response, consumes the `READ` request.
    pub fn data_target(&mut self, head: &[u8], cx: &mut Ctx<'_>) -> Option<(DataSpan, Target)> {
        let h = smb2::header(head)?;
        match (h.command, h.is_response()) {
            (command::READ, true) => {
                if h.status == status::PENDING && h.is_async() {
                    return None;
                }
                let pending = self.pending.remove(&h.message_id)?;
                let Pending::Read { file, offset } = pending else {
                    return None;
                };
                if !matches!(h.status, status::SUCCESS | status::BUFFER_OVERFLOW) {
                    return None;
                }
                let span = smb2::read_response(head)?;
                Some((
                    span,
                    Target {
                        file: self.settle(file),
                        direction: SmbFileDirection::Read,
                        offset,
                    },
                ))
            }
            (command::READ, false) => {
                let read = smb2::read_request(head)?;
                let file = self.file_ref(read.file_id);
                self.chain_file = Some(file);
                self.wait(
                    h.message_id,
                    Pending::Read {
                        file,
                        offset: read.offset,
                    },
                    cx,
                );
                None
            }
            (command::WRITE, false) => {
                let write = smb2::write_request(head)?;
                let file = self.file_ref(write.file_id);
                self.chain_file = Some(file);
                self.wait(h.message_id, Pending::Write { file }, cx);
                Some((
                    write.data,
                    Target {
                        file: self.settle(file),
                        direction: SmbFileDirection::Write,
                        offset: write.offset,
                    },
                ))
            }
            (command::WRITE, true) => {
                if !(h.status == status::PENDING && h.is_async())
                    && let Some(Pending::Write { file }) = self.pending.remove(&h.message_id)
                    && h.status != status::SUCCESS
                {
                    let config = cx.config;
                    if let Some(f) = self.locate(file) {
                        f.write.give_up(Fault::Failed, config);
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// `at` bytes after the start of the data of `target`, `data` arrived.
    pub fn data(&mut self, target: &Target, at: u64, data: &[u8], cx: &mut Ctx<'_>) {
        let (config, ts) = (cx.config, cx.ts);
        if let Some(f) = self.locate(target.file) {
            let latest = target.direction == SmbFileDirection::Write;
            f.side(target.direction).add(
                target.offset.saturating_add(at),
                data,
                ts,
                config,
                latest,
            );
        }
    }

    /// End of the connection: every open file is emitted (not closed), the others forgotten.
    pub fn finish(&mut self, cx: &mut Ctx<'_>) {
        for (_, mut f) in self.opening.drain() {
            f.release(cx.config);
            *cx.open_files = cx.open_files.saturating_sub(1);
        }
        let mut open: Vec<OpenFile> = self.open.drain().map(|(_, f)| f).collect();
        open.sort_by_key(|f| f.seq);
        for f in open {
            emit(f, cx);
        }
        self.pending = HashMap::new();
        self.trees = HashMap::new();
    }

    /// Registers a request waiting for its response; false when too many already wait. A
    /// `MessageId` reused while a `CREATE` waits for its answer frees that open.
    fn wait(&mut self, message_id: u64, pending: Pending, cx: &mut Ctx<'_>) -> bool {
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&message_id) {
            return false;
        }
        if let Some(Pending::Create) = self.pending.insert(message_id, pending)
            && let Some(mut f) = self.opening.remove(&message_id)
        {
            f.release(cx.config);
            *cx.open_files = cx.open_files.saturating_sub(1);
        }
        true
    }

    /// The file a request names: the previous one of the chain for the related placeholder.
    fn file_ref(&self, id: FileId) -> FileRef {
        if id.is_related() {
            self.chain_file.unwrap_or(FileRef::Id(id))
        } else {
            FileRef::Id(id)
        }
    }

    /// The file id of an open answered since the reference was taken.
    fn settle(&self, file: FileRef) -> FileRef {
        match file {
            FileRef::Create(m) if !self.opening.contains_key(&m) => self
                .open
                .iter()
                .find(|(_, f)| f.create_msg == m)
                .map_or(file, |(id, _)| FileRef::Id(*id)),
            other => other,
        }
    }

    fn locate(&mut self, file: FileRef) -> Option<&mut OpenFile> {
        match file {
            FileRef::Id(id) => self.open.get_mut(&id),
            FileRef::Create(m) => {
                if self.opening.contains_key(&m) {
                    self.opening.get_mut(&m)
                } else {
                    self.open.values_mut().find(|f| f.create_msg == m)
                }
            }
        }
    }

    fn take(&mut self, file: FileRef) -> Option<OpenFile> {
        match self.settle(file) {
            FileRef::Id(id) => self.open.remove(&id),
            FileRef::Create(_) => None,
        }
    }
}

/// Emits each side of `f` that carried data (or saw a refused write), stores the complete ones,
/// and gives the memory and the open slot back.
fn emit(mut f: OpenFile, cx: &mut Ctx<'_>) {
    *cx.open_files = cx.open_files.saturating_sub(1);
    let read_size = f.final_size.or(f.opened_size);
    // Written: the size set or reported since, else what was there at the open if larger.
    let write_size = f
        .final_size
        .or_else(|| f.opened_size.map(|s| s.max(f.write.end)));
    let closed = f.closed_ts;
    for (direction, size) in [
        (SmbFileDirection::Read, read_size),
        (SmbFileDirection::Write, write_size),
    ] {
        let seq = f
            .seq
            .saturating_mul(2)
            .saturating_add(u32::from(direction == SmbFileDirection::Write));
        let side = f.side(direction);
        if side.bytes == 0 && side.fault != Some(Fault::Failed) {
            continue;
        }
        let (status, object, mime) = match side.fault {
            Some(Fault::TooLarge) => (SmbFileStatus::TooLarge, None, None),
            Some(Fault::Memory) => (SmbFileStatus::Memory, None, None),
            Some(Fault::Failed) => (SmbFileStatus::Failed, None, None),
            None => match size.filter(|s| *s > 0).and_then(|s| side.segments.whole(s)) {
                Some(content) => {
                    let object = cx.out.put_object(content);
                    let mime = object.map(|_| {
                        netsift_analyze_core::sniff::sniff_mime(content)
                            .unwrap_or("application/octet-stream")
                            .to_owned()
                    });
                    (SmbFileStatus::Complete, object, mime)
                }
                None => (SmbFileStatus::Partial, None, None),
            },
        };
        let ts = side.first_ts.unwrap_or(cx.ts);
        let end_ts = closed.map_or(side.last_ts, |c| c.max(side.last_ts));
        let bytes = side.bytes;
        side.segments.release(&cx.config.budget);
        cx.out
            .emit(FilesRecord::Smb(SmbRecord::File(Box::new(SmbFile {
                flow_id: cx.flow_id,
                seq,
                client: cx.client,
                server: cx.server,
                share: f.share.clone(),
                path: f.path.clone(),
                direction,
                ts,
                end_ts,
                size,
                bytes,
                status,
                closed: closed.is_some(),
                object,
                mime,
            }))));
    }
    f.release(cx.config);
}
