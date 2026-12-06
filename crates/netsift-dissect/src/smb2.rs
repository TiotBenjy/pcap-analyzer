//! SMB2/3 messages that carry files (MS-SMB2): the 64-byte header, compound chains, and the
//! fixed parts of `TREE_CONNECT`, `CREATE`, `CLOSE`, `READ`, `WRITE` and `SET_INFO` (end of
//! file), plus the SMB3 transform header (encrypted messages, never decrypted).
//!
//! Every function takes one message (from its SMB2 header) and returns `None` when the bytes do
//! not hold what it reads. Offsets read from a message (name, data) are checked against the
//! message; a data offset is returned as is so that a caller streaming a large `READ` response or
//! `WRITE` request can locate its data in the bytes still to come. Names are decoded from UTF-16LE
//! with a bound on their length; nothing is allocated from a length field before it is checked
//! against the bytes present.

use crate::bytes::{array, le16, le32, le64, u8_at};

/// Length of the SMB2 header.
pub const HEADER_LEN: usize = 64;
/// SMB2/3 header magic.
pub const MAGIC: [u8; 4] = *b"\xfeSMB";
/// SMB3 transform (encrypted message) header magic.
pub const TRANSFORM_MAGIC: [u8; 4] = *b"\xfdSMB";
/// SMB 3.1.1 compression transform header magic.
pub const COMPRESSION_MAGIC: [u8; 4] = *b"\xfcSMB";
/// Length of the SMB3 transform header.
pub const TRANSFORM_LEN: usize = 52;
/// Most messages walked in one compound chain.
pub const MAX_COMPOUND: usize = 64;
/// Longest name decoded, in bytes of UTF-16LE (longer names are cut).
pub const MAX_NAME_BYTES: usize = 2048;

/// Commands (MS-SMB2 2.2.1).
pub mod command {
    pub const NEGOTIATE: u16 = 0x0000;
    pub const SESSION_SETUP: u16 = 0x0001;
    pub const TREE_CONNECT: u16 = 0x0003;
    pub const CREATE: u16 = 0x0005;
    pub const CLOSE: u16 = 0x0006;
    pub const READ: u16 = 0x0008;
    pub const WRITE: u16 = 0x0009;
    pub const SET_INFO: u16 = 0x0011;
}

/// Status codes the file tracking distinguishes (MS-ERREF).
pub mod status {
    pub const SUCCESS: u32 = 0x0000_0000;
    /// Interim response of an asynchronous operation: the final one follows.
    pub const PENDING: u32 = 0x0000_0103;
    /// Data returned, more available (named pipes).
    pub const BUFFER_OVERFLOW: u32 = 0x8000_0005;
    pub const END_OF_FILE: u32 = 0xC000_0011;
}

/// Header flags (MS-SMB2 2.2.1.2).
pub mod flags {
    pub const SERVER_TO_REDIR: u32 = 0x0000_0001;
    pub const ASYNC_COMMAND: u32 = 0x0000_0002;
    pub const RELATED_OPERATIONS: u32 = 0x0000_0004;
}

/// Share types of a `TREE_CONNECT` response.
pub mod share_type {
    pub const DISK: u8 = 0x01;
    pub const PIPE: u8 = 0x02;
    pub const PRINT: u8 = 0x03;
}

/// `FILE_ATTRIBUTE_DIRECTORY`.
pub const ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
/// `FILE_DIRECTORY_FILE` create option.
pub const OPTION_DIRECTORY_FILE: u32 = 0x0000_0001;
/// `SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB`: the close response carries the final attributes.
pub const CLOSE_POSTQUERY_ATTRIB: u16 = 0x0001;
/// `SMB2_0_INFO_FILE` and `FileEndOfFileInformation` of a `SET_INFO` request.
const INFO_FILE: u8 = 0x01;
const FILE_END_OF_FILE_INFORMATION: u8 = 0x14;

/// The 64-byte SMB2 header (sync or async form).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub credit_charge: u16,
    /// `Status` of a response (`ChannelSequence` of a request, meaningless then).
    pub status: u32,
    pub command: u16,
    pub flags: u32,
    /// Offset of the next message of a compound chain from this header, 0 for the last one.
    pub next_command: u32,
    pub message_id: u64,
    /// `TreeId` of a synchronous message, 0 for an asynchronous one.
    pub tree_id: u32,
    pub session_id: u64,
}

impl Header {
    pub const fn is_response(&self) -> bool {
        self.flags & flags::SERVER_TO_REDIR != 0
    }

    pub const fn is_async(&self) -> bool {
        self.flags & flags::ASYNC_COMMAND != 0
    }

    /// Part of a compound chain that reuses the file, tree and session of the previous message.
    pub const fn is_related(&self) -> bool {
        self.flags & flags::RELATED_OPERATIONS != 0
    }
}

/// Reads the SMB2 header at the start of `msg` (magic and structure size checked).
pub fn header(msg: &[u8]) -> Option<Header> {
    if array::<4>(msg, 0)? != MAGIC || le16(msg, 4)? != 64 {
        return None;
    }
    let flags = le32(msg, 16)?;
    let tree_id = if flags & flags::ASYNC_COMMAND != 0 {
        0
    } else {
        le32(msg, 36)?
    };
    Some(Header {
        credit_charge: le16(msg, 6)?,
        status: le32(msg, 8)?,
        command: le16(msg, 12)?,
        flags,
        next_command: le32(msg, 20)?,
        message_id: le64(msg, 24)?,
        tree_id,
        session_id: le64(msg, 40)?,
    })
}

/// The messages of a compound chain in `pdu` (one SMB2 PDU without its NBSS header): each slice
/// starts at an SMB2 header and ends where `NextCommand` points (or at the end of `pdu`). The
/// walk stops at an offset that is not past the header of the current message, past the end of
/// `pdu`, or after [`MAX_COMPOUND`] messages.
pub fn compound(pdu: &[u8]) -> Compound<'_> {
    Compound {
        rest: pdu,
        count: 0,
    }
}

/// Iterator of [`compound`].
#[derive(Debug, Clone)]
pub struct Compound<'a> {
    rest: &'a [u8],
    count: usize,
}

impl<'a> Iterator for Compound<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.rest.len() < HEADER_LEN || self.count >= MAX_COMPOUND {
            return None;
        }
        self.count = self.count.saturating_add(1);
        let next = le32(self.rest, 20).and_then(|n| usize::try_from(n).ok())?;
        let whole = self.rest;
        if next < HEADER_LEN || next > whole.len() {
            // Last message (0), or an offset that cannot be followed: the rest is this message.
            self.rest = &[];
            return Some(whole);
        }
        let (msg, rest) = whole.split_at_checked(next)?;
        self.rest = rest;
        Some(msg)
    }
}

/// An SMB2 file handle: persistent and volatile parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId {
    pub persistent: u64,
    pub volatile: u64,
}

impl FileId {
    /// The placeholder of a related compound message: "the file of the previous message".
    pub const RELATED: Self = Self {
        persistent: u64::MAX,
        volatile: u64::MAX,
    };

    fn at(msg: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            persistent: le64(msg, off)?,
            volatile: le64(msg, off.checked_add(8)?)?,
        })
    }

    pub fn is_related(&self) -> bool {
        *self == Self::RELATED
    }
}

/// Body offset of a message (after its header).
const fn body(off: usize) -> usize {
    HEADER_LEN.saturating_add(off)
}

/// Bytes `[offset, offset + len)` of `msg`.
fn range(msg: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    msg.get(offset..offset.checked_add(len)?)
}

/// Decodes a UTF-16LE name (at most [`MAX_NAME_BYTES`] bytes; invalid units, control characters
/// and bidirectional controls become U+FFFD).
pub fn utf16_name(bytes: &[u8]) -> String {
    let bytes = bytes.get(..MAX_NAME_BYTES).unwrap_or(bytes);
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c));
    char::decode_utf16(units)
        .map(|c| match c {
            Ok(c) if !c.is_control() && !is_bidi_control(c) => c,
            _ => char::REPLACEMENT_CHARACTER,
        })
        .collect()
}

/// Bidirectional marks, embeddings, overrides and isolates (U+200E, U+200F, U+202A to U+202E,
/// U+2066 to U+2069), which can disguise an extension.
const fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `TREE_CONNECT` request: the share path (`\\server\share`).
pub fn tree_connect_request(msg: &[u8]) -> Option<String> {
    if le16(msg, body(0))? != 9 {
        return None;
    }
    let offset = usize::from(le16(msg, body(4))?);
    let len = usize::from(le16(msg, body(6))?);
    Some(utf16_name(range(msg, offset, len)?))
}

/// `TREE_CONNECT` response: the share type ([`share_type`]).
pub fn tree_connect_response(msg: &[u8]) -> Option<u8> {
    if le16(msg, body(0))? != 16 {
        return None;
    }
    u8_at(msg, body(2))
}

/// What a `CREATE` request opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    /// Path relative to the share (empty for its root).
    pub name: String,
    pub desired_access: u32,
    pub disposition: u32,
    pub options: u32,
}

impl CreateRequest {
    /// The client asked for a directory.
    pub const fn is_directory(&self) -> bool {
        self.options & OPTION_DIRECTORY_FILE != 0
    }
}

/// Reads a `CREATE` request.
pub fn create_request(msg: &[u8]) -> Option<CreateRequest> {
    if le16(msg, body(0))? != 57 {
        return None;
    }
    let offset = usize::from(le16(msg, body(44))?);
    let len = usize::from(le16(msg, body(46))?);
    let name = if len == 0 {
        String::new()
    } else {
        utf16_name(range(msg, offset, len)?)
    };
    Some(CreateRequest {
        name,
        desired_access: le32(msg, body(24))?,
        disposition: le32(msg, body(36))?,
        options: le32(msg, body(40))?,
    })
}

/// What a successful `CREATE` response tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreateResponse {
    /// `FILE_SUPERSEDED` (0), `FILE_OPENED` (1), `FILE_CREATED` (2), `FILE_OVERWRITTEN` (3).
    pub action: u32,
    /// Size of the file when opened.
    pub end_of_file: u64,
    pub attributes: u32,
    pub file_id: FileId,
    /// Creation, last access, last write and change times are all zero, as for a named pipe.
    pub times_zero: bool,
}

impl CreateResponse {
    pub const fn is_directory(&self) -> bool {
        self.attributes & ATTRIBUTE_DIRECTORY != 0
    }

    /// What a named pipe looks like (no attributes or no times): a file system object has both.
    pub const fn looks_like_pipe(&self) -> bool {
        self.times_zero || self.attributes == 0
    }
}

/// Reads a `CREATE` response.
pub fn create_response(msg: &[u8]) -> Option<CreateResponse> {
    if le16(msg, body(0))? != 89 {
        return None;
    }
    Some(CreateResponse {
        action: le32(msg, body(4))?,
        end_of_file: le64(msg, body(48))?,
        attributes: le32(msg, body(56))?,
        file_id: FileId::at(msg, body(64))?,
        times_zero: msg.get(body(8)..body(40))?.iter().all(|b| *b == 0),
    })
}

/// `CLOSE` request: the file closed.
pub fn close_request(msg: &[u8]) -> Option<FileId> {
    if le16(msg, body(0))? != 24 {
        return None;
    }
    FileId::at(msg, body(8))
}

/// `CLOSE` response: the size of the file when closed, if the client asked for it
/// ([`CLOSE_POSTQUERY_ATTRIB`]). `Some(None)` for a valid response without attributes.
pub fn close_response(msg: &[u8]) -> Option<Option<u64>> {
    if le16(msg, body(0))? != 60 {
        return None;
    }
    let flags = le16(msg, body(2))?;
    if flags & CLOSE_POSTQUERY_ATTRIB == 0 {
        return Some(None);
    }
    Some(Some(le64(msg, body(48))?))
}

/// A `READ` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadRequest {
    pub length: u32,
    pub offset: u64,
    pub file_id: FileId,
}

/// Reads a `READ` request.
pub fn read_request(msg: &[u8]) -> Option<ReadRequest> {
    if le16(msg, body(0))? != 49 {
        return None;
    }
    Some(ReadRequest {
        length: le32(msg, body(4))?,
        offset: le64(msg, body(8))?,
        file_id: FileId::at(msg, body(16))?,
    })
}

/// Where the data of a `READ` response or a `WRITE` request is, from the start of its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataSpan {
    pub offset: usize,
    pub length: u32,
}

impl DataSpan {
    /// End of the data from the start of the header, `None` on overflow.
    pub fn end(&self) -> Option<usize> {
        self.offset.checked_add(usize::try_from(self.length).ok()?)
    }
}

/// Reads the fixed part of a `READ` response (needs its first 80 bytes only). The data offset is
/// not checked against `msg`, which may be the head of a larger message; it is never inside the
/// header or the fixed body.
pub fn read_response(msg: &[u8]) -> Option<DataSpan> {
    if le16(msg, body(0))? != 17 {
        return None;
    }
    let offset = usize::from(u8_at(msg, body(2))?);
    let length = le32(msg, body(4))?;
    if length > 0 && offset < body(16) {
        return None;
    }
    Some(DataSpan { offset, length })
}

/// A `WRITE` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteRequest {
    pub data: DataSpan,
    pub offset: u64,
    pub file_id: FileId,
}

/// Reads the fixed part of a `WRITE` request (needs its first 112 bytes only); same rule as
/// [`read_response`] for the data offset.
pub fn write_request(msg: &[u8]) -> Option<WriteRequest> {
    if le16(msg, body(0))? != 49 {
        return None;
    }
    let offset = usize::from(le16(msg, body(2))?);
    let length = le32(msg, body(4))?;
    if length > 0 && offset < body(48) {
        return None;
    }
    Some(WriteRequest {
        data: DataSpan { offset, length },
        offset: le64(msg, body(8))?,
        file_id: FileId::at(msg, body(16))?,
    })
}

/// A `SET_INFO` request that sets the end of a file (`FileEndOfFileInformation`): the file and
/// its new size. `None` for any other `SET_INFO`.
pub fn set_end_of_file(msg: &[u8]) -> Option<(FileId, u64)> {
    if le16(msg, body(0))? != 33
        || u8_at(msg, body(2))? != INFO_FILE
        || u8_at(msg, body(3))? != FILE_END_OF_FILE_INFORMATION
    {
        return None;
    }
    let len = usize::try_from(le32(msg, body(4))?).ok()?;
    let offset = usize::from(le16(msg, body(8))?);
    let buffer = range(msg, offset, len)?;
    Some((FileId::at(msg, body(16))?, le64(buffer, 0)?))
}

/// An SMB3 transform header (encrypted message).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transform {
    /// Size of the message once decrypted.
    pub original_size: u32,
    pub session_id: u64,
}

/// Reads an SMB3 transform header at the start of `pdu`.
pub fn transform(pdu: &[u8]) -> Option<Transform> {
    if array::<4>(pdu, 0)? != TRANSFORM_MAGIC {
        return None;
    }
    Some(Transform {
        original_size: le32(pdu, 36)?,
        session_id: le64(pdu, 44)?,
    })
}

#[cfg(test)]
mod tests;
