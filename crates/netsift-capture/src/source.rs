//! Shared interface between the file readers (`reader`, task P1.1) and the chunk-set layer
//! (`chunkset`, task P1.2). Frozen before both tasks start: change it only by agreement.

use bytes::Bytes;
use crate::reason::ReadReason;

/// On-disk capture container, detected from the magic number (never from the extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptureFormat {
    /// Classic libpcap format (microsecond or nanosecond precision, either endianness).
    Pcap,
    /// pcapng (one or more sections, one or more interfaces).
    PcapNg,
}

/// Compression of a capture file, detected from its magic number (never from the extension),
/// and transparently decoded by the reader.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Compression {
    /// Plain pcap or pcapng.
    #[default]
    None,
    Gzip,
    Zstd,
    /// LZ4 frame format (the `lz4` tool).
    Lz4,
}

impl Compression {
    /// Stable lowercase name (`none`, `gzip`, `zstd`, `lz4`), stored and shown as is.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
            Self::Lz4 => "lz4",
        }
    }

    /// Inverse of [`Self::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        [Self::None, Self::Gzip, Self::Zstd, Self::Lz4]
            .into_iter()
            .find(|c| c.as_str() == s)
    }

    /// True for every codec but [`Self::None`].
    pub const fn is_compressed(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Static description of an opened capture file, available right after opening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureInfo {
    pub format: CaptureFormat,
    /// Compression decoded transparently (gzip, zstd or LZ4 frame, detected by magic number).
    pub compression: Compression,
    /// Distinct link types seen so far, in order of first appearance.
    pub linktypes: Vec<u32>,
    /// Snapshot length of the first interface, when the format declares one.
    pub snaplen: Option<u32>,
}

impl CaptureInfo {
    /// True when the file was transparently decompressed.
    pub const fn compressed(&self) -> bool {
        self.compression.is_compressed()
    }
}

/// One packet as read from a capture file, before any decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPacket {
    /// Capture timestamp, nanoseconds since the Unix epoch, UTC.
    pub ts_ns: i64,
    /// Index of the chunk in its chunk set. Readers set 0; the chunk-set layer overwrites it.
    pub chunk_id: u32,
    /// Byte offset of the packet record in the (decompressed) file, for diagnostics and export.
    pub offset: u64,
    /// Link-layer type of this packet (pcapng: from its interface description block).
    pub linktype: u32,
    /// Original length on the wire (may exceed `data.len()` when truncated by the snaplen).
    pub orig_len: u32,
    /// Snapshot length of the packet's interface (pcap: of the file; pcapng: of its interface
    /// description block), 0 when unknown or unlimited.
    pub snaplen: u32,
    /// Captured bytes.
    pub data: Bytes,
}

/// Non-fatal conditions met while reading; they become rows of the `anomalies` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadWarning {
    /// The last record is incomplete (file still being written when copied): it was skipped.
    TruncatedTail { offset: u64 },
    /// A timestamp is earlier than the previous one in the same file (packet kept).
    TimestampBackwards {
        offset: u64,
        previous_ns: i64,
        ts_ns: i64,
    },
    /// A pcapng block type that is not handled was skipped.
    UnknownBlock { offset: u64, block_type: u32 },
    /// A record was malformed but the reader could resynchronize and continue.
    SkippedRecord { offset: u64, reason: ReadReason },
}

/// Errors that stop reading a file.
#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not a pcap or pcapng file")]
    UnknownFormat,
    #[error("malformed capture at offset {offset}: {reason}")]
    Malformed { offset: u64, reason: ReadReason },
}

/// A sequential source of packets: one capture file (P1.1) or a whole chunk set (P1.2).
///
/// Implementations must be streaming (bounded memory regardless of file size) and must never
/// panic on hostile input.
pub trait PacketSource: Send {
    /// Format details known after opening.
    fn info(&self) -> &CaptureInfo;

    /// Next packet in file order, `Ok(None)` at the end (including after a truncated tail).
    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError>;

    /// Bytes consumed from the underlying (compressed) file so far, for progress reporting.
    fn bytes_read(&self) -> u64;

    /// Warnings accumulated so far (not cleared by reading them).
    fn warnings(&self) -> &[ReadWarning];
}
