//! Single-file readers: pcap, pcapng, possibly compressed (gzip, zstd, LZ4 frame), detection by
//! magic number (task P1.1, compression P5.7).
//!
//! The parsers are hand-written rather than built on `pcap-file`: that gives full control over
//! truncated tails, length caps and warnings, which matter more here than API convenience.
//!
//! Design rules (captures are hostile input):
//! - the format and the compression are detected from magic numbers, never from the extension;
//! - reading is streaming through a [`BufReader`]: memory stays bounded whatever the file size
//!   (decompressors included, see [`decompress`]);
//! - no buffer is sized from an unchecked length field: lengths are capped first, and buffers
//!   grow with the bytes actually present in the file;
//! - timestamps are converted to `i64` nanoseconds with checked arithmetic;
//! - an incomplete last record yields [`ReadWarning::TruncatedTail`] then `Ok(None)`;
//! - any error from `next_packet` ends the stream: later calls return `Ok(None)`.

mod decompress;
mod pcap;
mod pcapng;

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Cursor, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::MultiGzDecoder;

use crate::reason::ReadReason;
use crate::source::{
    CaptureError, CaptureFormat, CaptureInfo, Compression, PacketSource, ReadWarning,
};
use decompress::{Codec, Lz4Reader, ZstdReader};

pub use decompress::MAX_ZSTD_WINDOW;

/// Largest captured packet accepted (pcap `incl_len`, pcapng packet blocks): 64 MiB.
pub const MAX_PACKET_LEN: u32 = 64 * 1024 * 1024;

/// Largest pcapng block total length accepted before the framing is declared corrupt: 256 MiB.
/// Blocks that are skipped (unknown types) are streamed, never buffered.
pub const MAX_BLOCK_LEN: u32 = 256 * 1024 * 1024;

/// Maximum number of warnings kept per file; further warnings are dropped (bounded memory).
pub const MAX_WARNINGS: usize = 10_000;

/// Read buffer size of the underlying stream.
const BUF_CAPACITY: usize = 256 * 1024;

/// Initial capacity cap of packet buffers: larger buffers grow with the data actually read.
const INITIAL_ALLOC_CAP: usize = 64 * 1024;

/// Bytes needed to recognize every supported format (pcapng: block type, length, byte order).
const PREFIX_LEN: usize = 12;

/// Bytes of skippable frames accepted before the first compressed frame (`pzstd` writes one
/// 12-byte skippable frame before each frame). Beyond it the file is not recognized, so that
/// probing a hostile file never reads it whole.
const MAX_LEADING_SKIP: u64 = 1024 * 1024;

/// Opens a capture file, detecting pcap, pcapng and their gzip, zstd and LZ4 compressed
/// variants by magic number.
pub fn open(path: &Path) -> Result<Box<dyn PacketSource>, CaptureError> {
    let file = File::open(path)?;
    // File name only: what a log line may show of the capture.
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
    open_stream(file, name)
}

/// Same as [`open`] on any byte stream (tests, in-memory data).
///
/// [`PacketSource::bytes_read`] counts the bytes consumed from `reader` itself, i.e. the
/// compressed bytes when the stream is gzip, zstd or LZ4.
pub fn from_reader<R: Read + Send + 'static>(
    reader: R,
) -> Result<Box<dyn PacketSource>, CaptureError> {
    open_stream(reader, None)
}

/// [`from_reader`] with the file name of the stream, for the log line of a zstd decoder failure.
fn open_stream<R: Read + Send + 'static>(
    reader: R,
    name: Option<String>,
) -> Result<Box<dyn PacketSource>, CaptureError> {
    let counter = Arc::new(AtomicU64::new(0));
    let mut counted = CountingReader {
        inner: reader,
        counter: Arc::clone(&counter),
    };
    let prefix = skip_leading_frames(read_prefix(&mut counted)?, &mut counted)?;

    let Some(codec) = Codec::detect(&prefix) else {
        let format = detect(&prefix).ok_or(CaptureError::UnknownFormat)?;
        return build(
            format,
            Box::new(Cursor::new(prefix).chain(counted)),
            counter,
            None,
        );
    };
    let stream = Cursor::new(prefix).chain(counted);
    let mut decoder: Box<dyn Read + Send> = match codec {
        Codec::Gzip => Box::new(MultiGzDecoder::new(stream)),
        Codec::Zstd => Box::new(ZstdReader::new(stream).named(name)),
        Codec::Lz4 => Box::new(Lz4Reader::new(stream)),
    };
    let inner = match read_inner_prefix(&mut decoder, codec) {
        Ok(inner) => inner,
        // A broken compression header means this is not a capture we can read.
        Err(CaptureError::Io(e))
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
            ) =>
        {
            return Err(CaptureError::UnknownFormat);
        }
        // A valid stream outside our bounds (zstd window too large, dictionary): say why.
        Err(CaptureError::Io(e)) if e.kind() == io::ErrorKind::Unsupported => {
            return Err(CaptureError::Malformed {
                offset: 0,
                reason: ReadReason::StreamUnsupported {
                    codec: codec.compression(),
                    detail: e.to_string(),
                },
            });
        }
        Err(e) => return Err(e),
    };
    // Nested compression is not supported.
    if Codec::detect(&inner).is_some() {
        return Err(CaptureError::UnknownFormat);
    }
    let format = detect(&inner).ok_or(CaptureError::UnknownFormat)?;
    build(
        format,
        Box::new(Cursor::new(inner).chain(decoder)),
        counter,
        Some(codec),
    )
}

/// [`read_prefix`] on a decompressed stream, where a stream cut short before the capture header
/// is a truncated capture rather than an unknown format (a small zstd file keeps all its data in
/// the decoder window until its frame ends, so a truncated one yields nothing).
fn read_inner_prefix(decoder: &mut dyn Read, codec: Codec) -> Result<Vec<u8>, CaptureError> {
    let mut buf = [0u8; PREFIX_LEN];
    let mut filled = 0;
    while let Some(dst) = buf.get_mut(filled..) {
        if dst.is_empty() {
            break;
        }
        match decoder.read(dst) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(CaptureError::Malformed {
                    offset: u64::try_from(filled).unwrap_or(0),
                    reason: ReadReason::StreamCutShort {
                        codec: codec.compression(),
                    },
                });
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(buf.get(..filled).unwrap_or_default().to_vec())
}

/// Skips the skippable frames (zstd and LZ4 share their layout) that may precede the first
/// compressed frame, at most [`MAX_LEADING_SKIP`] bytes; returns the prefix that follows them.
///
/// Skippable frames belong to the zstd and LZ4 frame formats: after one, only a zstd or LZ4
/// frame is accepted. A plain capture (or a gzip stream) behind a skippable frame is not a file
/// any tool writes, and is not recognized.
fn skip_leading_frames<R: Read>(
    mut prefix: Vec<u8>,
    reader: &mut R,
) -> Result<Vec<u8>, CaptureError> {
    let mut skipped: u64 = 0;
    let skipped_any = decompress::is_skippable(&prefix);
    while decompress::is_skippable(&prefix) {
        let len = prefix
            .get(4..8)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes)
            .ok_or(CaptureError::UnknownFormat)?;
        skipped = skipped.saturating_add(8 + u64::from(len));
        if skipped > MAX_LEADING_SKIP {
            return Err(CaptureError::UnknownFormat);
        }
        let rest = prefix.get(8..).unwrap_or_default();
        let from_prefix = rest.len().min(usize::try_from(len).unwrap_or(usize::MAX));
        let mut next = rest.get(from_prefix..).unwrap_or_default().to_vec();
        let left = u64::from(len) - u64::try_from(from_prefix).unwrap_or(0);
        match decompress::skip(reader, left) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(CaptureError::UnknownFormat);
            }
            Err(e) => return Err(e.into()),
        }
        // The prefix may exceed PREFIX_LEN: it is replayed in front of the stream anyway.
        next.extend(read_prefix(reader)?);
        prefix = next;
    }
    if skipped_any && !matches!(Codec::detect(&prefix), Some(Codec::Zstd | Codec::Lz4)) {
        return Err(CaptureError::UnknownFormat);
    }
    Ok(prefix)
}

/// Recognizes the container from the first bytes of the (decompressed) stream.
fn detect(prefix: &[u8]) -> Option<CaptureFormat> {
    let magic = prefix.get(..4)?;
    match magic {
        [0xd4, 0xc3, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0xc3, 0xd4]
        | [0x4d, 0x3c, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0x3c, 0x4d] => Some(CaptureFormat::Pcap),
        [0x0a, 0x0d, 0x0d, 0x0a] => {
            let bom = prefix.get(8..12)?;
            pcapng::byte_order(bom).map(|_| CaptureFormat::PcapNg)
        }
        _ => None,
    }
}

fn build(
    format: CaptureFormat,
    stream: Box<dyn Read + Send>,
    counter: Arc<AtomicU64>,
    codec: Option<Codec>,
) -> Result<Box<dyn PacketSource>, CaptureError> {
    let compression = codec.map_or(Compression::None, Codec::compression);
    let core = Core::new(Input::new(stream, codec), counter, format, compression);
    Ok(match format {
        CaptureFormat::Pcap => Box::new(pcap::PcapReader::open(core)?),
        CaptureFormat::PcapNg => Box::new(pcapng::PcapNgReader::open(core)?),
    })
}

/// Reads up to [`PREFIX_LEN`] bytes (fewer at end of stream).
fn read_prefix<R: Read>(reader: &mut R) -> Result<Vec<u8>, CaptureError> {
    let mut buf = [0u8; PREFIX_LEN];
    let mut filled = 0;
    while let Some(dst) = buf.get_mut(filled..) {
        if dst.is_empty() {
            break;
        }
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(buf.get(..filled).unwrap_or_default().to_vec())
}

/// Counts bytes pulled from the file on disk (below the decompressor), for progress reporting.
struct CountingReader<R> {
    inner: R,
    counter: Arc<AtomicU64>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.counter
            .fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
        Ok(n)
    }
}

/// Buffered (decompressed) input stream that tracks its byte position.
///
/// A premature end of stream reported by the decompressor (`UnexpectedEof`, a truncated file)
/// is treated like an end of file and remembered, so that it surfaces as a truncated tail even
/// when it falls on a record boundary.
struct Input {
    inner: BufReader<Box<dyn Read + Send>>,
    pos: u64,
    cut_short: bool,
    codec: Option<Codec>,
}

impl Input {
    fn new(stream: Box<dyn Read + Send>, codec: Option<Codec>) -> Self {
        Self {
            inner: BufReader::with_capacity(BUF_CAPACITY, stream),
            pos: 0,
            cut_short: false,
            codec,
        }
    }

    /// Maps a read error: corrupt compressed data (bad block, wrong checksum, garbage after the
    /// last member or frame) or a stream outside our bounds is a malformed capture, anything
    /// else stays an I/O error.
    fn error(&self, e: io::Error) -> CaptureError {
        let Some(codec) = self.codec else {
            return CaptureError::Io(e);
        };
        let codec = codec.compression();
        let detail = e.to_string();
        let reason = match e.kind() {
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
                ReadReason::StreamCorrupt { codec, detail }
            }
            io::ErrorKind::Unsupported => ReadReason::StreamUnsupported { codec, detail },
            _ => return CaptureError::Io(e),
        };
        CaptureError::Malformed {
            offset: self.pos,
            reason,
        }
    }

    /// Fills `buf` as far as possible; returns the number of bytes read (short at end of file).
    fn read_full(&mut self, buf: &mut [u8]) -> Result<usize, CaptureError> {
        let mut filled = 0;
        while let Some(dst) = buf.get_mut(filled..) {
            if dst.is_empty() {
                break;
            }
            match self.inner.read(dst) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    self.cut_short = true;
                    break;
                }
                Err(e) => return Err(self.error(e)),
            }
        }
        self.advance(filled);
        Ok(filled)
    }

    /// Reads up to `len` bytes into a new buffer; shorter only at end of file.
    ///
    /// The initial allocation is capped: the buffer grows with the data actually present, so a
    /// lying length on a short file never triggers a large allocation. The spare capacity left
    /// by that growth is given back, so that a packet made of the buffer costs its length.
    fn read_vec(&mut self, len: usize) -> Result<Vec<u8>, CaptureError> {
        let mut buf = Vec::with_capacity(len.min(INITIAL_ALLOC_CAP));
        let limit = u64::try_from(len).unwrap_or(u64::MAX);
        match Read::by_ref(&mut self.inner)
            .take(limit)
            .read_to_end(&mut buf)
        {
            Ok(_) => {}
            // Bytes read before the error are kept in `buf`.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => self.cut_short = true,
            Err(e) => {
                self.advance(buf.len());
                return Err(self.error(e));
            }
        }
        self.advance(buf.len());
        buf.shrink_to_fit();
        Ok(buf)
    }

    /// Skips up to `len` bytes without buffering them; returns the number skipped.
    fn skip(&mut self, len: u64) -> Result<u64, CaptureError> {
        let mut left = len;
        while left > 0 {
            let available = match self.inner.fill_buf() {
                Ok(chunk) => chunk.len(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    self.cut_short = true;
                    0
                }
                Err(e) => return Err(self.error(e)),
            };
            if available == 0 {
                break;
            }
            let step = usize::try_from(left).map_or(available, |l| l.min(available));
            self.inner.consume(step);
            self.advance(step);
            left -= u64::try_from(step).unwrap_or(left);
        }
        Ok(len - left)
    }

    fn advance(&mut self, n: usize) {
        self.pos = self
            .pos
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
}

/// State shared by the pcap and pcapng readers.
struct Core {
    input: Input,
    info: CaptureInfo,
    seen_linktypes: HashSet<u32>,
    counter: Arc<AtomicU64>,
    warnings: Vec<ReadWarning>,
    previous_ts: Option<i64>,
    done: bool,
}

impl Core {
    fn new(
        input: Input,
        counter: Arc<AtomicU64>,
        format: CaptureFormat,
        compression: Compression,
    ) -> Self {
        Self {
            input,
            info: CaptureInfo {
                format,
                compression,
                linktypes: Vec::new(),
                snaplen: None,
            },
            seen_linktypes: HashSet::new(),
            counter,
            warnings: Vec::new(),
            previous_ts: None,
            done: false,
        }
    }

    /// Records a warning; the last slot is reserved for a marker telling that the limit was hit.
    fn warn(&mut self, warning: ReadWarning) {
        let len = self.warnings.len();
        if len + 1 < MAX_WARNINGS {
            self.warnings.push(warning);
        } else if len + 1 == MAX_WARNINGS {
            self.warnings.push(ReadWarning::SkippedRecord {
                offset: self.input.pos,
                reason: ReadReason::WarningLimit,
            });
        }
    }

    /// Ends the stream after any error, so that later calls return `Ok(None)`.
    fn guard<T>(&mut self, result: Result<T, CaptureError>) -> Result<T, CaptureError> {
        if result.is_err() {
            self.done = true;
        }
        result
    }

    fn skipped(&mut self, offset: u64, reason: ReadReason) {
        self.warn(ReadWarning::SkippedRecord { offset, reason });
    }

    /// Records a new link type (distinct values, in order of first appearance).
    fn add_linktype(&mut self, linktype: u32) {
        if self.seen_linktypes.insert(linktype) {
            self.info.linktypes.push(linktype);
        }
    }

    /// Emits [`ReadWarning::TimestampBackwards`] when `ts_ns` goes back in time.
    fn check_order(&mut self, offset: u64, ts_ns: i64) {
        if let Some(previous_ns) = self.previous_ts
            && ts_ns < previous_ns
        {
            self.warn(ReadWarning::TimestampBackwards {
                offset,
                previous_ns,
                ts_ns,
            });
        }
        self.previous_ts = Some(ts_ns);
    }

    /// Ends reading at the end of the stream, on a record boundary: a clean end, unless the
    /// decompressor reported that its input was cut short.
    fn end_of_stream(&mut self, offset: u64) {
        if self.input.cut_short {
            self.truncated(offset);
        } else {
            self.done = true;
        }
    }

    /// Ends reading after an incomplete last record.
    fn truncated(&mut self, offset: u64) {
        self.warn(ReadWarning::TruncatedTail { offset });
        self.done = true;
    }

    /// Ends reading on a fatal format error.
    fn malformed(&mut self, offset: u64, reason: ReadReason) -> CaptureError {
        self.done = true;
        CaptureError::Malformed { offset, reason }
    }

    fn bytes_read(&self) -> u64 {
        self.counter.load(Ordering::Relaxed)
    }
}

/// Byte order of a pcap file or pcapng section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16_at(self, buf: &[u8], at: usize) -> Option<u16> {
        let bytes = field::<2>(buf, at)?;
        Some(match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        })
    }

    fn u32_at(self, buf: &[u8], at: usize) -> Option<u32> {
        let bytes = field::<4>(buf, at)?;
        Some(match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        })
    }

    fn i64_at(self, buf: &[u8], at: usize) -> Option<i64> {
        let bytes = field::<8>(buf, at)?;
        Some(match self {
            Self::Little => i64::from_le_bytes(bytes),
            Self::Big => i64::from_be_bytes(bytes),
        })
    }
}

/// Copies `N` bytes at `at`, or `None` when out of bounds.
fn field<const N: usize>(buf: &[u8], at: usize) -> Option<[u8; N]> {
    buf.get(at..at.checked_add(N)?)?.try_into().ok()
}
