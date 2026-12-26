//! Why a record, a chunk or a file could not be read: a stable code with structured parameters
//! (ADR-068). The engine stores the code and its parameters next to the English text of
//! [`std::fmt::Display`], which stays a technical detail: the UI translates the code.

use std::fmt;

use crate::source::{CaptureError, Compression};

/// Reason of a skipped record ([`crate::ReadWarning::SkippedRecord`]), of a read error or of an
/// unreadable chunk. Codes ([`ReadReason::code`]) never change once released: new reasons get new
/// codes, and a reader that does not know a code falls back to the stored text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadReason {
    /// The pcap global header is shorter than 24 bytes.
    PcapHeaderTruncated,
    /// The pcap magic number is not one of the four known values.
    PcapBadMagic,
    /// A packet record is longer than the reader accepts.
    RecordTooLong { len: u32, limit: u32 },
    /// A timestamp does not fit in nanoseconds since 1970 as an `i64`.
    TimestampOutOfRange,
    /// The pcapng section header block is cut short.
    SectionHeaderTruncated,
    /// The pcapng byte-order magic is invalid.
    PcapngBadMagic,
    /// The length of a pcapng section header block is invalid.
    SectionHeaderBadLength { len: u32 },
    /// The pcapng major version is not 1.
    PcapngVersionUnsupported { major: u16 },
    /// The trailing length of a section header block differs from its leading length.
    SectionTrailerMismatch,
    /// The length of a pcapng block is invalid.
    BlockBadLength { len: u32, block_type: u32 },
    /// A pcapng packet block is larger than the reader accepts.
    BlockTooLarge { len: u32 },
    /// The trailing length of a block differs from its leading length.
    BlockTrailerMismatch,
    /// More interfaces than the reader tracks in one section.
    TooManyInterfaces { limit: u32 },
    /// An interface description block is too short.
    InterfaceBlockTooShort,
    /// An enhanced or obsolete packet block is too short.
    PacketBlockTooShort,
    /// The captured length of a packet block exceeds the block.
    CapturedLengthExceedsBlock,
    /// A simple packet block is too short.
    SimplePacketBlockTooShort,
    /// A simple packet block came before any timestamped packet of its section.
    SimplePacketWithoutTimestamp,
    /// A packet refers to an interface the section does not describe.
    InterfaceUndescribed { interface: u32 },
    /// The compressed stream is corrupt; `detail` is the decoder's message.
    StreamCorrupt { codec: Compression, detail: String },
    /// The compressed stream uses a feature or a size the decoder refuses; `detail` as above.
    StreamUnsupported { codec: Compression, detail: String },
    /// The compressed stream ends before the capture header.
    StreamCutShort { codec: Compression },
    /// Too many warnings: further ones were dropped.
    WarningLimit,
    /// Operating system error; `detail` is its message (may name a path).
    Io { detail: String },
    /// Not a pcap or pcapng file.
    NotACapture,
    /// Zero-byte file.
    EmptyFile,
    /// Too short to be a capture.
    FileTooShort,
}

/// Structured parameter of a reason, for its translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonParam<'a> {
    Number(u64),
    Text(&'a str),
}

impl ReadReason {
    /// One value of each variant, in declaration order (tests and documentation).
    pub const EXAMPLES: &'static [Self] = &[
        Self::PcapHeaderTruncated,
        Self::PcapBadMagic,
        Self::RecordTooLong {
            len: 300_000,
            limit: 262_144,
        },
        Self::TimestampOutOfRange,
        Self::SectionHeaderTruncated,
        Self::PcapngBadMagic,
        Self::SectionHeaderBadLength { len: 12 },
        Self::PcapngVersionUnsupported { major: 2 },
        Self::SectionTrailerMismatch,
        Self::BlockBadLength {
            len: 7,
            block_type: 6,
        },
        Self::BlockTooLarge { len: 1_000_000 },
        Self::BlockTrailerMismatch,
        Self::TooManyInterfaces { limit: 1024 },
        Self::InterfaceBlockTooShort,
        Self::PacketBlockTooShort,
        Self::CapturedLengthExceedsBlock,
        Self::SimplePacketBlockTooShort,
        Self::SimplePacketWithoutTimestamp,
        Self::InterfaceUndescribed { interface: 3 },
        Self::StreamCorrupt {
            codec: Compression::Gzip,
            detail: String::new(),
        },
        Self::StreamUnsupported {
            codec: Compression::Zstd,
            detail: String::new(),
        },
        Self::StreamCutShort {
            codec: Compression::Lz4,
        },
        Self::WarningLimit,
        Self::Io {
            detail: String::new(),
        },
        Self::NotACapture,
        Self::EmptyFile,
        Self::FileTooShort,
    ];

    /// Stable code (snake case), the key of its translation in the UI.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::PcapHeaderTruncated => "pcap_header_truncated",
            Self::PcapBadMagic => "pcap_bad_magic",
            Self::RecordTooLong { .. } => "record_too_long",
            Self::TimestampOutOfRange => "timestamp_out_of_range",
            Self::SectionHeaderTruncated => "section_header_truncated",
            Self::PcapngBadMagic => "pcapng_bad_magic",
            Self::SectionHeaderBadLength { .. } => "section_header_bad_length",
            Self::PcapngVersionUnsupported { .. } => "pcapng_version_unsupported",
            Self::SectionTrailerMismatch => "section_trailer_mismatch",
            Self::BlockBadLength { .. } => "block_bad_length",
            Self::BlockTooLarge { .. } => "block_too_large",
            Self::BlockTrailerMismatch => "block_trailer_mismatch",
            Self::TooManyInterfaces { .. } => "too_many_interfaces",
            Self::InterfaceBlockTooShort => "interface_block_too_short",
            Self::PacketBlockTooShort => "packet_block_too_short",
            Self::CapturedLengthExceedsBlock => "captured_length_exceeds_block",
            Self::SimplePacketBlockTooShort => "simple_packet_block_too_short",
            Self::SimplePacketWithoutTimestamp => "simple_packet_without_timestamp",
            Self::InterfaceUndescribed { .. } => "interface_undescribed",
            Self::StreamCorrupt { .. } => "stream_corrupt",
            Self::StreamUnsupported { .. } => "stream_unsupported",
            Self::StreamCutShort { .. } => "stream_cut_short",
            Self::WarningLimit => "warning_limit",
            Self::Io { .. } => "io_error",
            Self::NotACapture => "not_a_capture",
            Self::EmptyFile => "empty_file",
            Self::FileTooShort => "file_too_short",
        }
    }

    /// Parameters of the translation, by name. Free text from a decoder or the system is not a
    /// parameter: it stays in the English detail ([`std::fmt::Display`]).
    pub fn params(&self) -> Vec<(&'static str, ReasonParam<'static>)> {
        use ReasonParam::{Number, Text};
        match self {
            Self::RecordTooLong { len, limit } => vec![
                ("len", Number(u64::from(*len))),
                ("limit", Number(u64::from(*limit))),
            ],
            Self::SectionHeaderBadLength { len } | Self::BlockTooLarge { len } => {
                vec![("len", Number(u64::from(*len)))]
            }
            Self::PcapngVersionUnsupported { major } => vec![("major", Number(u64::from(*major)))],
            Self::BlockBadLength { len, block_type } => vec![
                ("len", Number(u64::from(*len))),
                ("block_type", Number(u64::from(*block_type))),
            ],
            Self::TooManyInterfaces { limit } => vec![("limit", Number(u64::from(*limit)))],
            Self::InterfaceUndescribed { interface } => {
                vec![("interface", Number(u64::from(*interface)))]
            }
            Self::StreamCorrupt { codec, .. }
            | Self::StreamUnsupported { codec, .. }
            | Self::StreamCutShort { codec } => vec![("codec", Text(codec.as_str()))],
            _ => Vec::new(),
        }
    }

    /// Reason of an error that stopped reading.
    pub fn of_error(error: &CaptureError) -> Self {
        match error {
            CaptureError::Io(e) => Self::Io {
                detail: e.to_string(),
            },
            CaptureError::UnknownFormat => Self::NotACapture,
            CaptureError::Malformed { reason, .. } => reason.clone(),
        }
    }
}

impl fmt::Display for ReadReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PcapHeaderTruncated => f.write_str("truncated pcap global header"),
            Self::PcapBadMagic => f.write_str("invalid pcap magic"),
            Self::RecordTooLong { len, limit } => {
                write!(f, "record length {len} exceeds the {limit} byte limit")
            }
            Self::TimestampOutOfRange => f.write_str("timestamp out of range"),
            Self::SectionHeaderTruncated => f.write_str("truncated section header block"),
            Self::PcapngBadMagic => f.write_str("invalid pcapng byte-order magic"),
            Self::SectionHeaderBadLength { len } => {
                write!(f, "invalid section header length {len}")
            }
            Self::PcapngVersionUnsupported { major } => {
                write!(f, "unsupported pcapng major version {major}")
            }
            Self::SectionTrailerMismatch => f.write_str("section header trailing length mismatch"),
            Self::BlockBadLength { len, block_type } => {
                write!(f, "invalid length {len} for block type {block_type:#010x}")
            }
            Self::BlockTooLarge { len } => write!(f, "block of {len} bytes exceeds the size limit"),
            Self::BlockTrailerMismatch => f.write_str("block trailing length mismatch"),
            Self::TooManyInterfaces { limit } => {
                write!(f, "more than {limit} interfaces in one section")
            }
            Self::InterfaceBlockTooShort => f.write_str("interface description block too short"),
            Self::PacketBlockTooShort => f.write_str("packet block too short"),
            Self::CapturedLengthExceedsBlock => {
                f.write_str("captured length exceeds the block size")
            }
            Self::SimplePacketBlockTooShort => f.write_str("simple packet block too short"),
            Self::SimplePacketWithoutTimestamp => {
                f.write_str("simple packet block without a reference timestamp")
            }
            Self::InterfaceUndescribed { interface } => {
                write!(f, "interface {interface} is not described in this section")
            }
            Self::StreamCorrupt { codec, detail } => {
                write!(f, "corrupt {} stream: {detail}", codec.as_str())
            }
            Self::StreamUnsupported { codec, detail } => {
                write!(f, "unsupported {} stream: {detail}", codec.as_str())
            }
            Self::StreamCutShort { codec } => write!(
                f,
                "{} stream cut short before the capture header",
                codec.as_str()
            ),
            Self::WarningLimit => f.write_str("warning limit reached; further warnings dropped"),
            Self::Io { detail } => f.write_str(detail),
            Self::NotACapture => f.write_str("not a pcap or pcapng file"),
            Self::EmptyFile => f.write_str("empty file"),
            Self::FileTooShort => f.write_str("file too short to be a capture"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// Position of each variant: the match is exhaustive, so a new variant does not compile
    /// until it has a position here, and `examples_cover_every_variant` then wants it in
    /// `EXAMPLES` (the contract test of the API walks `EXAMPLES`).
    fn variant(reason: &ReadReason) -> usize {
        match reason {
            ReadReason::PcapHeaderTruncated => 0,
            ReadReason::PcapBadMagic => 1,
            ReadReason::RecordTooLong { .. } => 2,
            ReadReason::TimestampOutOfRange => 3,
            ReadReason::SectionHeaderTruncated => 4,
            ReadReason::PcapngBadMagic => 5,
            ReadReason::SectionHeaderBadLength { .. } => 6,
            ReadReason::PcapngVersionUnsupported { .. } => 7,
            ReadReason::SectionTrailerMismatch => 8,
            ReadReason::BlockBadLength { .. } => 9,
            ReadReason::BlockTooLarge { .. } => 10,
            ReadReason::BlockTrailerMismatch => 11,
            ReadReason::TooManyInterfaces { .. } => 12,
            ReadReason::InterfaceBlockTooShort => 13,
            ReadReason::PacketBlockTooShort => 14,
            ReadReason::CapturedLengthExceedsBlock => 15,
            ReadReason::SimplePacketBlockTooShort => 16,
            ReadReason::SimplePacketWithoutTimestamp => 17,
            ReadReason::InterfaceUndescribed { .. } => 18,
            ReadReason::StreamCorrupt { .. } => 19,
            ReadReason::StreamUnsupported { .. } => 20,
            ReadReason::StreamCutShort { .. } => 21,
            ReadReason::WarningLimit => 22,
            ReadReason::Io { .. } => 23,
            ReadReason::NotACapture => 24,
            ReadReason::EmptyFile => 25,
            ReadReason::FileTooShort => 26,
        }
    }
    const VARIANTS: usize = 27;

    #[test]
    fn examples_cover_every_variant() {
        let mut seen: Vec<usize> = ReadReason::EXAMPLES.iter().map(variant).collect();
        seen.sort_unstable();
        assert_eq!(seen, (0..VARIANTS).collect::<Vec<_>>());
    }

    #[test]
    fn codes_are_unique_snake_case_and_cover_every_example() {
        let codes: HashSet<_> = ReadReason::EXAMPLES.iter().map(ReadReason::code).collect();
        assert_eq!(codes.len(), ReadReason::EXAMPLES.len());
        for code in codes {
            assert!(
                code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{code}"
            );
        }
    }

    #[test]
    fn english_text_keeps_the_previous_messages() {
        assert_eq!(
            ReadReason::RecordTooLong { len: 9, limit: 8 }.to_string(),
            "record length 9 exceeds the 8 byte limit"
        );
        assert_eq!(
            ReadReason::BlockBadLength {
                len: 7,
                block_type: 6
            }
            .to_string(),
            "invalid length 7 for block type 0x00000006"
        );
    }

    #[test]
    fn errors_map_to_reasons() {
        let io = CaptureError::Io(std::io::Error::other("disk gone"));
        assert_eq!(
            ReadReason::of_error(&io),
            ReadReason::Io {
                detail: "disk gone".into()
            }
        );
        assert_eq!(
            ReadReason::of_error(&CaptureError::UnknownFormat),
            ReadReason::NotACapture
        );
    }
}
