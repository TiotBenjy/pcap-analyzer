//! `capture`: compressed files written by hand around the edge cases of the decoders (P7.3):
//! empty LZ4 blocks stored uncompressed, skippable frames in front of other data, zstd frames
//! whose declared content size is right or wrong, without a checksum.

use netsift_fixtures::scenarios::{Kind, generate};
use netsift_fixtures::writer::{Encoding, encode, gzip, lz4_frame_info, lz4_with, zstd};

use super::{Out, Result, Seeds};

pub const SEEDS: Seeds = Seeds {
    handmade,
    ..Seeds::NONE
};

/// LZ4 block word of an empty block stored uncompressed (not the end mark).
const LZ4_EMPTY_RAW: [u8; 4] = 0x8000_0000u32.to_le_bytes();
/// xxHash32 of no byte (seed 0): the block checksum of an empty block.
const XXH32_EMPTY: [u8; 4] = 0x02cc_5d05u32.to_le_bytes();
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

fn skippable(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x50, 0x2a, 0x4d, 0x18];
    out.extend(u32::try_from(payload.len()).unwrap_or(0).to_le_bytes());
    out.extend(payload);
    out
}

/// zstd frame of raw blocks (at most 64 KiB each), declaring `declared` as its content size
/// (8-byte field, or 1 byte with the single segment flag), no checksum.
fn zstd_sized(single_segment: bool, declared: u64, content: &[u8]) -> Vec<u8> {
    let mut out = ZSTD_MAGIC.to_vec();
    if single_segment {
        out.push(0x20);
        out.push(u8::try_from(declared).unwrap_or(u8::MAX));
    } else {
        out.push(0xc0);
        out.push(10 << 3);
        out.extend(declared.to_le_bytes());
    }
    let pieces: Vec<&[u8]> = if content.is_empty() {
        vec![&[]]
    } else {
        content.chunks(64 * 1024).collect()
    };
    for (i, piece) in pieces.iter().enumerate() {
        let last = u32::from(i + 1 == pieces.len());
        let header = last | (u32::try_from(piece.len()).unwrap_or(0) << 3);
        out.extend(header.to_le_bytes().get(..3).unwrap_or_default());
        out.extend(*piece);
    }
    out
}

/// `frame` (ending with the end mark and a content checksum) with `extra` inserted before its
/// end mark.
fn before_end_mark(frame: &[u8], extra: &[u8]) -> Vec<u8> {
    let cut = frame.len().saturating_sub(8);
    let mut out = frame.get(..cut).unwrap_or_default().to_vec();
    out.extend(extra);
    out.extend(frame.get(cut..).unwrap_or_default());
    out
}

fn handmade(out: &mut Out) -> Result {
    let packets = generate(Kind::Dns, 2, 3);
    let pcap = encode(&packets, &Encoding::pcap())?;
    let small = encode(packets.get(..1).unwrap_or_default(), &Encoding::pcap())?;
    let len = u64::try_from(pcap.len()).unwrap_or(0);

    // LZ4: empty raw blocks before the end mark, with and without block checksums.
    let plain = lz4_with(&pcap, lz4_frame_info())?;
    out.put("capture", "lz4-empty-block", &before_end_mark(&plain, &LZ4_EMPTY_RAW))?;
    let summed = lz4_with(&pcap, lz4_frame_info().block_checksums(true))?;
    let empty = [LZ4_EMPTY_RAW, XXH32_EMPTY].concat();
    out.put("capture", "lz4-empty-block-sum", &before_end_mark(&summed, &empty))?;
    // A frame cut right after an empty block.
    let cut = before_end_mark(&plain, &LZ4_EMPTY_RAW);
    out.put("capture", "lz4-empty-block-cut", cut.get(..cut.len().saturating_sub(8)).unwrap_or_default())?;

    // Skippable frames in front of a zstd frame (accepted), a plain capture or gzip (refused).
    let lead = skippable(b"pzstd");
    out.put("capture", "skip-zstd", &[lead.clone(), zstd(&pcap)].concat())?;
    out.put("capture", "skip-pcap", &[lead.clone(), pcap.clone()].concat())?;
    out.put("capture", "skip-gzip", &[lead, gzip(&pcap)?].concat())?;

    // zstd frames without checksum: declared size right, too small, too large; single segment.
    out.put("capture", "zstd-size", &zstd_sized(false, len, &pcap))?;
    out.put("capture", "zstd-size-short", &zstd_sized(false, len - 1, &pcap))?;
    out.put("capture", "zstd-size-long", &zstd_sized(false, len + 1, &pcap))?;
    let small_len = u64::try_from(small.len()).unwrap_or(0);
    out.put("capture", "zstd-single", &zstd_sized(true, small_len, &small))?;
    out.put("capture", "zstd-single-long", &zstd_sized(true, small_len + 1, &small))?;
    // Two frames, the second empty with a declared size of zero.
    let two = [zstd_sized(false, len, &pcap), zstd_sized(false, 0, &[])].concat();
    out.put("capture", "zstd-size-two", &two)?;
    Ok(())
}
