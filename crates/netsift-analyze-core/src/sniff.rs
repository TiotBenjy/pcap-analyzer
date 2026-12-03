//! MIME types of extracted contents from their first bytes (magic numbers), shared by the
//! analyzers that extract objects (HTTP bodies, FTP transfers). The finer format of a stored
//! object (OOXML inside a ZIP, Word inside an OLE container...) is decided at the end of the
//! import by the store (`netsift_store_files::documents`, ADR-039).

/// MIME type sniffed from the first bytes of a body (magic numbers). Only unambiguous
/// signatures: `None` rather than a guess.
pub fn sniff_mime(data: &[u8]) -> Option<&'static str> {
    const SIGNATURES: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"BM", "image/bmp"),
        (b"\x00\x00\x01\x00", "image/x-icon"),
        (b"II*\x00", "image/tiff"),
        (b"MM\x00*", "image/tiff"),
        (b"%PDF-", "application/pdf"),
        (b"{\\rtf", "application/rtf"),
        (b"PK\x03\x04", "application/zip"),
        (b"\x1f\x8b", "application/gzip"),
        (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
        (b"Rar!\x1a\x07", "application/vnd.rar"),
        (b"\xfd7zXZ\x00", "application/x-xz"),
        (b"\x28\xb5\x2f\xfd", "application/zstd"),
        (b"MSCF\x00\x00\x00\x00", "application/vnd.ms-cab-compressed"),
        (b"MZ", "application/vnd.microsoft.portable-executable"),
        (b"\x7fELF", "application/x-elf"),
        (b"\xfe\xed\xfa\xce", "application/x-mach-binary"),
        (b"\xfe\xed\xfa\xcf", "application/x-mach-binary"),
        (b"\xce\xfa\xed\xfe", "application/x-mach-binary"),
        (b"\xcf\xfa\xed\xfe", "application/x-mach-binary"),
        (b"\x00asm", "application/wasm"),
        (b"wOFF", "font/woff"),
        (b"wOF2", "font/woff2"),
        (b"OggS", "application/ogg"),
        (b"ID3", "audio/mpeg"),
        (
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
            "application/x-ole-storage",
        ),
    ];
    if let Some((_, mime)) = SIGNATURES.iter().find(|(magic, _)| data.starts_with(magic)) {
        return Some(mime);
    }
    if data.len() >= 12 && data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP") {
        return Some("image/webp");
    }
    if data.get(4..8) == Some(b"ftyp") {
        return Some("video/mp4");
    }
    // bzip2: `BZh` then the block size, `1` to `9`.
    if data.starts_with(b"BZh") && data.get(3).is_some_and(|b| (b'1'..=b'9').contains(b)) {
        return Some("application/x-bzip2");
    }
    // POSIX tar: `ustar` at offset 257 of the first header.
    if data.get(257..262) == Some(b"ustar") {
        return Some("application/x-tar");
    }
    sniff_markup(data)
}

/// HTML, SVG and XML documents, after optional whitespace and byte order mark.
fn sniff_markup(data: &[u8]) -> Option<&'static str> {
    let head = data.get(..data.len().min(512)).unwrap_or_default();
    let head = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
    let start = head.iter().position(|b| !b.is_ascii_whitespace())?;
    let text = head.get(start..)?.to_ascii_lowercase();
    if text.starts_with(b"<!doctype html") || text.starts_with(b"<html") {
        return Some("text/html");
    }
    if text.starts_with(b"<svg") || (text.starts_with(b"<?xml") && contains(&text, b"<svg")) {
        return Some("image/svg+xml");
    }
    text.starts_with(b"<?xml").then_some("application/xml")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_common_types() {
        assert_eq!(sniff_mime(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(sniff_mime(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(sniff_mime(b"  <!DOCTYPE html><html>"), Some("text/html"));
        assert_eq!(
            sniff_mime(b"<?xml version=\"1.0\"?><svg xmlns="),
            Some("image/svg+xml")
        );
        assert_eq!(
            sniff_mime(b"<?xml version=\"1.0\"?><feed>"),
            Some("application/xml")
        );
        assert_eq!(sniff_mime(b"{\\rtf1\\ansi"), Some("application/rtf"));
        assert_eq!(sniff_mime(b"BZh91AY&SY"), Some("application/x-bzip2"));
        assert_eq!(sniff_mime(b"BZhx"), None);
        assert_eq!(sniff_mime(b"\xfd7zXZ\x00\x00"), Some("application/x-xz"));
        assert_eq!(
            sniff_mime(b"\x28\xb5\x2f\xfd\x00"),
            Some("application/zstd")
        );
        assert_eq!(
            sniff_mime(b"MSCF\x00\x00\x00\x00\x10"),
            Some("application/vnd.ms-cab-compressed")
        );
        assert_eq!(
            sniff_mime(b"\xcf\xfa\xed\xfe\x07\x00"),
            Some("application/x-mach-binary")
        );
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(sniff_mime(&tar), Some("application/x-tar"));
        assert_eq!(sniff_mime(b"{\"a\": 1}"), None);
        assert_eq!(sniff_mime(b""), None);
    }
}
