//! MIME types of extracted contents from their first bytes (magic numbers), shared by the
//! analyzers that extract objects (HTTP bodies, FTP transfers).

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
        (b"PK\x03\x04", "application/zip"),
        (b"\x1f\x8b", "application/gzip"),
        (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
        (b"Rar!\x1a\x07", "application/vnd.rar"),
        (b"MZ", "application/vnd.microsoft.portable-executable"),
        (b"\x7fELF", "application/x-elf"),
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
        assert_eq!(sniff_mime(b"{\"a\": 1}"), None);
        assert_eq!(sniff_mime(b""), None);
    }
}
