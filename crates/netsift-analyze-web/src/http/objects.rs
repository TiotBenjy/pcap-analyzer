//! Which message bodies become objects (task P3.6, ADR-016; documents: P5.11, ADR-039).
//!
//! Only what the Pictures and Documents views show reaches the disk: **response** bodies whose
//! content is an image ([`IMAGE_TYPES`]) or a document, an archive or an executable
//! ([`DOCUMENT_TYPES`]) according to its magic number (sniffed by
//! [`super::inspect::sniff_mime`]). The declared `Content-Type` plays no part: a PNG served as
//! `application/octet-stream` is kept, an HTML page labelled `image/png` is not. Request bodies
//! (forms, uploads, which may hold passwords), pages, scripts, fonts, media and every other type
//! stay in memory only. See [`HttpConfig::store_bodies`] for the size bounds and the session
//! budget.

use super::inspect::{MessageView, Role};
use super::types::HttpConfig;

/// Media types (as sniffed) stored as objects: what the Pictures view shows. SVG is stored for
/// download only: it is never rasterized nor rendered.
pub const IMAGE_TYPES: &[&str] = &[
    "image/bmp",
    "image/gif",
    "image/jpeg",
    "image/png",
    "image/svg+xml",
    "image/webp",
    "image/x-icon",
];

/// Media types (as sniffed) of the documents, archives and executables stored as objects: what
/// the Documents view shows (ADR-039). A closed list: pages, markup, scripts, fonts, WebAssembly,
/// audio and video are browsing noise and stay out. The finer format (DOCX inside a ZIP, Word
/// inside an OLE container...) is decided by the store at the end of the import.
pub const DOCUMENT_TYPES: &[&str] = &[
    "application/gzip",
    "application/pdf",
    "application/rtf",
    "application/vnd.microsoft.portable-executable",
    "application/vnd.ms-cab-compressed",
    "application/vnd.rar",
    "application/x-7z-compressed",
    "application/x-bzip2",
    "application/x-elf",
    "application/x-mach-binary",
    "application/x-ole-storage",
    "application/x-tar",
    "application/x-xz",
    "application/zip",
    "application/zstd",
];

/// Type sniffed for a PE executable (`MZ` only: confirmed by [`is_pe`]).
const PE_TYPE: &str = "application/vnd.microsoft.portable-executable";

/// True when `mime` (as sniffed from `data`) is stored as an object. Two bytes of `MZ` are a weak
/// signature: a PE executable is only kept when `e_lfanew` (offset 0x3c) points, within `data`,
/// at the `PE\0\0` signature.
fn is_object_type(mime: &str, data: &[u8]) -> bool {
    if mime == PE_TYPE {
        return is_pe(data);
    }
    IMAGE_TYPES.contains(&mime) || DOCUMENT_TYPES.contains(&mime)
}

/// `MZ` header whose `e_lfanew` points at `PE\0\0` inside `data`.
fn is_pe(data: &[u8]) -> bool {
    let at = data
        .get(0x3c..0x40)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes)
        .and_then(|v| usize::try_from(v).ok());
    at.and_then(|at| data.get(at..at.checked_add(4)?)) == Some(b"PE\0\0".as_slice())
}

/// True when `prefix` (the start of a decoded body) has the signature of one of
/// [`IMAGE_TYPES`] or [`DOCUMENT_TYPES`]: such a body may become an object and is kept whole
/// while it is read.
pub fn is_object_content(prefix: &[u8]) -> bool {
    super::inspect::sniff_mime(prefix).is_some_and(|m| is_object_type(m, prefix))
}

/// True when the body of `view`, sniffed as `mime_magic`, is to be stored as an object.
pub fn selected(view: &MessageView<'_>, mime_magic: Option<&str>, config: &HttpConfig) -> bool {
    let size = view.body.len() as u64;
    config.store_bodies
        && view.role == Role::Response
        // The whole decoded body, not a prefix (incomplete, truncated, bomb, budget exceeded).
        && view.body_complete
        // A partial response (range request) holds a piece of the object, never all of it.
        && view.status != Some(206)
        && mime_magic.is_some_and(|m| is_object_type(m, view.body))
        && size >= config.object_min_bytes
        && size <= config.object_max_bytes
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use netsift_flow::{Endpoint, FlowId, FlowKey};

    use super::*;
    use crate::http::BodyState;

    fn key() -> FlowKey {
        let ep = |last, port| Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)),
            port,
        };
        FlowKey {
            proto: 6,
            client: ep(1, 40_000),
            server: ep(2, 80),
        }
    }

    fn view<'a>(
        key: &'a FlowKey,
        role: Role,
        status: Option<u16>,
        body: &'a [u8],
    ) -> MessageView<'a> {
        MessageView {
            flow: FlowId(1),
            key,
            role,
            ts_ns: 0,
            frame: 0,
            method: None,
            target: None,
            status,
            headers: &[],
            state: BodyState::Complete,
            body,
            body_complete: true,
        }
    }

    #[test]
    fn only_complete_image_responses_within_bounds() {
        let key = key();
        let config = HttpConfig::default();
        let png = [0u8; 100];
        let ok = view(&key, Role::Response, Some(200), &png);
        assert!(selected(&ok, Some("image/png"), &config));
        assert!(selected(&ok, Some("image/svg+xml"), &config));
        assert!(selected(&ok, Some("image/x-icon"), &config));
        // Documents, archives and executables (ADR-039).
        for doc in [
            "application/pdf",
            "application/zip",
            "application/x-ole-storage",
            "application/x-tar",
        ] {
            assert!(selected(&ok, Some(doc), &config), "{doc}");
        }
        // A PE only with `PE\0\0` where `e_lfanew` points.
        let pe_type = "application/vnd.microsoft.portable-executable";
        assert!(!selected(&ok, Some(pe_type), &config), "MZ alone");
        let mut pe = vec![0u8; 0x100];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let exe = view(&key, Role::Response, Some(200), &pe);
        assert!(selected(&exe, Some(pe_type), &config));
        assert!(is_object_content(&pe));
        pe[0x3c] = 0xfe; // past the data
        assert!(!is_object_content(&pe));
        pe[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!is_object_content(&pe));
        // Not an object type by content (whatever the declared type), or not shown by a view.
        for other in [
            None,
            Some("text/html"),
            Some("application/xml"),
            Some("application/wasm"),
            Some("font/woff2"),
            Some("video/mp4"),
            Some("image/tiff"),
        ] {
            assert!(!selected(&ok, other, &config), "{other:?}");
        }
        // Requests (forms, uploads) never.
        let req = view(&key, Role::Request, None, &png);
        assert!(!selected(&req, Some("image/png"), &config));
        // Partial content, incomplete body.
        assert!(!selected(
            &view(&key, Role::Response, Some(206), &png),
            Some("image/png"),
            &config
        ));
        let cut = MessageView {
            body_complete: false,
            ..ok
        };
        assert!(!selected(&cut, Some("image/png"), &config));
        // Size bounds.
        let tiny = [0u8; 8];
        assert!(!selected(
            &view(&key, Role::Response, Some(200), &tiny),
            Some("image/gif"),
            &config
        ));
        let bounded = HttpConfig {
            object_max_bytes: 99,
            ..HttpConfig::default()
        };
        assert!(!selected(&ok, Some("image/png"), &bounded));
        // Switched off.
        let off = HttpConfig {
            store_bodies: false,
            ..HttpConfig::default()
        };
        assert!(!selected(&ok, Some("image/png"), &off));
    }
}
