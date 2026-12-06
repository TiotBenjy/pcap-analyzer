//! Format and category of an extracted object (`objects.format`, `objects.category`,
//! `objects.mismatch`, migration `2000_documents.sql`, task P5.11, ADR-039,
//! `docs/specs/documents.md`).
//!
//! Decided once, by the end-of-import step `objects`, from bounded reads of the blob: its first
//! [`HEAD_BYTES`], the central directory of a ZIP archive (located by its end record within the
//! last [`TAIL_BYTES`], at most [`DIRECTORY_BYTES`] read) and the first directory sector of an OLE
//! container (at most [`OLE_DIRECTORY_BYTES`]). Nothing is decompressed nor executed, no length
//! read from the content sizes an allocation, and every offset is checked against the file.
//!
//! The **content decides**: the type sniffed by the analyzer (`objects.mime`) gives the family,
//! the bytes refine it (DOCX inside a ZIP, Word inside an OLE container, DLL among PE files). The
//! file name only refines a generic container (a ZIP, an OLE container or a text file without
//! signal) and flags a **mismatch** when its extension names a format of another category than
//! the identified content (an executable named `invoice.pdf`).

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::{Read, Seek, SeekFrom};

/// Bytes read at the start of a blob.
pub const HEAD_BYTES: usize = 64 * 1024;
/// Bytes read at the end of a blob to find the end record of a ZIP archive (its comment is at
/// most 65 535 bytes, plus the 22 bytes of the record).
pub const TAIL_BYTES: usize = 64 * 1024 + 22;
/// Most bytes of a ZIP central directory read.
pub const DIRECTORY_BYTES: usize = 256 * 1024;
/// Bytes of an OLE directory read, from its first sector.
pub const OLE_DIRECTORY_BYTES: usize = 4096;
/// Bytes of the head examined by the text heuristic.
const TEXT_PROBE: usize = 4096;

/// Category of an object (`objects.category`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Image,
    Document,
    Archive,
    Executable,
    Text,
    Media,
    Other,
}

impl Category {
    /// Every category, in display order.
    pub const ALL: [Self; 7] = [
        Self::Document,
        Self::Archive,
        Self::Executable,
        Self::Text,
        Self::Media,
        Self::Other,
        Self::Image,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Document => "document",
            Self::Archive => "archive",
            Self::Executable => "executable",
            Self::Text => "text",
            Self::Media => "media",
            Self::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// Outcome of [`classify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    /// Short identifier, also the extension of a download (`pdf`, `docx`, `exe`, `bin`...).
    pub format: &'static str,
    pub category: Category,
    /// The extension of the file name names a format of another category than the content.
    pub mismatch: bool,
}

/// Random access to the bytes of a blob, bounded by the caller.
pub trait Source {
    /// Size of the blob.
    fn len(&self) -> u64;
    /// Up to `max` bytes from `offset` (fewer at the end, none past it or on error).
    fn read_at(&mut self, offset: u64, max: usize) -> Vec<u8>;
    /// True for an empty blob.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Source for &[u8] {
    fn len(&self) -> u64 {
        u64::try_from(<[u8]>::len(self)).unwrap_or(u64::MAX)
    }

    fn read_at(&mut self, offset: u64, max: usize) -> Vec<u8> {
        let Ok(start) = usize::try_from(offset) else {
            return Vec::new();
        };
        let end = start.saturating_add(max).min(<[u8]>::len(self));
        self.get(start..end).map(<[u8]>::to_vec).unwrap_or_default()
    }
}

/// A blob file, read with bounded `read_at` calls.
pub struct FileSource {
    file: std::fs::File,
    len: u64,
}

impl FileSource {
    pub fn open(path: &std::path::Path) -> std::io::Result<Self> {
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl Source for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, max: usize) -> Vec<u8> {
        if offset >= self.len || self.file.seek(SeekFrom::Start(offset)).is_err() {
            return Vec::new();
        }
        let want = u64::try_from(max)
            .unwrap_or(u64::MAX)
            .min(self.len.saturating_sub(offset));
        let mut out = Vec::with_capacity(usize::try_from(want).unwrap_or(0));
        if (&mut self.file).take(want).read_to_end(&mut out).is_err() {
            return Vec::new();
        }
        out
    }
}

/// Last segment of a path or URL, without query nor fragment (`/dl/report.pdf?x=1` ->
/// `report.pdf`).
pub fn file_name(uri: &str) -> &str {
    uri.split(['?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
}

/// Lower-case extension of a file name (at most 8 ASCII letters or digits), if any.
fn extension(name: &str) -> Option<String> {
    let (stem, ext) = name.rsplit_once('.')?;
    let valid = !stem.is_empty()
        && !ext.is_empty()
        && ext.len() <= 8
        && ext.bytes().all(|b| b.is_ascii_alphanumeric());
    valid.then(|| ext.to_ascii_lowercase())
}

/// How a known extension relates to the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    /// A format stored in a ZIP archive (OOXML, ODF, JAR...).
    Zip,
    /// A format stored in an OLE container (Office 97-2003, MSI, MSG, encrypted OOXML).
    Ole,
    /// A text format (data, scripts).
    Text,
    /// A format with its own signature.
    Own,
}

/// Format, category and container of a known extension.
fn known_extension(ext: &str) -> Option<(&'static str, Category, Container)> {
    use Category::{Archive, Document, Executable, Image, Media, Text};
    use Container::{Ole, Own, Zip};
    let text = Container::Text;
    Some(match ext {
        "pdf" => ("pdf", Document, Own),
        "rtf" => ("rtf", Document, Own),
        "doc" => ("doc", Document, Ole),
        "xls" => ("xls", Document, Ole),
        "ppt" => ("ppt", Document, Ole),
        "msg" => ("msg", Document, Ole),
        "docx" => ("docx", Document, Zip),
        "xlsx" => ("xlsx", Document, Zip),
        "pptx" => ("pptx", Document, Zip),
        "docm" => ("docm", Document, Zip),
        "xlsm" => ("xlsm", Document, Zip),
        "pptm" => ("pptm", Document, Zip),
        "odt" => ("odt", Document, Zip),
        "ods" => ("ods", Document, Zip),
        "odp" => ("odp", Document, Zip),
        "odg" => ("odg", Document, Zip),
        "epub" => ("epub", Document, Zip),
        "zip" => ("zip", Archive, Zip),
        "gz" | "tgz" => ("gz", Archive, Own),
        "bz2" => ("bz2", Archive, Own),
        "xz" => ("xz", Archive, Own),
        "zst" => ("zst", Archive, Own),
        "7z" => ("7z", Archive, Own),
        "rar" => ("rar", Archive, Own),
        "tar" => ("tar", Archive, Own),
        "cab" => ("cab", Archive, Own),
        "exe" | "scr" | "cpl" | "com" => ("exe", Executable, Own),
        "dll" | "sys" | "ocx" => ("dll", Executable, Own),
        "so" | "elf" => ("elf", Executable, Own),
        "dylib" => ("macho", Executable, Own),
        "msi" => ("msi", Executable, Ole),
        "jar" => ("jar", Executable, Zip),
        "apk" => ("apk", Executable, Zip),
        "wasm" => ("wasm", Executable, Own),
        "ps1" => ("ps1", Executable, text),
        "bat" => ("bat", Executable, text),
        "cmd" => ("cmd", Executable, text),
        "vbs" => ("vbs", Executable, text),
        "js" => ("js", Executable, text),
        "hta" => ("hta", Executable, text),
        "sh" => ("sh", Executable, text),
        "py" => ("py", Executable, text),
        "html" | "htm" => ("html", Text, text),
        "xml" => ("xml", Text, text),
        "json" => ("json", Text, text),
        "csv" => ("csv", Text, text),
        "txt" | "log" | "ini" | "cfg" | "conf" | "md" | "yaml" | "yml" => ("txt", Text, text),
        "mp3" | "m4a" | "ogg" => ("audio", Media, Own),
        "mp4" | "mov" => ("video", Media, Own),
        "woff" | "woff2" | "ttf" | "otf" => ("font", Media, Own),
        "png" => ("png", Image, Own),
        "jpg" | "jpeg" => ("jpeg", Image, Own),
        "gif" => ("gif", Image, Own),
        "bmp" => ("bmp", Image, Own),
        "ico" => ("ico", Image, Own),
        "svg" => ("svg", Image, Own),
        "webp" => ("webp", Image, Own),
        "tif" | "tiff" => ("tiff", Image, Own),
        _ => return None,
    })
}

/// What the content says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Detected {
    format: &'static str,
    category: Category,
    /// The container without any signal of a finer format: the extension may refine it.
    generic: Option<Container>,
    /// A format derived from a ZIP archive (named `.zip` without mismatch).
    zip_based: bool,
}

const fn exact(format: &'static str, category: Category) -> Detected {
    Detected {
        format,
        category,
        generic: None,
        zip_based: false,
    }
}

/// Classifies an object from its sniffed type (`objects.mime`), its file name (last segment of
/// its path or URL) and, when the blob is readable, its bytes.
pub fn classify(mime: &str, name: Option<&str>, source: Option<&mut dyn Source>) -> Classification {
    let detected = detect(mime, source);
    let known = name.and_then(extension).and_then(|e| known_extension(&e));
    let Some((format, category, container)) = known else {
        return Classification {
            format: detected.format,
            category: detected.category,
            mismatch: false,
        };
    };
    // The extension refines a generic container of its own kind; an encrypted Office Open XML
    // document is an OLE container (`EncryptedPackage`).
    let encrypted_ooxml = detected.generic == Some(Container::Ole)
        && matches!(format, "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm");
    if detected.generic == Some(container) || encrypted_ooxml {
        return Classification {
            format,
            category,
            mismatch: false,
        };
    }
    let mismatch = detected.category != Category::Other
        && detected.category != category
        && !(format == "zip" && detected.zip_based);
    Classification {
        format: detected.format,
        category: detected.category,
        mismatch,
    }
}

fn detect(mime: &str, source: Option<&mut dyn Source>) -> Detected {
    use Category::{Archive, Document, Executable, Image, Media, Other};
    if let Some(sub) = mime.strip_prefix("image/") {
        return exact(image_format(sub), Image);
    }
    match mime {
        "application/pdf" => exact("pdf", Document),
        "application/rtf" => exact("rtf", Document),
        "application/gzip" => exact("gz", Archive),
        "application/x-bzip2" => exact("bz2", Archive),
        "application/x-xz" => exact("xz", Archive),
        "application/zstd" => exact("zst", Archive),
        "application/x-7z-compressed" => exact("7z", Archive),
        "application/vnd.rar" => exact("rar", Archive),
        "application/x-tar" => exact("tar", Archive),
        "application/vnd.ms-cab-compressed" => exact("cab", Archive),
        "application/x-elf" => exact("elf", Executable),
        "application/x-mach-binary" => exact("macho", Executable),
        "application/wasm" => exact("wasm", Executable),
        "audio/mpeg" | "application/ogg" => exact("audio", Media),
        "video/mp4" => exact("video", Media),
        "text/html" => text_format("html"),
        "application/xml" => text_format("xml"),
        "application/zip" => source.map_or_else(zip_generic, zip),
        "application/x-ole-storage" => source.map_or_else(ole_generic, ole),
        "application/vnd.microsoft.portable-executable" => {
            exact(source.map_or("exe", pe), Executable)
        }
        _ if mime.starts_with("font/") => exact("font", Media),
        _ => {
            if source.is_some_and(|s| looks_like_text(&s.read_at(0, TEXT_PROBE))) {
                text_format("txt")
            } else {
                exact("bin", Other)
            }
        }
    }
}

fn image_format(sub: &str) -> &'static str {
    match sub {
        "png" => "png",
        "jpeg" => "jpeg",
        "gif" => "gif",
        "webp" => "webp",
        "bmp" => "bmp",
        "x-icon" => "ico",
        "svg+xml" => "svg",
        "tiff" => "tiff",
        _ => "image",
    }
}

const fn text_format(format: &'static str) -> Detected {
    Detected {
        format,
        category: Category::Text,
        generic: Some(Container::Text),
        zip_based: false,
    }
}

const fn zip_generic() -> Detected {
    Detected {
        format: "zip",
        category: Category::Archive,
        generic: Some(Container::Zip),
        zip_based: true,
    }
}

const fn ole_generic() -> Detected {
    Detected {
        format: "ole",
        category: Category::Other,
        generic: Some(Container::Ole),
        zip_based: false,
    }
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([*b.first()?, *b.get(1)?]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([
        *b.first()?,
        *b.get(1)?,
        *b.get(2)?,
        *b.get(3)?,
    ]))
}

// ------------------------------------------------------------------------------------------
// ZIP: OOXML, ODF, EPUB, JAR, APK
// ------------------------------------------------------------------------------------------

/// MIME type stored in the leading `mimetype` entry of ODF and EPUB files.
fn zip_mimetype(head: &[u8]) -> Option<&'static str> {
    if !head.starts_with(b"PK\x03\x04") || u16_at(head, 8)? != 0 {
        return None;
    }
    let name_len = usize::from(u16_at(head, 26)?);
    let extra_len = usize::from(u16_at(head, 28)?);
    let name_end = 30usize.checked_add(name_len)?;
    if head.get(30..name_end)? != b"mimetype" {
        return None;
    }
    let size = usize::try_from(u32_at(head, 18)?).ok()?;
    let start = name_end.checked_add(extra_len)?;
    let data = head.get(start..start.checked_add(size)?)?;
    let types: [(&[u8], &str); 5] = [
        (b"application/vnd.oasis.opendocument.text", "odt"),
        (b"application/vnd.oasis.opendocument.spreadsheet", "ods"),
        (b"application/vnd.oasis.opendocument.presentation", "odp"),
        (b"application/vnd.oasis.opendocument.graphics", "odg"),
        (b"application/epub+zip", "epub"),
    ];
    // The exact type, not a longer one (`...text-template`).
    types
        .into_iter()
        .find_map(|(t, format)| (data == t).then_some(format))
}

/// Entry names of the central directory of a ZIP archive, located by its end record.
fn central_directory(source: &mut dyn Source) -> Option<Vec<Vec<u8>>> {
    let len = source.len();
    let tail_len = u64::try_from(TAIL_BYTES).ok()?.min(len);
    let tail_start = len.checked_sub(tail_len)?;
    let tail = source.read_at(tail_start, TAIL_BYTES);
    let at = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let size = u64::from(u32_at(&tail, at.checked_add(12)?)?);
    let offset = u64::from(u32_at(&tail, at.checked_add(16)?)?);
    // ZIP64 or an inconsistent record: no directory.
    if offset == u64::from(u32::MAX) || offset.checked_add(size)? > len {
        return None;
    }
    let max = usize::try_from(size).ok()?.min(DIRECTORY_BYTES);
    Some(entry_names(
        &source.read_at(offset, max),
        b"PK\x01\x02",
        46,
        28,
    ))
}

/// Names of the consecutive entries of `data` (`signature`, fixed header of `fixed` bytes, name,
/// extra field and comment lengths from `lengths`). Stops at the first malformed entry; for the
/// local headers (`fixed` = 30), also at an entry whose size comes after its data.
fn entry_names(data: &[u8], signature: &[u8], fixed: usize, lengths: usize) -> Vec<Vec<u8>> {
    let local = fixed == 30;
    let mut names = Vec::new();
    let mut at = 0usize;
    while let Some(entry) = data.get(at..) {
        if !entry.starts_with(signature) {
            break;
        }
        let field = |i: usize| {
            lengths
                .checked_add(i)
                .and_then(|p| u16_at(entry, p))
                .map(usize::from)
        };
        let (Some(name_len), Some(extra_len)) = (field(0), field(2)) else {
            break;
        };
        let comment_len = if local { Some(0) } else { field(4) };
        let Some(comment_len) = comment_len else {
            break;
        };
        let Some(name) = fixed
            .checked_add(name_len)
            .and_then(|end| entry.get(fixed..end))
        else {
            break;
        };
        names.push(name.to_vec());
        let data_len = if local {
            let flags = u16_at(entry, 6).unwrap_or(0);
            let compressed = u32_at(entry, 18).unwrap_or(0);
            if flags & 0x0008 != 0 && compressed == 0 {
                break;
            }
            usize::try_from(compressed).unwrap_or(usize::MAX)
        } else {
            0
        };
        let next = [name_len, extra_len, comment_len, data_len]
            .into_iter()
            .try_fold(fixed, usize::checked_add);
        match next.and_then(|n| at.checked_add(n)) {
            Some(n) => at = n,
            None => break,
        }
    }
    names
}

fn zip(source: &mut dyn Source) -> Detected {
    let head = source.read_at(0, HEAD_BYTES);
    let derived = |format: &'static str, category: Category| Detected {
        format,
        category,
        generic: None,
        zip_based: true,
    };
    if let Some(format) = zip_mimetype(&head) {
        return derived(format, Category::Document);
    }
    let names = central_directory(source)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| entry_names(&head, b"PK\x03\x04", 30, 26));
    let has = |name: &[u8]| names.iter().any(|n| n.as_slice() == name);
    let under = |dir: &[u8]| names.iter().any(|n| n.starts_with(dir));
    for (dir, plain, macros) in [
        (&b"word/"[..], "docx", "docm"),
        (&b"xl/"[..], "xlsx", "xlsm"),
        (&b"ppt/"[..], "pptx", "pptm"),
    ] {
        if under(dir) {
            let vba = [dir, b"vbaProject.bin"].concat();
            let format = if has(&vba) { macros } else { plain };
            return derived(format, Category::Document);
        }
    }
    if has(b"AndroidManifest.xml") && has(b"classes.dex") {
        return derived("apk", Category::Executable);
    }
    if has(b"META-INF/MANIFEST.MF") {
        return derived("jar", Category::Executable);
    }
    zip_generic()
}

// ------------------------------------------------------------------------------------------
// OLE (Compound File Binary): Office 97-2003, MSI, Outlook messages
// ------------------------------------------------------------------------------------------

/// CLSID of the root storage of MSI packages, patches and transforms (`{000C108x-...}`), as
/// stored (little-endian first fields), without its first byte.
const MSI_CLSID_TAIL: [u8; 15] = [
    0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

fn ole(source: &mut dyn Source) -> Detected {
    let header = source.read_at(0, 512);
    let shift = u16_at(&header, 0x1e).unwrap_or(0);
    let Some(first) = u32_at(&header, 0x30) else {
        return ole_generic();
    };
    // Sectors of 512 or 4096 bytes; the header occupies sector -1.
    if !(shift == 9 || shift == 12) || first >= 0xffff_fffa {
        return ole_generic();
    }
    let Some(offset) = u64::from(first)
        .checked_add(1)
        .and_then(|s| s.checked_shl(u32::from(shift)))
    else {
        return ole_generic();
    };
    let dir = source.read_at(offset, OLE_DIRECTORY_BYTES);
    let mut names = Vec::new();
    for (i, entry) in dir.as_chunks::<128>().0.iter().enumerate() {
        let kind = entry.get(0x42).copied().unwrap_or(0);
        // The root storage comes first: its CLSID tells an MSI package.
        if i == 0 {
            let clsid = entry.get(0x50..0x60).unwrap_or_default();
            let msi = matches!(clsid.first(), Some(0x82 | 0x84 | 0x86))
                && clsid.get(1..) == Some(&MSI_CLSID_TAIL[..]);
            if kind != 5 {
                return ole_generic();
            }
            if msi {
                return exact("msi", Category::Executable);
            }
            continue;
        }
        let len = usize::from(u16_at(entry, 0x40).unwrap_or(0));
        if !(kind == 1 || kind == 2) || !(2..=64).contains(&len) {
            continue;
        }
        let units: Vec<u16> = entry
            .get(..len.saturating_sub(2))
            .unwrap_or_default()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        names.push(String::from_utf16_lossy(&units));
    }
    let has = |n: &str| names.iter().any(|x| x == n);
    if has("WordDocument") {
        exact("doc", Category::Document)
    } else if has("Workbook") || has("Book") {
        exact("xls", Category::Document)
    } else if has("PowerPoint Document") {
        exact("ppt", Category::Document)
    } else if names
        .iter()
        .any(|n| n.starts_with("__substg1.0_") || n.starts_with("__nameid_version1.0"))
    {
        exact("msg", Category::Document)
    } else {
        ole_generic()
    }
}

// ------------------------------------------------------------------------------------------
// PE, text
// ------------------------------------------------------------------------------------------

/// `exe` or `dll`, from the `Characteristics` of the COFF header when it can be read.
fn pe(source: &mut dyn Source) -> &'static str {
    let head = source.read_at(0, HEAD_BYTES);
    let characteristics = u32_at(&head, 0x3c)
        .and_then(|at| usize::try_from(at).ok())
        .filter(|&at| head.get(at..at.saturating_add(4)) == Some(b"PE\0\0"))
        .and_then(|at| u16_at(&head, at.checked_add(22)?));
    match characteristics {
        Some(c) if c & 0x2000 != 0 => "dll",
        _ => "exe",
    }
}

/// UTF-8 (a character cut at the end allowed), no NUL, at least 95 % printable characters.
fn looks_like_text(probe: &[u8]) -> bool {
    if probe.is_empty() || probe.contains(&0) {
        return false;
    }
    let text = match std::str::from_utf8(probe) {
        Ok(t) => t,
        Err(e) if e.error_len().is_none() => {
            std::str::from_utf8(probe.get(..e.valid_up_to()).unwrap_or_default()).unwrap_or("")
        }
        Err(_) => return false,
    };
    let (mut total, mut control) = (0usize, 0usize);
    for c in text.chars() {
        total = total.saturating_add(1);
        if c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\x0c') {
            control = control.saturating_add(1);
        }
    }
    total > 0 && control.saturating_mul(20) <= total
}

#[cfg(test)]
mod tests;
