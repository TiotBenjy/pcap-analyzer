#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used
)]

use netsift_fixtures::documents as fx;

use super::*;

/// `(format, category, mismatch)` of `data` sniffed as `mime` and named `name`.
fn of(mime: &str, name: &str, data: &[u8]) -> (&'static str, &'static str, bool) {
    let mut src: &[u8] = data;
    let c = classify(mime, Some(name), Some(&mut src));
    (c.format, c.category.as_str(), c.mismatch)
}

const ZIP: &str = "application/zip";
const OLE: &str = "application/x-ole-storage";
const PE: &str = "application/vnd.microsoft.portable-executable";
const BIN: &str = "application/octet-stream";

#[test]
fn zip_based_formats() {
    let cases: [(&str, Vec<u8>, &str, &str); 9] = [
        ("a.docx", fx::docx("x"), "docx", "document"),
        ("a.docm", fx::docm("x"), "docm", "document"),
        ("a.xlsx", fx::xlsx("x"), "xlsx", "document"),
        ("a.pptx", fx::pptx("x"), "pptx", "document"),
        ("a.odt", fx::odt("x"), "odt", "document"),
        ("a.epub", fx::epub("x"), "epub", "document"),
        ("a.jar", fx::jar(), "jar", "executable"),
        ("a.apk", fx::apk(), "apk", "executable"),
        ("a.zip", fx::plain_zip(), "zip", "archive"),
    ];
    for (name, data, format, category) in &cases {
        assert_eq!(of(ZIP, name, data), (*format, *category, false), "{name}");
        // Without a name, the content alone decides.
        let mut src: &[u8] = data;
        assert_eq!(
            classify(ZIP, None, Some(&mut src)).format,
            *format,
            "{name}"
        );
    }
    // A ZIP-based format named `.zip` is not a mismatch; named `.exe`, it is.
    assert_eq!(
        of(ZIP, "a.zip", &fx::docx("x")),
        ("docx", "document", false)
    );
    assert_eq!(of(ZIP, "a.exe", &fx::docx("x")), ("docx", "document", true));
    // A plain archive named like an OOXML file takes the name (a generic container).
    assert_eq!(
        of(ZIP, "a.xlsx", &fx::plain_zip()),
        ("xlsx", "document", false)
    );
    // An ODF template is not mistaken for the plain type.
    let template = fx::odf("application/vnd.oasis.opendocument.text-template", "x");
    assert_eq!(of(ZIP, "a", &template), ("zip", "archive", false));
}

#[test]
fn zip_without_central_directory_falls_back_to_local_headers() {
    let data = fx::docx("x");
    // Cut before the end record: the local headers still name `word/document.xml`.
    let cut = &data[..data.len() - 30];
    assert_eq!(of(ZIP, "x", cut), ("docx", "document", false));
}

#[test]
fn ole_based_formats() {
    assert_eq!(of(OLE, "a.doc", &fx::doc()), ("doc", "document", false));
    assert_eq!(of(OLE, "a", &fx::xls()), ("xls", "document", false));
    assert_eq!(of(OLE, "a.msi", &fx::msi()), ("msi", "executable", false));
    assert_eq!(of(OLE, "a.msg", &fx::msg()), ("msg", "document", false));
    // An installer named like a Word document.
    assert_eq!(
        of(OLE, "update.doc", &fx::msi()),
        ("msi", "executable", true)
    );
    // An unknown container: the name refines it, or it stays generic.
    let other = fx::ole(&["Contents"], [0; 16]);
    assert_eq!(of(OLE, "a.ppt", &other), ("ppt", "document", false));
    assert_eq!(
        of(OLE, "a.docx", &other),
        ("docx", "document", false),
        "encrypted OOXML"
    );
    assert_eq!(of(OLE, "a", &other), ("ole", "other", false));
    assert_eq!(of(OLE, "a.exe", &other), ("ole", "other", false));
}

#[test]
fn executables() {
    assert_eq!(
        of(PE, "setup.exe", &fx::pe(false)),
        ("exe", "executable", false)
    );
    assert_eq!(of(PE, "x", &fx::pe(true)), ("dll", "executable", false));
    // Disguised executables.
    assert_eq!(
        of(PE, "invoice.pdf", &fx::pe(false)),
        ("exe", "executable", true)
    );
    assert_eq!(
        of(PE, "photo.JPG", &fx::pe(false)),
        ("exe", "executable", true)
    );
    assert_eq!(
        of(PE, "notes.txt", &fx::pe(true)),
        ("dll", "executable", true)
    );
    // `e_lfanew` out of the file: still an executable.
    let mut dos = fx::pe(false);
    dos[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(of(PE, "a", &dos), ("exe", "executable", false));
    assert_eq!(
        of("application/x-elf", "agent", &fx::elf()),
        ("elf", "executable", false)
    );
    assert_eq!(
        of("application/x-mach-binary", "a.dylib", b"\xcf\xfa\xed\xfe"),
        ("macho", "executable", false)
    );
}

#[test]
fn documents_archives_text_and_media() {
    assert_eq!(
        of("application/pdf", "a.pdf", &fx::pdf("x")),
        ("pdf", "document", false)
    );
    assert_eq!(
        of("application/rtf", "a.rtf", &fx::rtf("x")),
        ("rtf", "document", false)
    );
    let tgz = fx::gzip(&fx::tar("a", b"b"));
    assert_eq!(
        of("application/gzip", "site.tar.gz", &tgz),
        ("gz", "archive", false)
    );
    assert_eq!(
        of("application/x-tar", "a.tar", &fx::tar("a", b"b")),
        ("tar", "archive", false)
    );
    assert_eq!(of(BIN, "ledger.csv", fx::CSV), ("csv", "text", false));
    assert_eq!(
        of(BIN, "inventory.ps1", fx::SCRIPT),
        ("ps1", "executable", false)
    );
    assert_eq!(of(BIN, "notes", fx::CSV), ("txt", "text", false));
    assert_eq!(of(BIN, "notes.exe", fx::CSV), ("txt", "text", true));
    assert_eq!(
        of("text/html", "page.htm", b"<html></html>"),
        ("html", "text", false)
    );
    assert_eq!(
        of("text/html", "page.js", b"<html></html>"),
        ("js", "executable", false)
    );
    assert_eq!(of("video/mp4", "a.mp4", b"...."), ("video", "media", false));
    assert_eq!(
        of("font/woff2", "a.woff2", b"wOF2"),
        ("font", "media", false)
    );
    assert_eq!(
        of("image/png", "a.png", b"\x89PNG"),
        ("png", "image", false)
    );
    assert_eq!(of("image/png", "a.exe", b"\x89PNG"), ("png", "image", true));
    // Unknown binary content: `bin`, whatever its name (never a mismatch).
    let noise = [0u8, 1, 2, 3, 0xff, 0xfe, 0x80, 0x81];
    assert_eq!(of(BIN, "report.pdf", &noise), ("bin", "other", false));
    assert_eq!(of(BIN, "report", &noise), ("bin", "other", false));
}

#[test]
fn without_content_the_sniffed_type_decides() {
    let c = |mime, name| classify(mime, Some(name), None);
    assert_eq!(c(ZIP, "a.docx").format, "docx");
    assert_eq!(c(ZIP, "a").format, "zip");
    assert_eq!(c(OLE, "a.xls").format, "xls");
    assert_eq!(c(PE, "a").format, "exe");
    assert_eq!(c(BIN, "a.csv").format, "bin");
}

#[test]
fn names_and_extensions() {
    assert_eq!(file_name("/dl/report.pdf?x=1#top"), "report.pdf");
    assert_eq!(file_name("http://h/a/b.doc"), "b.doc");
    assert_eq!(file_name("C:\\Users\\x\\run.ps1"), "run.ps1");
    assert_eq!(file_name("/dir/"), "");
    assert_eq!(extension("a.PDF").as_deref(), Some("pdf"));
    assert_eq!(extension(".bashrc"), None);
    assert_eq!(extension("a."), None);
    assert_eq!(extension("a.verylongext"), None);
    assert_eq!(extension("a.p-f"), None);
    assert_eq!(Category::parse("archive"), Some(Category::Archive));
    assert_eq!(Category::parse("bogus"), None);
}

#[test]
fn file_source_reads_bounded_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("blob");
    std::fs::write(&path, fx::docx("x")).unwrap();
    let mut src = FileSource::open(&path).unwrap();
    assert_eq!(src.read_at(0, 4), b"PK\x03\x04");
    assert_eq!(src.read_at(src.len(), 4), Vec::<u8>::new());
    assert_eq!(src.read_at(u64::MAX, 4), Vec::<u8>::new());
    let c = classify(ZIP, Some("x"), Some(&mut src));
    assert_eq!(c.format, "docx");
}

/// Hostile inputs: every truncation and corrupted fields never panic and stay bounded.
#[test]
fn hostile_inputs() {
    let samples: Vec<(&str, Vec<u8>)> = vec![
        (ZIP, fx::docx("x")),
        (ZIP, fx::odt("x")),
        (ZIP, fx::apk()),
        (OLE, fx::doc()),
        (OLE, fx::msi()),
        (PE, fx::pe(true)),
        (BIN, fx::CSV.to_vec()),
    ];
    for (mime, data) in &samples {
        for cut in 0..=data.len() {
            let mut src: &[u8] = &data[..cut];
            let _ = classify(mime, Some("x.doc"), Some(&mut src));
        }
        // Flip every byte in turn (offsets, lengths, counts).
        for i in 0..data.len().min(2048) {
            let mut bad = data.clone();
            bad[i] ^= 0xff;
            let mut src: &[u8] = &bad;
            let _ = classify(mime, Some("x"), Some(&mut src));
        }
    }
    // End record pointing past the file, or at a huge directory.
    let mut zip = fx::plain_zip();
    let n = zip.len();
    zip[n - 6..n - 2].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(of(ZIP, "a", &zip).0, "zip");
    let mut zip = fx::plain_zip();
    zip[n - 10..n - 6].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(of(ZIP, "a", &zip).0, "zip");
    // OLE directory sector out of the file, invalid sector shift.
    let mut ole = fx::doc();
    ole[0x30..0x34].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
    assert_eq!(of(OLE, "a", &ole).0, "ole");
    let mut ole = fx::doc();
    ole[0x1e] = 40;
    assert_eq!(of(OLE, "a", &ole).0, "ole");
    // Pseudo-random bytes behind every signature.
    let mut seed = 0x2545_f491_u32;
    for mime in [ZIP, OLE, PE, BIN, "application/pdf"] {
        for len in [0usize, 1, 7, 64, 513, 5000] {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed.to_le_bytes()[0]
                })
                .collect();
            let mut src: &[u8] = &data;
            let _ = classify(mime, Some("x.docx"), Some(&mut src));
        }
    }
}
