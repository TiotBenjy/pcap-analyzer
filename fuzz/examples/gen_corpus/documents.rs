//! `documents`: every format of the document fixtures, under its own name, a misleading one and
//! none, and a few sparse blobs (central directory of a ZIP archive moved past a hole).

use netsift_fixtures::documents as fx;
use netsift_fuzz::{DocumentCase, Sparse, document_input};

use super::{Out, Result, Seeds};

pub const SEEDS: Seeds = Seeds {
    handmade,
    ..Seeds::NONE
};

const ZIP: &str = "application/zip";
const OLE: &str = "application/x-ole-storage";
const PE: &str = "application/vnd.microsoft.portable-executable";
const BIN: &str = "application/octet-stream";

fn handmade(out: &mut Out) -> Result {
    let samples: Vec<(&str, &str, Vec<u8>)> = vec![
        (ZIP, "a.docx", fx::docx("x")),
        (ZIP, "a.docm", fx::docm("x")),
        (ZIP, "a.xlsx", fx::xlsx("x")),
        (ZIP, "a.pptx", fx::pptx("x")),
        (ZIP, "a.odt", fx::odt("x")),
        (ZIP, "a.epub", fx::epub("x")),
        (ZIP, "a.jar", fx::jar()),
        (ZIP, "a.apk", fx::apk()),
        (ZIP, "a.zip", fx::plain_zip()),
        (OLE, "a.doc", fx::doc()),
        (OLE, "a.xls", fx::xls()),
        (OLE, "a.msi", fx::msi()),
        (OLE, "a.msg", fx::msg()),
        (OLE, "a.docx", fx::ole(&["EncryptedPackage"], [0; 16])),
        (PE, "setup.exe", fx::pe(false)),
        (PE, "a.dll", fx::pe(true)),
        ("application/x-elf", "agent", fx::elf()),
        ("application/pdf", "a.pdf", fx::pdf("x")),
        ("application/gzip", "site.tar.gz", fx::gzip(&fx::tar("a", b"b"))),
        (BIN, "ledger.csv", fx::CSV.to_vec()),
        (BIN, "inventory.ps1", fx::SCRIPT.to_vec()),
        ("text/html", "page.htm", b"<html></html>".to_vec()),
        ("image/png", "a.png", b"\x89PNG\r\n\x1a\n".to_vec()),
    ];
    for (mime, name, data) in &samples {
        for (label, name) in [("named", Some(*name)), ("misleading", Some("invoice.pdf")), ("bare", None)] {
            let case = DocumentCase {
                mime,
                name: name.map(str::to_owned),
                unreadable: false,
                sparse: None,
                data,
            };
            if let Some(input) = document_input(&case) {
                out.put("documents", label, &input)?;
            }
        }
    }
    // Sparse ZIP archives: the local headers, a hole, then the central directory and its end
    // record, whose offsets now point into the hole.
    for data in [fx::docx("x"), fx::apk()] {
        let head = u16::try_from(data.len() / 2).unwrap_or(u16::MAX);
        for hole in [0, 4096, 1 << 20] {
            let case = DocumentCase {
                mime: ZIP,
                name: Some("a.zip".into()),
                unreadable: false,
                sparse: Some(Sparse { hole, head }),
                data: &data,
            };
            if let Some(input) = document_input(&case) {
                out.put("documents", "sparse", &input)?;
            }
        }
    }
    Ok(())
}
