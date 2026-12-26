//! Tests of the PDF rendering: structure of the file (header, cross-reference table, trailer),
//! reread by `lopdf`; text extracted through the `ToUnicode` maps; nothing active in the file.

use lopdf::{Dictionary, Object};

use super::*;
use crate::doc::{Block, Chart, Column, FindingBlock, Table};
use crate::model::Severity;
use crate::options::Lang;

/// What a test reads back from a PDF file.
pub(crate) struct Inspected {
    pub(crate) pages: usize,
    /// Text of every page, in order.
    pub(crate) text: String,
    pub(crate) title: Option<String>,
    pub(crate) lang: Option<String>,
    /// The XMP metadata stream, decoded.
    pub(crate) xmp: String,
}

/// Names that make a PDF do something (scripts, actions, attachments, forms, external links).
const ACTIVE: [&[u8]; 14] = [
    b"JavaScript",
    b"JS",
    b"Launch",
    b"OpenAction",
    b"AA",
    b"EmbeddedFile",
    b"EmbeddedFiles",
    b"FileAttachment",
    b"URI",
    b"SubmitForm",
    b"ImportData",
    b"AcroForm",
    b"RichMedia",
    b"GoToR",
];

fn check_dict(d: &Dictionary) {
    for (key, value) in d {
        assert!(
            !ACTIVE.contains(&key.as_slice()),
            "active key /{}",
            String::from_utf8_lossy(key)
        );
        check_object(value);
    }
}

fn check_object(o: &Object) {
    match o {
        Object::Name(n) => assert!(
            !ACTIVE.contains(&n.as_slice()),
            "active name /{}",
            String::from_utf8_lossy(n)
        ),
        Object::Array(a) => a.iter().for_each(check_object),
        Object::Dictionary(d) => check_dict(d),
        Object::Stream(s) => check_dict(&s.dict),
        _ => {}
    }
}

/// Offsets of the classic cross-reference table: every in-use entry points at `N G obj`, and
/// `startxref` at the table.
fn check_xref(bytes: &[u8]) {
    assert!(bytes.starts_with(b"%PDF-1."), "header");
    assert!(
        bytes.trim_ascii_end().ends_with(b"%%EOF"),
        "end of file marker"
    );
    let start = bytes
        .windows(9)
        .rposition(|w| w == b"startxref")
        .expect("startxref");
    let tail = std::str::from_utf8(bytes.get(start + 9..).unwrap()).unwrap();
    let offset: usize = tail.split_whitespace().next().unwrap().parse().unwrap();
    let table = std::str::from_utf8(bytes.get(offset..start).unwrap()).expect("ASCII table");
    assert!(table.starts_with("xref"), "startxref offset");
    let mut lines = table.lines().skip(1);
    let mut parts = lines.next().unwrap().split_whitespace();
    let first: usize = parts.next().unwrap().parse().unwrap();
    let n: usize = parts.next().unwrap().parse().unwrap();
    assert!(n > 2);
    for (i, line) in lines.by_ref().take(n).enumerate() {
        let mut f = line.split_whitespace();
        let off: usize = f.next().unwrap().parse().unwrap();
        let generation: usize = f.next().unwrap().parse().unwrap();
        if f.next() == Some("n") {
            let expected = format!("{} {generation} obj", first + i);
            assert!(
                bytes.get(off..).unwrap().starts_with(expected.as_bytes()),
                "object {} not at its offset {off}",
                first + i
            );
        }
    }
    let trailer: String = lines.collect::<Vec<_>>().join("\n");
    assert!(trailer.starts_with("trailer"), "trailer after the table");
    assert!(trailer.contains("/Root"), "catalog in the trailer");
    assert!(
        trailer.contains(&format!("/Size {}", first + n)),
        "trailer size"
    );
}

fn info_string(doc: &lopdf::Document, key: &[u8]) -> Option<String> {
    let info = doc.trailer.get(b"Info").ok()?;
    let id = info.as_reference().ok()?;
    let dict = doc.get_dictionary(id).ok()?;
    let value = dict.get(key).ok()?;
    lopdf::decode_text_string(value).ok()
}

/// The document information dictionary holds the title and the creator, nothing else (no
/// producer, author, subject, keywords nor dates).
fn check_info(doc: &lopdf::Document) {
    let id = doc.trailer.get(b"Info").unwrap().as_reference().unwrap();
    let keys: Vec<&[u8]> = doc
        .get_dictionary(id)
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_slice())
        .collect();
    assert_eq!(keys, [b"Title".as_slice(), b"Creator".as_slice()]);
    assert_eq!(info_string(doc, b"Creator").as_deref(), Some("NetSift"));
}

/// The XMP stream of the catalog, decompressed if needed.
fn xmp(doc: &lopdf::Document) -> String {
    let id = doc
        .catalog()
        .unwrap()
        .get(b"Metadata")
        .unwrap()
        .as_reference()
        .unwrap();
    let stream = doc.get_object(id).unwrap().as_stream().unwrap();
    assert_eq!(
        stream.dict.get(b"Subtype").unwrap().as_name().unwrap(),
        b"XML"
    );
    let bytes = stream
        .decompressed_content()
        .unwrap_or_else(|_| stream.content.clone());
    String::from_utf8(bytes).unwrap()
}

/// Checks the structure and the safety of a PDF file, and reads it back.
pub(crate) fn inspect(bytes: &[u8]) -> Inspected {
    check_xref(bytes);
    let doc = lopdf::Document::load_mem(bytes).expect("lopdf reads the file");
    assert!(doc.trailer.get(b"Encrypt").is_err(), "not encrypted");
    for object in doc.objects.values() {
        check_object(object);
    }
    let catalog = doc.catalog().unwrap();
    check_dict(catalog);
    let lang = catalog
        .get(b"Lang")
        .ok()
        .and_then(|l| lopdf::decode_text_string(l).ok());
    let pages: Vec<u32> = doc.get_pages().keys().copied().collect();
    let text = doc.extract_text(&pages).expect("text extracted");
    check_info(&doc);
    let xmp = xmp(&doc);
    let title = info_string(&doc, b"Title");
    // Same metadata in XMP: title, language, creator tool, page count, identifiers, format.
    for expected in [
        format!(
            "<rdf:li xml:lang=\"x-default\">{}</rdf:li>",
            title.clone().unwrap_or_default()
        ),
        format!(
            "<dc:language><rdf:Bag><rdf:li>{}</rdf:li>",
            lang.clone().unwrap_or_default()
        ),
        "<xmp:CreatorTool>NetSift</xmp:CreatorTool>".to_owned(),
        format!("<xmpTPg:NPages>{}</xmpTPg:NPages>", pages.len()),
        "<xmpMM:DocumentID>".to_owned(),
    ] {
        assert!(xmp.contains(&expected), "{expected} not in {xmp}");
    }
    for absent in [
        "Producer",
        "dc:creator",
        "dc:description",
        "pdf:Keywords",
        "xmp:CreateDate",
    ] {
        assert!(!xmp.contains(absent), "{absent} in {xmp}");
    }
    Inspected {
        pages: pages.len(),
        text,
        title,
        lang,
        xmp,
    }
}

/// Text with every whitespace removed: lines are broken by the layout, not by the content.
pub(crate) fn squeezed(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn sample(lang: Lang) -> Document {
    let hostile = format!("x<script>alert(1)</script>{}.evil.test", "a".repeat(140));
    Document {
        lang,
        title: "Network capture technical report".to_owned(),
        subtitle: "Session [U+202E] name".to_owned(),
        header: vec![("Period".to_owned(), "2026-11-08 14:03:12 UTC".to_owned())],
        blocks: vec![
            Block::Contents(vec![
                ("findings".to_owned(), "Findings".to_owned()),
                ("appendix".to_owned(), "Appendix".to_owned()),
            ]),
            Block::Stats(vec![
                ("Packets".to_owned(), "12\u{202f}345".to_owned()),
                ("Volume".to_owned(), "1,5\u{a0}Gio".to_owned()),
            ]),
            Block::Heading {
                level: 1,
                text: "Findings".to_owned(),
                anchor: Some("findings".to_owned()),
            },
            Block::Finding(FindingBlock {
                severity: Severity::High,
                severity_label: "High".to_owned(),
                title: "Credentials sent in clear text".to_owned(),
                explanation: "A password crossed the network.".to_owned(),
                recommendation: Some(("Recommendation:".to_owned(), "Use TLS.".to_owned())),
                total: "120 flows".to_owned(),
                evidence: Some(Table {
                    caption: None,
                    columns: vec![
                        Column::id("Flow"),
                        Column::time("Time"),
                        Column::address("Client"),
                        Column::address("Server"),
                        Column::text("Details"),
                    ],
                    rows: (0..120)
                        .map(|i| {
                            vec![
                                (1000 + i).to_string(),
                                "2026-11-08 14:03:12.123456".to_owned(),
                                "[2001:db8::1234:5678:9abc]:51234".to_owned(),
                                "203.0.113.80:21".to_owned(),
                                format!("name {hostile} user-agent Mozilla/5.0 (X11)"),
                            ]
                        })
                        .collect(),
                    empty: String::new(),
                    more: Some("10 of 120 shown.".to_owned()),
                }),
            }),
            Block::Chart(Chart::TimeSeries {
                title: "Traffic over time".to_owned(),
                start_s: 1_794_146_400,
                step_s: 60,
                unit: crate::doc::Unit::Bytes,
                series: vec![crate::doc::Series {
                    label: "TLS".to_owned(),
                    tone: crate::doc::Tone::Series(0),
                    values: (0..120).map(|i| i * 10).collect(),
                }],
            }),
            Block::Chart(Chart::Bars {
                title: "Traffic by protocol".to_owned(),
                rows: vec![crate::doc::BarRow {
                    label: "TLS".to_owned(),
                    value: 100,
                    shown: "100 B (90.9%)".to_owned(),
                    tone: crate::doc::Tone::Series(0),
                }],
                legend: Vec::new(),
            }),
            Block::List(vec!["Use TLS everywhere.".to_owned()]),
            Block::Warning("Secrets are printed in clear.".to_owned()),
            Block::Note("Times are UTC.".to_owned()),
            Block::Heading {
                level: 1,
                text: "Appendix".to_owned(),
                anchor: Some("appendix".to_owned()),
            },
            Block::Paragraph("Frame numbers start at 0.".to_owned()),
        ],
        footer: "Generated by NetSift 0.0.0".to_owned(),
    }
}

#[test]
fn the_file_is_valid_and_its_text_extractable() {
    let doc = sample(Lang::En);
    let bytes = render(&doc).unwrap();
    let pdf = inspect(&bytes);
    assert!(pdf.pages >= 3, "{} pages", pdf.pages);
    let text = squeezed(&pdf.text);
    for expected in [
        "Networkcapturetechnicalreport",
        "Findings",
        "Credentialssentincleartext",
        "Recommendation:UseTLS.",
        "[2001:db8::1234:5678:9abc]:51234",
        "203.0.113.80:21",
        "Appendix",
        "Framenumbersstartat0.",
        "Page1of",
        "GeneratedbyNetSift0.0.0",
        "10of120shown.",
    ] {
        assert!(text.contains(expected), "{expected} missing");
    }
    // The hostile name is text, whole (wrapped, not cut).
    assert!(text.contains(&squeezed(&format!(
        "x<script>alert(1)</script>{}",
        "a".repeat(140)
    ))));
    // Metadata: title and language, nothing from the capture.
    assert_eq!(
        pdf.title.as_deref(),
        Some("Network capture technical report")
    );
    assert_eq!(pdf.lang.as_deref(), Some("en"));
    let raw = String::from_utf8_lossy(&bytes);
    assert!(
        !raw.contains("Session [U+202E] name"),
        "no session name in metadata"
    );
    assert!(!pdf.xmp.contains("Session"), "no session name in XMP");
}

#[test]
fn internal_links_and_bookmarks_point_at_pages() {
    let bytes = render(&sample(Lang::Fr)).unwrap();
    let doc = lopdf::Document::load_mem(&bytes).unwrap();
    let mut links = 0;
    for object in doc.objects.values() {
        if let Ok(d) = object.as_dict()
            && d.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Link".as_slice())
        {
            links += 1;
            assert!(d.get(b"Dest").is_ok(), "an internal destination");
            assert!(d.get(b"A").is_err(), "no action");
        }
    }
    assert_eq!(links, 2, "one per entry of the contents");
    let catalog = doc.catalog().unwrap();
    assert!(catalog.get(b"Outlines").is_ok(), "bookmarks");
    let pdf = inspect(&bytes);
    assert!(squeezed(&pdf.text).contains("Page1sur"));
    assert_eq!(pdf.lang.as_deref(), Some("fr"));
}

#[test]
fn rendering_is_deterministic() {
    let doc = sample(Lang::En);
    assert_eq!(render(&doc).unwrap(), render(&doc).unwrap());
}

/// Writes the sample document to `$NETSIFT_PDF_SAMPLE` (visual review: `pdftoppm`).
#[test]
#[ignore = "writes a file for a visual review"]
fn write_sample() {
    if let Ok(path) = std::env::var("NETSIFT_PDF_SAMPLE") {
        std::fs::write(path, render(&sample(Lang::En)).unwrap()).unwrap();
    }
}

mod hostile {
    //! Any document renders, whatever its texts, tables and charts (never a panic): the renderer
    //! is also fed text of the capture.

    use proptest::prelude::*;

    use super::super::render;
    use crate::doc::{
        BarRow, Block, CellKind, Chart, Column, Document, EventRow, FindingBlock, Part, Series,
        StackedRow, Table, Tone, Unit,
    };
    use crate::model::Severity;
    use crate::options::Lang;

    fn text() -> impl Strategy<Value = String> {
        prop_oneof![
            16 => proptest::collection::vec(any::<char>(), 0..40).prop_map(String::from_iter),
            1 => (any::<char>(), 0..4200usize).prop_map(|(c, n)| c.to_string().repeat(n)),
            1 => (0..250usize).prop_map(|n| "[2001:db8::1]:443 ".repeat(n)),
        ]
    }

    fn kind() -> impl Strategy<Value = CellKind> {
        prop_oneof![
            Just(CellKind::Text),
            Just(CellKind::Mono),
            Just(CellKind::Id),
            Just(CellKind::Address),
            Just(CellKind::Time),
            Just(CellKind::Number),
        ]
    }

    fn table() -> impl Strategy<Value = Table> {
        (
            proptest::option::of(text()),
            proptest::collection::vec((text(), kind()), 0..14),
            proptest::collection::vec(proptest::collection::vec(text(), 0..16), 0..8),
            text(),
            proptest::option::of(text()),
        )
            .prop_map(|(caption, columns, rows, empty, more)| Table {
                caption,
                columns: columns
                    .into_iter()
                    .map(|(label, kind)| Column { label, kind })
                    .collect(),
                rows,
                empty,
                more,
            })
    }

    fn tone() -> impl Strategy<Value = Tone> {
        prop_oneof![
            any::<u8>().prop_map(Tone::Series),
            Just(Tone::Other),
            Just(Tone::High),
            Just(Tone::Medium),
            Just(Tone::Low),
        ]
    }

    fn bar_row() -> impl Strategy<Value = BarRow> {
        (text(), any::<u64>(), text(), tone()).prop_map(|(label, value, shown, tone)| BarRow {
            label,
            value,
            shown,
            tone,
        })
    }

    fn part() -> impl Strategy<Value = Part> {
        (text(), tone()).prop_map(|(label, tone)| Part { label, tone })
    }

    fn chart() -> impl Strategy<Value = Chart> {
        prop_oneof![
            (
                text(),
                proptest::collection::vec(bar_row(), 0..30),
                proptest::collection::vec(part(), 0..12)
            )
                .prop_map(|(title, rows, legend)| Chart::Bars {
                    title,
                    rows,
                    legend
                }),
            (
                text(),
                proptest::collection::vec(part(), 0..10),
                proptest::collection::vec(
                    (
                        text(),
                        proptest::collection::vec(any::<u64>(), 0..10),
                        text()
                    )
                        .prop_map(|(label, values, shown)| StackedRow {
                            label,
                            values,
                            shown
                        }),
                    0..30
                )
            )
                .prop_map(|(title, parts, rows)| Chart::StackedBars {
                    title,
                    parts,
                    rows
                }),
            (text(), proptest::collection::vec(bar_row(), 0..12))
                .prop_map(|(title, parts)| Chart::Share { title, parts }),
            (
                text(),
                any::<i64>(),
                any::<i64>(),
                any::<bool>(),
                proptest::collection::vec(
                    (
                        text(),
                        tone(),
                        proptest::collection::vec(any::<u64>(), 0..300)
                    )
                        .prop_map(|(label, tone, values)| Series {
                            label,
                            tone,
                            values
                        }),
                    0..10
                )
            )
                .prop_map(|(title, start_s, step_s, bytes, series)| {
                    Chart::TimeSeries {
                        title,
                        start_s,
                        step_s,
                        unit: if bytes { Unit::Bytes } else { Unit::Count },
                        series,
                    }
                }),
            (
                text(),
                any::<i64>(),
                any::<i64>(),
                proptest::collection::vec(part(), 0..5),
                proptest::collection::vec(
                    (
                        text(),
                        tone(),
                        proptest::collection::vec(any::<i64>(), 0..60)
                    )
                        .prop_map(|(label, tone, times_ns)| EventRow {
                            label,
                            tone,
                            times_ns
                        }),
                    0..30
                )
            )
                .prop_map(|(title, from_ns, to_ns, legend, rows)| Chart::Events {
                    title,
                    from_ns,
                    to_ns,
                    legend,
                    rows
                }),
        ]
    }

    fn severity() -> impl Strategy<Value = Severity> {
        prop_oneof![
            Just(Severity::High),
            Just(Severity::Medium),
            Just(Severity::Low)
        ]
    }

    fn block() -> impl Strategy<Value = Block> {
        prop_oneof![
            (any::<u8>(), text(), proptest::option::of(text())).prop_map(
                |(level, text, anchor)| Block::Heading {
                    level,
                    text,
                    anchor
                }
            ),
            text().prop_map(Block::Paragraph),
            text().prop_map(Block::Note),
            text().prop_map(Block::Warning),
            proptest::collection::vec(text(), 0..8).prop_map(Block::List),
            proptest::collection::vec((text(), text()), 0..9).prop_map(Block::Stats),
            proptest::collection::vec((text(), text()), 0..6).prop_map(Block::Pairs),
            table().prop_map(Block::Table),
            chart().prop_map(Block::Chart),
            proptest::collection::vec((text(), text()), 0..6).prop_map(Block::Contents),
            (
                severity(),
                text(),
                text(),
                text(),
                proptest::option::of((text(), text())),
                text(),
                proptest::option::of(table())
            )
                .prop_map(
                    |(
                        severity,
                        severity_label,
                        title,
                        explanation,
                        recommendation,
                        total,
                        evidence,
                    )| {
                        Block::Finding(FindingBlock {
                            severity,
                            severity_label,
                            title,
                            explanation,
                            recommendation,
                            total,
                            evidence,
                        })
                    }
                ),
        ]
    }

    fn document() -> impl Strategy<Value = Document> {
        (
            any::<bool>(),
            text(),
            text(),
            proptest::collection::vec((text(), text()), 0..6),
            proptest::collection::vec(block(), 0..24),
            text(),
        )
            .prop_map(|(fr, title, subtitle, header, blocks, footer)| Document {
                lang: if fr { Lang::Fr } else { Lang::En },
                title,
                subtitle,
                header,
                blocks,
                footer,
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn any_document_renders(doc in document()) {
            let bytes = render(&doc).unwrap();
            prop_assert!(bytes.starts_with(b"%PDF-1."));
        }
    }
}
