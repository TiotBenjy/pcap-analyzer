//! Route tests of the Network graph images: format checks, bounds, names chosen by the server,
//! read-only servers, and partial files left by a crash.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::scenarios::{Kind, generate};
use netsift_fixtures::{Encoding, encode};
use netsift_store::Catalog;
use serde_json::Value;
use tower::ServiceExt;

use super::{GraphImageFormat, MAX_IMAGE_BYTES, check_image, remove_orphans};
use crate::export_files::{ExportFileKind, kind_of};
use crate::exports::EXPORTS_DIR;
use crate::{ApiConfig, DEFAULT_MAX_IMPORTS, ServerState, build};

const TOKEN: &str = "graph-token";
/// Signature and header chunk of a 640 x 420 PNG (the rest is not read by the server).
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x02\x80\0\0\x01\xa4\x08\x06\0\0\0";
const SVG: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\" viewBox=\"0 0 10 10\" \
    role=\"img\" aria-label=\"Graph\"><rect x=\"0\" y=\"0\" width=\"10\" height=\"10\" fill=\"#ffffff\"/>\
    <g><line x1=\"1\" y1=\"1\" x2=\"5\" y2=\"5\" stroke=\"#d4d4d8\" stroke-width=\"1\"/>\
    <circle cx=\"5\" cy=\"5\" r=\"2\" fill=\"#2563eb\"/>\
    <text x=\"8\" y=\"5\" font-family=\"&quot;Inter Variable&quot;, sans-serif\" font-size=\"12\" \
    paint-order=\"stroke\" stroke=\"#ffffff\">&lt;script&gt; onload=x href=y</text></g></svg>";

struct Env {
    _tmp: tempfile::TempDir,
    data: PathBuf,
    captures: PathBuf,
    app: Router,
    _state: Arc<ServerState>,
}

impl Env {
    fn new(read_only: bool) -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let captures = tmp.path().join("captures");
        std::fs::create_dir_all(&captures).unwrap();
        let config = ApiConfig {
            token: TOKEN.to_owned(),
            data_dir: data.clone(),
            captures_roots: vec![captures.clone()],
            read_only,
            cors_origins: vec![HeaderValue::from_static("tauri://localhost")],
            allow_any_path: false,
            max_imports: DEFAULT_MAX_IMPORTS,
            geoip_fallback_path: None,
        };
        let (app, state) = build(config, IngestOptions::default());
        Self {
            _tmp: tmp,
            data,
            captures,
            app,
            _state: state,
        }
    }

    fn import(&self) -> String {
        let path = self.captures.join("dns.pcap");
        std::fs::write(
            &path,
            encode(&generate(Kind::Dns, 4, 1), &Encoding::pcap()).unwrap(),
        )
        .unwrap();
        ingest(
            &Catalog::open(&self.data).unwrap(),
            &path,
            &IngestOptions::default(),
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap()
        .session
        .to_string()
    }

    async fn post(&self, uri: &str, body: Vec<u8>) -> (StatusCode, Value) {
        let req = Request::post(uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(body))
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn exported(&self) -> Vec<String> {
        let Ok(dir) = std::fs::read_dir(self.data.join(EXPORTS_DIR)) else {
            return Vec::new();
        };
        let mut names: Vec<String> = dir
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

#[tokio::test]
async fn an_image_is_written_in_the_exports_folder_under_a_name_of_the_server() {
    let env = Env::new(false);
    let id = env.import();
    let (status, saved) = env
        .post(
            &format!("/api/v1/sessions/{id}/exports/graph?format=svg&name=../../x.svg"),
            SVG.as_bytes().to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let name = saved["file_name"].as_str().unwrap().to_owned();
    let prefix = format!("netsift-{}-graph-", id.get(..8).unwrap().to_lowercase());
    assert!(name.starts_with(&prefix), "{name}");
    assert_eq!(kind_of(&name), Some(ExportFileKind::GraphSvg));
    assert_eq!(saved["size"], SVG.len());
    assert_eq!(env.exported(), std::slice::from_ref(&name));
    let written = std::fs::read(env.data.join(EXPORTS_DIR).join(&name)).unwrap();
    assert_eq!(written, SVG.as_bytes());

    let (status, saved) = env
        .post(
            &format!("/api/v1/sessions/{id}/exports/graph?format=png"),
            PNG.to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let png = saved["file_name"].as_str().unwrap();
    assert_eq!(kind_of(png), Some(ExportFileKind::GraphPng));
    // Listed with the other exported files, no partial file left.
    assert_eq!(env.exported().len(), 2);
    assert!(env.exported().iter().all(|n| {
        !std::path::Path::new(n)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("part"))
    }));
}

#[tokio::test]
async fn bad_requests_write_nothing() {
    let env = Env::new(false);
    let id = env.import();
    let uri = |format: &str| format!("/api/v1/sessions/{id}/exports/graph?format={format}");
    for (format, body, want) in [
        ("svg", PNG.to_vec(), StatusCode::BAD_REQUEST),
        ("png", SVG.as_bytes().to_vec(), StatusCode::BAD_REQUEST),
        ("gif", PNG.to_vec(), StatusCode::BAD_REQUEST),
        ("png", Vec::new(), StatusCode::BAD_REQUEST),
        (
            "png",
            [PNG, &vec![0; MAX_IMAGE_BYTES]].concat(),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let (status, problem) = env.post(&uri(format), body).await;
        assert_eq!(status, want, "{format}: {problem}");
    }
    // Unknown session.
    let (status, _) = env
        .post(
            "/api/v1/sessions/01JZZZZZZZZZZZZZZZZZZZZZZZ/exports/graph?format=png",
            PNG.to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(env.exported().is_empty(), "{:?}", env.exported());
}

#[tokio::test]
async fn a_read_only_server_refuses_to_write_an_image() {
    let env = Env::new(true);
    let (status, problem) = env
        .post(
            "/api/v1/sessions/01JZZZZZZZZZZZZZZZZZZZZZZZ/exports/graph?format=png",
            PNG.to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(env.exported(), Vec::<String>::new());
}

#[test]
fn only_the_svg_the_ui_writes_is_accepted() {
    check_image(GraphImageFormat::Svg, SVG.as_bytes()).unwrap();
    let root = "<svg xmlns=\"http://www.w3.org/2000/svg\"";
    for body in [
        format!("{root}><script>alert(1)</script></svg>"),
        format!("{root}><SCRIPT>alert(1)</SCRIPT></svg>"),
        format!("{root} onload=\"alert(1)\"></svg>"),
        format!("{root}><g onclick=\"x\"></g></svg>"),
        format!("{root}><foreignObject></foreignObject></svg>"),
        format!("{root}><image href=\"https://example.test/x.png\"/></svg>"),
        format!("{root}><use href=\"#a\"/></svg>"),
        format!("{root}><a href=\"javascript:alert(1)\"><text>x</text></a></svg>"),
        format!("{root}><rect fill=\"url(https://example.test/x)\"/></svg>"),
        format!("{root}><rect style=\"fill:red\"/></svg>"),
        format!("{root}><rect fill=red/></svg>"),
        format!("{root}><!-- comment --></svg>"),
        format!("<?xml version=\"1.0\"?>{root}></svg>"),
        format!("<!DOCTYPE svg>{root}></svg>"),
        format!("{root}><rect"),
        "<svg><rect/></svg>".to_owned(),
        // Numeric references spell `url(` or `javascript:` past the check.
        format!("{root}><rect fill=\"&#117;rl(https://example.test/x)\"/></svg>"),
        format!("{root}><rect fill=\"u&#x72;l(#a)\"/></svg>"),
        format!("{root}><text x=\"&amp\">x</text></svg>"),
        // A namespace only on the root, and only the SVG one.
        format!("{root}><g xmlns=\"http://www.w3.org/2000/svg\"></g></svg>"),
        "<svg xmlns=\"http://www.w3.org/1999/xhtml\"></svg>".to_owned(),
        format!("{root} xmlns=\"http://www.w3.org/1999/xhtml\"></svg>"),
    ] {
        assert!(
            check_image(GraphImageFormat::Svg, body.as_bytes()).is_err(),
            "{body}"
        );
    }
    assert!(check_image(GraphImageFormat::Svg, &[0xff, 0xfe]).is_err());
}

#[test]
fn a_png_needs_a_header_chunk_with_bounded_sides() {
    check_image(GraphImageFormat::Png, PNG).unwrap();
    let with_sides = |width: u32, height: u32| {
        let mut png = PNG.to_vec();
        png.splice(16..24, [width.to_be_bytes(), height.to_be_bytes()].concat());
        png
    };
    check_image(GraphImageFormat::Png, &with_sides(16_384, 1)).unwrap();
    for (what, body) in [
        ("signature only", PNG.get(..8).unwrap().to_vec()),
        ("cut header", PNG.get(..20).unwrap().to_vec()),
        ("too wide", with_sides(16_385, 420)),
        ("too high", with_sides(640, 100_000)),
        ("no width", with_sides(0, 420)),
        ("no height", with_sides(640, 0)),
    ] {
        assert!(check_image(GraphImageFormat::Png, &body).is_err(), "{what}");
    }
    let mut other_chunk = PNG.to_vec();
    other_chunk.splice(12..16, *b"IDAT");
    assert!(check_image(GraphImageFormat::Png, &other_chunk).is_err());
}

#[test]
fn partial_images_left_by_a_crash_are_removed() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().join(EXPORTS_DIR);
    std::fs::create_dir_all(&dir).unwrap();
    for name in [
        "netsift-01jc0ffe-graph-k2m3n4p5.png.part",
        "netsift-01jc0ffe-graph-k2m3n4p5.svg.part",
        "netsift-01jc0ffe-graph-k2m3n4p6.png",
        // Not the exact name of a partial image: left alone (ADR-047).
        "netsift-a-graph-b.png.part",
        "netsift-01JC0FFE-graph-k2m3n4p5.png.part",
        "netsift-01jc0ffe-graph-k2m3n4p5.html.part",
        "netsift-01jc0ffe-report-k2m3n4p5.svg.part",
        "other.png.part",
    ] {
        std::fs::write(dir.join(name), b"x").unwrap();
    }
    remove_orphans(tmp.path());
    let mut left: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(
        left,
        [
            "netsift-01JC0FFE-graph-k2m3n4p5.png.part",
            "netsift-01jc0ffe-graph-k2m3n4p5.html.part",
            "netsift-01jc0ffe-graph-k2m3n4p6.png",
            "netsift-01jc0ffe-report-k2m3n4p5.svg.part",
            "netsift-a-graph-b.png.part",
            "other.png.part",
        ]
    );
}
