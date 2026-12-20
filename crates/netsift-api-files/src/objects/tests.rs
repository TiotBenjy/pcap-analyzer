use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use netsift_api_core::{ApiConfig, DEFAULT_MAX_IMPORTS};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::images::{GALLERY_OBJECTS, gallery};
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::{Encoding, encode};
use netsift_store_core::{Catalog, OpenMode};
use serde_json::Value;
use tower::ServiceExt;

use super::*;

const TOKEN: &str = "objects-token";

struct Env {
    _tmp: tempfile::TempDir,
    data: PathBuf,
    app: Router,
    id: String,
}

impl Env {
    /// API (read-only) over one session holding the HTTP gallery.
    fn gallery() -> Self {
        Self::with_mode(true)
    }

    fn with_mode(read_only: bool) -> Self {
        Self::build(read_only, gallery)
    }

    /// API (read-only) over one session holding the documents showcase.
    fn documents() -> Self {
        Self::build(true, netsift_fixtures::documents::documents_showcase)
    }

    fn build(read_only: bool, scenario: fn(&mut Scenario)) -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let captures = tmp.path().join("captures");
        std::fs::create_dir_all(&captures).unwrap();
        let mut sc = Scenario::new();
        scenario(&mut sc);
        let path = captures.join("gallery.pcap");
        std::fs::write(&path, encode(sc.packets(), &Encoding::pcap()).unwrap()).unwrap();
        let catalog = Catalog::open(&data).unwrap();
        let report = ingest(
            &catalog,
            &path,
            &IngestOptions::default(),
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap();
        let config = ApiConfig {
            token: TOKEN.to_owned(),
            data_dir: data.clone(),
            captures_roots: vec![captures],
            read_only,
            cors_origins: vec![HeaderValue::from_static("tauri://localhost")],
            allow_any_path: false,
            max_imports: DEFAULT_MAX_IMPORTS,
            geoip_fallback_path: None,
        };
        let app = netsift_api_testkit::app(config, crate::routes());
        Self {
            _tmp: tmp,
            data,
            app,
            id: report.session.to_string(),
        }
    }

    async fn raw(&self, path: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        let req = Request::get(format!("/api/v1/sessions/{}{path}", self.id))
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 24)
            .await
            .unwrap();
        (status, headers, bytes.to_vec())
    }

    async fn json(&self, path: &str) -> Value {
        let (status, _, body) = self.raw(path).await;
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status, StatusCode::OK, "{path}: {json}");
        json
    }

    fn session(&self) -> Session {
        Catalog::open(&self.data)
            .unwrap()
            .open_session(&self.id.parse().unwrap(), OpenMode::ReadOnly)
            .unwrap()
    }

    /// The object first downloaded from `uri`.
    async fn by_uri(&self, uri: &str) -> Value {
        let q = uri.replace('?', "%3F").replace('=', "%3D");
        let page = self.json(&format!("/objects?q={q}")).await;
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["uri"] == uri)
            .cloned()
            .unwrap_or_else(|| panic!("{uri} not found in {page}"))
    }
}

fn items(page: &Value) -> Vec<&Value> {
    page["items"].as_array().unwrap().iter().collect()
}

#[tokio::test]
async fn stats_and_filtered_pages() {
    let env = Env::gallery();
    let st = env.json("/objects/stats").await;
    assert_eq!(st["count"], GALLERY_OBJECTS);
    assert_eq!(
        st["occurrences"],
        GALLERY_OBJECTS + 1,
        "one image downloaded twice"
    );
    assert_eq!(st["types"][0]["mime"], "image/png");
    let hosts: Vec<&str> = st["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["host"].as_str().unwrap())
        .collect();
    assert_eq!(hosts, ["images.example.test", "cdn.example.test"]);

    let all = env.json("/objects?limit=5").await;
    assert_eq!(items(&all).len(), 5);
    assert_eq!(all["total_estimate"], GALLERY_OBJECTS);
    let next = all["next_cursor"].as_str().unwrap();
    let rest = env.json(&format!("/objects?limit=100&cursor={next}")).await;
    assert_eq!(items(&rest).len(), GALLERY_OBJECTS - 5);

    let jpegs = env.json("/objects?type=image/jpeg").await;
    assert_eq!(jpegs["total_estimate"], 3);
    let cdn = env.json("/objects?host=cdn.example.test").await;
    assert_eq!(cdn["total_estimate"], 5);
    let search = env.json("/objects?q=GALLERY%2Fd").await;
    assert_eq!(search["total_estimate"], 2, "dusk.jpg and dunes.webp");
    let large = env
        .json("/objects?sort=size&order=desc&min_size=10000")
        .await;
    let sizes: Vec<u64> = items(&large)
        .iter()
        .map(|o| o["size"].as_u64().unwrap())
        .collect();
    assert!(sizes.windows(2).all(|w| w[0] >= w[1]), "{sizes:?}");
    assert!(sizes.iter().all(|s| *s >= 10_000));

    let first = &items(&all)[0];
    assert_eq!(first["uri"], "/gallery/harbour.jpg");
    assert_eq!(first["client"]["ip"], "192.168.1.24");
    assert_eq!(first["client"]["category"], "private");
    assert_eq!(first["server"]["ip"], "198.51.100.31");
    assert_eq!(first["server_port"], 80);
    assert_eq!(
        first["url"],
        "http://images.example.test/gallery/harbour.jpg"
    );
    assert_eq!(first["width"], 640);
    assert_eq!(first["thumb"], "ready");
    let name = first["file_name"].as_str().unwrap();
    assert_eq!(name.len(), "harbour-".len() + 12 + ".jpg".len(), "{name}");
    assert!(name.starts_with("harbour-"), "{name}");
    assert_eq!(&name[name.len() - 4..], ".jpg");

    // Hostile parameters.
    let long = "a".repeat(300);
    assert_eq!(
        env.raw(&format!("/objects?q={long}")).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.raw("/objects?cursor=zz").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.raw("/objects?sort=evil").await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn the_original_is_a_sandboxed_attachment() {
    let env = Env::gallery();
    let svg = env.by_uri("/brand/logo.svg").await;
    assert_eq!(svg["thumb"], "none");
    let sha = svg["sha256"].as_str().unwrap();
    let (status, headers, body) = env.raw(&format!("/objects/{sha}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with(b"<?xml"));
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(headers[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let disposition = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"logo-"),
        "{disposition}"
    );
    assert!(disposition.ends_with(".svg.bin\""), "{disposition}");
    // An SVG has neither thumbnail nor preview: it is never rasterized.
    assert_eq!(
        env.raw(&format!("/objects/{sha}/thumb")).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.raw(&format!("/objects/{sha}/preview")).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn thumbnails_and_previews_are_our_png() {
    let env = Env::gallery();
    let photo = env.by_uri("/gallery/panorama.png").await;
    let sha = photo["sha256"].as_str().unwrap().to_owned();
    let (status, headers, png) = env.raw(&format!("/objects/{sha}/thumb")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "image/png");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let img = image::load_from_memory(&png).unwrap();
    assert_eq!((img.width(), img.height()), (320, 85));
    let (status, _, preview) = env.raw(&format!("/objects/{sha}/preview")).await;
    assert_eq!(status, StatusCode::OK);
    let img = image::load_from_memory(&preview).unwrap();
    assert_eq!((img.width(), img.height()), (900, 240), "never enlarged");

    // A removed thumbnail is rendered on demand.
    let session = env.session();
    std::fs::remove_file(session.thumb_path(&sha).unwrap()).unwrap();
    let (status, _, again) = env.raw(&format!("/objects/{sha}/thumb")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again, png);

    // The truncated JPEG has no thumbnail, but can be downloaded.
    let cut = env.by_uri("/broken/cut.jpg").await;
    assert_eq!(cut["thumb"], "failed");
    let cut_sha = cut["sha256"].as_str().unwrap();
    assert_eq!(
        env.raw(&format!("/objects/{cut_sha}/thumb")).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.raw(&format!("/objects/{cut_sha}")).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn invalid_digests_traversal_and_damaged_blobs_are_refused() {
    let env = Env::gallery();
    for bad in [
        "zz",
        "..%2F..%2Fsession.db",
        "%2E%2E",
        &"A".repeat(64),
        &"0".repeat(64),
        &format!("{}%2F..", "a".repeat(62)),
    ] {
        for suffix in ["", "/thumb", "/preview"] {
            let (status, _, _) = env.raw(&format!("/objects/{bad}{suffix}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{bad}{suffix}");
        }
    }
    // A blob cut short is never served (nor rendered).
    let photo = env.by_uri("/gallery/night.png").await;
    let sha = photo["sha256"].as_str().unwrap();
    let session = env.session();
    let blob = session.blob_path(sha).unwrap();
    let data = std::fs::read(&blob).unwrap();
    std::fs::write(&blob, &data[..data.len() / 2]).unwrap();
    std::fs::remove_file(session.thumb_path(sha).unwrap()).unwrap();
    assert_eq!(
        env.raw(&format!("/objects/{sha}")).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        env.raw(&format!("/objects/{sha}/thumb")).await.0,
        StatusCode::CONFLICT
    );
    // Without the token: refused.
    let req = Request::get(format!("/api/v1/sessions/{}/objects/{sha}", env.id))
        .body(Body::empty())
        .unwrap();
    let res = env.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_on_demand_thumbnail_is_remembered_unless_read_only() {
    let env = Env::with_mode(false);
    let photo = env.by_uri("/gallery/dunes.webp").await;
    let sha = photo["sha256"].as_str().unwrap().to_owned();
    let path = env.session().thumb_path(&sha).unwrap();
    // As after a cancelled import: no file, state pending.
    std::fs::remove_file(&path).unwrap();
    {
        let session = Session::open(env.session().dir(), OpenMode::ReadWrite).unwrap();
        session
            .conn()
            .execute(
                "UPDATE objects SET thumb = 'pending', width = NULL, height = NULL WHERE sha256 = ?1",
                [&sha],
            )
            .unwrap();
    }
    let (status, _, png) = env.raw(&format!("/objects/{sha}/thumb")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(std::fs::read(&path).unwrap(), png);
    let row = store::object(env.session().conn(), &sha).unwrap().unwrap();
    assert_eq!(
        (row.thumb.as_str(), row.width, row.height),
        ("ready", Some(360), Some(240))
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn file_names_are_sanitized() {
    let row = |uri: Option<&str>, mime: &str| ObjectRow {
        id: 1,
        sha256: "0123456789abcdef".repeat(4),
        size: 1,
        mime: mime.to_owned(),
        declared_type: None,
        width: None,
        height: None,
        thumb: "ready".to_owned(),
        occurrences: 1,
        first_ts: 0,
        last_ts: 0,
        flow_id: 1,
        seq: 0,
        client_ip: "10.0.0.1".parse().unwrap(),
        server_ip: "10.0.0.2".parse().unwrap(),
        server_port: 80,
        host: Some("h.test".to_owned()),
        uri: uri.map(ToOwned::to_owned),
        source: "http".to_owned(),
        format: None,
        category: None,
        mismatch: false,
        client: netsift_store_core::EndpointInfo::default(),
        server: netsift_store_core::EndpointInfo::default(),
    };
    assert_eq!(
        file_name(&row(Some("/a/photo.JPG?x=1"), "image/jpeg")),
        "photo-0123456789ab.jpg"
    );
    assert_eq!(
        file_name(&row(Some("/x/\"evil\";.html"), "image/png")),
        "evil-0123456789ab.png"
    );
    assert_eq!(
        file_name(&row(Some("/"), "image/gif")),
        "object-0123456789ab.gif"
    );
    assert_eq!(
        file_name(&row(None, "text/plain")),
        "object-0123456789ab.bin"
    );
    assert_eq!(
        url(&row(Some("/a.png"), "image/png")).as_deref(),
        Some("http://h.test/a.png")
    );
    assert_eq!(
        url(&row(Some("http://other.test/b.png"), "image/png")).as_deref(),
        Some("http://other.test/b.png")
    );
    assert_eq!(url(&row(Some("*"), "image/png")), None);
    // Documents: the extension of the format read from the content, `.bin` after an executable.
    let classified = |uri: &str, mime: &str, format: &str, category: &str| ObjectRow {
        format: Some(format.to_owned()),
        category: Some(category.to_owned()),
        ..row(Some(uri), mime)
    };
    assert_eq!(
        file_name(&classified(
            "/d/report.PDF",
            "application/pdf",
            "pdf",
            "document"
        )),
        "report-0123456789ab.pdf"
    );
    assert_eq!(
        file_name(&classified(
            "/mail/invoice.pdf",
            "application/vnd.microsoft.portable-executable",
            "exe",
            "executable"
        )),
        "invoice-0123456789ab.exe.bin"
    );
    assert_eq!(
        file_name(&classified(
            "/a/blob",
            "application/octet-stream",
            "bin",
            "other"
        )),
        "blob-0123456789ab.bin"
    );
    // Markup and macro-enabled documents: `.bin` on top, like executables.
    assert_eq!(
        file_name(&classified("/i/logo.svg", "image/svg+xml", "svg", "image")),
        "logo-0123456789ab.svg.bin"
    );
    assert_eq!(
        file_name(&classified(
            "/d/invoice.docm",
            "application/zip",
            "docm",
            "document"
        )),
        "invoice-0123456789ab.docm.bin"
    );
    assert_eq!(
        file_name(&classified("/p/index.html", "text/html", "html", "text")),
        "index-0123456789ab.html.bin"
    );
    // Not classified yet (read-only session before its steps): from the type and the name.
    assert_eq!(
        file_name(&row(
            Some("/x/setup.exe"),
            "application/vnd.microsoft.portable-executable"
        )),
        "setup-0123456789ab.exe.bin"
    );
}

/// `total_estimate` of the documents filtered by `q`.
async fn total(env: &Env, q: &str) -> u64 {
    env.json(&format!("/objects?kind=document&{q}")).await["total_estimate"]
        .as_u64()
        .unwrap()
}

// ------------------------------------------------------------------------------------------
// Documents (P5.11)
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn documents_list_stats_and_filters() {
    use netsift_fixtures::documents::{DOCUMENT_OBJECTS, MISLEADING_OBJECTS};
    let env = Env::documents();
    let st = env.json("/objects/stats?kind=document").await;
    assert_eq!(st["count"], DOCUMENT_OBJECTS);
    assert_eq!(
        st["occurrences"],
        DOCUMENT_OBJECTS + 1,
        "one report fetched twice"
    );
    assert_eq!(st["mismatches"], MISLEADING_OBJECTS);
    let values = |key: &str| -> Vec<(String, u64)> {
        st[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    v["value"].as_str().unwrap().to_owned(),
                    v["count"].as_u64().unwrap(),
                )
            })
            .collect()
    };
    assert_eq!(
        values("sources"),
        vec![("http".to_owned(), 17), ("ftp".to_owned(), 7)]
    );
    assert_eq!(
        values("categories"),
        vec![
            ("document".to_owned(), 12),
            ("executable".to_owned(), 8),
            ("archive".to_owned(), 3),
            ("text".to_owned(), 1),
        ]
    );
    // No image among the documents, none of them in Pictures.
    assert_eq!(env.json("/objects/stats").await["count"], 0);

    let page = env.json("/objects?kind=document&limit=200").await;
    assert_eq!(page["total_estimate"], DOCUMENT_OBJECTS);
    let formats: std::collections::BTreeSet<&str> = items(&page)
        .iter()
        .map(|o| o["format"].as_str().unwrap())
        .collect();
    for f in [
        "pdf", "docx", "docm", "xlsx", "pptx", "odt", "rtf", "epub", "exe", "dll", "elf", "jar",
        "apk", "zip", "doc", "xls", "msi", "msg", "gz", "csv", "ps1",
    ] {
        assert!(formats.contains(f), "{f} missing: {formats:?}");
    }
    assert_eq!(total(&env, "category=executable").await, 8);
    assert_eq!(total(&env, "format=docx").await, 1);
    assert_eq!(total(&env, "source=ftp").await, 7);
    assert_eq!(total(&env, "mismatch=true").await, 2);
    assert_eq!(total(&env, "q=ledger").await, 1);
    let large = total(&env, "min_size=1000").await;
    assert!(
        large > 0 && large < u64::try_from(DOCUMENT_OBJECTS).unwrap(),
        "{large}"
    );
    assert_eq!(
        total(&env, "min_size=3000000").await,
        1,
        "the dataset export"
    );
    assert_eq!(total(&env, "min_size=1000&max_size=99999999").await, large);

    // The misleading ones: an executable named `.pdf`, an installer named `.doc`.
    let misleading = env.json("/objects?kind=document&mismatch=true").await;
    let mut names: Vec<(&str, &str)> = items(&misleading)
        .iter()
        .map(|o| (o["uri"].as_str().unwrap(), o["file_name"].as_str().unwrap()))
        .collect();
    names.sort_unstable();
    assert_eq!(names.len(), 2);
    assert_eq!(names[0].0, "/mail/invoice.pdf");
    assert!(
        names[0].1.starts_with("invoice-") && names[0].1.ends_with(".exe.bin"),
        "{names:?}"
    );
    assert_eq!(names[1].0, "shared/update.doc");
    assert!(names[1].1.ends_with(".msi.bin"), "{names:?}");

    // Digest prefix.
    let first = &items(&page)[0];
    let sha = first["sha256"].as_str().unwrap();
    assert_eq!(
        env.json(&format!("/objects?kind=document&q={}", &sha[..10]))
            .await["total_estimate"],
        1
    );
}

#[tokio::test]
async fn documents_are_downloaded_never_rendered() {
    let env = Env::documents();
    let page = env.json("/objects?kind=document&format=pdf").await;
    let pdf = items(&page)[0].clone();
    assert_eq!(pdf["category"], "document");
    assert_eq!(pdf["thumb"], "none");
    let name = pdf["file_name"].as_str().unwrap();
    assert_eq!(
        name.rsplit_once('.').map(|(_, ext)| ext),
        Some("pdf"),
        "{name}"
    );
    let sha = pdf["sha256"].as_str().unwrap();
    let (status, headers, body) = env.raw(&format!("/objects/{sha}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with(b"%PDF-"));
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(headers[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let disposition = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
    assert!(disposition.starts_with("attachment;"), "{disposition}");
    for rendition in ["thumb", "preview"] {
        let (status, _, _) = env.raw(&format!("/objects/{sha}/{rendition}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{rendition}");
    }
}

#[tokio::test]
async fn documents_filters_are_validated() {
    let env = Env::documents();
    for q in [
        "category=bogus",
        "source=smtp",
        "format=d%2Fx",
        "format=averyveryverylongformat",
        "kind=video",
        "mismatch=maybe",
    ] {
        let (status, _, body) = env.raw(&format!("/objects?kind=document&{q}")).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{q}: {}",
            String::from_utf8_lossy(&body)
        );
    }
}

#[tokio::test]
async fn smb_files_are_listed_with_their_share() {
    use netsift_fixtures::smb_files::{self, paths};
    let env = Env::build(true, smb_files::smb_files_showcase);
    let docs = env.json("/objects?kind=document&source=smb").await;
    let images = env.json("/objects?kind=image&source=smb").await;
    assert_eq!(
        items(&docs).len() + items(&images).len(),
        smb_files::SMB_OBJECTS
    );
    assert_eq!(items(&images).len(), smb_files::SMB_IMAGES);
    let report = items(&docs)
        .into_iter()
        .find(|o| o["format"] == "pdf")
        .unwrap();
    assert_eq!(report["source"], "smb");
    assert_eq!(report["share"], smb_files::SHARE);
    assert_eq!(
        report["uri"],
        format!("{}\\{}", smb_files::SHARE, paths::REPORT)
    );
    assert_eq!(report["url"], Value::Null);
    assert_eq!(report["host"], Value::Null);
    assert_eq!(report["server_port"], 445);
    assert_eq!(
        report["file_name"].as_str().unwrap().split('-').next(),
        Some("q3")
    );
    let sha = report["sha256"].as_str().unwrap();
    let (status, _, body) = env.raw(&format!("/objects/{sha}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, smb_files::board_report());

    let stats = env.json("/objects/stats?kind=all").await;
    assert_eq!(stats["sources"][0]["value"], "smb");
    assert_eq!(stats["sources"][0]["count"], smb_files::SMB_OBJECTS);
}

#[test]
fn the_share_is_read_from_the_unc_path() {
    let row = |source: &str, uri: &str| ObjectRow {
        id: 1,
        sha256: "00".repeat(32),
        size: 1,
        mime: "application/pdf".to_owned(),
        declared_type: None,
        width: None,
        height: None,
        thumb: "none".to_owned(),
        occurrences: 1,
        first_ts: 0,
        last_ts: 0,
        flow_id: 1,
        seq: 0,
        client_ip: "10.0.0.1".parse().unwrap(),
        server_ip: "10.0.0.2".parse().unwrap(),
        server_port: 445,
        host: None,
        uri: Some(uri.to_owned()),
        source: source.to_owned(),
        format: None,
        category: None,
        mismatch: false,
        client: netsift_store_core::EndpointInfo::default(),
        server: netsift_store_core::EndpointInfo::default(),
    };
    assert_eq!(
        share(&row("smb", "\\\\FS\\docs\\a\\b.pdf")).as_deref(),
        Some("\\\\FS\\docs")
    );
    assert_eq!(share(&row("smb", "a\\b.pdf")), None);
    assert_eq!(share(&row("smb", "\\\\FS\\docs")), None);
    assert_eq!(share(&row("smb", "\\\\\\x\\y")), None);
    assert_eq!(share(&row("ftp", "\\\\FS\\docs\\a.pdf")), None);
}

#[tokio::test]
async fn a_rendition_reads_the_original_only_once_it_may_decode() {
    // Every permit taken: a preview request waits for one before reading the original (P3.6),
    // so that the requests waiting do not each hold an original in memory. The original removed
    // meanwhile is then missing when it is read.
    let env = Env::gallery();
    let photo = env.by_uri("/gallery/panorama.png").await;
    let sha = photo["sha256"].as_str().unwrap().to_owned();
    let permits = RENDERING.acquire_many(2).await.unwrap();
    let request = {
        let app = env.app.clone();
        let uri = format!("/api/v1/sessions/{}/objects/{sha}/preview", env.id);
        tokio::spawn(async move {
            let req = Request::get(uri)
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        })
    };
    // Time for the request to look the object up and reach the semaphore.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!request.is_finished());
    std::fs::remove_file(env.session().blob_path(&sha).unwrap()).unwrap();
    drop(permits);
    assert_eq!(request.await.unwrap(), StatusCode::NOT_FOUND);
}
