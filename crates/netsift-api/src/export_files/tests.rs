//! Route tests of the files of the exports folder: listing, download, deletion, and every way a
//! name could reach another file.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use netsift_engine::IngestOptions;
use serde_json::Value;
use tower::ServiceExt;

use super::{ExportFileKind, MAX_NAME_LEN, kind_of};
use crate::exports::EXPORTS_DIR;
use crate::{ApiConfig, DEFAULT_MAX_IMPORTS, ServerState, build};

const TOKEN: &str = "export-files-token";
const PCAP: &str = "netsift-01jabcde-session-k2m3n4p5.pcapng";
const HTML: &str = "netsift-01jabcde-summary-en-q6r7s8t9.html";
const PDF: &str = "netsift-01jabcde-technical-fr-v1w2x3y4.pdf";

struct Env {
    #[cfg_attr(
        not(unix),
        expect(
            dead_code,
            reason = "read by the tests of links (Unix only); keeps the folder alive"
        )
    )]
    tmp: tempfile::TempDir,
    data: PathBuf,
    app: Router,
    state: Arc<ServerState>,
}

impl Env {
    fn new(read_only: bool) -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        std::fs::create_dir_all(data.join(EXPORTS_DIR)).unwrap();
        let config = ApiConfig {
            token: TOKEN.to_owned(),
            data_dir: data.clone(),
            captures_roots: vec![],
            read_only,
            cors_origins: vec![HeaderValue::from_static("tauri://localhost")],
            allow_any_path: false,
            max_imports: DEFAULT_MAX_IMPORTS,
            geoip_fallback_path: None,
        };
        let (app, state) = build(config, IngestOptions::default());
        Self {
            tmp,
            data,
            app,
            state,
        }
    }

    fn exports(&self) -> PathBuf {
        self.data.join(EXPORTS_DIR)
    }

    /// Writes a file of the exports folder, modified `age` ago.
    fn put(&self, name: &str, contents: &[u8], age: Duration) -> PathBuf {
        let path = self.exports().join(name);
        std::fs::write(&path, contents).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(SystemTime::now() - age).unwrap();
        path
    }

    async fn raw(&self, method: &str, uri: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, headers, bytes.to_vec())
    }

    async fn call(&self, method: &str, uri: &str) -> (StatusCode, Value) {
        let (status, headers, bytes) = self.raw(method, uri).await;
        if status.is_client_error() || status.is_server_error() {
            assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
        }
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn names(&self) -> Vec<String> {
        let (status, list) = self.call("GET", "/api/v1/export-files").await;
        assert_eq!(status, StatusCode::OK, "{list}");
        list["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap().to_owned())
            .collect()
    }
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn only_the_names_the_server_gives_are_accepted() {
    assert_eq!(kind_of(PCAP), Some(ExportFileKind::Pcap));
    assert_eq!(kind_of(HTML), Some(ExportFileKind::ReportHtml));
    assert_eq!(kind_of(PDF), Some(ExportFileKind::ReportPdf));
    assert_eq!(kind_of("netsift-a.pcapng"), Some(ExportFileKind::Pcap));
    assert_eq!(
        kind_of("netsift-01jabcde-graph-k2m3n4p5.png"),
        Some(ExportFileKind::GraphPng)
    );
    assert_eq!(
        kind_of("netsift-01jabcde-graph-k2m3n4p5.svg"),
        Some(ExportFileKind::GraphSvg)
    );
    for name in [
        "netsift-a.png.part",
        "netsift-a.SVG",
        "netsift-a.jpg",
        "",
        ".",
        "..",
        "netsift-.pcapng",
        "netsift-..pcapng",
        "netsift-a..pcapng",
        "../netsift-a.pcapng",
        "netsift-a/../b.pcapng",
        "netsift-a\\b.pcapng",
        "/etc/netsift-a.pcapng",
        "C:netsift-a.pcapng",
        "netsift-a.pcapng.part",
        "netsift-a.html.part",
        "netsift-a.PCAPNG",
        "netsift-A.pcapng",
        "Netsift-a.pcapng",
        "netsift-a b.pcapng",
        "netsift-a%2f.pcapng",
        "netsift-a\0.pcapng",
        "netsift-a.pcap",
        "netsift-a.htm",
        "netsift-a",
        "settings.json",
        "capture.pcapng",
        ".netsift-a.pcapng",
        "netsift-é.pcapng",
    ] {
        assert_eq!(kind_of(name), None, "{name:?}");
    }
    let long = format!("netsift-{}.pdf", "a".repeat(MAX_NAME_LEN));
    assert_eq!(kind_of(&long), None);
    let longest = format!("netsift-{}.pdf", "a".repeat(MAX_NAME_LEN - 12));
    assert_eq!(longest.len(), MAX_NAME_LEN);
    assert_eq!(kind_of(&longest), Some(ExportFileKind::ReportPdf));
}

#[tokio::test]
async fn the_list_shows_the_exports_newest_first_and_nothing_else() {
    let env = Env::new(false);
    env.put(PCAP, b"pcapng bytes", Duration::from_secs(300));
    env.put(HTML, b"<html>", Duration::from_secs(10));
    env.put(PDF, b"%PDF", Duration::from_secs(100));
    // Not listed: partial files, other names, a folder and a link with an export's name.
    env.put(
        "netsift-01jabcde-session-zzzzzzzz.pcapng.part",
        b"x",
        Duration::ZERO,
    );
    env.put("notes.txt", b"x", Duration::ZERO);
    env.put("capture.pcapng", b"x", Duration::ZERO);
    std::fs::create_dir(env.exports().join("netsift-folder.pdf")).unwrap();
    #[cfg(unix)]
    {
        let outside = env.tmp.path().join("outside.pcapng");
        std::fs::write(&outside, b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, env.exports().join("netsift-link.pcapng")).unwrap();
    }

    let (status, list) = env.call("GET", "/api/v1/export-files").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        PathBuf::from(list["folder"].as_str().unwrap()),
        env.exports()
    );
    assert_eq!(list["total"], 3);
    let files = list["files"].as_array().unwrap();
    let names: Vec<&str> = files.iter().map(|f| f["name"].as_str().unwrap()).collect();
    assert_eq!(names, [HTML, PDF, PCAP]);
    assert_eq!(files[0]["kind"], "report_html");
    assert_eq!(files[1]["kind"], "report_pdf");
    assert_eq!(files[2]["kind"], "pcap");
    assert_eq!(files[2]["size"], 12);
    let newest = files[0]["modified_at_us"].as_i64().unwrap();
    let oldest = files[2]["modified_at_us"].as_i64().unwrap();
    assert!(newest - oldest >= 289_000_000, "{newest} {oldest}");
}

#[tokio::test]
async fn an_empty_or_missing_folder_lists_nothing() {
    let env = Env::new(false);
    assert_eq!(env.names().await, Vec::<String>::new());
    std::fs::remove_dir(env.exports()).unwrap();
    let (status, list) = env.call("GET", "/api/v1/export-files").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["total"], 0);
}

#[tokio::test]
async fn a_file_is_downloaded_as_an_attachment() {
    let env = Env::new(true);
    env.put(PDF, b"%PDF-1.7 report", Duration::ZERO);
    let (status, headers, body) = env.raw("GET", &format!("/api/v1/export-files/{PDF}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"%PDF-1.7 report");
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"{PDF}\"").as_str()
    );
    assert_eq!(headers[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let (status, _) = env
        .call("GET", "/api/v1/export-files/netsift-missing.pdf")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_file_is_deleted() {
    let env = Env::new(false);
    env.put(PCAP, b"x", Duration::ZERO);
    env.put(HTML, b"x", Duration::ZERO);
    let (status, body) = env
        .call("DELETE", &format!("/api/v1/export-files/{PCAP}"))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(files_in(&env.exports()), [HTML]);
    assert_eq!(env.names().await, [HTML]);
    let (status, _) = env
        .call("DELETE", &format!("/api/v1/export-files/{PCAP}"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Names that try to leave the folder, raw or percent-encoded: refused, nothing removed.
#[tokio::test]
async fn traversal_attempts_never_reach_another_file() {
    let env = Env::new(false);
    std::fs::write(env.data.join("settings.json"), b"{}").unwrap();
    std::fs::write(env.data.join("netsift-a.pcapng"), b"outside").unwrap();
    env.put("notes.pcapng", b"x", Duration::ZERO);
    env.put(PCAP, b"x", Duration::ZERO);
    for name in [
        "..",
        "%2e%2e",
        "..%2fsettings.json",
        "%2e%2e%2fsettings.json",
        "..%2fnetsift-a.pcapng",
        "netsift-x%2f..%2f..%2fnetsift-a.pcapng",
        "netsift-x%5c..%5cnetsift-a.pcapng",
        "%2fetc%2fpasswd",
        "notes.pcapng",
        "netsift-01jabcde-session-k2m3n4p5.pcapng%00",
        "netsift-01jabcde-session-k2m3n4p5.pcapng.part",
    ] {
        for method in ["GET", "DELETE"] {
            let (status, _) = env
                .call(method, &format!("/api/v1/export-files/{name}"))
                .await;
            assert!(
                status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND,
                "{method} {name}: {status}"
            );
        }
    }
    // Paths with more segments are not routes.
    for uri in [
        "/api/v1/export-files/../settings.json",
        "/api/v1/export-files/x/../../settings.json",
        "/api/v1/export-files/a/netsift-a.pcapng",
    ] {
        let (status, _) = env.call("DELETE", uri).await;
        assert_ne!(status, StatusCode::NO_CONTENT, "{uri}");
    }
    assert!(env.data.join("settings.json").exists());
    assert!(env.data.join("netsift-a.pcapng").exists());
    assert_eq!(files_in(&env.exports()), [PCAP, "notes.pcapng"]);
}

#[cfg(unix)]
#[tokio::test]
async fn links_and_folders_are_never_followed() {
    let env = Env::new(false);
    let outside = env.tmp.path().join("outside.pdf");
    std::fs::write(&outside, b"secret").unwrap();
    std::os::unix::fs::symlink(&outside, env.exports().join(PDF)).unwrap();
    std::fs::create_dir(env.exports().join(HTML)).unwrap();
    for name in [PDF, HTML] {
        let (status, _, body) = env
            .raw("GET", &format!("/api/v1/export-files/{name}"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name}");
        assert!(!body.windows(6).any(|w| w == b"secret"));
        let (status, _) = env
            .call("DELETE", &format!("/api/v1/export-files/{name}"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name}");
    }
    assert_eq!(std::fs::read(&outside).unwrap(), b"secret");
    assert!(env.exports().join(PDF).symlink_metadata().is_ok());
    assert!(env.exports().join(HTML).is_dir());
}

#[tokio::test]
async fn a_read_only_server_lists_but_never_deletes() {
    let env = Env::new(true);
    env.put(PCAP, b"x", Duration::ZERO);
    assert_eq!(env.names().await, [PCAP]);
    let (status, body) = env
        .call("DELETE", &format!("/api/v1/export-files/{PCAP}"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(files_in(&env.exports()), [PCAP]);
}

#[tokio::test]
async fn the_file_of_a_running_job_is_not_deleted() {
    let env = Env::new(false);
    // The job has just renamed its file but is still `running`.
    env.put(PCAP, b"x", Duration::ZERO);
    env.state.exports.insert_running(&env.exports(), PCAP);
    let (status, body) = env
        .call("DELETE", &format!("/api/v1/export-files/{PCAP}"))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "urn:netsift:problem:export-file-busy");
    assert_eq!(files_in(&env.exports()), [PCAP]);
}

#[tokio::test]
async fn running_exports_and_reports_are_counted_for_the_desktop() {
    let env = Env::new(false);
    let monitor = crate::ServerMonitor(Arc::downgrade(&env.state));
    assert_eq!(
        (monitor.running_exports(), monitor.running_reports()),
        (0, 0)
    );
    let export =
        crate::exports::Running::new(&env.state, &netsift_engine::CancelToken::new()).unwrap();
    let report =
        crate::reports::Running::new(&env.state, &netsift_report::CancelFlag::new()).unwrap();
    assert_eq!(
        (monitor.running_exports(), monitor.running_reports()),
        (1, 1)
    );
    drop(export);
    drop(report);
    assert_eq!(
        (monitor.running_exports(), monitor.running_reports()),
        (0, 0)
    );
}
