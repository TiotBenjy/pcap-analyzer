//! Route tests of the reports, on an imported synthetic capture.

use std::path::PathBuf;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::scenarios::{Kind, generate};
use netsift_fixtures::writer::{Encoding, encode};
use netsift_store::Catalog;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::exports::EXPORTS_DIR;
use crate::{ApiConfig, DEFAULT_MAX_IMPORTS, build};

const TOKEN: &str = "reports-token";
/// Password of the FTP logins of the demo rounds (`FtpLogin::default`).
const FTP_PASSWORD: &str = "s3cret-fixture";

struct Env {
    _tmp: tempfile::TempDir,
    data: PathBuf,
    app: Router,
    state: std::sync::Arc<crate::ServerState>,
}

impl Env {
    fn new(read_only: bool) -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let captures = tmp.path().join("captures");
        std::fs::create_dir_all(&captures).unwrap();
        // The session is imported before a read-only server opens the data directory.
        let pcap = captures.join("demo.pcap");
        std::fs::write(
            &pcap,
            encode(&generate(Kind::Demo, 3, 5), &Encoding::pcap()).unwrap(),
        )
        .unwrap();
        ingest(
            &Catalog::open(&data).unwrap(),
            &pcap,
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
        let (app, state) = build(config, IngestOptions::default());
        Self {
            _tmp: tmp,
            data,
            app,
            state,
        }
    }

    fn session(&self) -> String {
        Catalog::open(&self.data).unwrap().list().unwrap()[0]
            .id
            .to_string()
    }

    fn exports(&self) -> PathBuf {
        self.data.join(EXPORTS_DIR)
    }

    async fn raw(&self, method: &str, uri: &str, body: &Value) -> (StatusCode, HeaderMap, Vec<u8>) {
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
        let req = if body.is_null() {
            builder.body(Body::empty()).unwrap()
        } else {
            builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 64 * 1024 * 1024)
            .await
            .unwrap();
        (status, headers, bytes.to_vec())
    }

    async fn call(&self, method: &str, uri: &str, body: &Value) -> (StatusCode, Value) {
        let (status, headers, bytes) = self.raw(method, uri, body).await;
        if status.is_client_error() || status.is_server_error() {
            assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
        }
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn wait(&self, id: &str) -> Value {
        for _ in 0..1500 {
            let (status, job) = self
                .call("GET", &format!("/api/v1/reports/{id}"), &Value::Null)
                .await;
            assert_eq!(status, StatusCode::OK);
            if job["state"] != "running" {
                return job;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("report did not end");
    }

    /// Starts a report and waits for its end.
    async fn report(&self, body: &Value) -> Value {
        let session = self.session();
        let (status, job) = self
            .call("POST", &format!("/api/v1/sessions/{session}/reports"), body)
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{job}");
        assert_eq!(job["state"], "running");
        let id = job["id"].as_str().unwrap().to_owned();
        self.wait(&id).await
    }

    async fn html(&self, job: &Value) -> String {
        String::from_utf8(self.file(job).await).unwrap()
    }

    /// The file of a report, downloaded as an attachment.
    async fn file(&self, job: &Value) -> Vec<u8> {
        let (status, headers, bytes) = self
            .raw(
                "GET",
                &format!("/api/v1/reports/{}/file", job["id"].as_str().unwrap()),
                &Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(headers[header::CONTENT_SECURITY_POLICY], "sandbox");
        assert!(
            headers[header::CONTENT_DISPOSITION]
                .to_str()
                .unwrap()
                .starts_with("attachment;")
        );
        bytes
    }
}

#[tokio::test]
async fn a_report_is_written_in_the_exports_folder() {
    let env = Env::new(false);
    let session = env.session();
    let job = env
        .report(&json!({ "kind": "technical", "lang": "fr", "file_name": "../../evil.html" }))
        .await;
    assert_eq!(job["state"], "done", "{job}");
    assert_eq!(job["format"], "html", "HTML by default");
    let name = job["file_name"].as_str().unwrap();
    let prefix = format!("netsift-{}-technical-fr-", session[..8].to_lowercase());
    assert!(name.starts_with(&prefix), "{name}");
    assert!(
        std::path::Path::new(name)
            .extension()
            .is_some_and(|e| e == "html")
    );
    assert!(
        name.trim_end_matches(".html")
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    );
    assert_eq!(job["steps_done"], job["steps_total"]);
    assert!(job["steps_total"].as_u64().unwrap() > 3);
    assert!(
        job["findings"].as_u64().unwrap() > 0,
        "the demo has plain-text logins"
    );
    let path = PathBuf::from(job["path"].as_str().unwrap());
    assert_eq!(path, env.exports().join(name));
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        job["bytes_written"].as_u64().unwrap()
    );
    let html = env.html(&job).await;
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<html lang=\"fr\">"));
    assert!(html.contains("Content-Security-Policy"));
    assert!(!html.contains(FTP_PASSWORD), "secrets hidden by default");
    assert!(!env.exports().join("../../evil.html").exists());

    let (status, list) = env
        .call(
            "GET",
            &format!("/api/v1/sessions/{session}/reports"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["id"], job["id"]);
}

#[tokio::test]
async fn a_pdf_report_is_written_and_served() {
    let env = Env::new(false);
    let session = env.session();
    let job = env
        .report(&json!({ "kind": "summary", "lang": "en", "format": "pdf" }))
        .await;
    assert_eq!(job["state"], "done", "{job}");
    assert_eq!(job["format"], "pdf");
    let name = job["file_name"].as_str().unwrap();
    let prefix = format!("netsift-{}-summary-en-", session[..8].to_lowercase());
    assert!(name.starts_with(&prefix), "{name}");
    assert!(
        std::path::Path::new(name)
            .extension()
            .is_some_and(|e| e == "pdf")
    );
    let bytes = env.file(&job).await;
    assert!(bytes.starts_with(b"%PDF-1."));
    assert_eq!(bytes.len() as u64, job["bytes_written"].as_u64().unwrap());
    assert!(env.exports().join(name).exists());

    let (status, _) = env
        .call(
            "POST",
            &format!("/api/v1/sessions/{session}/reports"),
            &json!({ "kind": "summary", "lang": "en", "format": "docx" }),
        )
        .await;
    assert!(status.is_client_error(), "unknown format refused");
}

#[tokio::test]
async fn options_reach_the_report() {
    let env = Env::new(false);
    let shown = env
        .report(
            &json!({ "kind": "technical", "lang": "en", "show_credentials": true,
                         "sections": ["credentials"] }),
        )
        .await;
    assert_eq!(shown["state"], "done", "{shown}");
    assert_eq!(shown["show_credentials"], true);
    assert_eq!(shown["sections"], json!(["credentials"]));
    let html = env.html(&shown).await;
    assert!(html.contains(FTP_PASSWORD));
    assert!(!html.contains("id=\"sources\""));

    // A summary of a range of one microsecond at the start of the epoch: valid, empty.
    let ranged = env
        .report(&json!({ "kind": "summary", "lang": "en", "from_us": 0, "to_us": 1 }))
        .await;
    assert_eq!(ranged["state"], "done", "{ranged}");
    assert_eq!(ranged["from_us"], 0);
    assert_eq!(ranged["findings"], 0);
    let html = env.html(&ranged).await;
    assert!(html.contains("No packet of the session falls in the requested range."));
}

#[tokio::test]
async fn invalid_requests_are_refused() {
    let env = Env::new(false);
    let session = env.session();
    let uri = format!("/api/v1/sessions/{session}/reports");
    let (status, _) = env
        .call(
            "POST",
            &uri,
            &json!({ "kind": "summary", "lang": "en", "from_us": 10, "to_us": 5 }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = env
        .call("POST", &uri, &json!({ "kind": "novel", "lang": "en" }))
        .await;
    assert!(status.is_client_error());
    let (status, _) = env
        .call(
            "POST",
            "/api/v1/sessions/01ARZ3NDEKTSV4RRFFQ69G5FAV/reports",
            &json!({ "kind": "summary", "lang": "en" }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = env
        .call("GET", "/api/v1/reports/not-a-job", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = env
        .call(
            "POST",
            "/api/v1/reports/01ARZ3NDEKTSV4RRFFQ69G5FAV/cancel",
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_cancelled_report_leaves_no_file() {
    let env = Env::new(false);
    let session = env.session();
    let (status, job) = env
        .call(
            "POST",
            &format!("/api/v1/sessions/{session}/reports"),
            &json!({ "kind": "technical", "lang": "en", "format": "pdf" }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = job["id"].as_str().unwrap().to_owned();
    let (status, _) = env
        .call(
            "POST",
            &format!("/api/v1/reports/{id}/cancel"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let job = env.wait(&id).await;
    // The report may have finished before the cancellation arrived.
    match job["state"].as_str().unwrap() {
        "cancelled" => {
            assert!(job["path"].is_null());
            let (status, _) = env
                .call("GET", &format!("/api/v1/reports/{id}/file"), &Value::Null)
                .await;
            assert_eq!(status, StatusCode::CONFLICT);
        }
        "done" => {}
        other => panic!("unexpected state {other}"),
    }
    let leftovers = std::fs::read_dir(env.exports()).map_or(0, |d| {
        d.flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .count()
    });
    assert_eq!(leftovers, 0);
}

#[tokio::test]
async fn a_read_only_server_refuses_reports() {
    let env = Env::new(true);
    let session = env.session();
    let (status, body) = env
        .call(
            "POST",
            &format!("/api/v1/sessions/{session}/reports"),
            &json!({ "kind": "summary", "lang": "en" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!env.exports().exists());
    let (status, list) = env
        .call(
            "GET",
            &format!("/api/v1/sessions/{session}/reports"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list, json!([]));
}

#[tokio::test]
async fn a_third_report_waits_for_the_others() {
    let env = Env::new(false);
    let session = env.session();
    // Two reports running (their slots held by the test).
    let _a = super::Running::new(&env.state, &netsift_report::CancelFlag::new()).unwrap();
    let _b = super::Running::new(&env.state, &netsift_report::CancelFlag::new()).unwrap();
    let (status, body) = env
        .call(
            "POST",
            &format!("/api/v1/sessions/{session}/reports"),
            &json!({ "kind": "summary", "lang": "en" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["type"], "urn:netsift:problem:too-many-reports");
}

#[tokio::test]
async fn the_server_stop_cancels_reports() {
    let env = Env::new(false);
    let session = env.session();
    env.state.begin_shutdown();
    let (status, job) = env
        .call(
            "POST",
            &format!("/api/v1/sessions/{session}/reports"),
            &json!({ "kind": "technical", "lang": "en" }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let job = env.wait(job["id"].as_str().unwrap()).await;
    assert_eq!(job["state"], "cancelled", "{job}");
    assert!(job["path"].is_null());
    assert!(
        env.state
            .wait_imports(std::time::Duration::from_secs(5))
            .await
    );
}

#[test]
fn orphan_reports_are_removed_at_startup() {
    let tmp = tempfile::TempDir::new().unwrap();
    let exports = tmp.path().join(EXPORTS_DIR);
    std::fs::create_dir_all(&exports).unwrap();
    std::fs::write(exports.join("netsift-a-summary-en-b.html.part"), "x").unwrap();
    std::fs::write(exports.join("netsift-a-summary-en-c.pdf.part"), "x").unwrap();
    std::fs::write(exports.join("kept.html"), "x").unwrap();
    super::remove_orphans(tmp.path());
    assert!(!exports.join("netsift-a-summary-en-b.html.part").exists());
    assert!(!exports.join("netsift-a-summary-en-c.pdf.part").exists());
    assert!(exports.join("kept.html").exists());
}

// ---------------------------------------------------------------------------------------------
// End of a job: a cancelled or failed report leaves no file of its own.

fn job_at(dest: &std::path::Path) -> super::Job {
    let name = dest.file_name().unwrap().to_string_lossy().into_owned();
    super::Job {
        session: "s".to_owned(),
        cancel: netsift_report::CancelFlag::new(),
        format: netsift_report::Format::Html,
        dest: dest.to_owned(),
        status: std::sync::Mutex::new(super::ReportJob {
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
            session_id: "s".to_owned(),
            kind: super::ReportKindDto::Summary,
            lang: super::ReportLang::En,
            format: super::ReportFormat::Html,
            sections: Vec::new(),
            from_us: None,
            to_us: None,
            show_credentials: false,
            state: crate::exports::ExportState::Running,
            file_name: name,
            folder: String::new(),
            path: None,
            steps_done: 0,
            steps_total: 9,
            findings: None,
            bytes_written: 0,
            error: None,
            created_at_us: 0,
        }),
    }
}

#[test]
fn a_report_ending_cancelled_or_failed_removes_its_files() {
    use crate::exports::{ExportState, part_path};
    use netsift_report::ReportError;

    let tmp = tempfile::TempDir::new().unwrap();
    let dest = tmp.path().join("netsift-a-summary-en-b.html");
    let part = part_path(&dest);

    std::fs::write(&part, b"partial").unwrap();
    let job = job_at(&dest);
    super::finish(&job, Err(ReportError::Cancelled));
    assert_eq!(job.snapshot().state, ExportState::Cancelled);
    assert!(!part.exists());

    std::fs::write(&part, b"partial").unwrap();
    let job = job_at(&dest);
    super::finish(
        &job,
        Err(ReportError::Io(std::io::Error::other("disk full"))),
    );
    let snapshot = job.snapshot();
    assert_eq!(snapshot.state, ExportState::Failed);
    assert!(snapshot.path.is_none());
    assert!(!part.exists());

    // Written, but cancelled before the job recorded it: removed.
    std::fs::write(&dest, b"<html>").unwrap();
    let job = job_at(&dest);
    job.cancel.cancel();
    super::finish(&job, Ok((6, 2)));
    let snapshot = job.snapshot();
    assert_eq!(snapshot.state, ExportState::Cancelled);
    assert!(snapshot.path.is_none());
    assert!(!dest.exists());

    std::fs::write(&dest, b"<html>").unwrap();
    let job = job_at(&dest);
    super::finish(&job, Ok((6, 2)));
    let snapshot = job.snapshot();
    assert_eq!(snapshot.state, ExportState::Done);
    assert_eq!(snapshot.findings, Some(2));
    assert_eq!(snapshot.steps_done, 9);
    assert!(dest.exists());

    // A file that already existed belongs to someone else.
    let job = job_at(&dest);
    std::fs::write(&part, b"other").unwrap();
    super::finish(&job, Err(ReportError::DestinationExists(dest.clone())));
    assert_eq!(job.snapshot().state, ExportState::Failed);
    assert!(dest.exists());
    assert!(part.exists());
}
