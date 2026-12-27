use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use netsift_capture::source::{CaptureError, CaptureInfo, PacketSource, RawPacket, ReadWarning};
use netsift_fixtures::scenarios::{Kind, generate};
use netsift_fixtures::{Encoding, Naming, SplitBy, SplitOptions, split_to_dir};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

use super::*;

const TOKEN: &str = "s3cret-token";
const BEARER: &str = "Bearer s3cret-token";
/// A well-formed session id that exists nowhere.
const UNKNOWN_ID: &str = "01JC0000000000000000000000";

fn config() -> ApiConfig {
    ApiConfig {
        token: TOKEN.to_owned(),
        data_dir: PathBuf::from("/nonexistent"),
        captures_roots: vec![],
        read_only: true,
        cors_origins: vec![HeaderValue::from_static("tauri://localhost")],
        allow_any_path: false,
        max_imports: DEFAULT_MAX_IMPORTS,
        geoip_fallback_path: None,
    }
}

async fn read(res: axum::response::Response) -> (StatusCode, axum::http::HeaderMap, Value) {
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        Value::Null
    } else if headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v == "text/event-stream")
    {
        Value::String(String::from_utf8(bytes.to_vec()).unwrap())
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, json)
}

async fn send(req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Value) {
    read(router(config()).oneshot(req).await.unwrap()).await
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

/// Authenticated request, with a JSON body when `body` is not null.
fn req(method: &str, uri: &str, body: &Value) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, BEARER);
    if body.is_null() {
        builder.body(Body::empty()).unwrap()
    } else {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }
}

/// Server over a temporary data directory and captures root.
struct Env {
    tmp: tempfile::TempDir,
    app: Router,
    state: Arc<ServerState>,
}

impl Env {
    fn new(read_only: bool, allow_any_path: bool, ingest: IngestOptions) -> Self {
        Self::with_limit(read_only, allow_any_path, ingest, DEFAULT_MAX_IMPORTS)
    }

    fn with_limit(
        read_only: bool,
        allow_any_path: bool,
        ingest: IngestOptions,
        max_imports: usize,
    ) -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("captures")).unwrap();
        let config = ApiConfig {
            data_dir: tmp.path().join("data"),
            captures_roots: vec![tmp.path().join("captures")],
            read_only,
            allow_any_path,
            max_imports,
            ..config()
        };
        let (app, state) = build(config, ingest);
        Self { tmp, app, state }
    }

    fn writable() -> Self {
        Self::new(false, false, default_ingest_options())
    }

    fn captures(&self) -> PathBuf {
        std::fs::canonicalize(self.tmp.path().join("captures")).unwrap()
    }

    async fn call(&self, method: &str, uri: &str, body: &Value) -> (StatusCode, Value) {
        let (status, _, json) = read(
            self.app
                .clone()
                .oneshot(req(method, uri, body))
                .await
                .unwrap(),
        )
        .await;
        (status, json)
    }

    /// Imports `path` and returns the session id.
    async fn import(&self, path: &Path) -> String {
        let (status, json) = self
            .call(
                "POST",
                "/api/v1/sessions/import",
                &json!({ "path": path.to_str().unwrap() }),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        json["session_id"].as_str().unwrap().to_owned()
    }

    /// Reads the event stream of a session to its end.
    async fn events(&self, id: &str) -> Vec<(String, Value)> {
        let uri = format!("/api/v1/sessions/{id}/events");
        let fut = self.call("GET", &uri, &Value::Null);
        let (status, body) = tokio::time::timeout(Duration::from_secs(60), fut)
            .await
            .expect("event stream did not end");
        assert_eq!(status, StatusCode::OK);
        parse_sse(body.as_str().unwrap())
    }
}

fn parse_sse(text: &str) -> Vec<(String, Value)> {
    text.split("\n\n")
        .filter_map(|block| {
            let mut name = None;
            let mut data = String::new();
            for line in block.lines() {
                if let Some(v) = line.strip_prefix("event:") {
                    name = Some(v.trim().to_owned());
                } else if let Some(v) = line.strip_prefix("data:") {
                    data.push_str(v.trim_start());
                }
            }
            Some((name?, serde_json::from_str(&data).unwrap()))
        })
        .collect()
}

/// Writes `files` dumpcap chunks of the demo scenario into `dir`.
fn write_chunks(dir: &Path, prefix: &str, rounds: usize) -> Vec<PathBuf> {
    let opts = SplitOptions::new(SplitBy::Packets(40), Naming::Dumpcap)
        .with_prefix(prefix)
        .with_encoding(Encoding::pcapng());
    split_to_dir(dir, &generate(Kind::Demo, rounds, 3), &opts)
        .unwrap()
        .1
}

/// Content of every file under `dir`, for before/after comparisons.
fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            let bytes = std::fs::read(&p).unwrap();
            (p, bytes)
        })
        .collect();
    out.sort();
    out
}

/// Packet source slowed down to make cancellations deterministic.
struct Slow(Box<dyn PacketSource>);

impl PacketSource for Slow {
    fn info(&self) -> &CaptureInfo {
        self.0.info()
    }
    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        std::thread::sleep(Duration::from_millis(5));
        self.0.next_packet()
    }
    fn bytes_read(&self) -> u64 {
        self.0.bytes_read()
    }
    fn warnings(&self) -> &[ReadWarning] {
        self.0.warnings()
    }
}

fn slow_ingest() -> IngestOptions {
    let opener: Arc<netsift_capture::chunkset::Opener> = Arc::new(|path: &Path| {
        let inner = netsift_capture::reader::open(path)?;
        Ok(Box::new(Slow(inner)) as Box<dyn PacketSource>)
    });
    IngestOptions {
        opener: Some(opener),
        shards: Some(2),
        ..default_ingest_options()
    }
}

fn catalog_state(env: &Env, id: &str) -> netsift_store::SessionState {
    let catalog = Catalog::open(env.tmp.path().join("data")).unwrap();
    catalog.get(&id.parse().unwrap()).unwrap().unwrap().state
}

// ---------------------------------------------------------------------------------------------

#[test]
fn smoke() {
    assert_eq!(CRATE_NAME, "netsift-api");
}

#[tokio::test]
async fn health_is_public() {
    let (status, _, json) = send(get("/api/v1/health")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "ok");
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn protected_routes_require_the_token() {
    let (status, headers, json) = send(get("/api/v1/server-info")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
    assert_eq!(headers[header::WWW_AUTHENTICATE], "Bearer");
    assert_eq!(json["status"], 401);

    let wrong = Request::get("/api/v1/server-info")
        .header(header::AUTHORIZATION, "Bearer nope")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(wrong).await.0, StatusCode::UNAUTHORIZED);

    let (status, _, json) = send(req("GET", "/api/v1/server-info", &Value::Null)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["read_only"], true);
    assert_eq!(json["can_browse"], false);
}

/// Every route of the contract table.
fn contract_routes() -> Vec<(&'static str, String)> {
    let id = UNKNOWN_ID;
    vec![
        ("GET", "/api/v1/sessions".to_owned()),
        ("GET", format!("/api/v1/sessions/{id}")),
        ("PATCH", format!("/api/v1/sessions/{id}")),
        ("DELETE", format!("/api/v1/sessions/{id}")),
        ("POST", "/api/v1/sessions/import/scan".to_owned()),
        ("POST", "/api/v1/sessions/import".to_owned()),
        ("POST", format!("/api/v1/sessions/{id}/cancel")),
        ("POST", format!("/api/v1/sessions/{id}/append")),
        ("POST", format!("/api/v1/sessions/{id}/watch")),
        ("DELETE", format!("/api/v1/sessions/{id}/watch")),
        ("POST", format!("/api/v1/sessions/{id}/watch/finish")),
        ("POST", format!("/api/v1/sessions/{id}/reanalyze")),
        ("GET", format!("/api/v1/sessions/{id}/events")),
        ("GET", format!("/api/v1/sessions/{id}/chunks")),
        ("GET", format!("/api/v1/sessions/{id}/anomalies")),
        ("GET", "/api/v1/fs/browse".to_owned()),
    ]
}

#[tokio::test]
async fn every_route_requires_the_token() {
    for (method, uri) in contract_routes() {
        let r = Request::builder()
            .method(method)
            .uri(&uri)
            .body(Body::empty())
            .unwrap();
        let (status, headers, _) = send(r).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
    }
}

#[tokio::test]
async fn mutating_routes_are_refused_in_read_only_mode() {
    let env = Env::new(true, false, default_ingest_options());
    let body = json!({ "path": "/x", "name": "n" });
    for (method, uri) in contract_routes() {
        if method == "GET" {
            continue;
        }
        let (status, json) = env.call(method, &uri, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert_eq!(json["type"], "urn:netsift:problem:read-only");
    }
    // Reading still works.
    let (status, json) = env.call("GET", "/api/v1/sessions", &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["items"], json!([]));
}

#[tokio::test]
async fn mutating_routes_refuse_cross_site_requests() {
    let env = Env::writable();
    for (method, uri) in contract_routes() {
        if method == "GET" {
            continue;
        }
        for (name, value) in [
            ("sec-fetch-site", "cross-site"),
            ("origin", "http://evil.example"),
        ] {
            let r = Request::builder()
                .method(method)
                .uri(&uri)
                .header(header::AUTHORIZATION, BEARER)
                .header(header::HOST, "127.0.0.1:7878")
                .header(name, value)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"path":"/x","name":"n"}"#))
                .unwrap();
            let (status, _, json) = read(env.app.clone().oneshot(r).await.unwrap()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri} {name}");
            assert_eq!(json["type"], "urn:netsift:problem:forbidden");
        }
    }
    // The desktop webview origin is allowed even though the browser tags it cross-site.
    let r = Request::delete(format!("/api/v1/sessions/{UNKNOWN_ID}"))
        .header(header::AUTHORIZATION, BEARER)
        .header("origin", "tauri://localhost")
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = read(env.app.clone().oneshot(r).await.unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn unknown_sessions_and_paths_are_404() {
    let env = Env::writable();
    for (method, uri) in contract_routes() {
        if !uri.contains(UNKNOWN_ID) {
            continue;
        }
        let body = if uri.ends_with("/append") || uri.ends_with("/watch") {
            json!({ "path": "/x" })
        } else {
            json!({ "name": "n" })
        };
        for uri in [uri.clone(), uri.replace(UNKNOWN_ID, "not-an-id")] {
            let (status, json) = env.call(method, &uri, &body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
            assert_eq!(json["type"], "urn:netsift:problem:not-found");
        }
    }
    let missing = env.captures().join("missing");
    for uri in ["/api/v1/sessions/import/scan", "/api/v1/sessions/import"] {
        let (status, _) = env
            .call("POST", uri, &json!({ "path": missing.to_str().unwrap() }))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
    let (status, _) = env
        .call(
            "GET",
            &format!("/api/v1/fs/browse?path={}", missing.display()),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // No captures root configured: no browser.
    let (status, _, _) = send(req("GET", "/api/v1/fs/browse", &Value::Null)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn malformed_requests_are_problem_json_400() {
    let env = Env::writable();
    let r = Request::post("/api/v1/sessions/import/scan")
        .header(header::AUTHORIZATION, BEARER)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .unwrap();
    let (status, headers, json) = read(env.app.clone().oneshot(r).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
    assert_eq!(json["type"], "urn:netsift:problem:bad-request");
    let (status, _) = env
        .call("GET", "/api/v1/sessions?limit=abc", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = env
        .call("GET", "/api/v1/sessions?cursor=zz", &Value::Null)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for path in ["relative/path", "/a/../b", ""] {
        let (status, _) = env
            .call(
                "POST",
                "/api/v1/sessions/import/scan",
                &json!({ "path": path }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
}

#[tokio::test]
async fn scan_lists_two_groups_and_skipped_files() {
    let env = Env::writable();
    let dir = env.captures().join("mixed");
    write_chunks(&dir, "alpha", 4);
    write_chunks(&dir, "beta", 4);
    std::fs::write(dir.join("notes.txt"), "not a capture at all").unwrap();
    std::fs::write(dir.join("empty.bin"), b"").unwrap();
    let (status, json) = env
        .call(
            "POST",
            "/api/v1/sessions/import/scan",
            &json!({ "path": dir.to_str().unwrap() }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let scan: contract::ScanResponse = serde_json::from_value(json).unwrap();
    assert_eq!(scan.path, dir.to_str().unwrap());
    assert_eq!(scan.groups.len(), 2);
    let prefixes: Vec<&str> = scan.groups.iter().map(|g| g.prefix.as_str()).collect();
    assert_eq!(prefixes, ["alpha", "beta"]);
    for g in &scan.groups {
        assert_eq!(g.pattern, contract::GroupPattern::Dumpcap);
        assert!(g.file_count > 1 && g.total_bytes > 0);
        // Microseconds (ADR-008), not nanoseconds.
        let first = g.first_ts_us.unwrap();
        assert!((1_000_000_000_000_000..10_000_000_000_000_000).contains(&first));
        assert!(g.last_ts_us.unwrap() > first);
    }
    let mut skipped: Vec<(String, String)> = scan
        .skipped
        .into_iter()
        .map(|s| (s.name, s.reason))
        .collect();
    skipped.sort();
    assert_eq!(
        skipped,
        [
            ("empty.bin".to_owned(), "empty".to_owned()),
            ("notes.txt".to_owned(), "unrecognized".to_owned())
        ]
    );

    // A missing chunk is announced before the import.
    let paths = write_chunks(&env.captures().join("holed"), "cap", 6);
    std::fs::remove_file(&paths[2]).unwrap();
    let (_, json) = env
        .call(
            "POST",
            "/api/v1/sessions/import/scan",
            &json!({ "path": env.captures().join("holed").to_str().unwrap() }),
        )
        .await;
    let codes: Vec<&str> = json["groups"][0]["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"missing_sequence"), "{codes:?}");

    // Importing a folder of two groups needs a choice; a subset of several is refused.
    let (status, json) = env
        .call(
            "POST",
            "/api/v1/sessions/import",
            &json!({ "path": dir.to_str().unwrap() }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let (status, _) = env
        .call(
            "POST",
            "/api/v1/sessions/import",
            &json!({ "path": dir.to_str().unwrap(), "group_ids": [5] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn scan_and_import_stay_inside_the_roots_unless_desktop() {
    let env = Env::writable();
    let outside = env.tmp.path().join("outside");
    write_chunks(&outside, "cap", 2);
    let body = json!({ "path": outside.to_str().unwrap() });
    for uri in ["/api/v1/sessions/import/scan", "/api/v1/sessions/import"] {
        let (status, json) = env.call("POST", uri, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(json["type"], "urn:netsift:problem:forbidden");
    }
    let desktop = Env::new(false, true, default_ingest_options());
    let (status, json) = desktop
        .call("POST", "/api/v1/sessions/import/scan", &body)
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["groups"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn import_end_to_end_with_events_pages_and_rename() {
    let env = Env::writable();
    let run = env.captures().join("run1");
    let paths = write_chunks(&run, "cap", 6);
    let id = env.import(&run).await;

    let events = env.events(&id).await;
    let (last_name, last) = events.last().unwrap();
    assert_eq!(last_name, "done", "{events:?}");
    assert_eq!(last["type"], "done");
    assert_eq!(last["state"], "ready");
    assert!(last["packets"].as_u64().unwrap() > 0);
    assert!(last["flows"].as_u64().unwrap() > 0);
    for (name, data) in &events {
        assert_eq!(data["type"], name.as_str());
        if name == "progress" {
            assert_eq!(data["chunk_count"], paths.len());
            assert!(data["bytes_done"].as_u64() <= data["bytes_total"].as_u64());
        }
    }
    // A client connecting after the end gets the final event at once.
    let again = env.events(&id).await;
    assert_eq!(again.last().unwrap().1, *last);

    let (status, summary) = env
        .call("GET", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["state"], "ready");
    assert_eq!(summary["name"], "cap");
    assert_eq!(summary["packets"], last["packets"]);
    assert_eq!(summary["chunk_count"], paths.len());
    assert_eq!(summary["sources"], json!([run.to_str().unwrap()]));
    let first = summary["first_ts_us"].as_i64().unwrap();
    assert!((1_000_000_000_000_000..10_000_000_000_000_000).contains(&first));
    assert!(summary["last_ts_us"].as_i64().unwrap() > first);

    // Keyset pages of chunks.
    let (status, page) = env
        .call(
            "GET",
            &format!("/api/v1/sessions/{id}/chunks?limit=4"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 4);
    assert_eq!(page["total_estimate"], paths.len());
    assert_eq!(page["items"][0]["state"], "ok");
    assert_eq!(page["items"][0]["format"], "pcapng");
    let cursor = page["next_cursor"].as_str().unwrap();
    let (_, rest) = env
        .call(
            "GET",
            &format!("/api/v1/sessions/{id}/chunks?limit=1000&cursor={cursor}"),
            &Value::Null,
        )
        .await;
    assert_eq!(rest["items"].as_array().unwrap().len(), paths.len() - 4);
    assert_eq!(rest["next_cursor"], Value::Null);
    let (status, anomalies) = env
        .call(
            "GET",
            &format!("/api/v1/sessions/{id}/anomalies"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(anomalies["items"].is_array());

    // Rename, then a second session to page the list.
    let (status, renamed) = env
        .call(
            "PATCH",
            &format!("/api/v1/sessions/{id}"),
            &json!({ "name": " Renamed " }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(renamed["name"], "Renamed");
    let (status, _) = env
        .call(
            "PATCH",
            &format!("/api/v1/sessions/{id}"),
            &json!({ "name": "" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let second = env.import(&run).await;
    env.events(&second).await;
    let (_, page) = env
        .call("GET", "/api/v1/sessions?limit=1", &Value::Null)
        .await;
    assert_eq!(page["total_estimate"], 2);
    assert_eq!(page["items"][0]["id"], second.as_str());
    let cursor = page["next_cursor"].as_str().unwrap();
    let (_, page) = env
        .call(
            "GET",
            &format!("/api/v1/sessions?limit=1&cursor={cursor}"),
            &Value::Null,
        )
        .await;
    assert_eq!(page["items"][0]["id"], id.as_str());
    assert_eq!(page["next_cursor"], Value::Null);
}

#[tokio::test]
async fn cancelled_import_is_incomplete() {
    let env = Env::new(false, false, slow_ingest());
    let run = env.captures().join("slow");
    write_chunks(&run, "cap", 20);
    let id = env.import(&run).await;
    let (status, _) = env
        .call(
            "POST",
            &format!("/api/v1/sessions/{id}/cancel"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let events = env.events(&id).await;
    let (name, last) = events.last().unwrap();
    assert_eq!(name, "done");
    assert_eq!(last["state"], "incomplete");
    assert_eq!(
        catalog_state(&env, &id),
        netsift_store::SessionState::Incomplete
    );
    // Still browsable.
    let (status, page) = env
        .call(
            "GET",
            &format!("/api/v1/sessions/{id}/chunks"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(page["items"], json!([]));
}

#[tokio::test]
async fn warnings_are_streamed_while_the_import_runs() {
    let env = Env::new(false, false, slow_ingest());
    let run = env.captures().join("holed");
    let paths = write_chunks(&run, "cap", 10);
    std::fs::remove_file(&paths[2]).unwrap();
    let id = env.import(&run).await;
    let events = env.events(&id).await;
    let names: Vec<&str> = events.iter().map(|(n, _)| n.as_str()).collect();
    let warning = events
        .iter()
        .position(|(n, d)| n == "warning" && d["code"] == "missing_sequence")
        .unwrap_or_else(|| panic!("{names:?}"));
    // Published with the first progress, long before the end of reading.
    let last_progress = names.iter().rposition(|n| *n == "progress").unwrap();
    assert!(warning < last_progress, "{names:?}");
    assert_eq!(events[warning].1["id"], Value::Null);
    assert_eq!(events[warning].1["detail"]["first"], 3);
    assert_eq!(names.last(), Some(&"done"));
}

#[tokio::test]
async fn delete_removes_the_session_but_never_the_sources() {
    let env = Env::writable();
    let run = env.captures().join("keep");
    write_chunks(&run, "cap", 4);
    let before = snapshot(&run);
    let id = env.import(&run).await;
    env.events(&id).await;
    let session_dir = env.tmp.path().join("data/sessions").join(&id);
    assert!(session_dir.is_dir());

    let (status, body) = env
        .call("DELETE", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(body, Value::Null);
    assert!(!session_dir.exists());
    assert_eq!(snapshot(&run), before);
    let (status, _) = env
        .call("GET", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn running_import_cannot_be_deleted() {
    let env = Env::new(false, false, slow_ingest());
    let run = env.captures().join("busy");
    write_chunks(&run, "cap", 20);
    let id = env.import(&run).await;
    let (status, json) = env
        .call("DELETE", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    env.call(
        "POST",
        &format!("/api/v1/sessions/{id}/cancel"),
        &Value::Null,
    )
    .await;
    env.events(&id).await;
    let (status, _) = env
        .call("DELETE", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// Registers a session directly in the catalog (as another process would).
fn catalog_session(env: &Env, state: netsift_store::SessionState, detail: Option<&str>) -> String {
    let catalog = Catalog::open(env.tmp.path().join("data")).unwrap();
    let info = catalog.create("external", &[env.captures()], 0).unwrap();
    catalog.set_state(&info.id, state, detail).unwrap();
    info.id.to_string()
}

#[tokio::test]
async fn importing_sessions_outside_the_registry_cannot_be_deleted() {
    let env = Env::writable();
    let id = catalog_session(&env, netsift_store::SessionState::Importing, None);
    let (status, json) = env
        .call("DELETE", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["type"], "urn:netsift:problem:conflict");
    // Renaming does not disturb the import.
    let (status, json) = env
        .call(
            "PATCH",
            &format!("/api/v1/sessions/{id}"),
            &json!({ "name": "r" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "importing");
}

#[tokio::test]
async fn failure_details_never_reach_clients() {
    let env = Env::writable();
    let secret = "SQLite error: disk I/O error on /home/user/secret/session.db";
    let id = catalog_session(&env, netsift_store::SessionState::Failed, Some(secret));
    let (_, summary) = env
        .call("GET", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(summary["state"], "failed");
    assert_eq!(summary["state_detail"], sessions::FAILED_MESSAGE);
    let events = env.events(&id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, "failed");
    assert_eq!(events[0].1["message"], sessions::FAILED_MESSAGE);
    assert!(!format!("{summary}{events:?}").contains("secret"));

    // Known fixed texts pass, anything else attached to another state is dropped.
    let recovered = catalog_session(
        &env,
        netsift_store::SessionState::Incomplete,
        Some(netsift_engine::INTERRUPTED_DETAIL),
    );
    let (_, summary) = env
        .call(
            "GET",
            &format!("/api/v1/sessions/{recovered}"),
            &Value::Null,
        )
        .await;
    assert_eq!(summary["state_detail"], netsift_engine::INTERRUPTED_DETAIL);
    let other = catalog_session(&env, netsift_store::SessionState::Ready, Some(secret));
    let (_, summary) = env
        .call("GET", &format!("/api/v1/sessions/{other}"), &Value::Null)
        .await;
    assert_eq!(summary["state_detail"], Value::Null);
}

#[tokio::test]
async fn concurrent_imports_are_limited() {
    let env = Env::with_limit(false, false, slow_ingest(), 1);
    let run = env.captures().join("limit");
    write_chunks(&run, "cap", 20);
    let first = env.import(&run).await;
    let (status, json) = env
        .call(
            "POST",
            "/api/v1/sessions/import",
            &json!({ "path": run.to_str().unwrap() }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["type"], "urn:netsift:problem:too-many-imports");
    env.call(
        "POST",
        &format!("/api/v1/sessions/{first}/cancel"),
        &Value::Null,
    )
    .await;
    env.events(&first).await;
    assert!(env.state.wait_imports(IMPORT_GRACE).await);
    let second = env.import(&run).await;
    env.call(
        "POST",
        &format!("/api/v1/sessions/{second}/cancel"),
        &Value::Null,
    )
    .await;
    env.events(&second).await;
}

#[cfg(unix)]
#[tokio::test]
async fn browse_stays_inside_the_roots() {
    let env = Env::writable();
    let root = env.captures();
    std::fs::create_dir_all(root.join("b_dir/inner")).unwrap();
    std::fs::create_dir_all(root.join("a_dir")).unwrap();
    std::fs::write(root.join("file.pcap"), b"0123456789abcdef").unwrap();
    std::fs::write(root.join(".hidden"), b"x").unwrap();
    let secret = env.tmp.path().join("secret");
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::write(secret.join("passwords.txt"), b"x").unwrap();
    std::os::unix::fs::symlink(&secret, root.join("escape")).unwrap();
    std::os::unix::fs::symlink(root.join("a_dir"), root.join("inside_link")).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(root.join("special.sock")).unwrap();

    let (status, json) = env.call("GET", "/api/v1/fs/browse", &Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let listing: contract::BrowseResponse = serde_json::from_value(json).unwrap();
    assert_eq!(listing.path, root.to_str().unwrap());
    assert_eq!(listing.parent, None);
    assert_eq!(listing.roots, [root.to_str().unwrap()]);
    let names: Vec<(&str, bool, u64)> = listing
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.is_dir, e.size))
        .collect();
    assert_eq!(
        names,
        [
            ("a_dir", true, 0),
            ("b_dir", true, 0),
            ("inside_link", true, 0),
            ("file.pcap", false, 16)
        ]
    );

    let inner = root.join("b_dir/inner");
    let (status, json) = env
        .call(
            "GET",
            &format!("/api/v1/fs/browse?path={}", inner.display()),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["parent"], root.join("b_dir").to_str().unwrap());

    let traversal = format!("{}/b_dir/../..", root.display());
    let (status, _) = env
        .call(
            "GET",
            &format!("/api/v1/fs/browse?path={traversal}"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for path in [
        root.join("escape"),
        env.tmp.path().to_path_buf(),
        PathBuf::from("/"),
    ] {
        let (status, json) = env
            .call(
                "GET",
                &format!("/api/v1/fs/browse?path={}", path.display()),
                &Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", path.display());
        assert_eq!(json["type"], "urn:netsift:problem:forbidden");
    }
    // A symlink leading outside cannot be imported either.
    let (status, _) = env
        .call(
            "POST",
            "/api/v1/sessions/import/scan",
            &json!({ "path": root.join("escape").to_str().unwrap() }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn shutdown_ends_streams_and_cancels_imports() {
    let env = Env::new(false, false, slow_ingest());
    let run = env.captures().join("long");
    write_chunks(&run, "cap", 20);
    let id = env.import(&run).await;
    let app = env.app.clone();
    let uri = format!("/api/v1/sessions/{id}/events");
    let stream = tokio::spawn(async move {
        let res = app.oneshot(req("GET", &uri, &Value::Null)).await.unwrap();
        read(res).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    env.state.begin_shutdown();
    let (status, _, _) = tokio::time::timeout(Duration::from_secs(5), stream)
        .await
        .expect("the SSE stream did not end at shutdown")
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(env.state.wait_imports(IMPORT_GRACE).await);
    assert_eq!(
        catalog_state(&env, &id),
        netsift_store::SessionState::Incomplete
    );
    let (status, json) = env
        .call(
            "POST",
            "/api/v1/sessions/import",
            &json!({ "path": run.to_str().unwrap() }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
}

/// Minimal HTTP/1.1 exchange over a raw socket; returns the response head and body so far.
async fn raw_request(addr: std::net::SocketAddr, head: &str, body: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "{head}\r\nHost: {addr}\r\nAuthorization: {BEARER}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn serve_shutdown_is_bounded_with_open_streams() {
    let env = Env::new(false, false, slow_ingest());
    let run = env.captures().join("served");
    write_chunks(&run, "cap", 20);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let app = (env.app.clone(), Arc::clone(&env.state));
    let server = tokio::spawn(serve_with(listener, app, async {
        let _ = rx.await;
    }));

    let body = json!({ "path": run.to_str().unwrap() }).to_string();
    let response = raw_request(addr, "POST /api/v1/sessions/import HTTP/1.1", &body).await;
    assert!(response.starts_with("HTTP/1.1 202"), "{response}");
    let id = response
        .split("\"session_id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .to_owned();
    let events = tokio::spawn(async move {
        raw_request(
            addr,
            &format!("GET /api/v1/sessions/{id}/events HTTP/1.1"),
            "",
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = std::time::Instant::now();
    tx.send(()).unwrap();
    tokio::time::timeout(SHUTDOWN_GRACE + IMPORT_GRACE, server)
        .await
        .expect("serve did not stop")
        .unwrap()
        .unwrap();
    assert!(started.elapsed() < SHUTDOWN_GRACE + IMPORT_GRACE);
    let streamed = events.await.unwrap();
    assert!(streamed.starts_with("HTTP/1.1 200"), "{streamed}");
    assert!(streamed.contains("text/event-stream"));
    let catalog = Catalog::open(env.tmp.path().join("data")).unwrap();
    let sessions = catalog.list().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].state, netsift_store::SessionState::Incomplete);
}

#[tokio::test]
async fn unknown_routes_are_problem_json_404() {
    for uri in ["/api/v1/nope", "/elsewhere"] {
        let (status, headers, json) = send(get(uri)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
        assert_eq!(json["type"], "urn:netsift:problem:not-found");
    }
}

#[tokio::test]
async fn cors_allows_only_configured_origins() {
    let preflight = |origin: &'static str| {
        Request::builder()
            .method("OPTIONS")
            .uri("/api/v1/server-info")
            .header(header::ORIGIN, origin)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
            .body(Body::empty())
            .unwrap()
    };
    let (_, headers, _) = send(preflight("tauri://localhost")).await;
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "tauri://localhost"
    );
    let (_, headers, _) = send(preflight("http://evil.example")).await;
    assert!(headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
}

#[tokio::test]
async fn serve_binds_and_shuts_down() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, config(), async {
        let _ = rx.await;
    }));
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200"));
    tx.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn wrong_method_is_problem_json_405() {
    let req = Request::post("/api/v1/health").body(Body::empty()).unwrap();
    let (status, headers, json) = send(req).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
    assert_eq!(json["type"], "urn:netsift:problem:method-not-allowed");
}

#[test]
fn debug_never_prints_the_token() {
    let printed = format!("{:?}", config());
    assert!(!printed.contains("s3cret-token"));
    assert!(printed.contains("<redacted>"));
}

#[tokio::test]
async fn server_info_reports_the_geoip_database() {
    let env = Env::writable();
    let (status, json) = env.call("GET", "/api/v1/server-info", &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json["geoip"],
        json!({
            "status": "missing",
            "source": null,
            "built_at_us": null,
            "size_bytes": null,
            "installed_at_us": null,
        })
    );

    // Installed at the default location while the server runs (`./x.sh geoip`).
    let path = netsift_geo::default_path(&env.tmp.path().join("data"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    netsift_geo::test_util::MmdbBuilder::new()
        .network("8.8.8.0".parse().unwrap(), 24, "US")
        .write(&path)
        .unwrap();
    let (_, json) = env.call("GET", "/api/v1/server-info", &Value::Null).await;
    assert_eq!(json["geoip"]["status"], "available");
    assert_eq!(json["geoip"]["source"], "user");
    assert!(json["geoip"]["built_at_us"].is_i64());
    // The imports read the same file.
    assert_eq!(env.state.ingest_template.geoip_path.as_ref(), Some(&path));
}

#[tokio::test]
async fn server_info_reads_the_configured_fallback_geoip_path() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("bundle").join("country.mmdb");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"garbage").unwrap();
    let config = ApiConfig {
        data_dir: tmp.path().join("data"),
        geoip_fallback_path: Some(path.clone()),
        ..config()
    };
    let (app, state) = build(config, default_ingest_options());
    // The fallback is never handed to the engine: imports get the loaded database.
    assert_eq!(
        state.ingest_template.geoip_path,
        Some(netsift_geo::default_path(&tmp.path().join("data")))
    );
    let (status, _, json) = read(
        app.oneshot(req("GET", "/api/v1/server-info", &Value::Null))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["geoip"]["status"], "invalid");
}

#[tokio::test]
async fn monitor_counts_running_imports() {
    let env = Env::new(false, false, slow_ingest());
    let monitor = ServerMonitor(Arc::downgrade(&env.state));
    assert_eq!(monitor.running_imports(), 0);
    let run = env.captures().join("monitor");
    write_chunks(&run, "cap", 20);
    let id = env.import(&run).await;
    assert_eq!(monitor.running_imports(), 1);
    env.call(
        "POST",
        &format!("/api/v1/sessions/{id}/cancel"),
        &Value::Null,
    )
    .await;
    env.events(&id).await;
    assert!(env.state.wait_imports(IMPORT_GRACE).await);
    assert_eq!(monitor.running_imports(), 0);

    let Env { tmp, app, state } = env;
    drop((app, state));
    assert_eq!(monitor.running_imports(), 0);
    drop(tmp);
}

#[test]
fn recover_interrupted_marks_importing_sessions_incomplete() {
    let env = Env::writable();
    let importing = catalog_session(&env, netsift_store::SessionState::Importing, None);
    let ready = catalog_session(&env, netsift_store::SessionState::Ready, None);
    let data = env.tmp.path().join("data");
    assert_eq!(recover_interrupted(&data).unwrap(), vec![importing.clone()]);
    let catalog = Catalog::open(&data).unwrap();
    let state = |id: &str| {
        catalog
            .list()
            .unwrap()
            .into_iter()
            .find(|s| s.id.to_string() == id)
            .unwrap()
            .state
    };
    assert_eq!(state(&importing), netsift_store::SessionState::Incomplete);
    assert_eq!(state(&ready), netsift_store::SessionState::Ready);
    assert_eq!(recover_interrupted(&data).unwrap(), Vec::<String>::new());

    // A data directory that is a file: a clear error, no panic.
    let file = env.tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let err = recover_interrupted(&file).unwrap_err();
    assert!(err.to_string().contains("cannot open the catalog"), "{err}");
}

// ---------------------------------------------------------------------------------------------
// Append (ADR-040)

impl Env {
    async fn append(&self, id: &str, path: &Path) -> (StatusCode, Value) {
        self.call(
            "POST",
            &format!("/api/v1/sessions/{id}/append"),
            &json!({ "path": path.to_str().unwrap() }),
        )
        .await
    }

    fn range_files(&self, id: &str) -> Vec<PathBuf> {
        let dir = self
            .tmp
            .path()
            .join("data/sessions")
            .join(id)
            .join(netsift_api_core::range::RANGES_DIR);
        std::fs::read_dir(dir)
            .map(|e| e.flatten().map(|e| e.path()).collect())
            .unwrap_or_default()
    }
}

/// Copies `files` into `dir`.
fn copy_into(files: &[PathBuf], dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    for f in files {
        std::fs::copy(f, dir.join(f.file_name().unwrap())).unwrap();
    }
}

#[tokio::test]
async fn append_end_to_end_with_events_and_range_databases() {
    let env = Env::writable();
    let staging = env.tmp.path().join("staging");
    let files = write_chunks(&staging, "cap", 6);
    assert!(files.len() >= 4);
    let half = files.len() / 2;
    let run = env.captures().join("growing");
    copy_into(&files[..half], &run);
    let id = env.import(&run).await;
    let first = env.events(&id).await;
    let packets_before = first.last().unwrap().1["packets"].as_u64().unwrap();

    // A range database of the first part.
    let (status, summary) = env
        .call("GET", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    let from = summary["first_ts_us"].as_i64().unwrap();
    let to = summary["last_ts_us"].as_i64().unwrap();
    let ranged = format!(
        "/api/v1/sessions/{id}/open-ports?from_us={}&to_us={}",
        from + 1,
        to - 1
    );
    let (status, _) = env.call("GET", &ranged, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(env.range_files(&id), Vec::<PathBuf>::new());

    // Nothing new yet.
    let (status, json) = env.append(&id, &run).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["type"], "urn:netsift:problem:append-nothing-new");

    copy_into(&files[half..], &run);
    let (status, json) = env.append(&id, &run).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    assert_eq!(json["session_id"], id.as_str());
    let events = env.events(&id).await;
    let (name, last) = events.last().unwrap();
    assert_eq!(name, "done", "{events:?}");
    assert_eq!(last["state"], "ready");
    let added = last["packets"].as_u64().unwrap();
    assert!(added > 0);
    for (name, data) in &events {
        if name == "progress" {
            assert_eq!(data["chunk_count"], files.len() - half);
        }
    }
    // The previous range databases are gone.
    assert_eq!(env.range_files(&id), Vec::<PathBuf>::new());

    let (status, summary) = env
        .call("GET", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["state"], "ready");
    assert_eq!(summary["packets"], packets_before + added);
    assert_eq!(summary["chunk_count"], files.len());
    assert_eq!(summary["sources"], json!([run.to_str().unwrap()]));
    let (status, page) = env
        .call(
            "GET",
            &format!("/api/v1/sessions/{id}/chunks?limit=100"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let ids: Vec<u64> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, (0..files.len() as u64).collect::<Vec<_>>());
    // Views answer again, over the whole session.
    let (status, _) = env.call("GET", &ranged, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn refused_appends_are_problem_json_409() {
    let env = Env::writable();
    let run = env.captures().join("run");
    let files = write_chunks(&run, "cap", 4);
    let id = env.import(&run).await;
    env.events(&id).await;

    // Every chunk already there.
    let (status, json) = env.append(&id, &run).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json["type"], "urn:netsift:problem:append-nothing-new");
    assert!(json["title"].as_str().is_some_and(|t| !t.is_empty()));
    assert!(json.get("detail").is_none());
    // A capture of the same period: overlap, named by its file name only.
    let inside = env.captures().join("inside.pcapng");
    netsift_fixtures::write_file(&inside, &generate(Kind::Demo, 2, 3), &Encoding::pcapng())
        .unwrap();
    let (status, json) = env.append(&id, &inside).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json["type"], "urn:netsift:problem:append-overlap");
    assert_eq!(json["detail"], "inside.pcapng");
    assert_eq!(files.len() as u64, total_chunks(&env, &id).await);

    // Unknown session, path outside the roots, missing path.
    let (status, _) = env.append(UNKNOWN_ID, &run).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = env.append(&id, Path::new("/etc")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = env.append(&id, &env.captures().join("missing")).await;
    assert_ne!(status, StatusCode::ACCEPTED);

    // Importing and failed sessions take no chunks.
    let other = env.captures().join("later");
    write_chunks(&other, "later", 2);
    for state in [
        netsift_store::SessionState::Importing,
        netsift_store::SessionState::Failed,
    ] {
        let busy = catalog_session(&env, state, None);
        let (status, json) = env.append(&busy, &other).await;
        assert_eq!(status, StatusCode::CONFLICT, "{state}");
        assert_eq!(json["type"], "urn:netsift:problem:append-not-appendable");
    }
    assert_eq!(catalog_state(&env, &id), netsift_store::SessionState::Ready);
}

async fn total_chunks(env: &Env, id: &str) -> u64 {
    let (_, summary) = env
        .call("GET", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    summary["chunk_count"].as_u64().unwrap()
}

/// Polls the summary of a session until `done` holds (60 s at most).
async fn wait_summary(env: &Env, id: &str, done: impl Fn(&Value) -> bool) -> Value {
    let uri = format!("/api/v1/sessions/{id}");
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let (status, summary) = env.call("GET", &uri, &Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        if done(&summary) {
            return summary;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "condition never met: {summary}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Copies `files` into `dir` one by one, each modified after the previous one.
fn copy_in_order(files: &[PathBuf], dir: &Path, first_s: u64) {
    std::fs::create_dir_all(dir).unwrap();
    for (i, f) in files.iter().enumerate() {
        let to = dir.join(f.file_name().unwrap());
        std::fs::copy(f, &to).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&to)
            .unwrap()
            .set_modified(
                std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + first_s + i as u64),
            )
            .unwrap();
    }
}

#[tokio::test]
async fn import_and_watch_a_folder_end_to_end() {
    let env = Env::writable();
    let staging = env.tmp.path().join("staging");
    let files = write_chunks(&staging, "cap", 6);
    assert!(files.len() >= 5);
    let run = env.captures().join("live");
    copy_in_order(&files[..3], &run, 0);

    // The import reads the closed chunks only: the newest file is left to the watch.
    let (status, json) = env
        .call(
            "POST",
            "/api/v1/sessions/import",
            &json!({ "path": run.to_str().unwrap(), "watch": { "interval_s": 5 } }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    let id = json["session_id"].as_str().unwrap().to_owned();
    let (name, _) = env.events(&id).await.pop().unwrap();
    assert_eq!(name, "done");
    let summary = wait_summary(&env, &id, |s| s["watch"]["last_pass_us"].is_i64()).await;
    assert_eq!(summary["chunk_count"], 2);
    let watch = &summary["watch"];
    assert_eq!(watch["active"], true);
    assert_eq!(watch["path"], run.to_str().unwrap());
    assert_eq!(watch["interval_s"], 5);
    assert_eq!(watch["error"], Value::Null);
    assert_eq!(
        watch["open_file"],
        files[2].file_name().unwrap().to_str().unwrap()
    );

    // New chunks: every closed one is appended (the one already stable first, the others once
    // unchanged between two listings), the newest stays out.
    copy_in_order(&files[3..], &run, 10);
    let summary = wait_summary(&env, &id, |s| {
        s["chunk_count"] == files.len() - 1
            && s["state"] == "ready"
            && !s["watch"]["appending"].as_bool().unwrap()
    })
    .await;
    assert!(summary["watch"]["appends"].as_u64().unwrap() >= 1);
    assert_eq!(summary["chunk_count"], files.len() - 1);
    assert_eq!(summary["watch"]["chunks_added"], files.len() - 3);
    assert_eq!(summary["watch"]["pending"], 0);
    // The append published its events on the stream of the session.
    let (name, last) = env.events(&id).await.pop().unwrap();
    assert_eq!(name, "done");
    assert_eq!(last["state"], "ready");

    // A second watch of the session is refused; stopping forgets the watch.
    let watch_uri = format!("/api/v1/sessions/{id}/watch");
    let (status, json) = env
        .call(
            "POST",
            &watch_uri,
            &json!({ "path": run.to_str().unwrap() }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    let (status, _) = env.call("DELETE", &watch_uri, &Value::Null).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let summary = wait_summary(&env, &id, |_| true).await;
    assert!(summary.get("watch").is_none(), "{summary}");
    let (status, _) = env.call("DELETE", &watch_uri, &Value::Null).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Watching again, then the folder disappears: the watch stops with the error, the session
    // is intact.
    // Until the previous thread ends (at most one sleep slice), a new watch is refused.
    let body = json!({ "path": run.to_str().unwrap(), "interval_s": 5, "settle_s": 1 });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let json = loop {
        let (status, json) = env.call("POST", &watch_uri, &body).await;
        if status == StatusCode::ACCEPTED {
            break json;
        }
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert!(
            json["detail"].as_str().unwrap().contains("stopping"),
            "{json}"
        );
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(json["active"], true);
    assert_eq!(json["settle_s"], 1);
    wait_summary(&env, &id, |s| s["watch"]["last_pass_us"].is_i64()).await;
    std::fs::remove_dir_all(&run).unwrap();
    let summary = wait_summary(&env, &id, |s| s["watch"]["active"] == false).await;
    assert_eq!(summary["watch"]["error"]["code"], "folder-unavailable");
    assert_eq!(summary["watch"]["error"]["file"], Value::Null);
    assert_eq!(summary["state"], "ready");
    assert_eq!(summary["chunk_count"], files.len() - 1);

    // Deleting the session forgets its watch.
    let (status, _) = env
        .call("DELETE", &format!("/api/v1/sessions/{id}"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(env.state.watches.info(&id.parse().unwrap()).is_none());
}

#[tokio::test]
async fn finishing_a_watch_appends_the_last_chunk() {
    let env = Env::writable();
    let files = write_chunks(&env.tmp.path().join("staging"), "cap", 4);
    let n = files.len();
    let run = env.captures().join("finish");
    copy_in_order(&files[..n - 1], &run, 0);
    let id = env.import(&run).await;
    env.events(&id).await;
    let finish_uri = format!("/api/v1/sessions/{id}/watch/finish");
    // Without a watch running: nothing to finish.
    let (status, json) = env.call("POST", &finish_uri, &Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");

    // The capture wrote its last chunk and stopped: the newest file, never read by the watch.
    copy_in_order(&files[n - 1..], &run, 100);
    let settings = netsift_engine::watch::WatchSettings {
        poll: Duration::from_millis(100),
        finish_settle: Duration::from_millis(300),
        ..crate::watches::settings(netsift_api_core::contract::WatchOptions::default()).unwrap()
    };
    let session: netsift_store::SessionId = id.parse().unwrap();
    crate::watches::spawn(&env.state, &session, run.clone(), settings).unwrap();
    let last = files[n - 1].file_name().unwrap().to_str().unwrap();
    let summary = wait_summary(&env, &id, |s| s["watch"]["open_file"] == last).await;
    assert!(summary["watch"]["last_pass_us"].is_i64());
    assert_eq!(summary["watch"]["finishing"], false);
    assert_eq!(summary["chunk_count"], n - 1);

    let (status, json) = env.call("POST", &finish_uri, &Value::Null).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    assert_eq!(json["finishing"], true);
    assert_eq!(json["active"], true);
    // A summary reads the catalog entry before the watch: one read while the append ends can
    // show the watch ended with the entry still `importing`.
    let summary = wait_summary(&env, &id, |s| {
        s["watch"]["active"] == false && s["state"] != "importing"
    })
    .await;
    assert_eq!(summary["watch"]["error"], Value::Null);
    assert_eq!(summary["watch"]["finishing"], true);
    assert_eq!(summary["watch"]["chunks_added"], 1);
    assert_eq!(summary["chunk_count"], n);
    assert_eq!(summary["state"], "ready");
    // Finished: kept until removed, not finished twice.
    let (status, _) = env.call("POST", &finish_uri, &Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = env
        .call(
            "DELETE",
            &format!("/api/v1/sessions/{id}/watch"),
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let summary = wait_summary(&env, &id, |_| true).await;
    assert!(summary.get("watch").is_none(), "{summary}");
}

#[tokio::test]
async fn watch_requests_are_checked() {
    let env = Env::writable();
    let run = env.captures().join("run");
    let files = write_chunks(&run, "cap", 4);
    let id = env.import(&run).await;
    env.events(&id).await;
    let watch_uri = format!("/api/v1/sessions/{id}/watch");
    let path = run.to_str().unwrap();
    for (body, expected) in [
        (
            json!({ "path": path, "interval_s": 4 }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "path": path, "settle_s": 3601 }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "path": files[0].to_str().unwrap() }),
            StatusCode::BAD_REQUEST,
        ),
        (json!({ "path": "/etc" }), StatusCode::FORBIDDEN),
    ] {
        let (status, json) = env.call("POST", &watch_uri, &body).await;
        assert_eq!(status, expected, "{body} {json}");
    }
    // Sessions being imported or failed take no chunks.
    for state in [
        netsift_store::SessionState::Importing,
        netsift_store::SessionState::Failed,
    ] {
        let busy = catalog_session(&env, state, None);
        let (status, json) = env
            .call(
                "POST",
                &format!("/api/v1/sessions/{busy}/watch"),
                &json!({ "path": path }),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{state}");
        assert_eq!(json["type"], "urn:netsift:problem:append-not-appendable");
    }
    // An import that starts a watch needs a folder with a closed chunk, without subfolders or
    // groups.
    let lone = env.captures().join("lone");
    copy_into(&files[..1], &lone);
    for body in [
        json!({ "path": lone.to_str().unwrap(), "watch": {} }),
        json!({ "path": path, "watch": {}, "recursive": true }),
        json!({ "path": path, "watch": {}, "group_ids": [0] }),
        json!({ "path": files[0].to_str().unwrap(), "watch": {} }),
        json!({ "path": path, "watch": { "interval_s": 0 } }),
    ] {
        let (status, json) = env.call("POST", "/api/v1/sessions/import", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body} {json}");
    }

    // Server shutdown stops the watches.
    let (status, _) = env.call("POST", &watch_uri, &json!({ "path": path })).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    wait_summary(&env, &id, |s| s["watch"]["last_pass_us"].is_i64()).await;
    assert_eq!(env.state.watches.running_count(), 1);
    env.state.begin_shutdown();
    assert!(env.state.wait_imports(Duration::from_secs(10)).await);
    let info = env.state.watches.info(&id.parse().unwrap()).unwrap();
    assert!(!info.active);
    assert_eq!(info.error, None);
    assert_eq!(env.state.watches.running_count(), 0);

    // No watch starts once the server stops; one asked by an import says why.
    let other = catalog_session(&env, netsift_store::SessionState::Ready, None);
    let other: netsift_store::SessionId = other.parse().unwrap();
    crate::watches::spawn_after_import(
        &env.state,
        &other,
        run.clone(),
        crate::watches::settings(netsift_api_core::contract::WatchOptions::default()).unwrap(),
    );
    let info = env.state.watches.info(&other).unwrap();
    assert!(!info.active);
    assert_eq!(info.error.unwrap().code, "start-failed");
}

/// Cost of `GET /sessions?limit=1000` (P7.2, `docs/PERFORMANCE.md`): every summary opens its
/// session database. 1000 sessions created empty and marked ready (about 3 GiB in the temporary
/// directory); the first listing runs their end-of-import steps, the second reads their figures
/// again (their files changed), the next ones find them in the cache (P7.6).
/// `./x.sh test -p netsift-api sessions_list_cost --run-ignored only --no-capture`
#[tokio::test]
#[ignore = "measurement"]
async fn sessions_list_cost() {
    let n = 1000;
    let env = Env::writable();
    let catalog = Catalog::open(env.tmp.path().join("data")).unwrap();
    for i in 0..n {
        let info = catalog.create(&format!("s{i}"), &[], 0).unwrap();
        catalog
            .set_state(&info.id, netsift_store::SessionState::Ready, None)
            .unwrap();
    }
    let bytes: u64 = walk_size(&env.tmp.path().join("data"));
    eprintln!("{n} sessions, {} MiB on disk", bytes >> 20);
    for pass in ["first (steps run)", "second", "third", "fourth"] {
        let t = std::time::Instant::now();
        let (status, json) = env
            .call("GET", "/api/v1/sessions?limit=1000", &Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["items"].as_array().unwrap().len(), n);
        eprintln!("GET /sessions?limit=1000, {pass}: {:?}", t.elapsed());
    }
}

fn walk_size(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .flatten()
            .map(|e| match e.file_type() {
                Ok(t) if t.is_dir() => walk_size(&e.path()),
                _ => e.metadata().map_or(0, |m| m.len()),
            })
            .sum()
    })
}

/// The API refuses the device paths the capture layer never reads: both rules (in two crates that
/// do not depend on each other) agree on every form of Windows path.
#[test]
fn device_paths_are_refused_by_the_same_rule_as_the_capture_layer() {
    for raw in [
        r"C:\captures\a.pcap",
        "c:/captures",
        r"C:\caps\COM1.pcap",
        r"C:\caps\nul .txt",
        r"C:\caps\AUX.",
        r"C:\caps\LPT¹",
        r"C:\caps\CONSOLE.pcap",
        r"C:\caps\COM10",
        r"\\server\share\captures",
        r"\\server\share\CON",
        "//server/share/x",
        r"\\?\C:\captures",
        r"\\?\C:\caps\CON",
        r"\\?\C:",
        r"\\?\UNC\server\share\x",
        r"\\?\unc\server\share\NUL",
        r"\\?\Volume{0b1c}\x",
        r"\\?\Volume{0b1c}",
        r"\\?\GLOBALROOT\Device\Null",
        r"\\?\pipe\x",
        r"\\?\COM1",
        r"\\?\NUL",
        r"\\?\PhysicalDrive0",
        r"\\?\CONIN$",
        r"\\.\pipe\capture",
        "//./COM1",
        r"\??\C:\x",
        r"\\?/x",
        r"\captures",
        "/captures/CON",
        "captures",
        r"\\",
        "",
    ] {
        assert_eq!(
            netsift_api_core::fs::is_device_path(raw),
            netsift_capture::path::is_device_path(raw),
            "{raw}"
        );
    }
}

#[tokio::test]
async fn a_running_reanalysis_blocks_its_session_and_a_cancellation_changes_nothing() {
    let env = Env::new(false, false, slow_ingest());
    let run = env.captures().join("run");
    write_chunks(&run, "cap", 4);
    let id = env.import(&run).await;
    env.events(&id).await;
    let uri = format!("/api/v1/sessions/{id}");
    let (_, before) = env.call("GET", &uri, &Value::Null).await;

    let (status, json) = env
        .call("POST", &format!("{uri}/reanalyze"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    // One at a time, and nothing else writes the session meanwhile.
    let (status, json) = env
        .call("POST", &format!("{uri}/reanalyze"), &Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["type"], "urn:netsift:problem:reanalyze-busy");
    let (status, json) = env.append(&id, &run).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    let (status, json) = env
        .call(
            "POST",
            &format!("{uri}/watch"),
            &json!({ "path": run.to_str().unwrap() }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    let (status, json) = env.call("DELETE", &uri, &Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    // Nor a job that would keep its database open at the swap.
    for (path, body) in [
        ("exports/pcap", json!({ "scope": "session" })),
        ("reports", json!({ "kind": "summary", "lang": "en" })),
    ] {
        let (status, json) = env.call("POST", &format!("{uri}/{path}"), &body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {json}");
        assert_eq!(json["type"], "urn:netsift:problem:reanalyze-running");
    }
    // The session stays readable, with its own figures.
    let (status, summary) = env.call("GET", &uri, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["reanalyzing"], true, "{summary}");
    assert_eq!(summary["state"], "ready");
    assert_eq!(summary["packets"], before["packets"]);
    assert!(ServerMonitor(Arc::downgrade(&env.state)).running_imports() >= 1);

    env.call("POST", &format!("{uri}/cancel"), &Value::Null)
        .await;
    let events = env.events(&id).await;
    let (name, last) = events.last().unwrap();
    assert_eq!(name, "failed", "{events:?}");
    assert_eq!(last["cancelled"], true);
    let summary = wait_summary(&env, &id, |s| s.get("reanalyzing").is_none()).await;
    assert_eq!(summary["state"], "ready");
    assert_eq!(summary["packets"], before["packets"]);
    assert_eq!(summary["chunk_count"], before["chunk_count"]);
    let dir = env.tmp.path().join("data/sessions").join(&id);
    let left: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("reanalyze-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}
