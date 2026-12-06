//! Route test of the « Fichiers » section of the host page, on an imported synthetic capture.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::scenario::{FtpLogin, HttpGet};
use netsift_fixtures::{Encoding, Host, Scenario, encode};
use netsift_store_core::Catalog;
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "host-files-token";

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let req = Request::get(uri)
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 24)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn files_and_sessions_of_a_host() {
    let tmp = tempfile::TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let captures = tmp.path().join("captures");
    std::fs::create_dir_all(&captures).unwrap();
    let app = netsift_api_testkit::app(
        netsift_api_testkit::config(TOKEN, data.clone(), vec![captures.clone()], true),
        crate::routes(),
    );
    let client = Host::v4([0x02, 0, 0, 0, 0, 0x10], [192, 168, 1, 10]);
    let web = Host::v4([0x02, 0, 0, 0, 0, 0x50], [81, 0, 0, 80]);
    let ftp = Host::v4([0x02, 0, 0, 0, 0, 0x21], [192, 168, 1, 2]);
    let mut sc = Scenario::new();
    sc.http_get(client, web, &HttpGet::default());
    sc.ftp_login(client, ftp, &FtpLogin::default());
    let path = captures.join("files.pcap");
    std::fs::write(&path, encode(sc.packets(), &Encoding::pcap()).unwrap()).unwrap();
    let report = ingest(
        &Catalog::open(&data).unwrap(),
        &path,
        &IngestOptions::default(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap();
    let base = format!("/api/v1/sessions/{}/hosts", report.session);

    let (status, f) = get(&app, &format!("{base}/192.168.1.10/files")).await;
    assert_eq!(status, StatusCode::OK, "{f}");
    assert_eq!(
        (f["images"].as_u64(), f["others"].as_u64()),
        (Some(1), Some(0))
    );
    assert!(f["bytes"].as_u64().unwrap() > 0);
    let recent = &f["recent"][0];
    assert_eq!(recent["mime"], "image/png");
    assert_eq!(recent["client"]["ip"], "192.168.1.10");
    assert_eq!(recent["server"]["ip"], "81.0.0.80");
    assert_eq!(recent["source"], "http");
    assert_eq!(
        recent["file_name"].as_str().unwrap().rsplit('.').next(),
        Some("png")
    );
    assert_eq!(f["activity"][0]["view"], "ftp");
    assert_eq!(f["activity"][0]["role"], "client");
    assert_eq!(f["activity"][0]["unit"], "sessions");

    // The server sent it: the same file on its page.
    let (_, server) = get(&app, &format!("{base}/81.0.0.80/files")).await;
    assert_eq!(server["images"], 1);
    assert_eq!(server["activity"], json!([]));
    let (_, early) = get(
        &app,
        &format!("{base}/192.168.1.10/files?from_us=0&to_us=1"),
    )
    .await;
    assert_eq!(
        (early["images"].as_u64(), early["recent"].clone()),
        (Some(0), json!([]))
    );
    assert_eq!(
        get(&app, &format!("{base}/x/files")).await.0,
        StatusCode::BAD_REQUEST
    );
}
