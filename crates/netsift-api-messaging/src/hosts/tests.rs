//! Route test of the messaging part of the host page, on an imported synthetic capture.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::mqtt::{mqtt_hosts, sensor_session};
use netsift_fixtures::{Encoding, Scenario, encode};
use netsift_store_core::Catalog;
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "host-messaging-token";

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
async fn mqtt_connections_by_role() {
    let tmp = tempfile::TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let captures = tmp.path().join("captures");
    std::fs::create_dir_all(&captures).unwrap();
    let app = netsift_api_testkit::app(
        netsift_api_testkit::config(TOKEN, data.clone(), vec![captures.clone()], true),
        crate::routes(),
    );
    let mut sc = Scenario::new();
    sensor_session(
        &mut sc,
        mqtt_hosts::sensor(),
        mqtt_hosts::broker(),
        "secret",
    );
    let path = captures.join("mqtt.pcap");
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

    let (status, broker) = get(&app, &format!("{base}/192.168.1.40/messaging")).await;
    assert_eq!(status, StatusCode::OK, "{broker}");
    let row = &broker["activity"][0];
    assert_eq!(
        (row["view"].as_str(), row["protocol"].as_str()),
        (Some("mqtt"), Some("mqtt"))
    );
    assert_eq!(
        (row["role"].as_str(), row["unit"].as_str()),
        (Some("server"), Some("connections"))
    );
    assert_eq!(
        (row["count"].as_u64(), row["peers"].as_u64()),
        (Some(1), Some(1))
    );
    let (_, sensor) = get(&app, &format!("{base}/192.168.1.60/messaging")).await;
    assert_eq!(sensor["activity"][0]["role"], "client");
    let (_, early) = get(
        &app,
        &format!("{base}/192.168.1.60/messaging?from_us=0&to_us=1"),
    )
    .await;
    assert_eq!(early["activity"], json!([]));
    assert_eq!(
        get(&app, &format!("{base}/x/messaging")).await.0,
        StatusCode::BAD_REQUEST
    );
}
