//! Route test of the « Couche liaison » section of the host page, on an imported synthetic capture.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::{Encoding, Host, Scenario, encode};
use netsift_store_core::Catalog;
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "host-local-token";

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
async fn macs_with_vendor_and_arp_activity() {
    let tmp = tempfile::TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let captures = tmp.path().join("captures");
    std::fs::create_dir_all(&captures).unwrap();
    let app = netsift_api_testkit::app(
        netsift_api_testkit::config(TOKEN, data.clone(), vec![captures.clone()], true),
        crate::routes(),
    );
    // A VirtualBox interface (08:00:27, IEEE MA-L) asking for its gateway.
    let laptop = Host::v4([0x08, 0, 0x27, 0, 0, 0x10], [192, 168, 1, 10]);
    let gateway = Host::v4([0x02, 0, 0x5e, 0, 0, 0x01], [192, 168, 1, 1]);
    let mut sc = Scenario::new();
    sc.arp_exchange(laptop, gateway);
    sc.udp(laptop, gateway, 40_000, 53, &[0x41; 40]);
    let path = captures.join("local.pcap");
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

    let (status, l) = get(&app, &format!("{base}/192.168.1.10/local")).await;
    assert_eq!(status, StatusCode::OK, "{l}");
    let mac = &l["macs"][0];
    assert_eq!(mac["address"]["mac"], "08:00:27:00:00:10");
    assert_eq!(mac["address"]["kind"], "unicast");
    assert!(
        mac["address"]["vendor"].as_str().unwrap().contains("PCS"),
        "{mac}"
    );
    assert_eq!(mac["registry"], "ma-l");
    assert_eq!(
        (mac["in_packets"].as_bool(), mac["in_arp"].as_bool()),
        (Some(true), Some(true))
    );
    assert_eq!(l["activity"][0]["protocol"], "arp");
    assert_eq!(l["activity"][0]["role"], "sender");

    // The gateway's address is locally administered: no vendor.
    let (_, g) = get(&app, &format!("{base}/192.168.1.1/local")).await;
    assert_eq!(g["macs"][0]["address"]["local"], true);
    assert_eq!(g["macs"][0]["address"]["vendor"], Value::Null);
    let (_, early) = get(
        &app,
        &format!("{base}/192.168.1.10/local?from_us=0&to_us=1"),
    )
    .await;
    assert_eq!(early["activity"], json!([]));
    assert_eq!(early["macs"].as_array().unwrap().len(), 1);
    assert_eq!(
        get(&app, &format!("{base}/x/local")).await.0,
        StatusCode::BAD_REQUEST
    );
}
