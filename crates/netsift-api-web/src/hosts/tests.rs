//! Route test of the « DNS et web » section of the host page, on an imported synthetic capture.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::scenario::{DnsExchange, HttpGet, TlsHandshake};
use netsift_fixtures::{Encoding, Host, Scenario, encode};
use netsift_store_core::Catalog;
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "host-web-token";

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
async fn dns_http_and_tls_of_a_host() {
    let tmp = tempfile::TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let captures = tmp.path().join("captures");
    std::fs::create_dir_all(&captures).unwrap();
    let app = netsift_api_testkit::app(
        netsift_api_testkit::config(TOKEN, data.clone(), vec![captures.clone()], true),
        crate::routes(),
    );
    let client = Host::v4([0x02, 0, 0, 0, 0, 0x10], [192, 168, 1, 10]);
    let resolver = Host::v4([0x02, 0, 0, 0, 0, 0x01], [192, 168, 1, 1]);
    let web = Host::v4([0x02, 0, 0, 0, 0, 0x50], [81, 0, 0, 80]);
    let mut sc = Scenario::new();
    sc.dns(
        client,
        resolver,
        &DnsExchange::a("www.example.test", [81, 0, 0, 80]),
    );
    sc.dns(
        client,
        resolver,
        &DnsExchange::a("www.example.test", [81, 0, 0, 80]).with_id(7),
    );
    sc.http_get(client, web, &HttpGet::default());
    sc.tls_handshake(client, web, &TlsHandshake::new("secure.example.test"));
    let path = captures.join("web.pcap");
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

    let (status, w) = get(&app, &format!("{base}/192.168.1.10/web")).await;
    assert_eq!(status, StatusCode::OK, "{w}");
    assert_eq!(
        (w["dns_queries"].as_u64(), w["dns_names"].as_u64()),
        (Some(2), Some(1))
    );
    assert_eq!(
        w["asked"],
        json!([{"name": "www.example.test", "count": 2, "errors": 0, "types": ["A"]}])
    );
    assert_eq!(
        w["http_requested"],
        json!([{"name": "www.example.test", "count": 1}])
    );
    assert_eq!(
        w["tls_requested"],
        json!([{"name": "secure.example.test", "count": 1}])
    );
    let roles: Vec<(&str, &str, u64)> = w["activity"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["protocol"].as_str().unwrap(),
                a["role"].as_str().unwrap(),
                a["count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        roles,
        [
            ("dns", "client", 2),
            ("http", "client", 1),
            ("tls", "client", 1)
        ]
    );
    assert_eq!(w["activity"][0]["view"], "dns");
    assert_eq!(w["activity"][0]["unit"], "messages");

    let (_, server) = get(&app, &format!("{base}/81.0.0.80/web")).await;
    assert_eq!(
        server["resolved"],
        json!([{"name": "www.example.test", "proto": "dns", "count": 2}])
    );
    assert_eq!(
        server["http_served"],
        json!([{"name": "www.example.test", "count": 1}])
    );
    assert_eq!(
        server["tls_served"],
        json!([{"name": "secure.example.test", "count": 1}])
    );
    let (_, r) = get(&app, &format!("{base}/192.168.1.1/web")).await;
    assert_eq!(r["activity"][0]["role"], "server");

    // A range before the session, an invalid address.
    let (_, early) = get(&app, &format!("{base}/192.168.1.10/web?from_us=0&to_us=1")).await;
    assert_eq!(
        (early["dns_queries"].as_u64(), early["activity"].clone()),
        (Some(0), json!([]))
    );
    assert_eq!(
        get(&app, &format!("{base}/nope/web")).await.0,
        StatusCode::BAD_REQUEST
    );
}
