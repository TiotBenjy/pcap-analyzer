//! Wi-Fi routes on a synthetic 802.11 capture (`netsift_fixtures::wifi`): four access points,
//! probe requests (named and wildcard), broadcast senders and direct station links.

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use netsift_api_core::{ApiConfig, DEFAULT_MAX_IMPORTS};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::wifi::{self, WifiShowcaseCounts};
use netsift_fixtures::{Encoding, Scenario, encode};
use netsift_store_core::Catalog;
use serde_json::Value;
use tower::ServiceExt;

const TOKEN: &str = "wifi-token";

struct Env {
    _tmp: tempfile::TempDir,
    app: Router,
    id: String,
    counts: WifiShowcaseCounts,
}

impl Env {
    fn new() -> Self {
        let mut sc = Scenario::new();
        let counts = wifi::wifi_showcase(&mut sc);

        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let captures = tmp.path().join("captures");
        std::fs::create_dir_all(&captures).unwrap();
        let path = captures.join("wifi.pcap");
        std::fs::write(&path, encode(sc.packets(), &Encoding::pcap()).unwrap()).unwrap();
        let catalog = Catalog::open(&data).unwrap();
        let id = ingest(
            &catalog,
            &path,
            &IngestOptions::default(),
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap()
        .session
        .to_string();
        let config = ApiConfig {
            token: TOKEN.to_owned(),
            data_dir: data,
            captures_roots: vec![captures],
            read_only: true,
            cors_origins: vec![HeaderValue::from_static("tauri://localhost")],
            allow_any_path: false,
            max_imports: DEFAULT_MAX_IMPORTS,
            geoip_fallback_path: None,
        };
        let app =
            netsift_api_testkit::app(config, crate::routes().merge(netsift_api_traffic::routes()));
        Self {
            _tmp: tmp,
            app,
            id,
            counts,
        }
    }

    async fn ok(&self, rel: &str) -> Value {
        let uri = format!("/api/v1/sessions/{}{rel}", self.id);
        let req = Request::get(&uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status, StatusCode::OK, "{rel}: {json}");
        json
    }

    async fn all(&self, rel: &str) -> Vec<Value> {
        let sep = if rel.contains('?') { '&' } else { '?' };
        self.ok(&format!("{rel}{sep}limit=100")).await["items"]
            .as_array()
            .unwrap()
            .clone()
    }
}

fn module(summary: &Value, id: &str) -> Value {
    summary["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .cloned()
        .unwrap_or(Value::Null)
}

#[tokio::test]
async fn counts_match_the_four_sub_tabs() {
    let env = Env::new();
    let n = env.counts;
    let counts = env.ok("/wifi/counts").await;
    assert_eq!(counts["access_points"], n.access_points);
    assert_eq!(counts["probe_requests"], n.probe_requests);
    assert_eq!(counts["broadcast"], n.broadcast);
    assert_eq!(counts["client_links"], n.client_links);

    // The sidebar badge is the sum of the four sub-tabs.
    let summary = env.ok("/summary").await;
    let total = n.access_points + n.probe_requests + n.broadcast + n.client_links;
    assert_eq!(module(&summary, "wifi")["count"], total);
}

#[tokio::test]
async fn access_points_carry_ssid_channel_and_encryption() {
    let env = Env::new();
    let aps = env.all("/wifi/access-points").await;
    assert_eq!(aps.len() as u64, env.counts.access_points);
    let corp = aps
        .iter()
        .find(|a| a["ssid"] == "Corp-Secure")
        .expect("Corp-Secure beacon");
    assert_eq!(corp["channel"], 36);
    assert_eq!(corp["encryption"], "wpa3");
    assert_eq!(corp["beacons"], 3);
    assert!(
        corp["bssid"]["vendor"]
            .as_str()
            .is_some_and(|v| v.contains("Cisco"))
    );
    assert_eq!(corp["bssid"]["kind"], "unicast");
    assert!(aps.iter().any(|a| a["encryption"] == "open"));
    assert!(aps.iter().any(|a| a["encryption"] == "wep"));
}

#[tokio::test]
async fn probe_requests_include_a_wildcard() {
    let env = Env::new();
    let probes = env.all("/wifi/probe-requests").await;
    assert_eq!(probes.len() as u64, env.counts.probe_requests);
    assert!(probes.iter().any(|p| p["wildcard"] == true && p["ssid"] == ""));
    let home = probes
        .iter()
        .find(|p| p["ssid"] == "HomeNet")
        .expect("HomeNet probe");
    assert_eq!(home["count"], 2);
}

#[tokio::test]
async fn broadcast_and_client_links_are_listed() {
    let env = Env::new();
    let broadcast = env.all("/wifi/broadcast").await;
    assert_eq!(broadcast.len() as u64, env.counts.broadcast);
    let links = env.all("/wifi/client-links").await;
    assert_eq!(links.len() as u64, env.counts.client_links);
    assert!(links.iter().all(|l| l["frames"].as_u64().unwrap() >= 1));
}

#[tokio::test]
async fn encryption_filter_narrows_access_points() {
    let env = Env::new();
    let open = env.all("/wifi/access-points?encryption=0").await;
    assert!(open.iter().all(|a| a["encryption"] == "open"));
    assert_eq!(open.len(), 1);
}
