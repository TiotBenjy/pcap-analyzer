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
    assert!(
        probes
            .iter()
            .any(|p| p["wildcard"] == true && p["ssid"] == "")
    );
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

#[tokio::test]
async fn time_range_keeps_the_rows_that_overlap_it() {
    let env = Env::new();
    // The direct station links are the last frames of the showcase.
    let links = env.all("/wifi/client-links").await;
    let from = links
        .iter()
        .map(|l| l["first_ts_us"].as_i64().unwrap())
        .min()
        .unwrap();
    let range = format!("from_us={from}&to_us={}", from + 10_000_000);

    let counts = env.ok(&format!("/wifi/counts?{range}")).await;
    assert_eq!(counts["access_points"], 0);
    assert_eq!(counts["probe_requests"], 0);
    assert_eq!(counts["client_links"], env.counts.client_links);
    // The laptop and the phone also probed earlier: only their links overlap the range.
    assert_eq!(counts["broadcast"], 0);

    let aps = env.all(&format!("/wifi/access-points?{range}")).await;
    assert_eq!(aps.len(), 0, "{aps:?}");
    let ranged = env.all(&format!("/wifi/client-links?{range}")).await;
    assert_eq!(ranged.len() as u64, env.counts.client_links);
    // Folded rows keep the counters of the whole session.
    assert!(ranged.iter().all(|l| l["frames"] == 2));
}

#[tokio::test]
async fn search_matches_ssid_vendor_and_address() {
    let env = Env::new();
    let by_ssid = env.all("/wifi/access-points?q=homenet").await;
    assert_eq!(by_ssid.len(), 1);
    assert_eq!(by_ssid[0]["ssid"], "HomeNet");
    let by_vendor = env.all("/wifi/access-points?q=cisco").await;
    assert_eq!(by_vendor.len(), 1);
    let probes = env.all("/wifi/probe-requests?q=cafe").await;
    assert_eq!(probes.len(), 1);
    let links = env.all("/wifi/client-links?mac=00:1B:21:77:88:99").await;
    assert_eq!(links.len() as u64, env.counts.client_links);
    let hidden = env.all("/wifi/access-points?q=lab-hidden").await;
    assert_eq!(
        hidden.len(),
        1,
        "the probe response names the hidden network"
    );
}

#[tokio::test]
async fn invalid_parameters_are_rejected() {
    let env = Env::new();
    let long = "x".repeat(600);
    for (rel, detail) in [
        (format!("/wifi/access-points?q={long}"), Some("q: too long")),
        ("/wifi/access-points?sort=nope".to_owned(), None),
        ("/wifi/broadcast?cursor=zz".to_owned(), None),
        ("/wifi/counts?from_us=10&to_us=1".to_owned(), None),
        (
            "/wifi/access-points?encryption=5".to_owned(),
            Some("encryption: rank from 0 (open) to 4 (wpa3)"),
        ),
        (
            "/wifi/client-links?mac=nope".to_owned(),
            Some("mac: not a MAC address"),
        ),
        (
            format!("/wifi/client-links?mac={long}"),
            Some("mac: not a MAC address"),
        ),
        (
            "/wifi/client-links?mac=00:1b:21:77:88".to_owned(),
            Some("mac: not a MAC address"),
        ),
    ] {
        let uri = format!("/api/v1/sessions/{}{rel}", env.id);
        let req = Request::get(&uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let res = env.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{rel}");
        if let Some(detail) = detail {
            let bytes = axum::body::to_bytes(res.into_body(), 64 * 1024)
                .await
                .unwrap();
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["detail"], detail, "{rel}: {json}");
        }
    }
}

#[tokio::test]
async fn mac_filter_accepts_dashes() {
    let env = Env::new();
    let links = env.all("/wifi/client-links?mac=00-1B-21-77-88-99").await;
    assert_eq!(links.len() as u64, env.counts.client_links);
    let empty = env.all("/wifi/client-links?mac=").await;
    assert_eq!(empty.len() as u64, env.counts.client_links);
}

/// Follows the cursors of `rel` with pages of `limit` rows.
async fn paged(env: &Env, rel: &str, limit: u32) -> Vec<Value> {
    let sep = if rel.contains('?') { '&' } else { '?' };
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..50 {
        let next = cursor
            .as_ref()
            .map_or_else(String::new, |c| format!("&cursor={c}"));
        let page = env.ok(&format!("{rel}{sep}limit={limit}{next}")).await;
        let items = page["items"].as_array().unwrap();
        assert!(items.len() <= limit as usize);
        out.extend(items.iter().cloned());
        match page["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => return out,
        }
    }
    panic!("{rel}: pagination did not end");
}

#[tokio::test]
async fn lists_page_through_their_cursor() {
    let env = Env::new();
    for list in [
        "/wifi/access-points",
        "/wifi/broadcast",
        "/wifi/client-links",
        "/wifi/probe-requests",
    ] {
        for sort in ["frames", "first_seen", "last_seen"] {
            let rel = format!("{list}?sort={sort}");
            let full = env.all(&rel).await;
            assert!(full.len() >= 2, "{rel}");
            assert_eq!(paged(&env, &rel, 2).await, full, "{rel}");
        }
    }
    // Access points sorted by beacons + probe responses (the generated frames_total column).
    let aps = paged(&env, "/wifi/access-points?sort=frames", 2).await;
    let totals: Vec<u64> = aps
        .iter()
        .map(|a| a["beacons"].as_u64().unwrap() + a["probe_responses"].as_u64().unwrap())
        .collect();
    assert!(totals.windows(2).all(|w| w[0] >= w[1]), "{totals:?}");
    assert_eq!(totals.first(), Some(&4)); // three beacons and a probe response
}

#[tokio::test]
async fn probe_requests_have_unique_ids() {
    let env = Env::new();
    let probes = env.all("/wifi/probe-requests").await;
    let mut ids: Vec<i64> = probes.iter().map(|p| p["id"].as_i64().unwrap()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), probes.len());
}
