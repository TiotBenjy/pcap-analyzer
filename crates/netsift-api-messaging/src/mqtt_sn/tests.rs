//! MQTT-SN routes on a synthetic capture: the showcase (discovery, sleeping sensor, actuator,
//! forwarded nodes, connectionless beacon, refusals, gateway on port 10000, a session picked up,
//! a rogue gateway id), then the sensor's periodic rounds (`netsift_fixtures::mqtt_sn`).

use std::collections::HashSet;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use netsift_api_core::{ApiConfig, DEFAULT_MAX_IMPORTS};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::mqtt_sn;
use netsift_fixtures::time::NS_PER_SEC;
use netsift_fixtures::{Encoding, Scenario, encode};
use netsift_store_core::Catalog;
use serde_json::Value;
use tower::ServiceExt;

const TOKEN: &str = "mqtt-sn-token";

struct Env {
    _tmp: tempfile::TempDir,
    app: Router,
    id: String,
    /// First and last packet time, microseconds.
    span: (i64, i64),
}

impl Env {
    fn new() -> Self {
        let mut sc = Scenario::new();
        let start = sc.now();
        mqtt_sn::mqtt_sn_showcase(&mut sc);
        for round in 0..2 {
            sc.advance(30 * NS_PER_SEC);
            mqtt_sn::mqtt_sn_round(&mut sc, round);
        }
        let end = sc.packets().last().unwrap().ts_ns;
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let captures = tmp.path().join("captures");
        std::fs::create_dir_all(&captures).unwrap();
        let path = captures.join("mqtt-sn.pcap");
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
            span: (start / 1000, end / 1000),
        }
    }

    async fn get(&self, rel: &str) -> (StatusCode, Value) {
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
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn ok(&self, rel: &str) -> Value {
        let (status, json) = self.get(rel).await;
        assert_eq!(status, StatusCode::OK, "{rel}: {json}");
        json
    }

    /// Every item of a list, following its cursors with `limit`.
    async fn all(&self, rel: &str, limit: u32) -> Vec<Value> {
        let sep = if rel.contains('?') { '&' } else { '?' };
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let c = cursor.map_or(String::new(), |c| format!("&cursor={c}"));
            let page = self.ok(&format!("{rel}{sep}limit={limit}{c}")).await;
            items.extend(page["items"].as_array().unwrap().iter().cloned());
            match page["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => return items,
            }
        }
    }
}

fn total(json: &Value) -> u64 {
    json["total_estimate"].as_u64().unwrap()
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
async fn counters_agree_between_lists_stats_and_module() {
    let env = Env::new();
    let stats = env.ok("/mqtt/sn/stats").await;
    let sessions = stats["sessions"].as_u64().unwrap();
    assert!(sessions >= 10, "{stats}");
    assert_eq!(total(&env.ok("/mqtt/sn/sessions?limit=1").await), sessions);
    assert_eq!(
        total(&env.ok("/mqtt/sn/clients?limit=1").await),
        stats["clients"].as_u64().unwrap()
    );
    assert_eq!(
        total(&env.ok("/mqtt/sn/topics?limit=1").await),
        stats["topics"].as_u64().unwrap()
    );
    assert_eq!(stats["public_gateways"], 1);
    assert_eq!(stats["connectionless"], 1);
    assert_eq!(stats["forwarded_clients"], 2);
    assert_eq!(stats["unfollowed"], 0);
    // MQTT-SN alone does not dim the MQTT tab: sessions and discovery aggregates are counted.
    let discovery = total(&env.ok("/mqtt/sn/discovery?limit=1").await);
    let summary = env.ok("/summary").await;
    assert_eq!(module(&summary, "mqtt")["count"], sessions + discovery);
    let kinds: Vec<&str> = stats["signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        ["public-gateway", "connectionless", "gateway-id-conflict"]
    );
    for s in stats["signals"].as_array().unwrap() {
        let kind = s["kind"].as_str().unwrap();
        if kind == "connectionless" {
            let list = env.ok(&format!("/mqtt/sn/sessions?signal={kind}")).await;
            assert_eq!(total(&list), s["count"].as_u64().unwrap(), "{kind}");
        }
    }
    let signals = env.ok("/mqtt/sn/signals").await;
    assert_eq!(signals.as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn filters_detail_and_validation() {
    let env = Env::new();
    let connectionless = env.ok("/mqtt/sn/sessions?kind=connectionless").await;
    assert_eq!(total(&connectionless), 1);
    let rejected = env.ok("/mqtt/sn/sessions?result=rejected").await;
    assert_eq!(total(&rejected), 1);
    assert_eq!(rejected["items"][0]["client_id"], "zb-node-b");
    assert_eq!(rejected["items"][0]["node_id"], "7a31");
    let sensor = env.ok("/mqtt/sn/sessions?client=id:sensor-node-17").await;
    assert!(total(&sensor) >= 2);
    let first = &sensor["items"][0];
    assert_eq!(first["sleeps"], 2);
    assert_eq!(first["end"], "reconnect");
    let sid = first["id"].as_i64().unwrap();
    let detail = env.ok(&format!("/mqtt/sn/sessions/{sid}")).await;
    assert_eq!(detail["cycles"].as_array().unwrap().len(), 2);
    assert_eq!(detail["cycles"][0]["delivered"], 2);
    assert_eq!(detail["will"]["topic"], "plant/sensors/17/status");
    assert_eq!(detail["will"]["payload"]["text"], "offline");
    let sources: HashSet<&str> = detail["registry"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["source"].as_str().unwrap())
        .collect();
    assert_eq!(sources, HashSet::from(["client", "gateway"]));
    let transcript = env
        .ok(&format!("/mqtt/sn/sessions/{sid}/messages?type=publish"))
        .await;
    assert_eq!(total(&transcript), 8);
    // Row ids follow the arrival order at the writer, which depends on the shards.
    let mut items = transcript["items"].clone();
    for m in items.as_array_mut().unwrap() {
        m.as_object_mut().unwrap().remove("id");
    }
    insta::assert_json_snapshot!("sensor_transcript", items);
    // The gateway on port 10000 and the gateway filter of the messages.
    let gw = env
        .ok("/mqtt/sn/messages?gateway=192.168.1.51&gateway_port=10000")
        .await;
    assert_eq!(total(&gw), 1);
    assert_eq!(gw["items"][0]["peer"]["client_id"], "meter-12");
    let predefined = env.ok("/mqtt/sn/messages?topic_type=predefined").await;
    assert_eq!(total(&predefined), 4);
    let qos = env.ok("/mqtt/sn/messages?qos=-1").await;
    assert_eq!(total(&qos), 4);
    let unresolved = env.ok("/mqtt/sn/topics?type=unresolved").await;
    // Ids 42 (refused), 3 (picked up) and 11 (delivered before the first round CONNECT).
    assert_eq!(total(&unresolved), 3);
    let gateways = env.ok("/mqtt/sn/gateways").await;
    let lan = &gateways["items"][0];
    assert_eq!(lan["gateway"]["ip"], "192.168.1.50");
    assert_eq!(lan["id_conflict"], true);
    assert_eq!(lan["gw_ids"], serde_json::json!([7]));
    let disc = env
        .ok("/mqtt/sn/discovery?gateway=192.168.1.99&gateway_port=1884")
        .await;
    assert_eq!(total(&disc), 1);
    // 404 and 400.
    assert_eq!(
        env.get("/mqtt/sn/sessions/999999").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.get("/mqtt/sn/sessions/abc").await.0,
        StatusCode::NOT_FOUND
    );
    for bad in [
        "/mqtt/sn/sessions?kind=bad",
        "/mqtt/sn/sessions?result=bad",
        "/mqtt/sn/sessions?end=bad",
        "/mqtt/sn/sessions?signal=bad",
        "/mqtt/sn/sessions?client=nope",
        "/mqtt/sn/sessions?gateway=192.168.1.50",
        "/mqtt/sn/sessions?cursor=bad",
        "/mqtt/sn/messages?qos=3",
        "/mqtt/sn/messages?dir=up",
        "/mqtt/sn/messages?topic_type=bad",
        "/mqtt/sn/topics?type=bad",
        "/mqtt/sn/sessions/1/messages?type=bad",
    ] {
        assert_eq!(env.get(bad).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn pages_and_ranges() {
    let env = Env::new();
    for list in [
        "/mqtt/sn/sessions",
        "/mqtt/sn/clients",
        "/mqtt/sn/gateways",
        "/mqtt/sn/discovery",
        "/mqtt/sn/topics",
        "/mqtt/sn/messages",
    ] {
        let whole = env.ok(list).await;
        let paged = env.all(list, 2).await;
        assert_eq!(paged.len() as u64, total(&whole), "{list}");
        let distinct: HashSet<String> = paged.iter().map(Value::to_string).collect();
        assert_eq!(distinct.len(), paged.len(), "{list}");
        // A range covering the capture gives the same result as no range.
        let (a, b) = env.span;
        let covered = env
            .ok(&format!("{list}?from_us={}&to_us={}", a - 5, b + 5))
            .await;
        assert_eq!(total(&covered), total(&whole), "{list}");
    }
    // The first two seconds: the discovery only, no session.
    let (a, _) = env.span;
    let early = format!("from_us={a}&to_us={}", a + 200_000);
    assert_eq!(
        total(&env.ok(&format!("/mqtt/sn/sessions?{early}")).await),
        0
    );
    assert!(total(&env.ok(&format!("/mqtt/sn/discovery?{early}")).await) > 0);
    let stats = env.ok(&format!("/mqtt/sn/stats?{early}")).await;
    assert_eq!(stats["sessions"], 0);
    assert!(stats["searchgw"].as_u64().unwrap() > 0);
    // Messages are point records; a session overlapping the range keeps its whole counters.
    let sensor = env
        .ok("/mqtt/sn/sessions?client=id:sensor-node-17&limit=1")
        .await;
    let s = &sensor["items"][0];
    let first = s["first_ts_us"].as_i64().unwrap();
    let narrow = format!("from_us={first}&to_us={}", first + 100_000);
    let in_range = env
        .ok(&format!(
            "/mqtt/sn/sessions?client=id:sensor-node-17&{narrow}"
        ))
        .await;
    assert_eq!(in_range["items"][0]["publish_c2g"], s["publish_c2g"]);
    let sid = s["id"].as_i64().unwrap();
    let part = env
        .ok(&format!("/mqtt/sn/sessions/{sid}/messages?{narrow}"))
        .await;
    let whole = env.ok(&format!("/mqtt/sn/sessions/{sid}/messages")).await;
    assert!(total(&part) < total(&whole));
}
