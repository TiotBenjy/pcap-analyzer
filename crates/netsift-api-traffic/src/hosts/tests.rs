//! Route tests of the Hosts view (traffic sections), on an imported synthetic capture.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::scenario::{DnsExchange, FtpLogin, HttpGet};
use netsift_fixtures::{Encoding, Host, Scenario, encode};
use netsift_geo::test_util::MmdbBuilder;
use netsift_store_core::Catalog;
use serde_json::Value;
use tower::ServiceExt;

const TOKEN: &str = "hosts-token";
const SECOND_US: i64 = 1_000_000;

struct Env {
    _tmp: tempfile::TempDir,
    app: Router,
    id: String,
    /// Start of the FTP exchange, after a minute of silence (µs).
    ftp_us: i64,
}

fn client() -> Host {
    Host::v4([0x08, 0, 0x27, 0, 0, 0x10], [192, 168, 1, 10])
}
fn resolver() -> Host {
    Host::v4([0x02, 0, 0x5e, 0, 0, 0x01], [192, 168, 1, 1])
}
fn web() -> Host {
    Host::v4([0x02, 0, 0x5e, 0, 0, 0x50], [81, 0, 0, 80])
}
fn ftp() -> Host {
    Host::v4([0x02, 0, 0x5e, 0, 0, 0x21], [192, 168, 1, 2])
}
fn v6(last: u16) -> Host {
    Host::v6(
        [0x02, 0, 0x5e, 0, 0x06, u8::try_from(last).unwrap()],
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last),
    )
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let captures = tmp.path().join("captures");
        std::fs::create_dir_all(&captures).unwrap();
        let geoip = tmp.path().join("country.mmdb");
        MmdbBuilder::new()
            .network(IpAddr::V4(Ipv4Addr::new(81, 0, 0, 0)), 8, "FR")
            .write(&geoip)
            .unwrap();
        let config = netsift_api_testkit::config(TOKEN, data.clone(), vec![captures.clone()], true);
        let app = netsift_api_testkit::app(config, crate::routes());

        let mut sc = Scenario::new();
        sc.dns(
            client(),
            resolver(),
            &DnsExchange::a("www.example.test", [81, 0, 0, 80]),
        );
        sc.http_get(client(), web(), &HttpGet::default());
        sc.udp(v6(10), v6(1), 40_000, 5_000, &[0x41; 300]);
        sc.udp(v6(1), v6(10), 5_000, 40_000, &[0x42; 30]);
        sc.advance(60_000_000_000);
        let ftp_us = sc.now() / 1000;
        sc.ftp_login(client(), ftp(), &FtpLogin::default());
        let path = captures.join("hosts.pcap");
        std::fs::write(&path, encode(sc.packets(), &Encoding::pcap()).unwrap()).unwrap();
        let options = IngestOptions {
            name: Some("hosts".to_owned()),
            geoip_path: Some(geoip),
            ..IngestOptions::default()
        };
        let report = ingest(
            &Catalog::open(&data).unwrap(),
            &path,
            &options,
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap();
        Self {
            _tmp: tmp,
            app,
            id: report.session.to_string(),
            ftp_us,
        }
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let uri = format!("/api/v1/sessions/{}{path}", self.id);
        let req = Request::get(&uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn ok(&self, path: &str) -> Value {
        let (status, json) = self.get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}: {json}");
        json
    }
}

fn ips(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["endpoint"]["ip"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn the_list_filters_sorts_and_pages() {
    let env = Env::new();
    let all = env.ok("/hosts").await;
    assert_eq!(all["total_estimate"], 6);
    // The client talks to everyone: the most bytes.
    assert_eq!(ips(&all)[0], "192.168.1.10");
    let first = &all["items"][0];
    assert_eq!(first["macs"], serde_json::json!(["08:00:27:00:00:10"]));
    assert!(first["bytes_sent"].as_u64().unwrap() > 0);

    let by_address = env.ok("/hosts?sort=address&limit=4").await;
    assert_eq!(
        ips(&by_address),
        ["192.168.1.1", "192.168.1.10", "192.168.1.2", "2001:db8::1"]
    );
    let cursor = by_address["next_cursor"].as_str().unwrap();
    let next = env
        .ok(&format!("/hosts?sort=address&limit=4&cursor={cursor}"))
        .await;
    assert_eq!(ips(&next), ["2001:db8::a", "81.0.0.80"]);
    assert!(next["next_cursor"].is_null());

    let fr = env.ok("/hosts?country=fr").await;
    assert_eq!(ips(&fr), ["81.0.0.80"]);
    assert_eq!(fr["items"][0]["endpoint"]["country"], "FR");
    let none = env.ok("/hosts?country=none&category=private").await;
    assert_eq!(none["total_estimate"], 3);
    let named = env.ok("/hosts?q=2001:DB8").await;
    assert_eq!(named["total_estimate"], 2);

    for bad in [
        "/hosts?country=FRA",
        "/hosts?category=nope",
        "/hosts?sort=size",
    ] {
        let (status, _) = env.get(bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let long = "x".repeat(300);
    assert_eq!(
        env.get(&format!("/hosts?q={long}")).await.0,
        StatusCode::BAD_REQUEST
    );

    let stats = env.ok("/hosts/stats").await;
    assert_eq!(stats["hosts"], 6);
    assert_eq!(
        stats["categories"][0],
        serde_json::json!({"category": "private", "count": 3})
    );
    assert_eq!(
        stats["countries"][0],
        serde_json::json!({"country": null, "count": 5})
    );
    assert_eq!(
        stats["countries"][1],
        serde_json::json!({"country": "FR", "count": 1})
    );
}

#[tokio::test]
async fn the_sections_of_a_host() {
    let env = Env::new();
    let s = env.ok("/hosts/192.168.1.10").await;
    assert_eq!(s["host"]["endpoint"]["category"], "private");
    assert_eq!(s["peers"], 3);
    assert_eq!(s["flows_initiated"], 3);
    assert_eq!(s["flows_received"], 0);
    assert_eq!(s["roles"], serde_json::json!([]));
    let resolver = env.ok("/hosts/192.168.1.1").await;
    assert_eq!(resolver["roles"], serde_json::json!(["dns"]));

    // IPv6, raw or percent-encoded.
    let v6 = env.ok("/hosts/2001:db8::a").await;
    assert!(v6["host"]["bytes_sent"].as_u64().unwrap() > 0);
    assert_eq!(env.ok("/hosts/2001%3Adb8%3A%3Aa").await, v6);
    assert_eq!(env.get("/hosts/10.9.9.9").await.0, StatusCode::NOT_FOUND);
    assert_eq!(env.get("/hosts/not-an-ip").await.0, StatusCode::BAD_REQUEST);

    let t = env.ok("/hosts/192.168.1.10/timeline").await;
    let sent: Vec<u64> = t["sent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert!(sent.len() <= 120 && sent.len() >= 100, "{}", sent.len());
    assert!(sent.iter().sum::<u64>() > 0);
    // The FTP exchange is in the last buckets, the HTTP one in the first.
    assert!(sent[0] > 0 && *sent.last().unwrap() > 0);
    assert!(t["bucket_us"].as_i64().unwrap() > 0);
    let few = env.ok("/hosts/192.168.1.10/timeline?points=10").await;
    assert_eq!(few["sent"].as_array().unwrap().len(), 10);

    let p = env.ok("/hosts/192.168.1.10/peers?limit=2").await;
    assert_eq!(p["total"], 3);
    assert_eq!(p["peers"].as_array().unwrap().len(), 2);
    // The HTTP server sent the most (a PNG body).
    assert_eq!(p["peers"][0]["endpoint"]["ip"], "81.0.0.80");
    assert!(
        p["peers"][0]["protocols"]
            .as_array()
            .unwrap()
            .contains(&Value::from("http"))
    );

    let web = env.ok("/hosts/81.0.0.80/services").await;
    assert_eq!(web["ports_total"], 1);
    assert_eq!(web["ports"][0]["port"], 80);
    assert_eq!(web["ports"][0]["clients"], 1);
    assert_eq!(web["roles"], serde_json::json!(["http"]));
    assert!(
        web["server_protocols"]
            .as_array()
            .unwrap()
            .contains(&Value::from("http"))
    );
    let laptop = env.ok("/hosts/192.168.1.10/services").await;
    assert_eq!(laptop["ports_total"], 0);
    let client_protocols = laptop["client_protocols"].as_array().unwrap();
    assert!(client_protocols.contains(&Value::from("dns")));
    assert!(client_protocols.contains(&Value::from("ftp")));
}

#[tokio::test]
async fn credentials_of_a_host_and_a_time_range() {
    let env = Env::new();
    let creds = env.ok("/credentials?host=192.168.1.10").await;
    assert_eq!(creds["total_estimate"], 1);
    assert_eq!(creds["items"][0]["protocol"], "ftp");
    assert_eq!(
        env.ok("/credentials?host=192.168.1.2").await["total_estimate"],
        1
    );
    assert_eq!(
        env.ok("/credentials?host=192.168.1.1").await["total_estimate"],
        0
    );
    assert_eq!(
        env.get("/credentials?host=nope").await.0,
        StatusCode::BAD_REQUEST
    );

    // From the FTP exchange on: only its two hosts.
    let range = format!(
        "from_us={}&to_us={}",
        env.ftp_us,
        env.ftp_us + 3_600 * SECOND_US
    );
    let list = env.ok(&format!("/hosts?{range}&sort=address")).await;
    assert_eq!(ips(&list), ["192.168.1.10", "192.168.1.2"]);
    let s = env.ok(&format!("/hosts/192.168.1.10?{range}")).await;
    assert_eq!(
        (s["peers"].as_u64(), s["flows_initiated"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(
        env.get(&format!("/hosts/81.0.0.80?{range}")).await.0,
        StatusCode::NOT_FOUND
    );
    let t = env
        .ok(&format!("/hosts/192.168.1.10/timeline?{range}"))
        .await;
    assert_eq!(t["start_us"].as_i64().unwrap(), env.ftp_us);
    let peers = env.ok(&format!("/hosts/192.168.1.10/peers?{range}")).await;
    assert_eq!(peers["total"], 1);
    assert_eq!(peers["peers"][0]["endpoint"]["ip"], "192.168.1.2");
    let creds = env
        .ok(&format!("/credentials?host=192.168.1.10&{range}"))
        .await;
    assert_eq!(creds["total_estimate"], 1);
    // Before the session: nothing.
    let early = "from_us=0&to_us=1000";
    assert_eq!(
        env.ok(&format!("/hosts?{early}")).await["total_estimate"],
        0
    );
    let t = env
        .ok(&format!("/hosts/192.168.1.10/timeline?{early}"))
        .await;
    assert_eq!(t["sent"], serde_json::json!([]));
}
