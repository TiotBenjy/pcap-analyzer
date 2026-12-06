//! IBM MQ routes on a synthetic capture of two bursts ten minutes apart: the showcase (sixteen
//! connections, two TLS channels, traffic that is not IBM MQ), then one application putting a
//! message whose text holds markup and a bidirectional override (`netsift_fixtures::ibm_mq`).

use std::collections::HashSet;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use netsift_api_core::{ApiConfig, DEFAULT_MAX_IMPORTS};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::ibm_mq::wire::{Charset, IdSpec, MdSpec, OdSpec, Order, Tsh, seg};
use netsift_fixtures::ibm_mq::{self as fx, mq_hosts};
use netsift_fixtures::scenario::TcpOptions;
use netsift_fixtures::time::NS_PER_SEC;
use netsift_fixtures::{Encoding, Scenario, encode};
use netsift_store_core::Catalog;
use serde_json::Value;
use tower::ServiceExt;

use super::escape_text;

const TOKEN: &str = "ibm-mq-token";
/// Gap between the two bursts.
const BURST_GAP_NS: i64 = 600 * NS_PER_SEC;
/// Connections in clear text: the showcase, then one in the second burst.
const TOTAL: u64 = 17;
/// TLS sessions of the view (showcase).
const ENCRYPTED: u64 = 2;
/// Text of the message of the second burst.
const MARKUP: &str = "<script>alert(1)</script> \u{202e}txt.exe";

struct Env {
    tmp: tempfile::TempDir,
    app: Router,
    id: String,
    /// `[first, last]` packet time of each burst, microseconds.
    bursts: Vec<(i64, i64)>,
}

fn last_ts(sc: &Scenario) -> i64 {
    sc.packets().last().unwrap().ts_ns
}

/// One application on `TSH ` (UTF-8): initial data, MQCONN, MQPUT1 of `NOTES` with `text`.
fn markup_session(sc: &mut Scenario, text: &[u8]) {
    let order = Order::Little;
    let cs = Charset::Ascii;
    let mut s = sc.tcp_open(mq_hosts::app(), mq_hosts::qm1(), &TcpOptions::new(fx::PORT));
    let id = IdSpec::new("APP1.SVRCONN", "QM1").encode(order, cs);
    let t = Tsh::new(order, seg::INITIAL_DATA);
    s.client_send(&t.encode(&id));
    s.server_send(&t.encode(&id));
    let call = |ty: u8, body: &[u8]| {
        let mut data = fx::wire::api_header(order, 0, 0, 0, 0);
        data.extend_from_slice(body);
        Tsh::new(order, ty).encode(&data)
    };
    let conn = fx::wire::conn(order, "QM1", "notes-app", fx::MQAT_UNIX, cs);
    s.client_send(&call(seg::CONN, &conn));
    s.server_send(&call(seg::reply(seg::CONN), &[]));
    let mut put1 = OdSpec::queue("NOTES").encode(order, cs);
    put1.extend(MdSpec::datagram("noteuser", fx::MQAT_UNIX, "notes-app", 3).encode(order, cs));
    put1.extend(fx::wire::pmo(order, 1, 8, 0, cs));
    put1.extend(order.u32(u32::try_from(text.len()).unwrap()));
    put1.extend_from_slice(text);
    s.client_send(&call(seg::PUT1, &put1));
    s.server_send(&call(seg::reply(seg::PUT1), &[]));
    s.close();
}

impl Env {
    fn new() -> Self {
        let mut sc = Scenario::new();
        let mut bursts = Vec::new();
        let start = sc.now();
        fx::ibm_mq_showcase(&mut sc);
        bursts.push((start, last_ts(&sc)));
        sc.advance(BURST_GAP_NS);
        let start = sc.now();
        markup_session(&mut sc, MARKUP.as_bytes());
        bursts.push((start, last_ts(&sc)));
        let bursts = bursts
            .into_iter()
            .map(|(a, b)| (a / 1000, b / 1000))
            .collect();
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let captures = tmp.path().join("captures");
        std::fs::create_dir_all(&captures).unwrap();
        let path = captures.join("ibm_mq.pcap");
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
            tmp,
            app,
            id,
            bursts,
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

    fn burst(&self, i: usize) -> String {
        let (a, b) = self.bursts[i];
        format!("from_us={a}&to_us={b}")
    }

    fn whole(&self) -> String {
        format!(
            "from_us={}&to_us={}",
            self.bursts[0].0 - 5,
            self.bursts[1].1 + 5
        )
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

fn module(summary: &Value, id: &str) -> Value {
    summary["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .cloned()
        .unwrap_or(Value::Null)
}

fn total(json: &Value) -> u64 {
    json["total_estimate"].as_u64().unwrap()
}

#[tokio::test]
async fn counters_agree_between_list_stats_and_module() {
    let env = Env::new();
    let stats = env.ok("/ibm-mq/stats").await;
    assert_eq!(stats["connections"], TOTAL);
    assert_eq!(stats["message_connections"], 1);
    assert_eq!(stats["rejected"], 6);
    assert_eq!(stats["encrypted"], ENCRYPTED);
    assert_eq!(stats["unfollowed"], 0);
    assert_eq!(stats["reasons"][0]["rc"], 2035);
    assert_eq!(stats["reasons"][0]["name"], "NOT_AUTHORIZED");
    assert_eq!(total(&env.ok("/ibm-mq/connections?limit=1").await), TOTAL);
    assert_eq!(total(&env.ok("/ibm-mq/tls").await), ENCRYPTED);
    let summary = env.ok("/summary").await;
    assert_eq!(module(&summary, "ibmMq")["count"], TOTAL + ENCRYPTED);
    let signals: Vec<&str> = stats["signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        signals,
        vec![
            "cleartext-password",
            "system-channel",
            "admin-channel",
            "privileged-user",
            "public-qmgr",
            "auth-failures"
        ]
    );
    for s in stats["signals"].as_array().unwrap() {
        let kind = s["kind"].as_str().unwrap();
        let list = env.ok(&format!("/ibm-mq/connections?signal={kind}")).await;
        assert_eq!(total(&list), s["connections"].as_u64().unwrap(), "{kind}");
    }
    let creds = env.ok("/credentials?protocol=ibm-mq&limit=1").await;
    assert_eq!(total(&creds), 13);
    // The messages of the statistics are those of the list.
    let messages = total(&env.ok("/ibm-mq/messages").await);
    let sum = ["messages_put", "messages_get", "messages_transmit"]
        .iter()
        .map(|k| stats[*k].as_u64().unwrap())
        .sum::<u64>();
    assert_eq!(messages, sum);
    let queues = total(&env.ok("/ibm-mq/queues").await);
    assert_eq!(stats["queues"].as_u64(), Some(queues));
    assert_eq!(
        stats["queue_managers"].as_u64(),
        Some(total(&env.ok("/ibm-mq/queue-managers").await))
    );
}

#[tokio::test]
async fn lists_never_carry_a_password() {
    let env = Env::new();
    for rel in [
        "/ibm-mq/connections?limit=100",
        "/ibm-mq/queue-managers",
        "/ibm-mq/queues",
        "/ibm-mq/messages?limit=200",
        "/ibm-mq/signals",
        "/ibm-mq/stats",
        "/ibm-mq/tls",
    ] {
        let (_, raw) = env.get(rel).await;
        let text = raw.to_string();
        assert!(!text.contains("-fixture"), "{rel}: {text}");
        assert!(!text.contains("-fixt"), "{rel}: {text}");
        assert!(!text.contains("\"password\":"), "{rel}");
    }
}

#[tokio::test]
async fn detail_carries_the_password_and_the_transcript() {
    let env = Env::new();
    let first = env.ok("/ibm-mq/connections?limit=1").await["items"][0].clone();
    assert_eq!(first["channel"], "APP1.SVRCONN");
    assert_eq!(first["login"], "accepted");
    assert_eq!(first["signals"], serde_json::json!(["cleartext-password"]));
    let flow = first["flow_id"].as_i64().unwrap();
    let detail = env.ok(&format!("/ibm-mq/connections/{flow}")).await;
    assert_eq!(detail["connection"], first);
    assert_eq!(detail["password"], "mq-fixture");
    assert_eq!(detail["client_version"], "9.4.0.0");
    assert_eq!(detail["platform"], "java");
    assert_eq!(detail["objects"].as_array().unwrap().len(), 2);
    let catalog = Catalog::open(env.tmp.path().join("data")).unwrap();
    let session = catalog
        .open_session(
            &env.id.parse().unwrap(),
            netsift_store_core::OpenMode::ReadOnly,
        )
        .unwrap();
    let stored = netsift_store_messaging::ibm_mq::connection_detail(session.conn(), flow)
        .unwrap()
        .unwrap();
    let typed = super::detail_info(stored);
    assert_eq!(typed.password.as_deref(), Some("mq-fixture"));
    assert!(!format!("{typed:?}").contains("mq-fixture"));
    let ops = env
        .ok(&format!("/ibm-mq/connections/{flow}/operations"))
        .await;
    assert_eq!(total(&ops), 10);
    let only = env
        .ok(&format!("/ibm-mq/connections/{flow}/operations?call=134"))
        .await;
    assert_eq!(total(&only), 2, "MQPUT");
    // Row ids follow the arrival order of the shards: left out.
    let mut items = ops["items"].clone();
    for item in items.as_array_mut().unwrap() {
        item.as_object_mut().unwrap().remove("id");
    }
    insta::assert_json_snapshot!("app_transcript", items);
    for missing in ["/ibm-mq/connections/999999", "/ibm-mq/connections/abc"] {
        let (status, _) = env.get(missing).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    }
}

#[tokio::test]
async fn queue_managers_queues_messages_and_tls() {
    let env = Env::new();
    let qmgrs = env.all("/ibm-mq/queue-managers", 1).await;
    let first = &qmgrs[0];
    assert_eq!(first["qmgr"], "QM1");
    assert_eq!(first["server"]["ip"], "192.168.1.45");
    let cloud = qmgrs.iter().find(|q| q["qmgr"] == "QMCLOUD").unwrap();
    assert_eq!(cloud["public"], true);
    let by_qmgr = env
        .ok("/ibm-mq/connections?qmgr=QM1&server=192.168.1.45&server_port=1414")
        .await;
    assert_eq!(total(&by_qmgr), first["connections"].as_u64().unwrap());

    let queues = env.all("/ibm-mq/queues", 2).await;
    let names: Vec<&str> = queues.iter().map(|q| q["name"].as_str().unwrap()).collect();
    assert!(
        names.contains(&"ORDERS.IN") && names.contains(&"INVOICES"),
        "{names:?}"
    );
    let orders = queues.iter().find(|q| q["name"] == "ORDERS.IN").unwrap();
    assert_eq!(orders["puts"], 4);
    assert_eq!(orders["formats"][0]["format"], "MQSTR");
    let in_qm2 = env.ok("/ibm-mq/queues?qmgr=QM2").await;
    assert_eq!(in_qm2["items"][0]["name"], "INVOICES");

    let invoices = env.ok("/ibm-mq/messages?queue=INVOICES").await;
    assert_eq!(total(&invoices), 2);
    assert_eq!(invoices["items"][0]["message"]["dir"], "transmit");
    assert_eq!(
        invoices["items"][0]["message"]["data"]["text"],
        "invoice 1001"
    );
    // EBCDIC decoded at import with the descriptor's CCSID.
    let payroll = env.ok("/ibm-mq/messages?queue=PAYROLL.REQUEST").await;
    assert_eq!(
        payroll["items"][0]["message"]["data"]["text"],
        "PAY RUN 2026 12"
    );
    // Markup stays text; the bidirectional override is escaped.
    let notes = env.ok("/ibm-mq/messages?queue=NOTES").await;
    assert_eq!(
        notes["items"][0]["message"]["data"]["text"],
        "<script>alert(1)</script> \\u{202e}txt.exe"
    );
    let bulk = env.ok("/ibm-mq/messages?queue=ORDERS.BULK").await;
    let data = &bulk["items"][0]["message"]["data"];
    assert_eq!(
        (
            data["len"].as_u64(),
            data["truncated"].as_bool(),
            data["excerpt_len"].as_u64()
        ),
        (Some(2600), Some(true), Some(444))
    );
    assert_eq!(bulk["items"][0]["message"]["seen"], 2600);
    let gets = env.ok("/ibm-mq/messages?dir=get").await;
    assert_eq!(total(&gets), 2);
    let users = env.ok("/ibm-mq/messages?user=invsync").await;
    assert_eq!(total(&users), 2);

    let tls = env.ok("/ibm-mq/tls").await;
    let rows: Vec<(&str, &str)> = tls["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["channel"].as_str().unwrap(),
                t["reason"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(rows, [("APP1.SVRCONN", "port"), ("TO.QM2", "sni")]);
    assert_eq!(total(&env.ok("/ibm-mq/tls?q=qm2").await), 1);
}

#[tokio::test]
async fn filters_validation() {
    let env = Env::new();
    assert_eq!(
        total(&env.ok("/ibm-mq/connections?login=rejected").await),
        6
    );
    assert_eq!(total(&env.ok("/ibm-mq/connections?kind=message").await), 1);
    assert_eq!(
        total(
            &env.ok("/ibm-mq/connections?channel=SYSTEM.ADMIN.SVRCONN")
                .await
        ),
        1
    );
    assert_eq!(total(&env.ok("/ibm-mq/connections?user=mqm").await), 1);
    assert_eq!(total(&env.ok("/ibm-mq/connections?q=bulk").await), 1);
    for bad in [
        "/ibm-mq/connections?login=maybe",
        "/ibm-mq/connections?kind=channel",
        "/ibm-mq/connections?signal=loud",
        "/ibm-mq/connections?server=192.168.1.45",
        "/ibm-mq/connections?cursor=zz",
        "/ibm-mq/queues?cursor=zz",
        "/ibm-mq/queue-managers?cursor=zz",
        "/ibm-mq/messages?dir=up",
        "/ibm-mq/connections/1/operations?call=999",
        "/ibm-mq/stats?from_us=10&to_us=1",
    ] {
        let (status, json) = env.get(bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {json}");
    }
}

#[tokio::test]
async fn ranges_overlap_points_and_whole_session() {
    let env = Env::new();
    let range = env.burst(1);
    let stats = env.ok(&format!("/ibm-mq/stats?{range}")).await;
    assert_eq!(stats["connections"], 1);
    assert_eq!(stats["encrypted"], 0);
    let summary = env.ok(&format!("/summary?{range}")).await;
    let m = module(&summary, "ibmMq");
    assert_eq!(
        (m["count"].as_u64(), m["scope"].as_str()),
        (Some(1), Some("range"))
    );
    let messages = env.ok(&format!("/ibm-mq/messages?{range}")).await;
    assert_eq!(total(&messages), 1);
    let queues = env.ok(&format!("/ibm-mq/queues?{range}")).await;
    assert_eq!(queues["items"][0]["name"], "NOTES");
    let empty = env.ok("/ibm-mq/stats?from_us=1&to_us=2").await;
    assert_eq!(empty["connections"], 0);
    let whole = env.whole();
    for rel in [
        "/ibm-mq/stats",
        "/ibm-mq/connections",
        "/ibm-mq/queue-managers",
        "/ibm-mq/queues",
        "/ibm-mq/messages",
        "/ibm-mq/signals",
        "/ibm-mq/tls",
    ] {
        let plain = env.ok(rel).await;
        let ranged = env.ok(&format!("{rel}?{whole}")).await;
        assert_eq!(plain, ranged, "{rel}");
    }
}

#[tokio::test]
async fn pages_have_no_duplicate_nor_gap() {
    let env = Env::new();
    let all = env.all("/ibm-mq/connections", 4).await;
    assert_eq!(all.len() as u64, TOTAL);
    let ids: HashSet<i64> = all.iter().map(|c| c["flow_id"].as_i64().unwrap()).collect();
    assert_eq!(ids.len() as u64, TOTAL);
    let messages = env.all("/ibm-mq/messages", 3).await;
    assert_eq!(
        messages.len() as u64,
        total(&env.ok("/ibm-mq/messages").await)
    );
    let times: Vec<i64> = messages
        .iter()
        .map(|m| m["ts_us"].as_i64().unwrap())
        .collect();
    assert!(times.windows(2).all(|w| w[0] <= w[1]));
    let queues = env.all("/ibm-mq/queues", 1).await;
    let keys: HashSet<(String, String)> = queues
        .iter()
        .map(|q| (q["qmgr"].to_string(), q["name"].to_string()))
        .collect();
    assert_eq!(keys.len(), queues.len());
    assert_eq!(queues.len() as u64, total(&env.ok("/ibm-mq/queues").await));
}

#[test]
fn escape_rules() {
    assert_eq!(escape_text("a\tb\r\nc"), "a\tb\nc");
    assert_eq!(escape_text("a\x01b"), "a\\x01b");
    assert_eq!(escape_text("x\u{200b}y"), "x\\u{200b}y");
}
