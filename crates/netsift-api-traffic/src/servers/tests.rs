use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use netsift_api_core::{ApiConfig, DEFAULT_MAX_IMPORTS};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::Scenario;
use netsift_fixtures::scenario::DnsExchange;
use netsift_fixtures::scenarios::hosts;
use netsift_fixtures::servers::{DhcpLease, servers_showcase};
use netsift_fixtures::{Encoding, encode};
use netsift_store_core::Catalog;
use serde_json::Value;
use tower::ServiceExt;

const TOKEN: &str = "servers-token";

struct Env {
    _tmp: tempfile::TempDir,
    data: PathBuf,
    captures: PathBuf,
    app: Router,
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let captures = tmp.path().join("captures");
        std::fs::create_dir_all(&captures).unwrap();
        let config = ApiConfig {
            token: TOKEN.to_owned(),
            data_dir: data.clone(),
            captures_roots: vec![captures.clone()],
            read_only: true,
            cors_origins: vec![HeaderValue::from_static("tauri://localhost")],
            allow_any_path: false,
            max_imports: DEFAULT_MAX_IMPORTS,
            geoip_fallback_path: None,
        };
        let app = netsift_api_testkit::app(config, crate::routes());
        Self {
            _tmp: tmp,
            data,
            captures,
            app,
        }
    }

    fn import(&self, sc: &Scenario) -> String {
        let path = self.captures.join("servers.pcap");
        std::fs::write(&path, encode(sc.packets(), &Encoding::pcap()).unwrap()).unwrap();
        let options = IngestOptions {
            name: Some("servers".to_owned()),
            ..IngestOptions::default()
        };
        let catalog = Catalog::open(&self.data).unwrap();
        ingest(&catalog, &path, &options, &CancelToken::new(), &mut |_| {})
            .unwrap()
            .session
            .to_string()
    }

    async fn get(&self, uri: &str) -> (StatusCode, Value) {
        let req = Request::get(uri)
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
}

fn role<'a>(json: &'a Value, name: &str) -> &'a Value {
    json["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["role"] == name)
        .unwrap_or_else(|| panic!("role {name} missing in {json}"))
}

fn kinds(server: &Value) -> Vec<&str> {
    server["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect()
}

/// Acceptance fixture of `docs/specs/servers.md`: a DNS responder and a DHCP server.
fn dns_and_dhcp() -> Scenario {
    let mut sc = Scenario::new();
    sc.dns(
        hosts::workstation(),
        hosts::router(),
        &DnsExchange::a("example.test", [192, 0, 2, 1]),
    );
    let lease = DhcpLease {
        xid: 42,
        client_mac: [2, 0, 0x5e, 0x10, 0, 0x40],
        address: [192, 168, 1, 40].into(),
        hostname: Some("tablet".to_owned()),
        lease_time: 3600,
        router: [192, 168, 1, 1].into(),
        dns: vec![[192, 168, 1, 1].into()],
    };
    sc.dhcp_dora(hosts::router(), &lease);
    sc
}

#[tokio::test]
async fn dns_and_dhcp_cards_are_populated_and_ldap_is_empty() {
    let env = Env::new();
    let id = env.import(&dns_and_dhcp());
    let (status, json) = env.get(&format!("/api/v1/sessions/{id}/servers")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["analyzed"], true);
    let order: Vec<&str> = json["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["role"].as_str().unwrap())
        .collect();
    assert_eq!(
        order,
        [
            "dns", "dhcp", "ldap", "ntp", "kerberos", "smb", "http", "mqtt", "ibm_mq"
        ]
    );
    assert!(
        json["roles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["analyzed"] == true)
    );
    assert_eq!(json["signals"].as_array().unwrap().len(), 0);
    assert_eq!(json["signals_total"], 0);

    let dns = role(&json, "dns");
    assert_eq!(dns["total"], 1);
    let server = &dns["servers"][0];
    assert_eq!(server["endpoint"]["ip"], "192.168.1.1");
    assert_eq!(server["endpoint"]["category"], "private");
    assert!(kinds(server).contains(&"dns_response"));
    let response = &server["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "dns_response")
        .unwrap();
    assert_eq!(response["count"], 1);
    assert_eq!(response["clients"], 1);
    assert!(response["first_ts_us"].as_i64().unwrap() > 0);

    let dhcp = role(&json, "dhcp");
    assert_eq!(dhcp["total"], 1);
    let server = &dhcp["servers"][0];
    assert_eq!(server["endpoint"]["ip"], "192.168.1.1");
    assert_eq!(kinds(server), ["dhcp_offer", "dhcp_ack"]);
    assert_eq!(server["evidence"][0]["example"], "192.168.1.40");
    assert_eq!(server["count"], 2);

    let ldap = role(&json, "ldap");
    assert_eq!(ldap["total"], 0);
    assert_eq!(ldap["servers"].as_array().unwrap().len(), 0);

    // The module counter of the overview counts (role, server) pairs.
    let (_, summary) = env.get(&format!("/api/v1/sessions/{id}/summary")).await;
    let module = summary["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "servers")
        .unwrap();
    assert_eq!(module["count"], 2);
}

#[tokio::test]
async fn every_role_of_the_showcase_has_its_evidence() {
    let env = Env::new();
    let mut sc = Scenario::new();
    servers_showcase(&mut sc);
    let id = env.import(&sc);
    let (status, json) = env.get(&format!("/api/v1/sessions/{id}/servers")).await;
    assert_eq!(status, StatusCode::OK, "{json}");

    let ldap = &role(&json, "ldap")["servers"][0];
    assert_eq!(ldap["endpoint"]["ip"], "192.168.1.5");
    assert_eq!(ldap["endpoint"]["names"][0], "dc.corp.example");
    let mut k = kinds(ldap);
    k.sort_unstable();
    assert_eq!(k, ["dns_srv", "open_port"]);

    let kdc = &role(&json, "kerberos")["servers"][0];
    let mut k = kinds(kdc);
    k.sort_unstable();
    assert_eq!(
        k,
        [
            "dns_srv",
            "kdc_as_rep",
            "kdc_error",
            "kdc_tgs_rep",
            "open_port",
            "open_port"
        ]
    );
    let as_rep = kdc["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "kdc_as_rep")
        .unwrap();
    assert_eq!(as_rep["example"], "CORP.EXAMPLE");

    let ntp = &role(&json, "ntp")["servers"][0];
    assert_eq!(ntp["endpoint"]["ip"], "203.0.113.123");
    // Documentation range (TEST-NET-3): `reserved`, not `public`.
    assert_eq!(ntp["endpoint"]["category"], "reserved");
    let response = ntp["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "ntp_response")
        .unwrap();
    assert_eq!(response["example"], "stratum 2, 192.0.2.1");
}

#[tokio::test]
async fn role_category_and_limit_filters() {
    let env = Env::new();
    let mut sc = Scenario::new();
    servers_showcase(&mut sc);
    let id = env.import(&sc);
    let base = format!("/api/v1/sessions/{id}/servers");

    let (status, json) = env.get(&format!("{base}?role=ntp")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["roles"].as_array().unwrap().len(), 1);
    assert_eq!(role(&json, "ntp")["total"], 1);

    // One category only: the NTP server (documentation range) stays, the LAN ones go.
    let (_, json) = env.get(&format!("{base}?category=reserved")).await;
    assert_eq!(role(&json, "ntp")["total"], 1);
    assert_eq!(role(&json, "dns")["total"], 0);
    assert_eq!(role(&json, "kerberos")["total"], 0);
    let (_, json) = env.get(&format!("{base}?category=private")).await;
    assert_eq!(role(&json, "ntp")["total"], 0);
    assert_eq!(role(&json, "kerberos")["total"], 1);
    // Every toggle off: nothing.
    let (_, json) = env.get(&format!("{base}?category=")).await;
    assert!(
        json["roles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["total"] == 0)
    );

    // The search keeps the servers whose address starts with the text (or whose names hold it).
    let (_, ntp) = env.get(&format!("{base}?role=ntp")).await;
    let ntp_ip = role(&ntp, "ntp")["servers"][0]["endpoint"]["ip"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, json) = env.get(&format!("{base}?q={ntp_ip}")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(role(&json, "ntp")["total"], 1, "{json}");
    assert_eq!(role(&json, "dns")["total"], 0, "{json}");
    let (_, json) = env.get(&format!("{base}?q=no-such-server")).await;
    assert!(
        json["roles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["total"] == 0)
    );
    let long = "x".repeat(257);
    let (status, _) = env.get(&format!("{base}?q={long}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The limit bounds the listed servers, not the total.
    let (_, json) = env.get(&format!("{base}?role=dns&limit=0")).await;
    let dns = role(&json, "dns");
    assert_eq!(dns["servers"].as_array().unwrap().len(), 1);

    for bad in ["role=wins", "category=lan", "limit=x"] {
        let (status, json) = env.get(&format!("{base}?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {json}");
    }
    let (status, _) = env
        .get("/api/v1/sessions/00000000000000000000000000/servers")
        .await;
    assert!(status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST);
}

#[test]
fn grouping_sorts_servers_and_evidence() {
    use netsift_store_core::EndpointInfo;
    use netsift_store_traffic::servers::{EvidenceEntry, RoleEvidence};

    use super::{ServerRole, group};
    let entry = |ip: &str, kind: &str, count: u64| EvidenceEntry {
        role: "dns".to_owned(),
        ip: ip.parse().unwrap(),
        kind: kind.to_owned(),
        count,
        clients: None,
        first_ts: 5_000,
        last_ts: 9_000,
        example: None,
        host: EndpointInfo::default(),
    };
    let found = |entries: Vec<EvidenceEntry>| RoleEvidence {
        entries,
        totals: Vec::new(),
    };
    let roles = group(
        found(vec![
            entry("10.0.0.2", "open_port", 1),
            entry("10.0.0.1", "open_port", 4),
            entry("10.0.0.2", "dns_response", 10),
            entry("10.0.0.3", "unknown_kind", 99),
        ]),
        &[ServerRole::Dns],
        None,
        10,
        &[],
    );
    let dns = &roles[0];
    assert_eq!(dns.total, 2);
    assert_eq!(dns.servers[0].endpoint.ip, "10.0.0.2");
    assert_eq!(dns.servers[0].count, 11);
    assert_eq!(dns.servers[0].evidence[0].count, 10);
    assert_eq!(
        (dns.servers[0].first_ts_us, dns.servers[0].last_ts_us),
        (5, 9)
    );
    let limited = group(
        found(vec![entry("10.0.0.1", "open_port", 4)]),
        &[ServerRole::Dns],
        None,
        0,
        &[],
    );
    assert_eq!((limited[0].total, limited[0].servers.len()), (1, 0));
    // A server without stored category is filtered from its address and leaves the total.
    let filtered = group(
        RoleEvidence {
            entries: vec![
                entry("10.0.0.1", "open_port", 4),
                entry("8.8.8.8", "open_port", 1),
            ],
            totals: vec![("dns".to_owned(), 2)],
        },
        &[ServerRole::Dns],
        Some(&["private".to_owned()]),
        10,
        &[],
    );
    assert_eq!((filtered[0].total, filtered[0].servers.len()), (1, 1));
}

/// A rogue DHCP server next to the router, an MQTT broker (announcing its software, and a second
/// one on a port without IANA name) and an IBM MQ queue manager.
fn brokers_and_rogue_dhcp() -> Scenario {
    use netsift_fixtures::ibm_mq::{self as mq, mq_hosts};
    use netsift_fixtures::mqtt::{self, mqtt_hosts};
    let mut sc = Scenario::new();
    netsift_fixtures::servers::rogue_dhcp(&mut sc);
    mqtt::dashboard_session(&mut sc, mqtt_hosts::dashboard(), mqtt_hosts::broker(), "pw");
    mqtt::gateway_session(&mut sc, mqtt_hosts::gateway(), mqtt_hosts::cloud_broker());
    mq::app_session(&mut sc, mq_hosts::app(), mq_hosts::qm1(), mq::PORT, "pw");
    sc
}

fn evidence<'a>(server: &'a Value, kind: &str) -> &'a Value {
    server["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == kind)
        .unwrap_or_else(|| panic!("{kind} missing in {server}"))
}

#[tokio::test]
async fn brokers_queue_managers_and_rogue_dhcp_servers() {
    let env = Env::new();
    let id = env.import(&brokers_and_rogue_dhcp());
    let base = format!("/api/v1/sessions/{id}/servers");
    let (status, json) = env.get(&base).await;
    assert_eq!(status, StatusCode::OK, "{json}");

    let mqtt = role(&json, "mqtt");
    assert_eq!(
        (mqtt["analyzed"].as_bool(), mqtt["total"].as_u64()),
        (Some(true), Some(2))
    );
    let lan = mqtt["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["endpoint"]["ip"] == "192.168.1.40")
        .unwrap();
    let connection = evidence(lan, "mqtt_connection");
    assert_eq!(connection["count"], 1);
    assert_eq!(connection["example"], "mosquitto version 2.0.18");
    assert_eq!(evidence(lan, "open_port")["example"], "1883/tcp");
    let cloud = mqtt["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["endpoint"]["ip"] == "82.165.30.12")
        .unwrap();
    assert_eq!(kinds(cloud), ["mqtt_connection"]);
    assert_eq!(cloud["evidence"][0]["example"], "11883/tcp");

    let mq = role(&json, "ibm_mq");
    assert_eq!(mq["total"], 1);
    let qm1 = &mq["servers"][0];
    assert_eq!(qm1["endpoint"]["ip"], "192.168.1.45");
    assert_eq!(evidence(qm1, "mq_connection")["example"], "QM1");
    assert_eq!(evidence(qm1, "open_port")["example"], "1414/tcp");

    // Both DHCP servers are listed, and signaled.
    assert_eq!(role(&json, "dhcp")["total"], 2);
    assert_eq!(json["signals_total"], 3);
    let signals: Vec<(String, String, String, u64)> = json["signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["kind"].as_str().unwrap().to_owned(),
                s["endpoint"]["ip"].as_str().unwrap().to_owned(),
                s["other"]["ip"].as_str().unwrap().to_owned(),
                s["count"].as_u64().unwrap(),
            )
        })
        .collect();
    let has = |kind: &str, ip: &str, other: &str| {
        signals
            .iter()
            .any(|s| (s.0.as_str(), s.1.as_str(), s.2.as_str(), s.3) == (kind, ip, other, 1))
    };
    assert!(
        has("dhcp_id_mismatch", "192.168.1.1", "192.168.1.66"),
        "{signals:?}"
    );
    assert!(
        has("dhcp_competing", "192.168.1.1", "192.168.1.66"),
        "{signals:?}"
    );
    assert!(
        has("dhcp_competing", "192.168.1.66", "192.168.1.1"),
        "{signals:?}"
    );
    assert_eq!(json["signals"][0]["role"], "dhcp");

    // The signals follow the role and category filters.
    let (_, json) = env.get(&format!("{base}?role=mqtt")).await;
    assert_eq!(json["signals_total"], 0);
    let (_, json) = env.get(&format!("{base}?category=public")).await;
    assert_eq!(json["signals_total"], 0);
    assert_eq!(role(&json, "mqtt")["total"], 1);
    let (_, json) = env.get(&format!("{base}?role=dhcp&category=private")).await;
    assert_eq!(json["signals_total"], 3);
}

/// `(first_ts_us, last_ts_us)` of the `kind` evidence of the server `ip` of `role`.
fn period(json: &Value, role_name: &str, ip: &str, kind: &str) -> (i64, i64) {
    let server = role(json, role_name)["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["endpoint"]["ip"] == ip)
        .unwrap_or_else(|| panic!("{ip} missing in {json}"));
    let e = evidence(server, kind);
    (
        e["first_ts_us"].as_i64().unwrap(),
        e["last_ts_us"].as_i64().unwrap(),
    )
}

/// Under a partial range: an MQTT or IBM MQ connection overlapping the range makes a broker, and
/// only the DHCP replies of the range raise signals.
#[tokio::test]
async fn brokers_and_signals_follow_a_partial_range() {
    let env = Env::new();
    let id = env.import(&brokers_and_rogue_dhcp());
    let base = format!("/api/v1/sessions/{id}/servers");
    let (_, whole) = env.get(&base).await;
    let signal_period = |kind: &str, ip: &str| {
        let s = whole["signals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["kind"] == kind && s["endpoint"]["ip"] == ip)
            .unwrap_or_else(|| panic!("{kind} {ip} missing in {whole}"));
        (
            s["first_ts_us"].as_i64().unwrap(),
            s["last_ts_us"].as_i64().unwrap(),
        )
    };
    let (mqtt_first, mqtt_last) = period(&whole, "mqtt", "192.168.1.40", "mqtt_connection");
    let (mq_first, mq_last) = period(&whole, "ibm_mq", "192.168.1.45", "mq_connection");
    let (_, rogue_offer) = signal_period("dhcp_competing", "192.168.1.66");
    let (mismatch, _) = signal_period("dhcp_id_mismatch", "192.168.1.1");
    // The fixture order: rogue DHCP, then the MQTT connection, then the IBM MQ one.
    assert!(rogue_offer < mismatch && mismatch < mqtt_first, "{whole}");
    assert!(mqtt_first < mqtt_last && mqtt_last < mq_first && mq_first < mq_last);

    // Inside the MQTT connection, after its start: the broker is still one, nothing else.
    let mid = mqtt_first + (mqtt_last - mqtt_first) / 2;
    let (status, json) = env
        .get(&format!("{base}?from_us={mid}&to_us={}", mid + 1))
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(role(&json, "mqtt")["total"], 1, "{json}");
    assert_eq!(
        evidence(&role(&json, "mqtt")["servers"][0], "mqtt_connection")["count"],
        1
    );
    assert_eq!(role(&json, "ibm_mq")["total"], 0, "{json}");
    assert_eq!(json["signals_total"], 0, "{json}");
    // The connection spans the range: its dates, and the server's, are cut to the range (never a
    // "last seen" after its end).
    let (first, last) = period(&json, "mqtt", "192.168.1.40", "mqtt_connection");
    assert_eq!((first, last), (mid, mid + 1), "{json}");
    let server = &role(&json, "mqtt")["servers"][0];
    assert_eq!(server["first_ts_us"], mid, "{json}");
    assert_eq!(server["last_ts_us"], mid + 1, "{json}");

    // Inside the IBM MQ connection.
    let mid = mq_first + (mq_last - mq_first) / 2;
    let (_, json) = env
        .get(&format!("{base}?from_us={mid}&to_us={}", mid + 1))
        .await;
    assert_eq!(role(&json, "ibm_mq")["total"], 1, "{json}");
    assert_eq!(
        evidence(&role(&json, "ibm_mq")["servers"][0], "mq_connection")["example"],
        "QM1"
    );
    assert_eq!(role(&json, "mqtt")["total"], 0, "{json}");

    // From the spoofed ACK on: the rogue OFFER is out of the range, so the competing pair is too;
    // the identifier mismatch remains.
    let (_, json) = env
        .get(&format!(
            "{base}?from_us={mismatch}&to_us={}",
            mqtt_first - 1
        ))
        .await;
    assert_eq!(json["signals_total"], 1, "{json}");
    assert_eq!(json["signals"][0]["kind"], "dhcp_id_mismatch", "{json}");
    assert_eq!(role(&json, "mqtt")["total"], 0, "{json}");
}

#[tokio::test]
async fn dhcpv6_servers_and_ntp_broadcasts() {
    let env = Env::new();
    let mut sc = Scenario::new();
    netsift_fixtures::servers::dhcpv6_and_ntp_broadcast(&mut sc);
    let id = env.import(&sc);
    let base = format!("/api/v1/sessions/{id}/servers");
    let (status, json) = env.get(&base).await;
    assert_eq!(status, StatusCode::OK, "{json}");

    let dhcp = role(&json, "dhcp");
    let router = dhcp["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["endpoint"]["ip"] == "fe80::1")
        .unwrap_or_else(|| panic!("fe80::1 missing in {json}"));
    let mut k = kinds(router);
    k.sort_unstable();
    assert_eq!(k, ["dhcp_advertise", "dhcp_reply"]);
    assert_eq!(evidence(router, "dhcp_reply")["example"], "2001:db8:1::60");
    // The relayed server (its RELAY-REPL), and the relay that sent the reply to the client.
    let ips: Vec<&str> = dhcp["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["endpoint"]["ip"].as_str().unwrap())
        .collect();
    assert!(ips.contains(&"2001:db8:ffff::547"), "{json}");

    let ntp = &role(&json, "ntp")["servers"][0];
    assert_eq!(ntp["endpoint"]["ip"], "192.168.1.1");
    let broadcast = evidence(ntp, "ntp_broadcast");
    assert_eq!(broadcast["count"], 2);
    assert_eq!(broadcast["clients"], Value::Null);
    assert_eq!(broadcast["example"], "stratum 3, 203.0.113.123");

    // Same evidence over a time range (tables of the range database).
    let (first, last) = period(&json, "ntp", "192.168.1.1", "ntp_broadcast");
    let (reply_first, _) = period(&json, "dhcp", "fe80::1", "dhcp_reply");
    let (_, ranged) = env
        .get(&format!("{base}?from_us={reply_first}&to_us={last}"))
        .await;
    let router = &role(&ranged, "dhcp")["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["endpoint"]["ip"] == "fe80::1")
        .cloned()
        .unwrap_or_else(|| panic!("fe80::1 missing in {ranged}"));
    assert_eq!(kinds(router), ["dhcp_reply"], "{ranged}");
    assert_eq!(
        evidence(&role(&ranged, "ntp")["servers"][0], "ntp_broadcast")["count"],
        2
    );
    assert!(first <= last);
}
