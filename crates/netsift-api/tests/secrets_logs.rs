//! No secret reaches the logs when the API serves it (P7.1): a session holding the secrets of
//! every emitter (credentials showcase, HTTP queries, forms and bodies, MQTT passwords and tokens sent as
//! user names, SIP Digest and malformed messages, Telnet, FTP, IBM MQ) is imported, then every
//! route that lists or details sensitive data is called, error paths and a report that prints
//! the credentials included, with a `tracing` subscriber capturing every level of every target.
//! The captured output is scanned for each secret stored in the session and each secret of the
//! fixtures.
//!
//! Alone in its test binary: it installs the global subscriber (the import and the API run on
//! several threads). `netsift-engine/tests/credentials_logs.rs` covers the import alone.

use std::fmt::Write as _;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use netsift_api::{ApiConfig, DEFAULT_MAX_IMPORTS, router};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::time::NS_PER_SEC;
use netsift_fixtures::{Encoding, Scenario, write_file};
use netsift_store::{Catalog, OpenMode, SessionState};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use tracing::Level;

const TOKEN: &str = "logs-token";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every fixture that carries a secret, one after the other.
fn scenario() -> Scenario {
    use netsift_fixtures::{
        credentials, ftp, http_mix, ibm_mq, mqtt, mqtt_ws, sip, sip_oauth, telnet,
    };
    let mut sc = Scenario::new();
    credentials::credentials_showcase(&mut sc);
    sc.advance(NS_PER_SEC);
    http_mix::secret_queries(&mut sc);
    sc.advance(NS_PER_SEC);
    http_mix::secret_bodies(&mut sc);
    sc.advance(NS_PER_SEC);
    mqtt::mqtt_showcase(&mut sc);
    sc.advance(NS_PER_SEC);
    mqtt::token_sessions(
        &mut sc,
        mqtt::mqtt_hosts::sensor(),
        mqtt::mqtt_hosts::broker(),
        "tk-pass-fixture",
    );
    sc.advance(NS_PER_SEC);
    mqtt_ws::authorizer_ws(
        &mut sc,
        mqtt_ws::ws_hosts::device(),
        mqtt::mqtt_hosts::broker(),
    );
    sc.advance(NS_PER_SEC);
    sip::sip_showcase(&mut sc);
    sc.advance(NS_PER_SEC);
    sip::sip_malformed_secrets(&mut sc, &sip::alice_phone(), &sip::pbx_party());
    sc.advance(NS_PER_SEC);
    sip_oauth::sip_oauth_showcase(&mut sc);
    sc.advance(NS_PER_SEC);
    sip_oauth::bearer_secrets_elsewhere(&mut sc);
    sc.advance(NS_PER_SEC);
    telnet::telnet_showcase(&mut sc);
    sc.advance(NS_PER_SEC);
    ftp::ftp_showcase(&mut sc);
    sc.advance(NS_PER_SEC);
    ibm_mq::ibm_mq_showcase(&mut sc);
    sc
}

/// Secrets of the fixtures that must never be stored nor logged in clear.
fn fixture_secrets() -> Vec<String> {
    use netsift_fixtures::{credentials, http_mix, mqtt, mqtt_ws, sip, sip_oauth};
    let mut out: Vec<String> = http_mix::QUERY_SECRETS
        .iter()
        .chain(http_mix::BODY_SECRETS)
        .chain(credentials::CHALLENGE_SECRETS)
        .chain(sip::MALFORMED_SECRETS)
        .chain(mqtt_ws::AUTHORIZER_SECRETS)
        .map(|s| (*s).to_owned())
        .collect();
    out.push(mqtt::USERNAME_JWT.to_owned());
    out.push(mqtt::USERNAME_TOKEN.to_owned());
    out.push("tk-pass-fixture".to_owned());
    // SIP bearer tokens (RFC 8898): secrets of `sip-bearer` credentials only.
    out.push(sip_oauth::dave_token());
    out.push(sip_oauth::erin_token());
    out.push(sip_oauth::OPAQUE_TOKEN.to_owned());
    // Out of the authorization headers: quoted in an error description, percent-encoded in a URI.
    out.push(sip_oauth::quoted_token());
    out.push(sip_oauth::PLUS_TOKEN.to_owned());
    out.push(sip_oauth::PLUS_TOKEN_ENCODED.to_owned());
    out
}

struct Api {
    app: Router,
    id: String,
}

impl Api {
    async fn call(&self, method: &str, rel: &str, body: Option<Value>) -> (StatusCode, Value) {
        let uri = if rel.starts_with('/') {
            format!("/api/v1{rel}")
        } else {
            format!("/api/v1/sessions/{}/{rel}", self.id)
        };
        let mut req = Request::builder()
            .method(method)
            .uri(&uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
        let body = match body {
            Some(v) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let res = self
            .app
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 64 * 1024 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, value)
    }

    async fn get(&self, rel: &str) -> Value {
        let (status, value) = self.call("GET", rel, None).await;
        assert!(status.is_success(), "{rel}: {status} {value}");
        value
    }

    /// Items of a list route.
    async fn items(&self, rel: &str) -> Vec<Value> {
        self.get(rel).await["items"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }
}

/// Secrets stored in the session: credentials, MQTT and IBM MQ secrets, Telnet passwords.
fn stored_secrets(catalog: &Catalog, id: &str) -> Vec<String> {
    let session = catalog
        .open_session(&id.parse().unwrap(), OpenMode::ReadOnly)
        .unwrap();
    let mut out = Vec::new();
    for sql in [
        "SELECT secret FROM credentials WHERE secret IS NOT NULL AND secret <> ''",
        "SELECT hashcat_line FROM credentials WHERE hashcat_line IS NOT NULL",
        "SELECT password FROM mqtt_connect_secrets",
        "SELECT token FROM mqtt_username_tokens",
        "SELECT value FROM telnet_transcripts, json_each(telnet_transcripts.secrets) \
         WHERE value <> ''",
    ] {
        let mut stmt = session.conn().prepare(sql).unwrap();
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        out.extend(rows);
    }
    // Too short to be told from ordinary text (a 4-digit PIN would match any timestamp).
    out.retain(|s| s.len() >= 6);
    out.sort();
    out.dedup();
    out
}

/// Imports [`scenario`] and returns the API serving it, with its catalog.
fn import(tmp: &TempDir) -> (Api, Catalog) {
    let data = tmp.path().join("data");
    let captures = tmp.path().join("captures");
    std::fs::create_dir_all(&captures).unwrap();
    let file = captures.join("secrets.pcapng");
    write_file(&file, scenario().packets(), &Encoding::pcapng()).unwrap();
    let catalog = Catalog::open(&data).unwrap();
    let report = ingest(
        &catalog,
        &file,
        &IngestOptions::default(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(report.state, SessionState::Ready);
    let config = ApiConfig {
        token: TOKEN.to_owned(),
        data_dir: data,
        captures_roots: vec![captures],
        read_only: false,
        cors_origins: vec![HeaderValue::from_static("tauri://localhost")],
        allow_any_path: false,
        max_imports: DEFAULT_MAX_IMPORTS,
        geoip_fallback_path: None::<PathBuf>,
    };
    let api = Api {
        app: router(config),
        id: report.session.to_string(),
    };
    (api, catalog)
}

/// Lists and statistics, then every detail that serves a secret, and the credentials export.
async fn serve_lists_and_details(api: &Api) {
    for rel in [
        "summary",
        "modules",
        "credentials?limit=500",
        "credentials/stats",
        "credentials/paths",
        "http/transactions?limit=500",
        "http/headers?limit=500",
        "http/stats",
        "mqtt/connections?limit=500",
        "mqtt/clients",
        "mqtt/signals",
        "mqtt/messages?limit=500",
        "sip/messages?limit=500",
        "sip/dialogs",
        "telnet/sessions?limit=500",
        "ftp/sessions?limit=500",
        "ibm-mq/connections?limit=500",
        "ibm-mq/messages?limit=500",
        "smb/auth",
        "hosts?limit=500",
        "connections?limit=500",
        "servers",
    ] {
        api.get(rel).await;
    }
    let mut details = 0usize;
    for (list, key, detail) in [
        ("credentials?limit=500", "id", "credentials"),
        ("http/transactions?limit=500", "id", "http/transactions"),
        ("mqtt/connections?limit=500", "flow_id", "mqtt/connections"),
        ("telnet/sessions?limit=500", "flow_id", "telnet/sessions"),
        ("ftp/sessions?limit=500", "flow_id", "ftp/sessions"),
        (
            "ibm-mq/connections?limit=500",
            "flow_id",
            "ibm-mq/connections",
        ),
    ] {
        let items = api.items(list).await;
        assert!(!items.is_empty(), "{list}");
        for item in items {
            let key = match &item[key] {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            api.get(&format!("{detail}/{key}")).await;
            details += 1;
        }
    }
    assert!(details >= 40, "{details} details");
    // The export of the credentials (CSV with the secrets).
    let (status, csv) = api.call("GET", "credentials/export?format=csv", None).await;
    assert_eq!(status, StatusCode::OK, "{csv}");
}

/// Error paths, with secrets in the request (searches, unknown entries, bad filters).
async fn serve_errors(api: &Api, secrets: &[String]) {
    // Percent-encoded, and as they are when they need no encoding.
    let encoded = secrets.iter().take(8).map(|secret| {
        secret.bytes().fold(String::new(), |mut s, b| {
            let _ = write!(s, "%{b:02X}");
            s
        })
    });
    let plain = secrets
        .iter()
        .chain(&fixture_secrets())
        .filter(|s| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .take(8)
        .cloned()
        .collect::<Vec<_>>();
    assert!(plain.len() >= 4, "{} plain secrets", plain.len());
    for (i, enc) in encoded.chain(plain).enumerate() {
        for rel in [
            format!("credentials?q={enc}"),
            format!("credentials/{enc}"),
            format!("mqtt/connections?auth={enc}"),
            format!("http/transactions?q={enc}&method={enc}"),
            format!("telnet/sessions?login={enc}"),
            format!("sip/messages?kind={enc}"),
            format!("mqtt/connections/{}", 9_000_000 + i),
        ] {
            let _ = api.call("GET", &rel, None).await;
        }
    }
}

/// A technical report that prints the credentials, waited for.
async fn write_report(api: &Api) {
    let (status, job) = api
        .call(
            "POST",
            "reports",
            Some(json!({"kind": "technical", "lang": "en", "show_credentials": true})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    let job_id = job["id"].as_str().unwrap().to_owned();
    let mut state = String::new();
    for _ in 0..600 {
        let job = api.get(&format!("/reports/{job_id}")).await;
        state = job["state"].as_str().unwrap_or_default().to_owned();
        if state != "running" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(state, "done", "the report was written");
}

/// The fixtures' secrets are not stored in clear outside the secret columns.
fn assert_not_stored_in_clear(catalog: &Catalog, id: &str) {
    let session = catalog
        .open_session(&id.parse().unwrap(), OpenMode::ReadOnly)
        .unwrap();
    for (table, column) in [
        ("http_transactions", "uri"),
        ("http_transactions", "referer"),
        ("http_transactions", "req_preview"),
        ("http_transactions", "resp_preview"),
        ("http_headers", "value"),
        ("mqtt_connections", "username"),
        ("mqtt_connections", "ws_path"),
        ("sip_messages", "raw"),
        ("sip_messages", "bearer"),
        ("sip_messages", "bearer_challenge"),
        ("sip_dialogs", "auth_info"),
        ("credentials", "username"),
        ("credentials", "details"),
    ] {
        for secret in fixture_secrets() {
            let found: i64 = session
                .conn()
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE instr({column}, ?1) > 0"),
                    [&secret],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(found, 0, "a fixture secret is stored in {table}.{column}");
        }
    }
    // The Digest response is no credential secret either (identity only, like SIP Digest).
    let found: i64 = session
        .conn()
        .query_row(
            "SELECT count(*) FROM credentials WHERE instr(coalesce(secret, ''), ?1) > 0",
            [netsift_fixtures::credentials::DIGEST_RESPONSE],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        found, 0,
        "the Digest response is stored as a credential secret"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_secret_in_the_logs_while_the_api_serves_it() {
    let captured = Captured::default();
    let writer = captured.clone();
    tracing_subscriber::fmt()
        .with_max_level(Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();
    tracing::info!("log capture probe");

    let tmp = TempDir::new().unwrap();
    let (api, catalog) = import(&tmp);
    let secrets = stored_secrets(&catalog, &api.id);
    assert!(secrets.len() >= 20, "{} secrets stored", secrets.len());
    serve_lists_and_details(&api).await;
    serve_errors(&api, &secrets).await;
    write_report(&api).await;

    let logs = String::from_utf8_lossy(&captured.0.lock().unwrap_or_else(PoisonError::into_inner))
        .into_owned();
    assert!(logs.contains("log capture probe"), "the capture works");
    for secret in secrets.iter().chain(&fixture_secrets()) {
        assert!(
            !logs.contains(secret.as_str()),
            "a secret of {} characters leaked into the logs",
            secret.len()
        );
    }
    assert_not_stored_in_clear(&catalog, &api.id);
}
