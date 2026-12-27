//! Sessions created by another build: upgraded on opening, refused when newer (ADR-013).
//!
//! The migration path itself is covered in `netsift-store` (`session/tests.rs`) with a
//! registry extended in the test; here the API mapping of each outcome is checked.

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::scenarios::{Kind, generate};
use netsift_fixtures::{Encoding, encode};
use netsift_store::{
    Catalog, OpenMode, Session, SessionId, SessionState as StoreState, StoreError,
};
use serde_json::Value;
use tower::ServiceExt;

use crate::{ApiConfig, DEFAULT_MAX_IMPORTS, build};

const TOKEN: &str = "upgrade-token";
const PROBLEM: &str = "application/problem+json";

struct Env {
    _tmp: tempfile::TempDir,
    data: PathBuf,
    captures: PathBuf,
    app: Router,
}

impl Env {
    /// Server over a temporary data directory; `read_only` refuses upgrades.
    fn new(read_only: bool) -> Self {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path().join("data");
        let captures = tmp.path().join("captures");
        std::fs::create_dir_all(&captures).unwrap();
        let config = ApiConfig {
            token: TOKEN.to_owned(),
            data_dir: data.clone(),
            captures_roots: vec![captures.clone()],
            read_only,
            cors_origins: vec![HeaderValue::from_static("tauri://localhost")],
            allow_any_path: false,
            max_imports: DEFAULT_MAX_IMPORTS,
            geoip_fallback_path: None,
        };
        let (app, _) = build(config, IngestOptions::default());
        Self {
            _tmp: tmp,
            data,
            captures,
            app,
        }
    }

    fn catalog(&self) -> Catalog {
        Catalog::open(&self.data).unwrap()
    }

    /// True when the session still lacks a migration (a strict read-only opening refuses it).
    fn outdated(&self, id: &SessionId) -> bool {
        let dir = self.catalog().session_dir(id);
        matches!(
            Session::open(dir, OpenMode::ReadOnly),
            Err(StoreError::SchemaOutdated { .. })
        )
    }

    async fn get(&self, uri: &str) -> (StatusCode, Option<String>, Value) {
        let req = Request::get(uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let kind = res
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = axum::body::to_bytes(res.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        (status, kind, serde_json::from_slice(&bytes).unwrap())
    }

    /// Body of a successful answer as text (event streams).
    async fn text(&self, uri: &str) -> String {
        let req = Request::get(uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// Imports a small DNS capture (blocking ingest, like `netsift ingest`).
    fn import(&self) -> SessionId {
        let path = self.captures.join("dns.pcap");
        let packets = generate(Kind::Dns, 4, 1);
        std::fs::write(&path, encode(&packets, &Encoding::pcap()).unwrap()).unwrap();
        let options = IngestOptions {
            name: Some("dns".to_owned()),
            ..IngestOptions::default()
        };
        ingest(
            &self.catalog(),
            &path,
            &options,
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap()
        .session
    }

    /// Imports the demo traffic plus the servers showcase (every role, a rogue DHCP server, an
    /// MQTT broker and an IBM MQ queue manager), on one shard.
    fn import_showcase(&self) -> SessionId {
        self.import_showcase_with(true)
    }

    /// [`Self::import_showcase`], whose writer runs its end-of-import steps or not.
    fn import_showcase_with(&self, run_steps: bool) -> SessionId {
        let path = self.captures.join("demo.pcap");
        if !path.exists() {
            let mut packets = generate(Kind::Demo, 3, 1);
            let start = packets.last().map_or(0, |p| p.ts_ns) + 1_000_000_000;
            let mut sc = netsift_fixtures::Scenario::starting_at(start);
            netsift_fixtures::servers::servers_showcase(&mut sc);
            netsift_fixtures::servers::rogue_dhcp(&mut sc);
            netsift_fixtures::mqtt::dashboard_session(
                &mut sc,
                netsift_fixtures::mqtt::mqtt_hosts::dashboard(),
                netsift_fixtures::mqtt::mqtt_hosts::broker(),
                "pw",
            );
            netsift_fixtures::ibm_mq::app_session(
                &mut sc,
                netsift_fixtures::ibm_mq::mq_hosts::app(),
                netsift_fixtures::ibm_mq::mq_hosts::qm1(),
                netsift_fixtures::ibm_mq::PORT,
                "pw",
            );
            netsift_fixtures::ethernet::ethernet_showcase(&mut sc);
            packets.extend(sc.into_packets());
            std::fs::write(&path, encode(&packets, &Encoding::pcap()).unwrap()).unwrap();
        }
        let defaults = IngestOptions::default();
        let options = IngestOptions {
            name: Some("demo".to_owned()),
            shards: Some(1),
            writer: netsift_store::WriterConfig {
                run_steps,
                ..defaults.writer
            },
            ..defaults
        };
        ingest(
            &self.catalog(),
            &path,
            &options,
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap()
        .session
    }

    /// Imports the showcase plus the ARP, SSDP, FTP and SMB files showcases, on one shard.
    fn import_local_files(&self) -> SessionId {
        let path = self.captures.join("local-files.pcap");
        if !path.exists() {
            let mut packets = generate(Kind::Demo, 3, 1);
            let start = packets.last().map_or(0, |p| p.ts_ns) + 1_000_000_000;
            let mut sc = netsift_fixtures::Scenario::starting_at(start);
            netsift_fixtures::servers::servers_showcase(&mut sc);
            netsift_fixtures::ethernet::ethernet_showcase(&mut sc);
            netsift_fixtures::arp::arp_showcase(&mut sc);
            netsift_fixtures::ssdp::ssdp_showcase(&mut sc);
            netsift_fixtures::ftp::ftp_showcase(&mut sc);
            netsift_fixtures::smb_files::smb_files_showcase(&mut sc);
            packets.extend(sc.into_packets());
            std::fs::write(&path, encode(&packets, &Encoding::pcap()).unwrap()).unwrap();
        }
        let options = IngestOptions {
            name: Some("local-files".to_owned()),
            shards: Some(1),
            ..IngestOptions::default()
        };
        ingest(
            &self.catalog(),
            &path,
            &options,
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap()
        .session
    }

    /// Imports the SIP showcase, on one shard.
    fn import_sip(&self) -> SessionId {
        let path = self.captures.join("sip.pcap");
        if !path.exists() {
            let mut sc = netsift_fixtures::Scenario::new();
            netsift_fixtures::sip::sip_showcase(&mut sc);
            let packets = sc.into_packets();
            std::fs::write(&path, encode(&packets, &Encoding::pcap()).unwrap()).unwrap();
        }
        let options = IngestOptions {
            name: Some("sip".to_owned()),
            shards: Some(1),
            ..IngestOptions::default()
        };
        ingest(
            &self.catalog(),
            &path,
            &options,
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap()
        .session
    }

    /// Asserts that `paths` (relative to the session) answer the same for both sessions, ids
    /// aside; every path that differs is reported.
    async fn same_answers(&self, want_id: &SessionId, got_id: &SessionId, paths: &[&str]) {
        self.same_answers_except(want_id, got_id, paths, &["id"])
            .await;
    }

    /// [`Self::same_answers`], the keys `ignored` aside (at any depth).
    async fn same_answers_except(
        &self,
        want_id: &SessionId,
        got_id: &SessionId,
        paths: &[&str],
        ignored: &[&str],
    ) {
        let mut differ = Vec::new();
        for path in paths {
            let uri = |id: &SessionId| format!("/api/v1/sessions/{id}/{path}");
            let (status, _, want) = self.get(&uri(want_id)).await;
            assert_eq!(status, StatusCode::OK, "{path}: {want}");
            let (status, _, got) = self.get(&uri(got_id)).await;
            assert_eq!(status, StatusCode::OK, "{path}: {got}");
            let (got, want) = (
                serde_json::to_string_pretty(&without_keys(got, ignored)).unwrap(),
                serde_json::to_string_pretty(&without_keys(want, ignored)).unwrap(),
            );
            let first_difference = got
                .lines()
                .zip(want.lines())
                .enumerate()
                .find(|(_, (a, b))| a != b)
                .map(|(n, (a, b))| format!("line {n}: {a} | {b}"));
            if got != want {
                differ.push(format!("{path}: {first_difference:?}"));
            }
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
    }

    async fn post(&self, uri: &str) -> (StatusCode, Option<String>, Value) {
        let req = Request::post(uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let kind = res
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, kind, json)
    }

    /// Files of the range databases of a session (ADR-030).
    fn range_files(&self, id: &SessionId) -> Vec<PathBuf> {
        let dir = self
            .catalog()
            .session_dir(id)
            .join(netsift_api_core::range::RANGES_DIR);
        std::fs::read_dir(dir)
            .map(|e| e.flatten().map(|e| e.path()).collect())
            .unwrap_or_default()
    }

    /// Runs `sql` on the session database, as another build would have left it.
    fn tamper(&self, id: &SessionId, sql: &str) {
        let session = Session::open(self.catalog().session_dir(id), OpenMode::ReadWrite).unwrap();
        session.conn().execute_batch(sql).unwrap();
    }
}

/// Undoes migration 0400 (connections and open ports): the session looks imported by a build
/// that predates it.
const BEFORE_0400: &str = "DROP INDEX flows_service; DROP TABLE conversations; \
    DROP TABLE host_traffic; DROP TABLE open_ports; \
    DELETE FROM schema_migrations WHERE version = 400;";
/// Undoes migration 0500 (SMB), including the `smb_items` view: the session looks imported by a
/// build that predates SMB.
const BEFORE_0500: &str = "DROP VIEW smb_items; DROP TABLE smb_announces; \
    DROP TABLE smb_sessions; DELETE FROM schema_migrations WHERE version = 500;";
/// Undoes migration 0600 (credentials): the session looks imported by a build that predates the
/// Credentials view.
const BEFORE_0600: &str =
    "DROP TABLE credentials; DELETE FROM schema_migrations WHERE version = 600;";
/// Undoes migration 0700 (objects) and its end-of-import step, and 1400 (FTP), which adds a
/// column to `objects`: the session looks imported by a build that predates the Pictures view.
const BEFORE_0700: &str = "DROP VIEW pictures; DROP VIEW documents; DROP TABLE objects; \
    DROP TABLE ftp_sessions; DROP TABLE ftp_lines; DROP TABLE ftp_transfers; \
    DELETE FROM schema_migrations WHERE version IN (700, 1400, 2000); \
    UPDATE meta SET value = replace(value, ',objects:2', '') WHERE key = 'finalizers';";
/// Undoes migration 2000 (documents) and version 2 of the `objects` step: the session looks
/// imported by a build that predates the Documents view.
const BEFORE_2000: &str = "DROP VIEW documents; DROP INDEX objects_category; \
    DROP INDEX objects_format; DROP INDEX objects_source; DROP INDEX objects_documents; \
    DROP INDEX objects_documents_size; \
    ALTER TABLE objects DROP COLUMN format; ALTER TABLE objects DROP COLUMN category; \
    ALTER TABLE objects DROP COLUMN mismatch; \
    DELETE FROM schema_migrations WHERE version = 2000; \
    UPDATE meta SET value = replace(value, ',objects:2', ',objects:1') WHERE key = 'finalizers';";
/// Undoes migrations 0800 (servers), 0801 (materialized roles) and 2800 (brokers, signals),
/// views included: the session looks imported by a build that predates the Servers view.
const BEFORE_0800: &str = "DROP TABLE server_roles; DROP TABLE server_evidence; \
    DROP VIEW server_roles_source; DROP VIEW server_evidence_source; \
    DROP VIEW server_signals_source; DROP TABLE server_signals; \
    DROP INDEX dns_messages_responder; DROP INDEX http_transactions_server; \
    DROP TABLE dhcp_messages; DROP TABLE ntp_responses; DROP TABLE kerberos_replies; \
    DELETE FROM schema_migrations WHERE version IN (800, 801, 2800);";
/// Forgets the core migration: the session looks created by a build that lacked it, and the
/// upgrade fails because its tables already exist.
const FORGET_CORE: &str = "DELETE FROM schema_migrations WHERE version = 1;";
/// A migration unknown to this build, as a newer NetSift would have recorded it.
const FROM_THE_FUTURE: &str =
    "INSERT INTO schema_migrations (version, name, applied_ns) VALUES (99999, 'future', 0);";

fn assert_problem(status: StatusCode, kind: Option<&str>, json: &Value, want: (StatusCode, &str)) {
    assert_eq!(status, want.0, "{json}");
    assert_eq!(kind, Some(PROBLEM));
    assert_eq!(
        json["type"],
        format!("urn:netsift:problem:{}", want.1),
        "{json}"
    );
    assert_eq!(json["status"], want.0.as_u16());
}

fn module_ids(summary: &Value) -> Vec<&str> {
    summary["modules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn an_older_session_is_upgraded_with_its_new_modules_not_run() {
    let env = Env::new(false);
    let id = env.import();
    let (status, _, before) = env.get(&format!("/api/v1/sessions/{id}/summary")).await;
    assert_eq!(status, StatusCode::OK, "{before}");
    for path in ["connections/stats", "open-ports/stats"] {
        let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}/{path}")).await;
        assert_eq!(status, StatusCode::OK, "{path}: {json}");
        assert_eq!(json["analyzed"], true, "{path}: {json}");
    }
    let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(json.get("problem").is_none(), "{json}");
    env.tamper(&id, BEFORE_0400);
    assert!(env.outdated(&id));

    let (status, _, summary) = env.get(&format!("/api/v1/sessions/{id}/summary")).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert!(!env.outdated(&id), "migrated by the read");
    // Tables of 0400 exist again but are empty because their analyzers did not run: their
    // modules are absent (the UI shows them as "not run"), not listed with 0 rows.
    let modules = module_ids(&summary);
    assert!(modules.contains(&"hosts"), "{modules:?}");
    assert!(!modules.contains(&"connections"), "{modules:?}");
    assert!(!modules.contains(&"openPorts"), "{modules:?}");
    for field in [
        "packets",
        "bytes",
        "flow_count",
        "host_count",
        "chunk_count",
    ] {
        assert_eq!(summary[field], before[field], "{field}");
    }
    // The views of these modules answer too, as not analyzed rather than empty.
    let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}/timeseries")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    for path in ["connections/stats", "open-ports/stats"] {
        let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}/{path}")).await;
        assert_eq!(status, StatusCode::OK, "{path}: {json}");
        assert_eq!(json["analyzed"], false, "{path}: {json}");
    }
}

#[tokio::test]
async fn an_smb_view_added_on_upgrade_is_not_listed_as_run() {
    // The `smb_items` view backs the SMB module card: added on upgrade, it must report "not run"
    // (absent from modules), not "0 rows", for a session imported before SMB existed.
    let env = Env::new(false);
    let id = env.import();
    env.tamper(&id, BEFORE_0500);
    assert!(env.outdated(&id));

    let (status, _, summary) = env.get(&format!("/api/v1/sessions/{id}/summary")).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert!(!env.outdated(&id), "migrated by the read");
    assert!(!module_ids(&summary).contains(&"smb"), "{summary}");
}

#[tokio::test]
async fn credentials_added_on_upgrade_are_not_analyzed() {
    // A session imported before P3.7: the module is absent (not run) and the stats answer
    // `analyzed: false`.
    let env = Env::new(false);
    let id = env.import();
    env.tamper(&id, BEFORE_0600);
    assert!(env.outdated(&id));

    let (status, _, summary) = env.get(&format!("/api/v1/sessions/{id}/summary")).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert!(!env.outdated(&id), "migrated by the read");
    assert!(!module_ids(&summary).contains(&"credentials"), "{summary}");
    let (status, _, json) = env
        .get(&format!("/api/v1/sessions/{id}/credentials/stats"))
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["analyzed"], false);
    assert_eq!(json["total"], 0);
}

#[tokio::test]
async fn servers_added_on_upgrade_are_not_analyzed() {
    // A session imported before the Servers view: the module is absent (not run) and the view
    // answers `analyzed: false` without listing the DNS servers its old tables could show.
    let env = Env::new(false);
    let id = env.import();
    env.tamper(&id, BEFORE_0800);
    assert!(env.outdated(&id));

    let (status, _, summary) = env.get(&format!("/api/v1/sessions/{id}/summary")).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert!(!env.outdated(&id), "migrated by the read");
    assert!(module_ids(&summary).contains(&"dns"), "{summary}");
    assert!(!module_ids(&summary).contains(&"servers"), "{summary}");
    let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}/servers")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["analyzed"], false);
    let roles = json["roles"].as_array().unwrap();
    assert_eq!(roles.len(), 9);
    assert!(roles.iter().all(|r| r["total"] == 0), "{json}");
}

#[tokio::test]
async fn pictures_added_on_upgrade_are_not_listed_as_run() {
    // A session imported before P3.6 never stored bodies: its Pictures module is "not run".
    let env = Env::new(false);
    let id = env.import();
    env.tamper(&id, BEFORE_0700);
    assert!(env.outdated(&id));

    let (status, _, summary) = env.get(&format!("/api/v1/sessions/{id}/summary")).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert!(!env.outdated(&id), "migrated by the read");
    assert!(!module_ids(&summary).contains(&"pictures"), "{summary}");
    let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}/objects")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
}

#[tokio::test]
async fn documents_added_on_upgrade_are_not_listed_as_run() {
    // A session imported before P5.11 never stored HTTP documents: its Documents module is
    // "not run", while its objects are classified by the replayed `objects` step.
    let env = Env::new(false);
    let id = env.import_showcase();
    // Migration 2700 indexes the columns that 2000 added: undone first, in the same opening.
    env.tamper(&id, &format!("{BEFORE_2700} {BEFORE_2000}"));
    assert!(env.outdated(&id));

    let (status, _, summary) = env.get(&format!("/api/v1/sessions/{id}/summary")).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert!(!env.outdated(&id), "migrated by the read");
    assert!(!module_ids(&summary).contains(&"documents"), "{summary}");
    assert!(module_ids(&summary).contains(&"pictures"), "{summary}");
    let (status, _, json) = env
        .get(&format!("/api/v1/sessions/{id}/objects?kind=all"))
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let items = json["items"].as_array().unwrap();
    assert!(!items.is_empty(), "{json}");
    assert!(
        items
            .iter()
            .all(|o| o["category"] == "image" && o["format"] == "png"),
        "{json}"
    );
}

#[tokio::test]
async fn a_read_only_server_refuses_to_upgrade() {
    let env = Env::new(true);
    let id = env.import();
    env.tamper(&id, BEFORE_0400);
    for path in ["summary", "timeseries", "chunks"] {
        let (status, kind, json) = env.get(&format!("/api/v1/sessions/{id}/{path}")).await;
        assert_problem(
            status,
            kind.as_deref(),
            &json,
            (StatusCode::CONFLICT, "session-upgrade-needed"),
        );
    }
    // The session itself is listed, with the problem its views answer.
    let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(
        json["problem"],
        "urn:netsift:problem:session-upgrade-needed"
    );
    assert!(env.outdated(&id), "never written by a read-only server");
}

#[tokio::test]
async fn a_newer_session_is_a_409_problem() {
    for read_only in [false, true] {
        let env = Env::new(read_only);
        let id = env.import();
        env.tamper(&id, FROM_THE_FUTURE);
        for path in ["summary", "timeseries", "chunks", "anomalies"] {
            let (status, kind, json) = env.get(&format!("/api/v1/sessions/{id}/{path}")).await;
            assert_problem(
                status,
                kind.as_deref(),
                &json,
                (StatusCode::CONFLICT, "session-too-new"),
            );
        }
        // Listing still works: figures unavailable, the problem stated (the UI explains it
        // instead of opening the views).
        let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}")).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["problem"], "urn:netsift:problem:session-too-new");
        assert_eq!(json["packets"], 0);
        let (status, _, json) = env.get("/api/v1/sessions").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json["items"][0]["problem"],
            "urn:netsift:problem:session-too-new"
        );
        // The end of the import, asked again, is that problem rather than zero figures.
        let events = env.text(&format!("/api/v1/sessions/{id}/events")).await;
        assert!(events.contains("event: failed"), "{events}");
        assert!(events.contains("newer version of NetSift"), "{events}");
    }
}

#[tokio::test]
async fn a_failed_upgrade_is_an_explicit_problem() {
    let env = Env::new(false);
    let id = env.import();
    env.tamper(&id, FORGET_CORE);
    for path in ["summary", "timeseries", "chunks"] {
        let (status, kind, json) = env.get(&format!("/api/v1/sessions/{id}/{path}")).await;
        assert_problem(
            status,
            kind.as_deref(),
            &json,
            (StatusCode::INTERNAL_SERVER_ERROR, "session-upgrade-failed"),
        );
        // Store details (paths, SQL) stay in the log.
        assert!(json.get("detail").is_none(), "{json}");
    }
    let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(
        json["problem"],
        "urn:netsift:problem:session-upgrade-failed"
    );
}

#[tokio::test]
async fn a_session_being_imported_is_never_upgraded() {
    let env = Env::new(false);
    let id = env.import();
    env.tamper(&id, BEFORE_0400);
    env.catalog()
        .set_state(&id, StoreState::Importing, None)
        .unwrap();
    // Strict read-only opening: an outdated schema is a conflict.
    let (status, kind, json) = env.get(&format!("/api/v1/sessions/{id}/chunks")).await;
    assert_problem(
        status,
        kind.as_deref(),
        &json,
        (StatusCode::CONFLICT, "conflict"),
    );
    let (status, kind, json) = env.get(&format!("/api/v1/sessions/{id}/summary")).await;
    assert_problem(
        status,
        kind.as_deref(),
        &json,
        (StatusCode::CONFLICT, "conflict"),
    );
    let (status, _, json) = env.get(&format!("/api/v1/sessions/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "importing");
    // Not readable yet is the normal state of an import: no problem.
    assert!(json.get("problem").is_none(), "{json}");
    assert!(env.outdated(&id), "not migrated while importing");
}

#[test]
fn a_busy_session_is_a_retryable_503() {
    use axum::response::IntoResponse;
    let res = crate::ApiError::from(StoreError::SessionBusy).into_response();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.headers()[header::RETRY_AFTER], "1");
    assert_eq!(res.headers()[header::CONTENT_TYPE], PROBLEM);
    let res = crate::ApiError::from(StoreError::UpgradeNeeded).into_response();
    assert_eq!(res.status(), StatusCode::CONFLICT);
}

/// Removes every key of `keys`, at any depth.
fn without_keys(mut v: Value, keys: &[&str]) -> Value {
    match &mut v {
        Value::Object(map) => {
            for key in keys {
                map.remove(*key);
            }
            for value in map.values_mut() {
                *value = without_keys(value.take(), keys);
            }
        }
        Value::Array(items) => {
            for value in items.iter_mut() {
                *value = without_keys(value.take(), keys);
            }
        }
        _ => {}
    }
    v
}

#[tokio::test]
async fn an_import_without_its_steps_reads_the_same_data_read_only() {
    // A read-only server never runs the pending steps: every view must read their sources.
    let env = Env::new(true);
    let finished = env.import_showcase();
    let interrupted = env.import_showcase_with(false);
    // The finished session reads the tables of its steps (not empty, so the comparison holds).
    let session = Session::open(env.catalog().session_dir(&finished), OpenMode::ReadOnly).unwrap();
    for table in ["server_ranks", "conversation_categories", "open_port_hosts"] {
        let rows: i64 = session
            .conn()
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert!(rows > 0, "{table}");
    }
    drop(session);
    // What an import interrupted after its last record and before its end-of-import steps
    // leaves (ADR-014, ADR-023): no step recorded, the secondary indexes dropped (except those
    // of the tables the steps fill), the search indexes, materialized roles and traffic rollups
    // empty.
    let session =
        Session::open(env.catalog().session_dir(&interrupted), OpenMode::ReadOnly).unwrap();
    let conn = session.conn();
    assert_eq!(
        netsift_store::finalize::finalizers_done(conn).unwrap(),
        Vec::<String>::new()
    );
    let deferred: Vec<(String, String)> = serde_json::from_str(
        &netsift_store::query::get_meta(conn, netsift_store::deferred::META_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(deferred.len() > 50);
    for (name, _) in &deferred {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = ?1)",
                [name],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!exists, "{name}");
    }
    for table in ["server_ranks", "conversation_categories", "timeseries_hour"] {
        let rows: i64 = conn
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0, "{table}");
    }
    drop(session);

    // What the steps derive, not materialize, cannot be read before they run: the names that
    // answers and DHCP give to hosts (`dns`, `servers`), with the LDAP and Kerberos servers
    // located by SRV answers to those names, the pairing of group queries (`dns`: the responses
    // are rows of their own until then), the graph (`network`) and the objects (`objects`): these
    // two have no fallback and are built at the next writable opening.
    let modules = |id: &SessionId| {
        let env = &env;
        let uri = format!("/api/v1/sessions/{id}/summary");
        async move {
            let (status, _, summary) = env.get(&uri).await;
            assert_eq!(status, StatusCode::OK);
            summary["modules"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| (m["id"].as_str().unwrap().to_owned(), m["count"].clone()))
                .collect::<Vec<_>>()
        }
    };
    let (want, got) = (modules(&finished).await, modules(&interrupted).await);
    assert_eq!(want.len(), got.len());
    for ((id, want), (got_id, got)) in want.iter().zip(&got) {
        assert_eq!(id, got_id);
        if !["dns", "network", "pictures"].contains(&id.as_str()) {
            assert_eq!(want, got, "{id}");
        }
    }
    env.same_answers_except(
        &finished,
        &interrupted,
        READ_BEFORE_STEPS,
        &["id", "modules", "names", "pair_id"],
    )
    .await;
    // Nothing was written: the steps are still pending.
    let session =
        Session::open(env.catalog().session_dir(&interrupted), OpenMode::ReadOnly).unwrap();
    assert!(!netsift_store::finalize::finalizers_complete(session.conn()).unwrap());
    drop(session);

    // Once a writable opening has run the steps, every answer is the one of the finished import,
    // derived data included: modules, host names, pairs, roles and graph.
    drop(
        Session::open_finished(
            env.catalog().session_dir(&interrupted),
            netsift_store::Upgrade::Apply,
            netsift_store::finalize::SESSION_FINALIZERS,
        )
        .unwrap(),
    );
    assert_eq!(modules(&finished).await, modules(&interrupted).await);
    let mut paths = READ_BEFORE_STEPS.to_vec();
    paths.extend(["servers", "servers?category=private", "network/graph"]);
    env.same_answers_except(&finished, &interrupted, &paths, &["id"])
        .await;
}

/// Answers compared between a finished import and the same import before its steps, read-only.
const READ_BEFORE_STEPS: &[&str] = &[
    "summary",
    "timeseries?points=500",
    "tls/stats",
    "tls/sessions?limit=100",
    "servers?role=dhcp",
    "servers?role=dns",
    "servers?role=http&limit=1",
    "servers?role=ntp",
    "servers?role=smb&category=private",
    "network/node/192.168.1.1",
    "http/stats",
    "http/transactions?limit=100&q=example",
    "http/headers?limit=100&q=nginx",
    "dns/messages?limit=100&q=example",
    "ethernet/stats",
    "ethernet/macs?limit=100",
    "ethernet/pairs?limit=100&sort=bytes",
    "connections?limit=100&category=private",
    "connections?limit=3&category=public",
    "connections?limit=3&category=multicast,broadcast&sort=first_ts",
    "connections?limit=100&category=private&protocol=dns",
    "open-ports?limit=100",
    "open-ports?limit=2&category=private",
    "open-ports?limit=100&category=public,multicast",
];

/// What `main` before P4.8 leaves: no migrations 0402 and 0802, the roles of the step `servers`
/// in version 2, and no steps `connections` nor `ports`.
const BEFORE_0802: &str = "DROP TABLE server_ranks; DROP TABLE conversation_categories; \
    DROP TABLE open_port_hosts; DELETE FROM schema_migrations WHERE version IN (402, 802); \
    UPDATE meta SET value = replace(replace(replace(value, 'servers:5', 'servers:2'), \
        ',connections:1', ''), ',ports:1', '') WHERE key = 'finalizers';";

/// Paths of the views that P4.8 reads from tables of its steps.
const P48_PATHS: &[&str] = &[
    "summary",
    "servers",
    "servers?role=http&limit=1",
    "servers?category=private",
    "network/graph",
    "connections?limit=100&category=private",
    "connections?limit=3&category=public",
    "connections?limit=3&category=multicast,broadcast&sort=first_ts",
    "connections/stats",
    "open-ports?limit=100",
    "open-ports?limit=2&category=private",
];

fn markers(env: &Env, id: &SessionId) -> Vec<String> {
    let session = Session::open(env.catalog().session_dir(id), OpenMode::ReadOnly).unwrap();
    netsift_store::finalize::finalizers_done(session.conn()).unwrap()
}

#[tokio::test]
async fn a_session_of_the_previous_build_gets_the_ranks_and_counts_at_its_opening() {
    let env = Env::new(false);
    let current = env.import_showcase();
    let previous = env.import_showcase();
    env.tamper(&previous, BEFORE_0802);
    assert!(env.outdated(&previous));
    // First opening: migrations 0402 and 0802, then the steps `servers` (v4), `connections`
    // and `ports`; same answers as a session imported by this build.
    env.same_answers(&current, &previous, P48_PATHS).await;
    assert!(!env.outdated(&previous));
    let done = markers(&env, &previous);
    for step in ["servers:5", "connections:1", "ports:1"] {
        assert!(done.contains(&step.to_owned()), "{step}: {done:?}");
    }
    assert!(!done.contains(&"servers:2".to_owned()));
}

#[tokio::test]
async fn roles_of_version_2_are_read_while_the_ranks_are_missing() {
    // Migration 0802 applied but the step `servers` v3 not done (failed, or a read-only server):
    // the roles come from the source views (the tables of version 2 lack the roles of version 4),
    // the ranks are computed at read time.
    let env = Env::new(true);
    let current = env.import_showcase();
    let partial = env.import_showcase();
    env.tamper(
        &partial,
        "DELETE FROM server_ranks; UPDATE meta SET value = replace(value, 'servers:5', \
         'servers:2') WHERE key = 'finalizers';",
    );
    env.same_answers(&current, &partial, P48_PATHS).await;
    let session = Session::open(env.catalog().session_dir(&partial), OpenMode::ReadOnly).unwrap();
    let conn = session.conn();
    assert!(netsift_store::finalize::step_done_since(conn, "servers", 2).unwrap());
    assert!(!netsift_store::finalize::step_done(conn, "servers").unwrap());
    let ranks: i64 = conn
        .query_row("SELECT count(*) FROM server_ranks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ranks, 0, "a read-only server writes nothing");
}

/// What a build before P6.9 leaves: no migration 2800 (the source views of 0801 without the MQTT
/// and IBM MQ roles, here placeholders that 2800 drops), no signals, the step `servers` in version
/// 3 with roles and ranks of the roles it knew.
const BEFORE_2800: &str = "DROP VIEW server_evidence_source; DROP VIEW server_roles_source; \
    DROP VIEW server_signals_source; DROP TABLE server_signals; \
    CREATE VIEW server_evidence_source AS SELECT 1; CREATE VIEW server_roles_source AS SELECT 1; \
    DELETE FROM server_evidence WHERE role IN ('mqtt', 'ibm_mq'); \
    DELETE FROM server_roles WHERE role IN ('mqtt', 'ibm_mq'); \
    DELETE FROM server_ranks WHERE role IN ('mqtt', 'ibm_mq'); \
    DELETE FROM schema_migrations WHERE version = 2800; \
    UPDATE meta SET value = replace(value, 'servers:5', 'servers:3') WHERE key = 'finalizers';";

#[tokio::test]
async fn a_session_of_the_build_before_brokers_gets_them_at_its_opening() {
    let env = Env::new(false);
    let current = env.import_showcase();
    let previous = env.import_showcase();
    env.tamper(&previous, BEFORE_2800);
    assert!(env.outdated(&previous));
    // First opening: migration 2800, then the step `servers` (v4): brokers, queue managers and
    // signals, same answers as a session imported by this build.
    env.same_answers(
        &current,
        &previous,
        &[
            "summary",
            "servers",
            "servers?role=dhcp",
            "servers?category=private",
            "network/node/192.168.1.40",
        ],
    )
    .await;
    assert!(!env.outdated(&previous));
    assert!(markers(&env, &previous).contains(&"servers:5".to_owned()));
    let (_, _, json) = env
        .get(&format!("/api/v1/sessions/{previous}/servers"))
        .await;
    assert_eq!(json["signals_total"], 3, "{json}");
    let role = |name: &str| {
        json["roles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["role"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(role("mqtt")["total"], 1);
    assert_eq!(role("ibm_mq")["total"], 1);
}

/// What a build before P7.8 leaves: no migrations 3900 (TLS session flow and transport) and 3901
/// (DHCPv6 columns, NTP broadcasts, the source views of 3700 here as placeholders), the step
/// `servers` in version 4.
const BEFORE_3900: &str = "DROP VIEW server_evidence_source; DROP VIEW server_roles_source; \
    ALTER TABLE dhcp_messages DROP COLUMN client_duid; \
    ALTER TABLE dhcp_messages DROP COLUMN server_duid; \
    ALTER TABLE dhcp_messages DROP COLUMN prefix; \
    ALTER TABLE ntp_responses DROP COLUMN broadcast; \
    ALTER TABLE tls_sessions DROP COLUMN flow_id; ALTER TABLE tls_sessions DROP COLUMN transport; \
    CREATE VIEW server_evidence_source AS SELECT 1; CREATE VIEW server_roles_source AS SELECT 1; \
    DELETE FROM schema_migrations WHERE version IN (3900, 3901); \
    UPDATE meta SET value = replace(value, 'servers:5', 'servers:4') WHERE key = 'finalizers';";

#[tokio::test]
async fn a_session_of_the_build_before_protocol_followups_reads_the_same() {
    let env = Env::new(false);
    let current = env.import_showcase();
    let previous = env.import_showcase();
    env.tamper(&previous, BEFORE_3900);
    assert!(env.outdated(&previous));
    // First opening: migrations 3900 and 3901, then the step `servers` (v5). A TLS session of an
    // older build has no flow column: its flow is its id (one session per flow then).
    env.same_answers(
        &current,
        &previous,
        &[
            "servers",
            "servers?role=dhcp",
            "servers?role=ntp",
            "tls/stats",
            "tls/sessions?limit=100",
        ],
    )
    .await;
    assert!(!env.outdated(&previous));
    assert!(markers(&env, &previous).contains(&"servers:5".to_owned()));
}

/// What a build before P7.8 leaves for SSDP: no migration 3902 (devices ordered by their key on
/// equal counts).
const BEFORE_3902: &str = "DROP INDEX ssdp_devices_count; \
    CREATE INDEX ssdp_devices_count ON ssdp_devices (message_count); \
    DELETE FROM schema_migrations WHERE version = 3902;";

#[tokio::test]
async fn a_session_before_the_ssdp_device_order_reads_the_same() {
    let env = Env::new(false);
    let current = env.import_local_files();
    let previous = env.import_local_files();
    env.tamper(&previous, BEFORE_3902);
    assert!(env.outdated(&previous));
    env.same_answers(
        &current,
        &previous,
        &["ssdp/stats", "ssdp/devices", "ssdp/devices?limit=2"],
    )
    .await;
    assert!(!env.outdated(&previous));
}

/// What a build before P7.8 leaves for SIP: no migration 3903 (time of the reason phrase of a
/// status), the step `sip` in version 2.
const BEFORE_3903: &str = "DROP INDEX sip_bucket_statuses_bucket; \
    ALTER TABLE sip_bucket_statuses DROP COLUMN reason_ts; \
    CREATE INDEX sip_bucket_statuses_bucket \
    ON sip_bucket_statuses (width, bucket, status, reason, messages); \
    DELETE FROM schema_migrations WHERE version = 3903; \
    UPDATE meta SET value = replace(value, 'sip:4', 'sip:2') WHERE key = 'finalizers';";

#[tokio::test]
async fn a_session_before_the_latest_sip_reason_reads_the_same() {
    let env = Env::new(false);
    let current = env.import_sip();
    let previous = env.import_sip();
    assert!(markers(&env, &current).contains(&"sip:4".to_owned()));
    env.tamper(&previous, BEFORE_3903);
    assert!(env.outdated(&previous));
    // First opening: migration 3903, then the step `sip` fills the time of the phrases.
    env.same_answers(
        &current,
        &previous,
        &[
            "sip/stats",
            "sip/dialogs",
            "sip/messages?limit=200",
            "sip/scanners",
        ],
    )
    .await;
    assert!(!env.outdated(&previous));
    assert!(markers(&env, &previous).contains(&"sip:4".to_owned()));
}

/// What a build before P7.11 leaves for SIP: no migration 4200 (authentication schemes, bearer
/// tokens, RTP runs), the step `sip` in version 3.
const BEFORE_4200: &str = "DROP INDEX tls_sessions_sip; DROP TABLE sip_rtp_runs; \
    ALTER TABLE sip_messages DROP COLUMN auth_scheme; \
    ALTER TABLE sip_messages DROP COLUMN challenge_schemes; \
    ALTER TABLE sip_messages DROP COLUMN bearer; \
    ALTER TABLE sip_messages DROP COLUMN bearer_challenge; \
    ALTER TABLE sip_messages DROP COLUMN provider; \
    ALTER TABLE sip_dialogs DROP COLUMN auth_scheme; \
    ALTER TABLE sip_dialogs DROP COLUMN auth_provider; \
    ALTER TABLE sip_dialogs DROP COLUMN auth_info; \
    ALTER TABLE sip_media DROP COLUMN rtp_streams; \
    ALTER TABLE sip_media DROP COLUMN rtp_packets; \
    ALTER TABLE sip_media DROP COLUMN rtp_bytes; \
    DELETE FROM schema_migrations WHERE version = 4200; \
    UPDATE meta SET value = replace(value, 'sip:4', 'sip:3') WHERE key = 'finalizers';";

#[tokio::test]
async fn a_session_before_sip_bearer_and_rtp_runs_reads_the_same() {
    let env = Env::new(false);
    let current = env.import_sip();
    let previous = env.import_sip();
    env.tamper(&previous, BEFORE_4200);
    assert!(env.outdated(&previous));
    // First opening: migration 4200 (empty columns, no RTP run), then the step `sip` (v4). What
    // the import had not recorded stays unknown: the schemes of the messages and challenges, the
    // exact RTP counts; the rest answers the same, a Digest user name telling the scheme.
    env.same_answers_except(
        &current,
        &previous,
        &[
            "sip/stats",
            "sip/dialogs",
            "sip/messages?limit=200",
            "sip/scanners",
        ],
        &[
            "id",
            "auth_scheme",
            "challenge_schemes",
            "rtp_streams",
            "rtp_packets",
            "rtp_bytes",
        ],
    )
    .await;
    assert!(!env.outdated(&previous));
    assert!(markers(&env, &previous).contains(&"sip:4".to_owned()));
    let (_, _, dialogs) = env
        .get(&format!(
            "/api/v1/sessions/{previous}/sip/dialogs?type=register"
        ))
        .await;
    let schemes: Vec<&Value> = dialogs["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| &d["auth"]["scheme"])
        .collect();
    assert!(schemes.iter().any(|s| *s == "digest"), "{dialogs}");
    let (_, _, calls) = env
        .get(&format!(
            "/api/v1/sessions/{previous}/sip/dialogs?type=call"
        ))
        .await;
    for d in calls["items"].as_array().unwrap() {
        for m in d["media"].as_array().unwrap() {
            assert!(m["rtp_packets"].is_null(), "{m}");
        }
    }
}

/// Undoes migrations 0003, 0101, 0202 and 0302 (time filter): the session looks imported by a
/// build that predates them, header lines without their time.
const BEFORE_TIME_RANGES: &str = "DROP INDEX http_headers_name; \
    ALTER TABLE http_headers DROP COLUMN ts; \
    CREATE INDEX http_headers_name ON http_headers (name_lc, transaction_id); \
    DROP INDEX flows_long; DROP INDEX dns_messages_pair_cover; \
    DROP INDEX http_transactions_status_ts; \
    DELETE FROM schema_migrations WHERE version IN (3, 101, 202, 302);";

#[tokio::test]
async fn a_session_of_the_previous_build_answers_time_ranges_after_its_opening() {
    let env = Env::new(false);
    let current = env.import_showcase();
    let previous = env.import_showcase();
    env.tamper(&previous, BEFORE_TIME_RANGES);
    assert!(env.outdated(&previous));
    let (_, _, summary) = env
        .get(&format!("/api/v1/sessions/{current}/summary"))
        .await;
    let first = summary["first_ts_us"].as_i64().unwrap();
    // The second of the three demo rounds (one second apart).
    let range = format!("from_us={}&to_us={}", first + 900_000, first + 1_900_000);
    let paths: Vec<String> = [
        "summary",
        "dns/stats",
        "dns/messages",
        "http/stats",
        "http/headers/stats",
        "tls/stats",
        "smb/stats",
        "credentials/stats",
        "objects/stats",
    ]
    .iter()
    .map(|p| format!("{p}?{range}"))
    .collect();
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    // First opening: the migrations fill the time of the header lines; same answers as a
    // session imported by this build.
    env.same_answers(&current, &previous, &refs).await;
    assert!(!env.outdated(&previous));
    let (_, _, headers) = env
        .get(&format!(
            "/api/v1/sessions/{previous}/http/headers/stats?{range}"
        ))
        .await;
    assert!(headers["header_count"].as_u64().unwrap() > 0, "{headers}");
}

/// Undoes migration 2600 (queries under a time range, P6.6b): certificate links without the time
/// of their session, DNS indexes on the generated column `is_error`, no index of the host page or
/// of the response bodies.
const BEFORE_2600: &str = "DROP INDEX tls_session_certificates_sha256; \
    ALTER TABLE tls_session_certificates DROP COLUMN ts; \
    CREATE INDEX tls_session_certificates_sha256 ON tls_session_certificates (sha256, session_id); \
    DROP INDEX dns_messages_proto_error; \
    CREATE INDEX dns_messages_proto_error \
        ON dns_messages (proto, is_error, has_query, has_response, ts); \
    DROP INDEX dns_messages_pair_cover; \
    CREATE INDEX dns_messages_pair_cover ON dns_messages (pair_id, ts, is_error, qname); \
    DROP INDEX http_transactions_server_host; DROP INDEX http_transactions_bodies; \
    DELETE FROM schema_migrations WHERE version = 2600;";

#[tokio::test]
async fn a_session_before_migration_2600_answers_the_same_after_its_opening() {
    let env = Env::new(false);
    let current = env.import_showcase();
    let previous = env.import_showcase();
    env.tamper(&previous, BEFORE_2600);
    assert!(env.outdated(&previous));
    let (_, _, summary) = env
        .get(&format!("/api/v1/sessions/{current}/summary"))
        .await;
    let first = summary["first_ts_us"].as_i64().unwrap();
    let last = summary["last_ts_us"].as_i64().unwrap();
    let mut paths = Vec::new();
    // The second of the three demo rounds, then the whole capture as a range.
    for range in [
        format!("from_us={}&to_us={}", first + 900_000, first + 1_900_000),
        format!("from_us={first}&to_us={last}"),
    ] {
        for path in [
            "summary",
            "dns/stats",
            "dns/pairs",
            "dns/servers",
            "tls/stats",
            "tls/certificates",
            "credentials",
            "objects/stats",
        ] {
            paths.push(format!("{path}?{range}"));
        }
    }
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    // First opening: migration 2600 copies the time of the sessions onto their certificate links;
    // same answers as a session imported by this build.
    env.same_answers(&current, &previous, &refs).await;
    assert!(!env.outdated(&previous));
    let (_, _, certificates) = env
        .get(&format!(
            "/api/v1/sessions/{previous}/tls/certificates?from_us={first}&to_us={last}"
        ))
        .await;
    assert!(
        !certificates["items"].as_array().unwrap().is_empty(),
        "{certificates}"
    );
}

/// Undoes migration 2700 (ARP, Ethernet, FTP, SMB and objects under a time range, P6.6a): the
/// former indexes, none of the covering or partial ones.
const BEFORE_2700: &str = "DROP INDEX arp_bindings_first_ts; \
    CREATE INDEX arp_bindings_first_ts ON arp_bindings (first_ts); \
    DROP INDEX arp_bindings_ip_span; DROP INDEX arp_bindings_top; DROP INDEX arp_bindings_mac; \
    CREATE INDEX arp_bindings_mac ON arp_bindings (mac, ip); \
    DROP INDEX eth_macs_frames; CREATE INDEX eth_macs_frames ON eth_macs (frames_total); \
    DROP INDEX eth_macs_bytes; CREATE INDEX eth_macs_bytes ON eth_macs (bytes_total); \
    DROP INDEX eth_macs_first_ts; \
    CREATE INDEX eth_macs_first_ts ON eth_macs (first_ts, last_ts); \
    DROP INDEX eth_macs_last_ts; CREATE INDEX eth_macs_last_ts ON eth_macs (last_ts); \
    DROP INDEX eth_macs_named; DROP INDEX eth_macs_tagged; DROP INDEX eth_pairs_tagged; \
    DROP INDEX ftp_sessions_span; \
    CREATE INDEX ftp_sessions_span ON ftp_sessions (first_ts, last_ts); \
    DROP INDEX ftp_sessions_client; DROP INDEX ftp_sessions_server; DROP INDEX ftp_sessions_user; \
    DROP INDEX smb_sessions_client; DROP INDEX smb_sessions_server_ip; \
    CREATE INDEX smb_sessions_server_ip ON smb_sessions (server_ip); \
    DROP INDEX smb_announces_src; DROP INDEX objects_client; DROP INDEX objects_server; \
    DROP INDEX objects_stats; DROP INDEX objects_host; \
    CREATE INDEX objects_host ON objects (host, id); \
    DELETE FROM schema_migrations WHERE version = 2700;";

#[tokio::test]
async fn a_session_before_migration_2700_answers_the_same_after_its_opening() {
    let env = Env::new(false);
    let current = env.import_local_files();
    let previous = env.import_local_files();
    env.tamper(&previous, BEFORE_2700);
    assert!(env.outdated(&previous));
    let (_, _, summary) = env
        .get(&format!("/api/v1/sessions/{current}/summary"))
        .await;
    let first = summary["first_ts_us"].as_i64().unwrap();
    let last = summary["last_ts_us"].as_i64().unwrap();
    let (_, _, hosts) = env
        .get(&format!("/api/v1/sessions/{current}/hosts?limit=4"))
        .await;
    let ips: Vec<String> = hosts["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["endpoint"]["ip"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ips.len(), 4, "{hosts}");
    let mut paths = Vec::new();
    // No range, the second of the three demo rounds, then the whole capture as a range.
    let middle = first + (last - first) / 2;
    for range in [
        String::new(),
        format!("from_us={}&to_us={}", first + 900_000, first + 1_900_000),
        format!("from_us={middle}&to_us={last}"),
        format!("from_us={first}&to_us={last}"),
    ] {
        for path in [
            "arp/stats",
            "arp/bindings",
            "arp/bindings?conflicts=true",
            "arp/bindings?q=192.168",
            "arp/conflicts",
            "ethernet/stats",
            "ethernet/macs",
            "ethernet/macs?sort=last_seen",
            "ethernet/macs?q=08:00",
            "ethernet/pairs",
            "ethernet/pairs?q=08:00",
            "ftp/stats",
            "ftp/sessions",
            "smb/stats",
            "ssdp/stats",
            "ssdp/devices",
            "objects?kind=image",
            "objects?kind=document",
            "objects/stats?kind=image",
            "objects/stats?kind=document",
        ] {
            let sep = if path.contains('?') { '&' } else { '?' };
            paths.push(format!("{path}{sep}{range}"));
        }
        for ip in &ips {
            paths.push(format!("hosts/{ip}/files?{range}"));
            paths.push(format!("hosts/{ip}/local?{range}"));
        }
    }
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    env.same_answers(&current, &previous, &refs).await;
    assert!(!env.outdated(&previous));
    // The compared lists are not empty.
    for path in [
        "arp/bindings",
        "ethernet/macs",
        "ethernet/pairs",
        "ftp/sessions",
        "ssdp/devices",
        "objects?kind=all",
        "objects?kind=document",
    ] {
        let (_, _, list) = env
            .get(&format!(
                "/api/v1/sessions/{previous}/{path}{}from_us={first}&to_us={last}",
                if path.contains('?') { '&' } else { '?' }
            ))
            .await;
        assert!(
            !list["items"].as_array().unwrap().is_empty(),
            "{path}: {list}"
        );
    }
}

/// Read reasons (ADR-068): a stable code and its parameters for this build, the stored English
/// text for a session imported before the codes (or a code this build does not know).
#[tokio::test]
async fn read_reasons_of_an_older_session_fall_back_to_their_text() {
    let env = Env::new(false);
    let path = env.captures.join("cut.pcap");
    let mut bytes = encode(&generate(Kind::Dns, 4, 1), &Encoding::pcap()).unwrap();
    // A record longer than the reader accepts (little-endian header): reading stops there.
    bytes.extend_from_slice(&[0; 8]);
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    std::fs::write(&path, bytes).unwrap();
    let id = ingest(
        &env.catalog(),
        &path,
        &IngestOptions::default(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap()
    .session;
    let uri = format!("/api/v1/sessions/{id}/anomalies");
    let read_error = |json: &Value| {
        json["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["code"] == "read_error")
            .cloned()
            .unwrap()
    };

    let (status, _, json) = env.get(&uri).await;
    assert_eq!(status, StatusCode::OK);
    let current = read_error(&json);
    assert_eq!(current["reason"]["code"], "record_too_long");
    assert_eq!(current["reason"]["params"]["len"], u64::from(u32::MAX));
    assert!(current["detail"].get("reason_code").is_none());
    let text = current["detail"]["reason"].as_str().unwrap().to_owned();
    assert!(text.starts_with("record length 4294967295"), "{text}");

    // As stored by the previous build: the English text only.
    env.tamper(
        &id,
        "UPDATE anomalies SET detail = json_remove(detail, '$.reason_code', '$.reason_params');",
    );
    let (status, _, json) = env.get(&uri).await;
    assert_eq!(status, StatusCode::OK);
    let older = read_error(&json);
    assert_eq!(older["reason"], Value::Null);
    assert_eq!(older["detail"]["reason"], text.as_str());

    // A code of a later version: the text again.
    env.tamper(
        &id,
        "UPDATE anomalies SET detail = json_set(detail, '$.reason_code', 'from_the_future');",
    );
    let (_, _, json) = env.get(&uri).await;
    assert_eq!(read_error(&json)["reason"], Value::Null);
}

/// Every reason the capture layer can produce is a code of the API contract (ADR-068).
#[test]
fn every_read_reason_is_a_code_of_the_contract() {
    use netsift_capture::ReadReason;
    use netsift_capture::chunkset::{Anomaly, AnomalyKind};
    for reason in ReadReason::EXAMPLES {
        let row = netsift_engine::translate::anomaly_row(
            &Anomaly {
                chunk: Some(0),
                kind: AnomalyKind::ReadError {
                    reason: reason.clone(),
                },
            },
            &[],
        );
        let info = netsift_api_core::convert::anomaly_preview(row, None);
        let got = info
            .reason
            .unwrap_or_else(|| panic!("{} unknown", reason.code()));
        assert_eq!(serde_json::to_value(got.code).unwrap(), reason.code());
        let names: Vec<&str> = reason.params().iter().map(|(name, _)| *name).collect();
        let mut got_names: Vec<&str> = got.params.keys().map(String::as_str).collect();
        got_names.sort_unstable();
        let mut want = names.clone();
        want.sort_unstable();
        assert_eq!(got_names, want, "{}", reason.code());
    }
}

#[tokio::test]
async fn an_older_session_lists_what_it_lacks_until_it_is_reanalyzed() {
    // P7.13, ADR-069: a session analyzed by 0.4.0 before connections existed.
    let env = Env::new(false);
    let id = env.import();
    let uri = format!("/api/v1/sessions/{id}");
    let (status, _, fresh) = env.get(&uri).await;
    assert_eq!(status, StatusCode::OK, "{fresh}");
    assert!(fresh.get("outdated").is_none(), "{fresh}");
    let (_, _, before) = env.get(&format!("{uri}/summary")).await;
    let ranged = format!(
        "{uri}/connections/stats?from_us={}&to_us={}",
        fresh["first_ts_us"].as_i64().unwrap() + 1,
        fresh["last_ts_us"].as_i64().unwrap() - 1
    );
    let (status, _, json) = env.get(&ranged).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_ne!(env.range_files(&id), Vec::<PathBuf>::new());
    env.tamper(
        &id,
        &format!("{BEFORE_0400} UPDATE meta SET value = '0.4.0' WHERE key = 'engine.version';"),
    );

    let (status, _, summary) = env.get(&uri).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(
        summary["outdated"],
        serde_json::json!({
            "version": "0.4.0",
            "modules": ["connections", "openPorts"],
            "features": [],
        }),
        "{summary}"
    );
    assert_eq!(summary["name"], "dns");

    let (status, _, json) = env.post(&format!("{uri}/reanalyze")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    assert_eq!(json["session_id"], id.to_string());
    let events = env.text(&format!("{uri}/events")).await;
    assert!(events.contains("event: done"), "{events}");

    let (status, _, summary) = env.get(&uri).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert!(summary.get("outdated").is_none(), "{summary}");
    assert!(summary.get("reanalyzing").is_none(), "{summary}");
    assert_eq!(summary["id"], id.to_string());
    assert_eq!(summary["name"], "dns");
    assert_eq!(summary["state"], "ready");
    assert_eq!(env.catalog().list().unwrap().len(), 1);
    let (_, _, after) = env.get(&format!("{uri}/summary")).await;
    assert_eq!(module_ids(&after), module_ids(&before));
    for field in [
        "packets",
        "bytes",
        "flow_count",
        "host_count",
        "chunk_count",
    ] {
        assert_eq!(after[field], before[field], "{field}");
    }
    // The range databases of the previous database are gone; the views answer analyzed.
    assert_eq!(env.range_files(&id), Vec::<PathBuf>::new());
    let (status, _, json) = env.get(&ranged).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["analyzed"], true, "{json}");
}

#[tokio::test]
async fn a_reanalysis_is_refused_when_its_sources_changed_or_in_read_only() {
    let env = Env::new(false);
    let id = env.import();
    let uri = format!("/api/v1/sessions/{id}/reanalyze");
    std::fs::remove_file(env.captures.join("dns.pcap")).unwrap();
    let (status, kind, json) = env.post(&uri).await;
    assert_problem(
        status,
        kind.as_deref(),
        &json,
        (StatusCode::CONFLICT, "reanalyze-sources"),
    );
    assert_eq!(
        json["chunks"],
        serde_json::json!([{ "chunk": 0, "name": "dns.pcap", "problem": "missing" }])
    );
    assert_eq!(json["total"], 1);
    // Nothing started, nothing changed.
    let (status, _, summary) = env.get(&format!("/api/v1/sessions/{id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["state"], "ready");
    assert!(summary.get("reanalyzing").is_none());

    let catalog = env.catalog();
    catalog.set_state(&id, StoreState::Importing, None).unwrap();
    let (status, kind, json) = env.post(&uri).await;
    assert_problem(
        status,
        kind.as_deref(),
        &json,
        (StatusCode::CONFLICT, "reanalyze-not-finished"),
    );
    catalog.set_state(&id, StoreState::Ready, None).unwrap();

    let (status, kind, json) = env
        .post("/api/v1/sessions/01JC0000000000000000000000/reanalyze")
        .await;
    assert_problem(
        status,
        kind.as_deref(),
        &json,
        (StatusCode::NOT_FOUND, "not-found"),
    );

    let read_only = Env::new(true);
    let (status, kind, json) = read_only.post(&uri).await;
    assert_problem(
        status,
        kind.as_deref(),
        &json,
        (StatusCode::FORBIDDEN, "read-only"),
    );
}
