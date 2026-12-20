//! `GET /sessions/{id}/mqtt/tls` (P5.15b): TLS sessions of MQTT, read from `tls_sessions` (port
//! 8883, or ALPN `mqtt` / `x-amzn-mqtt-ca` selected or offered). Nothing is decrypted: the UI
//! shows the handshake with the detail component of the TLS view (`/tls/sessions/{id}`). Point
//! records under a time range (ADR-030).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as UrlPath, State};
use netsift_api_core::contract::Page;
use netsift_api_core::endpoint::Endpoint;
use netsift_api_core::extract::ApiQuery;
use netsift_api_core::range::ApiRange;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking, convert};
use netsift_store_messaging::mqtt::{self, TLS_PORT, TlsEntry};
use serde::Serialize;
use ts_rs::TS;

use super::{GroupQuery, page_request, text};
use crate::ibm_mq::issue_names;

/// Why a TLS session is listed as MQTT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum MqttTlsReason {
    /// Server port 8883 (IANA `secure-mqtt`).
    Port,
    /// ALPN `mqtt` or `x-amzn-mqtt-ca`, selected or offered.
    Alpn,
}

/// First plaintext alert of a TLS session (same fields as `TlsAlertInfo` of the TLS view).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttTlsAlert {
    pub level: u8,
    pub description: u8,
    /// `client` or `server`.
    pub from: String,
}

/// A TLS session of MQTT. Carries the fields of a row of `/tls/sessions` under their names (the
/// UI shows its detail with the component of the TLS view), plus the endpoints and the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct MqttTlsSessionInfo {
    /// Session id (string: may exceed 2^53; detail: `/tls/sessions/{id}`), ADR-064.
    pub id: String,
    /// Flow of the session (string: may exceed 2^53).
    pub flow_id: String,
    pub ts_us: i64,
    pub client: Endpoint,
    pub client_ip: String,
    pub client_port: u16,
    pub server: Endpoint,
    pub server_ip: String,
    pub server_port: u16,
    pub sni: Option<String>,
    pub reason: MqttTlsReason,
    pub offered_version: Option<u16>,
    pub version: Option<u16>,
    pub cipher_suite: Option<u16>,
    pub cipher_name: Option<String>,
    pub cipher_weak: Option<String>,
    pub alpn_offered: Vec<String>,
    pub alpn: Option<String>,
    pub ja3: Option<String>,
    pub ja3_hash: Option<String>,
    pub ja4: Option<String>,
    pub resumed: bool,
    /// `complete` or `partial`.
    pub outcome: String,
    pub alert: Option<MqttTlsAlert>,
    /// `present`, `encrypted` or `none`.
    pub cert_status: String,
    pub cert_count: u32,
    pub leaf_sha256: Option<String>,
    pub leaf_subject_cn: Option<String>,
    /// `expired`, `not_yet_valid`, `self_signed`, `weak_key`.
    pub cert_issues: Vec<String>,
}

fn info(t: TlsEntry) -> MqttTlsSessionInfo {
    MqttTlsSessionInfo {
        id: t.id.to_string(),
        flow_id: t.flow_id.to_string(),
        ts_us: convert::us(t.ts),
        reason: if t.server_port == TLS_PORT {
            MqttTlsReason::Port
        } else {
            MqttTlsReason::Alpn
        },
        client_ip: t.client_ip.to_string(),
        server_ip: t.server_ip.to_string(),
        client: Endpoint::new(t.client_ip, t.client),
        client_port: t.client_port,
        server: Endpoint::new(t.server_ip, t.server),
        server_port: t.server_port,
        sni: t.sni,
        offered_version: t.offered_version,
        version: t.version,
        cipher_suite: t.cipher_suite,
        cipher_name: t.cipher_name,
        cipher_weak: t.cipher_weak,
        alpn_offered: t.alpn_offered,
        alpn: t.alpn,
        ja3: t.ja3,
        ja3_hash: t.ja3_hash,
        ja4: t.ja4,
        resumed: t.resumed,
        outcome: t.outcome,
        alert: t.alert.map(|(level, description, from)| MqttTlsAlert {
            level,
            description,
            from,
        }),
        cert_status: t.cert_status,
        cert_count: t.cert_count,
        leaf_sha256: t.leaf_sha256,
        leaf_subject_cn: t.leaf_cn,
        cert_issues: issue_names(t.cert_issues),
    }
}

pub(super) async fn tls(
    State(state): State<Arc<AppState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<GroupQuery>,
    ApiRange(range): ApiRange,
) -> Result<Json<Page<MqttTlsSessionInfo>>, ApiError> {
    let id = parse_id(&id)?;
    let q = text("q", query.q)?;
    let request = page_request(query.limit, query.cursor);
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let range = range.resolve(&session)?;
        let conn = session.conn();
        let page = mqtt::tls_page(conn, q.as_deref(), range, &request)?;
        Ok(Page {
            items: page.items.into_iter().map(info).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(mqtt::count_tls(conn, q.as_deref(), range)?),
        })
    })
    .await
    .map(Json)
}
