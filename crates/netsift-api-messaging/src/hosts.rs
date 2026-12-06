//! Messaging part of the « Autres protocoles » section of the host page (P5.12,
//! `docs/specs/hosts.md`, ADR-043): the MQTT, MQTT-SN, SIP, Telnet and IBM MQ connections of one host, by
//! role. The other sections are served by the crate of their group.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/hosts/{ip}/messaging?from_us&to_us` | [`HostMessaging`] |
//!
//! Connections whose span overlaps the range (ADR-030).

use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::host::{HostActivity, activities, parse_ip};
use netsift_api_core::range::ApiRange;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking};
use netsift_store_messaging::host_messaging as store;
use serde::Serialize;
use ts_rs::TS;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/sessions/{id}/hosts/{ip}/messaging", get(messaging))
}

/// `GET /hosts/{ip}/messaging`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostMessaging {
    /// MQTT, MQTT-SN, SIP, Telnet and IBM MQ records by role.
    pub activity: Vec<HostActivity>,
}

async fn messaging(
    State(state): State<Arc<AppState>>,
    UrlPath((id, ip)): UrlPath<(String, String)>,
    ApiRange(range): ApiRange,
) -> Result<Json<HostMessaging>, ApiError> {
    let id = parse_id(&id)?;
    let ip = parse_ip(&ip)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let rows = store::host_messaging(session.conn(), ip, range.resolve(&session)?)?;
        Ok(HostMessaging {
            activity: activities(rows),
        })
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod tests;
