//! Section « Fichiers » of the host page (P5.12, `docs/specs/hosts.md`, ADR-043): the extracted
//! files that one host received or sent, and its SMB and FTP activity. The other sections are
//! served by the crate of their group.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/hosts/{ip}/files?from_us&to_us` | [`HostFiles`] |
//!
//! Objects and sessions whose span overlaps the range (ADR-030). The files are listed, never
//! rendered: their download goes through the objects routes (ADR-016, ADR-039).

use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::host::{HostActivity, activities, parse_ip};
use netsift_api_core::range::ApiRange;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking};
use netsift_store_files::host_files as store;
use serde::Serialize;
use ts_rs::TS;

use crate::objects::{ObjectItem, item};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/sessions/{id}/hosts/{ip}/files", get(files))
}

/// `GET /hosts/{ip}/files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostFiles {
    /// Extracted images whose transfer involved the host (Pictures).
    pub images: u64,
    /// Other extracted files (Documents).
    pub others: u64,
    /// Size of all of them, in bytes.
    pub bytes: u64,
    /// The 10 most recent, last first.
    pub recent: Vec<ObjectItem>,
    /// SMB and FTP sessions, NetBIOS announcements.
    pub activity: Vec<HostActivity>,
}

async fn files(
    State(state): State<Arc<AppState>>,
    UrlPath((id, ip)): UrlPath<(String, String)>,
    ApiRange(range): ApiRange,
) -> Result<Json<HostFiles>, ApiError> {
    let id = parse_id(&id)?;
    let ip = parse_ip(&ip)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let f = store::host_files(session.conn(), ip, range.resolve(&session)?)?;
        Ok(HostFiles {
            images: f.images,
            others: f.others,
            bytes: f.bytes,
            recent: f.recent.into_iter().map(item).collect(),
            activity: activities(f.activity),
        })
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod tests;
