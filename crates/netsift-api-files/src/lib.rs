//! HTTP API routes of the file tabs: SMB, FTP, objects (pictures, documents).
//!
//! Crate of views of the `files` group (ADR-033): depends on `netsift-api-core`, the store and
//! `netsift-engine` (thumbnails rendered on demand).
//! A new tab of the group adds its module here: one `mod` line and one `.merge` line, sorted.

mod ftp;
mod hosts;
mod objects;
mod smb;

use std::sync::Arc;

use axum::Router;
use netsift_api_core::AppState;

/// Routes of the group, relative to `/api/v1`, merged by the router of `netsift-api`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(ftp::routes())
        .merge(hosts::routes())
        .merge(objects::routes())
        .merge(smb::routes())
}
