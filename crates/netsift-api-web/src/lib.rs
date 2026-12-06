//! HTTP API routes of the web tabs: DNS, HTTP (and its headers), TLS.
//!
//! Crate of views of the `web` group (ADR-033): depends on `netsift-api-core` and the store only.
//! A new tab of the group adds its module here: one `mod` line and one `.merge` line, sorted.

mod dns;
mod hosts;
mod http;
mod tls;

use std::sync::Arc;

use axum::Router;
use netsift_api_core::AppState;

/// Routes of the group, relative to `/api/v1`, merged by the router of `netsift-api`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(dns::routes())
        .merge(hosts::routes())
        .merge(http::routes())
        .merge(tls::routes())
}
