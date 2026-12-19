//! HTTP API routes of the local network tabs: ARP, Ethernet, SSDP.
//!
//! Crate of views of the `local` group (ADR-033): depends on `netsift-api-core` and the store only.
//! A new tab of the group adds its module here: one `mod` line and one `.merge` line, sorted.

mod arp;
mod ethernet;
mod hosts;
mod ssdp;
mod wifi;

use std::sync::Arc;

use axum::Router;
use netsift_api_core::AppState;

/// Routes of the group, relative to `/api/v1`, merged by the router of `netsift-api`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(arp::routes())
        .merge(ethernet::routes())
        .merge(hosts::routes())
        .merge(ssdp::routes())
        .merge(wifi::routes())
}
