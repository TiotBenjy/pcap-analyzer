//! HTTP API routes of the traffic tabs: Overview, Connections, Servers, Network, open ports, Credentials.
//!
//! Crate of views of the `traffic` group (ADR-033): depends on `netsift-api-core`, the store and
//! `netsift-geo` (address categories).
//! A new tab of the group adds its module here: one `mod` line and one `.merge` line, sorted.

mod connections;
mod credentials;
mod hosts;
mod network;
mod overview;
mod ports;
mod servers;

use std::sync::Arc;

pub use overview::modules_of_tables;

use axum::Router;
use netsift_api_core::AppState;

/// Routes of the group, relative to `/api/v1`, merged by the router of `netsift-api`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(connections::routes())
        .merge(credentials::routes())
        .merge(hosts::routes())
        .merge(network::routes())
        .merge(overview::routes())
        .merge(ports::routes())
        .merge(servers::routes())
}
