//! HTTP API routes of the messaging tabs: SIP, Telnet, MQTT (and its MQTT-SN sub-tab).
//!
//! Crate of views of the `messaging` group (ADR-033): depends on `netsift-api-core` and the store only.
//! A new tab of the group adds its module here: one `mod` line and one `.merge` line, sorted.

mod hosts;
mod ibm_mq;
mod mqtt;
mod mqtt_sn;
mod sip;
mod telnet;

use std::sync::Arc;

use axum::Router;
use netsift_api_core::AppState;

/// Routes of the group, relative to `/api/v1`, merged by the router of `netsift-api`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(hosts::routes())
        .merge(ibm_mq::routes())
        .merge(mqtt::routes())
        .merge(mqtt_sn::routes())
        .merge(sip::routes())
        .merge(telnet::routes())
}
