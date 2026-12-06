//! Section « Couche liaison » of the host page (P5.12, `docs/specs/hosts.md`, ADR-043): the MAC
//! addresses of one host with their vendor, and its ARP and SSDP activity. The other sections are
//! served by the crate of their group.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/hosts/{ip}/local?from_us&to_us` | [`HostLocal`] |
//!
//! The addresses are properties of the host (not filtered); the activity follows the range
//! (ADR-030). An unknown host gets empty lists.

use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::host::{HostActivity, activities, parse_ip};
use netsift_api_core::range::ApiRange;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking};
use netsift_store_local::host_local as store;
use serde::Serialize;
use ts_rs::TS;

use crate::ethernet::{MacAddress, MacKind};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/sessions/{id}/hosts/{ip}/local", get(local))
}

/// One MAC address of a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostMac {
    pub address: MacAddress,
    /// IEEE registry of the vendor's prefix: `ma-l`, `ma-m` or `ma-s`.
    pub registry: Option<String>,
    /// Source or destination of the IP packets of the host.
    pub in_packets: bool,
    /// Announced for the address by ARP.
    pub in_arp: bool,
}

/// `GET /hosts/{ip}/local`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostLocal {
    /// Sorted by address.
    pub macs: Vec<HostMac>,
    /// ARP and SSDP messages sent by the host.
    pub activity: Vec<HostActivity>,
}

async fn local(
    State(state): State<Arc<AppState>>,
    UrlPath((id, ip)): UrlPath<(String, String)>,
    ApiRange(range): ApiRange,
) -> Result<Json<HostLocal>, ApiError> {
    let id = parse_id(&id)?;
    let ip = parse_ip(&ip)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let l = store::host_local(session.conn(), ip, range.resolve(&session)?)?;
        Ok(HostLocal {
            macs: l
                .macs
                .into_iter()
                .map(|m| HostMac {
                    address: MacAddress {
                        kind: MacKind::parse(&m.kind),
                        mac: m.mac,
                        vendor: m.vendor,
                        local: m.local,
                        group: m.group,
                    },
                    registry: m.registry,
                    in_packets: m.in_packets,
                    in_arp: m.in_arp,
                })
                .collect(),
            activity: activities(l.activity),
        })
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod tests;
