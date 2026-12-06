//! Section « DNS et web » of the host page (P5.12, `docs/specs/hosts.md`, ADR-043): what one host
//! asked and answered over DNS, HTTP and TLS. The other sections are served by the crate of their
//! group.
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | GET | `/sessions/{id}/hosts/{ip}/web?from_us&to_us` | [`HostWeb`] |
//!
//! Point records in the range when one is given (ADR-030). An unknown host gets empty lists.

use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::host::{HostActivity, activities, parse_ip};
use netsift_api_core::range::ApiRange;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, AppState, blocking};
use netsift_store_web::host_web::{self as store, Named};
use serde::Serialize;
use ts_rs::TS;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/sessions/{id}/hosts/{ip}/web", get(web))
}

/// A name asked by the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostAskedName {
    pub name: String,
    pub count: u64,
    /// Answered with an error, or never answered.
    pub errors: u64,
    /// Query types, sorted.
    pub types: Vec<String>,
}

/// A name whose answers gave the address of the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostResolvedName {
    pub name: String,
    /// `dns`, `mdns`, `llmnr` or `nbns`.
    pub proto: String,
    /// Answers seen (among the 2 000 most recent examined).
    pub count: u64,
}

/// A value (HTTP host, TLS server name) and its number of records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostNamedCount {
    pub name: String,
    pub count: u64,
}

/// `GET /hosts/{ip}/web`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostWeb {
    /// DNS queries sent by the host.
    pub dns_queries: u64,
    /// Distinct names asked.
    pub dns_names: u64,
    /// Queries answered with an error or never answered.
    pub dns_errors: u64,
    /// The 10 names asked the most.
    pub asked: Vec<HostAskedName>,
    /// Names resolving to the address (at most 20).
    pub resolved: Vec<HostResolvedName>,
    /// The 10 HTTP hosts asked the most by the host as a client.
    pub http_requested: Vec<HostNamedCount>,
    /// The 10 HTTP hosts served the most by the host.
    pub http_served: Vec<HostNamedCount>,
    /// The 10 TLS server names asked the most by the host as a client.
    pub tls_requested: Vec<HostNamedCount>,
    /// The 10 TLS server names served the most by the host.
    pub tls_served: Vec<HostNamedCount>,
    /// DNS, HTTP and TLS records by role.
    pub activity: Vec<HostActivity>,
}

fn named(list: Vec<Named>) -> Vec<HostNamedCount> {
    list.into_iter()
        .map(|n| HostNamedCount {
            name: n.name,
            count: n.count,
        })
        .collect()
}

async fn web(
    State(state): State<Arc<AppState>>,
    UrlPath((id, ip)): UrlPath<(String, String)>,
    ApiRange(range): ApiRange,
) -> Result<Json<HostWeb>, ApiError> {
    let id = parse_id(&id)?;
    let ip = parse_ip(&ip)?;
    blocking(&state, move |s| {
        let (_, session) = open_ready(s, &id)?;
        let w = store::host_web(session.conn(), ip, range.resolve(&session)?)?;
        Ok(HostWeb {
            dns_queries: w.dns_queries,
            dns_names: w.dns_names,
            dns_errors: w.dns_errors,
            asked: w
                .asked
                .into_iter()
                .map(|a| HostAskedName {
                    name: a.name,
                    count: a.count,
                    errors: a.errors,
                    types: a.types,
                })
                .collect(),
            resolved: w
                .resolved
                .into_iter()
                .map(|r| HostResolvedName {
                    name: r.name,
                    proto: r.proto,
                    count: r.count,
                })
                .collect(),
            http_requested: named(w.http_requested),
            http_served: named(w.http_served),
            tls_requested: named(w.tls_requested),
            tls_served: named(w.tls_served),
            activity: activities(w.activity),
        })
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod tests;
