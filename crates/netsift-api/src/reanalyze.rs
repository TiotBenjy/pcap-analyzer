//! `POST /sessions/{id}/reanalyze`: reads the chunks of a finished session again with this build
//! and substitutes the new database for the old one (P7.13, ADR-069, `netsift_engine::reanalyze`).
//!
//! Refusals are answered before anything starts (409): session neither ready nor incomplete
//! (`reanalyze-not-finished`), an import, append or re-analysis of the session running
//! (`reanalyze-busy`), a folder watched for it (`reanalyze-watching`), no chunk read
//! (`reanalyze-no-chunk`), chunks missing or modified (`reanalyze-sources`, with their names).
//! Then 202 and a thread: its progress, cancellation (`POST /sessions/{id}/cancel`) and outcome go
//! through the import registry and the event stream of the session, like an import. The session
//! stays readable meanwhile; a cancelled or failed re-analysis ends with `failed` and leaves it
//! unchanged (`cancelled` set for a cancellation).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use netsift_api_core::contract::{ImportEvent, ImportResponse, ReanalyzeSource};
use netsift_api_core::session::{info, parse_id};
use netsift_api_core::{ApiError, blocking, convert};
use netsift_engine::{
    CancelToken, EngineError, Progress, ReanalyzeRefusal, plan_reanalysis, reanalyze,
};
use netsift_store::{Catalog, SessionId, SessionState as StoreState};

use crate::ServerState;
use crate::imports::{Running, lock, progress_dto};

/// Message of a cancelled re-analysis.
pub(crate) const CANCELLED_MESSAGE: &str = "re-analysis cancelled; the session is unchanged";
/// Message of a failed re-analysis (its reason may carry paths: logged only).
pub(crate) const FAILED_MESSAGE: &str =
    "re-analysis failed; the session is unchanged (details in the application log)";

pub(crate) fn routes() -> Router<Arc<ServerState>> {
    Router::new().route("/sessions/{id}/reanalyze", post(start))
}

/// Re-analyses and appends of the sessions of this server, reserved under one lock: a session is
/// never re-analyzed while an append of it (manual or by a watch) is starting or running, nor
/// appended to while it is re-analyzed, whatever the order of their checks.
#[derive(Debug, Default)]
struct Busy {
    reanalyses: HashSet<SessionId>,
    /// Appends reserved, by session.
    appends: HashMap<SessionId, usize>,
}

impl Busy {
    fn try_reanalyze(&mut self, id: &SessionId) -> bool {
        !self.appends.contains_key(id) && self.reanalyses.insert(id.clone())
    }

    fn try_append(&mut self, id: &SessionId) -> bool {
        if self.reanalyses.contains(id) {
            return false;
        }
        *self.appends.entry(id.clone()).or_default() += 1;
        true
    }

    fn end_append(&mut self, id: &SessionId) {
        if let Some(n) = self.appends.get_mut(id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.appends.remove(id);
            }
        }
    }
}

/// Sessions being re-analyzed by this server, and their appends.
#[derive(Debug, Default)]
pub(crate) struct Registry(Arc<Mutex<Busy>>);

impl Registry {
    pub(crate) fn is_running(&self, id: &SessionId) -> bool {
        lock(&self.0).reanalyses.contains(id)
    }

    /// Marks `id` as re-analyzed until the guard drops; `None` when it already is or an append of
    /// it is reserved.
    fn begin(&self, id: &SessionId) -> Option<Slot> {
        lock(&self.0).try_reanalyze(id).then(|| Slot {
            busy: Arc::clone(&self.0),
            id: id.clone(),
        })
    }

    /// Reserves an append of `id` until the guard drops; `None` while `id` is re-analyzed.
    pub(crate) fn reserve_append(&self, id: &SessionId) -> Option<AppendSlot> {
        lock(&self.0).try_append(id).then(|| AppendSlot {
            busy: Arc::clone(&self.0),
            id: id.clone(),
        })
    }
}

/// A session marked as re-analyzed; unmarked when dropped.
struct Slot {
    busy: Arc<Mutex<Busy>>,
    id: SessionId,
}

impl Drop for Slot {
    fn drop(&mut self) {
        lock(&self.busy).reanalyses.remove(&self.id);
    }
}

/// An append reserved ([`Registry::reserve_append`]); released when dropped.
#[derive(Debug)]
pub(crate) struct AppendSlot {
    busy: Arc<Mutex<Busy>>,
    id: SessionId,
}

impl Drop for AppendSlot {
    fn drop(&mut self) {
        lock(&self.busy).end_append(&self.id);
    }
}

/// Refuses (409 `reanalyze-running`) a report, a Save PCAP or a graph image of a session being
/// re-analyzed: its database is replaced at the end, which a job reading it would make wait.
pub(crate) fn refuse_while_reanalyzed(state: &ServerState, id: &SessionId) -> Result<(), ApiError> {
    if state.reanalyses.is_running(id) {
        return Err(ApiError::Feature {
            status: StatusCode::CONFLICT,
            kind: "reanalyze-running",
            title: "The session is being re-analyzed",
        });
    }
    Ok(())
}

fn refused(r: &ReanalyzeRefusal) -> ApiError {
    match r {
        ReanalyzeRefusal::Sources { issues, total } => ApiError::ReanalyzeSources {
            chunks: issues
                .iter()
                .map(|i| ReanalyzeSource {
                    chunk: i.chunk,
                    name: i.name.clone(),
                    problem: i.problem.code().to_owned(),
                })
                .collect(),
            total: u32::try_from(*total).unwrap_or(u32::MAX),
        },
        other => ApiError::ReanalyzeRefused { code: other.code() },
    }
}

fn plan_error(e: EngineError) -> ApiError {
    match e {
        EngineError::ReanalyzeRefused(r) => refused(&r),
        EngineError::Store(store) => store.into(),
        other => {
            tracing::error!("cannot plan a re-analysis: {other}");
            ApiError::Internal
        }
    }
}

/// Refusals that need the registries of the server (the engine sees the catalog only).
fn check_server(state: &ServerState, id: &SessionId) -> Result<(), ApiError> {
    let session = info(state, id)?;
    if !matches!(session.state, StoreState::Ready | StoreState::Incomplete) {
        return Err(ApiError::ReanalyzeRefused {
            code: "not-finished",
        });
    }
    // An import, an append or a re-analysis writes the session; a report or a Save PCAP keeps its
    // database open, which the swap would wait for.
    if state.imports.is_running(id)
        || state.reanalyses.is_running(id)
        || state.reports.is_running_for(id)
        || state.exports.is_running_for(id)
    {
        return Err(ApiError::ReanalyzeRefused { code: "busy" });
    }
    if state.watches.is_watching(id) {
        return Err(ApiError::ReanalyzeRefused { code: "watching" });
    }
    Ok(())
}

async fn start(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
) -> Result<(StatusCode, Json<ImportResponse>), ApiError> {
    if state.is_shutting_down() {
        return Err(ApiError::Conflict("the server is shutting down".to_owned()));
    }
    let id = parse_id(&id)?;
    let checked = id.clone();
    blocking(&state, move |s| {
        check_server(s, &checked)?;
        let catalog = Catalog::open(&s.config.data_dir)?;
        // Every chunk probed: a refusal lists them before anything starts.
        plan_reanalysis(&catalog, &checked).map_err(plan_error)?;
        Ok(())
    })
    .await?;
    let Some(slot) = state.reanalyses.begin(&id) else {
        return Err(ApiError::ReanalyzeRefused { code: "busy" });
    };
    // Checked again now that the session is marked: an import or a watch may have started.
    if state.imports.is_running(&id) || state.watches.is_watching(&id) {
        return Err(ApiError::ReanalyzeRefused { code: "busy" });
    }
    let cancel = CancelToken::new();
    let running = Running::new(&state, &cancel)?;
    let handle = state.imports.register(&id, cancel.clone());
    let thread_state = Arc::clone(&state);
    let thread_id = id.clone();
    std::thread::Builder::new()
        .name("netsift-reanalyze".to_owned())
        .spawn(move || {
            let _running = running;
            let _slot = slot;
            run(&thread_state, &thread_id, &handle, &cancel);
        })
        .map_err(|e| {
            tracing::error!("cannot start a re-analysis thread: {e}");
            ApiError::Internal
        })?;
    Ok((
        StatusCode::ACCEPTED,
        Json(ImportResponse {
            session_id: id.to_string(),
        }),
    ))
}

fn run(
    state: &Arc<ServerState>,
    id: &SessionId,
    handle: &crate::imports::ImportHandle,
    cancel: &CancelToken,
) {
    let failed = |message: &str, cancelled: bool| ImportEvent::Failed {
        message: message.to_owned(),
        cancelled: cancelled.then_some(true),
    };
    let catalog = match Catalog::open(&state.config.data_dir) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("cannot open the catalog for a re-analysis: {e}");
            handle.finish(failed(FAILED_MESSAGE, false));
            return;
        }
    };
    let mut options = state.ingest_template.clone();
    // The database of this moment, as for an import.
    options.analyzers.config_mut().geo = state.online.geoip_db();
    let mut on_progress = |p: &Progress| handle.publish(progress_dto(p), &p.new_anomalies);
    let result = reanalyze(&catalog, id, &options, cancel, &mut on_progress);
    // The database changed (or not): figures read again either way.
    state.summaries.forget(id);
    let event = match result {
        Ok(r) => {
            tracing::info!(session = %id, "session re-analyzed");
            ImportEvent::Done {
                state: convert::state(r.report.state),
                packets: r.report.packets,
                flows: r.report.flows,
                anomalies: u32::try_from(r.report.anomalies).unwrap_or(u32::MAX),
                duration_s: r.report.duration.as_secs_f64(),
            }
        }
        Err(EngineError::ReanalyzeCancelled { .. }) => failed(CANCELLED_MESSAGE, true),
        Err(e) => {
            tracing::warn!(session = %id, "re-analysis failed: {e}");
            failed(FAILED_MESSAGE, false)
        }
    };
    handle.finish(event);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_reanalyses_of_a_session_exclude_each_other() {
        let registry = Registry::default();
        let a = SessionId::generate();
        let b = SessionId::generate();
        // An append reserved (starting, not yet in the import registry): no re-analysis.
        let append = registry.reserve_append(&a).unwrap();
        let second = registry.reserve_append(&a).unwrap();
        assert!(registry.begin(&a).is_none());
        drop(append);
        assert!(registry.begin(&a).is_none());
        drop(second);
        // A re-analysis running: no append, no second re-analysis; other sessions are free.
        let slot = registry.begin(&a).unwrap();
        assert!(registry.is_running(&a));
        assert!(registry.reserve_append(&a).is_none());
        assert!(registry.begin(&a).is_none());
        assert!(registry.reserve_append(&b).is_some());
        drop(slot);
        assert!(!registry.is_running(&a));
        assert!(registry.reserve_append(&a).is_some());
    }
}
