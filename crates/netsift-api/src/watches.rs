//! Folder watches (P5.14, ADR-041): `POST` / `DELETE /sessions/{id}/watch`, the registry of the
//! watches and the thread of each one around [`netsift_engine::watch::Watch`].
//!
//! A watch lives in memory only: it is not persisted and not restarted with the server. Its
//! appends count as imports (`max_imports`, `ServerMonitor::running_imports`, shutdown) and
//! publish their progress through the event stream of the session, like `POST .../append`.
//! `POST .../watch/finish` finishes the watch: the last files are appended, the one the capture
//! tool wrote last included once unchanged (ADR-054), then the watch ends and keeps its state.
//! `DELETE` stops the watch after the append that runs, if any; `POST .../cancel` cancels that
//! append (the session keeps what it read, `incomplete`) and ends the watch. A watch that stops on
//! an error keeps its state, error included, until it is restarted or removed by `DELETE`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use netsift_api_core::contract::{
    ImportEvent, WatchInfo, WatchOptions, WatchProblem, WatchRequest,
};
use netsift_api_core::extract::ApiJson;
use netsift_api_core::session::{info, parse_id};
use netsift_api_core::{ApiError, blocking, convert, fs};
use netsift_engine::watch::{
    DEFAULT_INTERVAL, DEFAULT_POLL, MAX_INTERVAL, MAX_SETTLE, MIN_INTERVAL, SystemClock, Watch,
    WatchClock, WatchObserver, WatchOutcome, WatchSettings, WatchStatus,
};
use netsift_engine::{AppendRefusal, AppendReport, CancelToken, EngineError, Progress};
use netsift_store::{Catalog, SessionId, SessionState as StoreState};
use tokio::sync::watch;

use crate::ServerState;
use crate::imports::{self, ImportHandle, Running, lock, progress_dto};
use crate::sessions::FAILED_MESSAGE;

/// Watches running at once (each one a thread that sleeps between two listings).
pub(crate) const MAX_WATCHES: usize = 16;
/// Longest wait for a watch thread to end when its session is deleted.
pub(crate) const STOP_WAIT: Duration = Duration::from_secs(10);

pub(crate) fn routes() -> Router<Arc<ServerState>> {
    Router::new()
        .route("/sessions/{id}/watch", post(start).delete(stop))
        .route("/sessions/{id}/watch/finish", post(finish))
}

/// Engine settings of a request; 400 when out of bounds.
pub(crate) fn settings(options: WatchOptions) -> Result<WatchSettings, ApiError> {
    let interval = options
        .interval_s
        .map_or(DEFAULT_INTERVAL, |s| Duration::from_secs(u64::from(s)));
    if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval) {
        return Err(ApiError::BadRequest(format!(
            "interval_s must be between {} and {}",
            MIN_INTERVAL.as_secs(),
            MAX_INTERVAL.as_secs()
        )));
    }
    let settle = Duration::from_secs(u64::from(options.settle_s.unwrap_or(0)));
    if settle > MAX_SETTLE {
        return Err(ApiError::BadRequest(format!(
            "settle_s must be at most {}",
            MAX_SETTLE.as_secs()
        )));
    }
    Ok(WatchSettings {
        interval,
        poll: DEFAULT_POLL.min(interval),
        settle,
        ..WatchSettings::default()
    })
}

/// State of one watch, shared by its thread and the routes.
pub(crate) struct WatchHandle {
    /// Ends the watch after the current pass.
    stop: CancelToken,
    /// Cancels the append that runs (also the token of its import handle) and ends the watch.
    cancel: CancelToken,
    /// Appends the last files, then ends the watch.
    finish: CancelToken,
    /// `info.active` is true while the thread runs.
    info: Mutex<WatchInfo>,
    /// Removed by the user while its thread ends: hidden, removed by the thread at its end.
    dismissed: AtomicBool,
    /// Set (and notified) when the thread ends.
    finished: (Mutex<bool>, Condvar),
}

impl WatchHandle {
    fn new(info: WatchInfo) -> Self {
        Self {
            stop: CancelToken::new(),
            cancel: CancelToken::new(),
            finish: CancelToken::new(),
            info: Mutex::new(info),
            dismissed: AtomicBool::new(false),
            finished: (Mutex::new(false), Condvar::new()),
        }
    }

    fn is_alive(&self) -> bool {
        lock(&self.info).active
    }

    /// Waits at most `limit` for the thread to end; true if it ended.
    fn wait_finished(&self, limit: Duration) -> bool {
        let (done, cv) = &self.finished;
        let guard = lock(done);
        let (guard, _) = cv
            .wait_timeout_while(guard, limit, |d| !*d)
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }

    fn mark_finished(&self) {
        let (done, cv) = &self.finished;
        *lock(done) = true;
        cv.notify_all();
    }

    fn update(&self, f: impl FnOnce(&mut WatchInfo)) {
        f(&mut lock(&self.info));
    }

    fn snapshot(&self) -> WatchInfo {
        lock(&self.info).clone()
    }
}

fn count(n: u64) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn apply(info: &mut WatchInfo, status: &WatchStatus) {
    info.last_pass_us = status.last_pass_ns.map(convert::us);
    info.last_append_us = status.last_append_ns.map(convert::us);
    info.appends = count(status.appends);
    info.chunks_added = count(status.chunks_added);
    info.pending = count(u64::try_from(status.pending).unwrap_or(u64::MAX));
    info.open_file.clone_from(&status.open_file);
    info.appending = status.appending;
    info.finishing |= status.finishing;
}

pub(crate) struct Registry {
    watches: Mutex<HashMap<String, Arc<WatchHandle>>>,
    /// Number of live watch threads.
    active: watch::Sender<usize>,
}

impl Registry {
    pub(crate) fn new() -> Self {
        Self {
            watches: Mutex::new(HashMap::new()),
            active: watch::Sender::new(0),
        }
    }

    /// State of the watch of a session, if any (a removed watch whose thread ends is hidden).
    pub(crate) fn info(&self, id: &SessionId) -> Option<WatchInfo> {
        lock(&self.watches)
            .get(id.as_str())
            .filter(|h| !h.dismissed.load(Ordering::Acquire))
            .map(|h| h.snapshot())
    }

    /// True when a watch thread of the session runs (even stopping).
    pub(crate) fn is_watching(&self, id: &SessionId) -> bool {
        lock(&self.watches)
            .get(id.as_str())
            .is_some_and(|h| h.is_alive())
    }

    /// Number of live watch threads (desktop: confirmation before quitting).
    pub(crate) fn running_count(&self) -> usize {
        *self.active.borrow()
    }

    /// Stops the watch of a session (after the append that runs) and hides it. Its handle stays
    /// until its thread ends: a new watch of the session is refused meanwhile, and it counts
    /// toward [`MAX_WATCHES`].
    pub(crate) fn forget(&self, id: &SessionId) -> Option<Arc<WatchHandle>> {
        let mut watches = lock(&self.watches);
        let handle = Arc::clone(watches.get(id.as_str())?);
        handle.stop.cancel();
        handle.dismissed.store(true, Ordering::Release);
        if !handle.is_alive() {
            watches.remove(id.as_str());
        }
        Some(handle)
    }

    /// Asks the watch of a session to finish (ADR-054) and returns its state; 409 when the
    /// session has no watch running (none, stopped, or removed while its thread ends).
    pub(crate) fn finish(&self, id: &SessionId) -> Result<WatchInfo, ApiError> {
        let watches = lock(&self.watches);
        let handle = watches
            .get(id.as_str())
            .filter(|h| h.is_alive() && !h.dismissed.load(Ordering::Acquire))
            .ok_or_else(|| {
                ApiError::Conflict("no folder watch runs for this session".to_owned())
            })?;
        handle.finish.cancel();
        handle.update(|i| i.finishing = true);
        Ok(handle.snapshot())
    }

    /// Stops the watch of a session and waits at most `limit` for its thread (deleting the
    /// session). True if no watch thread runs any more.
    pub(crate) fn stop_and_wait(&self, id: &SessionId, limit: Duration) -> bool {
        self.forget(id).is_none_or(|h| h.wait_finished(limit))
    }

    /// Removes the handle of a removed watch once its thread ended.
    fn ended(&self, id: &SessionId, handle: &Arc<WatchHandle>) {
        let mut watches = lock(&self.watches);
        let same = watches
            .get(id.as_str())
            .is_some_and(|h| Arc::ptr_eq(h, handle));
        if same && handle.dismissed.load(Ordering::Acquire) {
            watches.remove(id.as_str());
        }
    }

    /// Records a watch that could not start (after an import that asked for one), so that the
    /// client sees why.
    fn failed(&self, id: &SessionId, mut info: WatchInfo) {
        info.active = false;
        info.error = Some(WatchProblem {
            code: "start-failed".to_owned(),
            file: None,
        });
        let handle = Arc::new(WatchHandle::new(info));
        handle.mark_finished();
        lock(&self.watches).entry(id.to_string()).or_insert(handle);
    }

    /// Server shutdown: every watch stops and its append is cancelled.
    pub(crate) fn stop_all(&self) {
        for h in lock(&self.watches).values() {
            h.stop.cancel();
            h.cancel.cancel();
        }
    }

    pub(crate) async fn wait_idle(&self) {
        let mut rx = self.active.subscribe();
        let _ = rx.wait_for(|n| *n == 0).await;
    }

    /// Registers a new watch, unless the server stops, the session has one running (or one
    /// that is stopping) or too many run. The shutdown is checked under the lock that
    /// [`Registry::stop_all`] takes, so no watch starts after it.
    fn add(
        &self,
        id: &SessionId,
        info: WatchInfo,
        shutting_down: &dyn Fn() -> bool,
    ) -> Result<Arc<WatchHandle>, ApiError> {
        let mut watches = lock(&self.watches);
        if shutting_down() {
            return Err(ApiError::Conflict("the server is shutting down".to_owned()));
        }
        if let Some(h) = watches.get(id.as_str()).filter(|h| h.is_alive()) {
            return Err(ApiError::Conflict(
                if h.dismissed.load(Ordering::Acquire) {
                    "the previous folder watch of this session is stopping; try again"
                } else {
                    "a folder is already watched for this session; stop it first"
                }
                .to_owned(),
            ));
        }
        let live = watches.values().filter(|h| h.is_alive()).count();
        if live >= MAX_WATCHES {
            return Err(ApiError::Conflict(
                "too many folder watches running".to_owned(),
            ));
        }
        let handle = Arc::new(WatchHandle::new(info));
        watches.insert(id.to_string(), Arc::clone(&handle));
        Ok(handle)
    }
}

/// Counts a live watch thread; removed when dropped.
struct Live(Arc<ServerState>);

impl Live {
    fn new(state: &Arc<ServerState>) -> Self {
        state.watches.active.send_modify(|n| *n += 1);
        Self(Arc::clone(state))
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.0
            .watches
            .active
            .send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// Starts the watch thread of `session` on `folder` (canonical) and returns its first state.
pub(crate) fn spawn(
    state: &Arc<ServerState>,
    session: &SessionId,
    folder: PathBuf,
    settings: WatchSettings,
) -> Result<WatchInfo, ApiError> {
    let handle = state
        .watches
        .add(session, first_info(&folder, settings), &|| {
            state.is_shutting_down()
        })?;
    let first = handle.snapshot();
    let live = Live::new(state);
    let thread_state = Arc::clone(state);
    let id = session.clone();
    let thread_handle = Arc::clone(&handle);
    let spawned = std::thread::Builder::new()
        .name("netsift-watch".to_owned())
        .spawn(move || {
            let _live = live;
            run(&thread_state, &thread_handle, &id, &folder, settings);
            thread_handle.mark_finished();
            thread_state.watches.ended(&id, &thread_handle);
        });
    if let Err(e) = spawned {
        tracing::error!("cannot start a watch thread: {e}");
        handle.update(|i| i.active = false);
        handle.mark_finished();
        state.watches.forget(session);
        return Err(ApiError::Internal);
    }
    Ok(first)
}

/// Starts the watch asked by an import; a failure is recorded in the state of the session
/// (`start-failed`), the import itself being done.
pub(crate) fn spawn_after_import(
    state: &Arc<ServerState>,
    session: &SessionId,
    folder: PathBuf,
    settings: WatchSettings,
) {
    let info = first_info(&folder, settings);
    if let Err(e) = spawn(state, session, folder, settings) {
        tracing::warn!(session = %session, "cannot start the folder watch: {e}");
        state.watches.failed(session, info);
    }
}

fn first_info(folder: &std::path::Path, settings: WatchSettings) -> WatchInfo {
    let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX);
    WatchInfo {
        path: folder.to_string_lossy().into_owned(),
        active: true,
        interval_s: secs(settings.interval),
        settle_s: secs(settings.settle),
        started_us: convert::us(SystemClock::default().utc_ns()),
        last_pass_us: None,
        last_append_us: None,
        appends: 0,
        chunks_added: 0,
        pending: 0,
        open_file: None,
        appending: false,
        finishing: false,
        error: None,
    }
}

fn problem(error: &netsift_engine::watch::WatchError) -> WatchProblem {
    WatchProblem {
        code: error.code(),
        file: error.file().map(str::to_owned),
    }
}

fn run(
    state: &Arc<ServerState>,
    handle: &WatchHandle,
    session: &SessionId,
    folder: &std::path::Path,
    settings: WatchSettings,
) {
    let catalog = match Catalog::open(&state.config.data_dir) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("cannot open the catalog for a watch: {e}");
            handle.update(|i| {
                i.active = false;
                i.error = Some(WatchProblem {
                    code: "append-failed".to_owned(),
                    file: None,
                });
            });
            return;
        }
    };
    let mut options = state.ingest_template.clone();
    // The database of this moment, as for an import.
    options.analyzers.config_mut().geo = state.online.geoip_db();
    let clock = SystemClock::default();
    let mut observer = Observer {
        state,
        handle,
        session,
        running: None,
        reserved: None,
        import: None,
    };
    let WatchOutcome { status, error } = Watch {
        catalog: &catalog,
        session,
        folder,
        options: &options,
        settings,
        clock: &clock as &dyn WatchClock,
        stop: &handle.stop,
        cancel: &handle.cancel,
        finish: &handle.finish,
    }
    .run(&mut observer);
    if let Some(e) = &error {
        // The reason may hold paths or SQL details: only the code goes to clients.
        tracing::warn!(session = %session, "folder watch stopped: {e}");
    }
    handle.update(|i| {
        apply(i, &status);
        i.active = false;
        i.error = error.as_ref().map(problem);
    });
}

/// Links a watch to the imports: an append counts as an import and publishes its events.
struct Observer<'a> {
    state: &'a Arc<ServerState>,
    handle: &'a WatchHandle,
    session: &'a SessionId,
    running: Option<Running>,
    /// The append reserved against a re-analysis of the session (ADR-069).
    reserved: Option<crate::reanalyze::AppendSlot>,
    import: Option<Arc<ImportHandle>>,
}

impl WatchObserver for Observer<'_> {
    fn status(&mut self, status: &WatchStatus) {
        self.handle.update(|i| apply(i, status));
    }

    fn may_append(&mut self) -> bool {
        // Waits for a free import slot, and for the end of a re-analysis: retried at the next pass.
        let Some(reserved) = self.state.reanalyses.reserve_append(self.session) else {
            return false;
        };
        match Running::new(self.state, &self.handle.cancel) {
            Ok(running) => {
                self.running = Some(running);
                self.reserved = Some(reserved);
                true
            }
            Err(_) => false,
        }
    }

    fn progress(&mut self, p: &Progress) {
        let import = self.import.get_or_insert_with(|| {
            self.state
                .imports
                .register(&p.session, self.handle.cancel.clone())
        });
        import.publish(progress_dto(p), &p.new_anomalies);
    }

    fn appended(&mut self, result: &Result<AppendReport, EngineError>) {
        if let Some(import) = self.import.take() {
            import.finish(match result {
                Ok(r) => ImportEvent::Done {
                    state: convert::state(r.report.state),
                    packets: r.report.packets,
                    flows: r.report.flows,
                    anomalies: u32::try_from(r.report.anomalies).unwrap_or(u32::MAX),
                    duration_s: r.report.duration.as_secs_f64(),
                },
                Err(_) => ImportEvent::Failed {
                    message: FAILED_MESSAGE.to_owned(),
                    cancelled: None,
                },
            });
        }
        self.running = None;
        self.reserved = None;
    }
}

/// `POST /sessions/{id}/watch`: watches a folder for a `ready` or `incomplete` session (202 with
/// the first state). 409 if the session has a watch running or cannot take chunks.
async fn start(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
    ApiJson(req): ApiJson<WatchRequest>,
) -> Result<(StatusCode, Json<WatchInfo>), ApiError> {
    if state.is_shutting_down() {
        return Err(ApiError::Conflict("the server is shutting down".to_owned()));
    }
    let id = parse_id(&id)?;
    let settings = settings(WatchOptions {
        interval_s: req.interval_s,
        settle_s: req.settle_s,
    })?;
    let (id, folder) = blocking(&state, move |s| {
        let session = info(s, &id)?;
        if !matches!(session.state, StoreState::Ready | StoreState::Incomplete) {
            return Err(imports::refused(&AppendRefusal::NotAppendable {
                state: session.state,
            }));
        }
        // Its appends would write a database about to be replaced (ADR-069).
        if s.reanalyses.is_running(&id) {
            return Err(ApiError::Conflict(
                "the session is being re-analyzed".to_owned(),
            ));
        }
        // Shown as the user knows it (without the Windows verbatim prefix), as an import does.
        let folder = netsift_engine::canonical_path(&fs::resolve_input(s, &req.path)?)
            .map_err(|_| ApiError::NotFound)?;
        if !folder.is_dir() {
            return Err(ApiError::BadRequest("a folder is required".to_owned()));
        }
        Ok((id, folder))
    })
    .await?;
    let info = spawn(&state, &id, folder, settings)?;
    Ok((StatusCode::ACCEPTED, Json(info)))
}

/// `POST /sessions/{id}/watch/finish`: finishes the watch (ADR-054): its new files, the one the
/// capture tool wrote last included, are appended once unchanged, then it ends without error and
/// keeps its state (`finishing`) until removed. 202 with the state; 409 without a watch running.
async fn finish(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
) -> Result<(StatusCode, Json<WatchInfo>), ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        info(s, &id)?;
        let info = s.watches.finish(&id)?;
        Ok((StatusCode::ACCEPTED, Json(info)))
    })
    .await
}

/// `DELETE /sessions/{id}/watch`: stops the watch (after the append that runs) and forgets its
/// state. Idempotent.
async fn stop(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
) -> Result<StatusCode, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        info(s, &id)?;
        s.watches.forget(&id);
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_bounded() {
        let s = settings(WatchOptions::default()).unwrap();
        assert_eq!(s.interval, DEFAULT_INTERVAL);
        assert_eq!(s.poll, DEFAULT_POLL);
        assert_eq!(s.settle, Duration::ZERO);
        let s = settings(WatchOptions {
            interval_s: Some(5),
            settle_s: Some(30),
        })
        .unwrap();
        assert_eq!(s.poll, Duration::from_secs(5));
        assert_eq!(s.settle, Duration::from_secs(30));
        for bad in [
            WatchOptions {
                interval_s: Some(4),
                settle_s: None,
            },
            WatchOptions {
                interval_s: Some(86_401),
                settle_s: None,
            },
            WatchOptions {
                interval_s: None,
                settle_s: Some(3_601),
            },
        ] {
            assert!(matches!(settings(bad), Err(ApiError::BadRequest(_))));
        }
    }
}
