//! HTTP API (axum): assembly of the router, sessions, imports and exports, and the server.
//!
//! The same router serves the desktop app (bound to `127.0.0.1:<random port>`) and the
//! containerized dev mode. Every route except `GET /api/v1/health` requires
//! `Authorization: Bearer <token>`. Errors are `application/problem+json` (RFC 9457).
//! Mutating routes are additionally refused in read-only mode and for cross-site requests
//! (`guard`). The sessions and import routes follow the frozen [`contract`].
//!
//! The routes live in several crates (ADR-033): the shared base `netsift-api-core`, the online
//! features `netsift-api-online` and one crate of views per group of tabs
//! (`netsift-api-<group>`); [`build`] merges them, one line per crate.

mod export_files;
mod exports;
mod graph_images;
mod imports;
mod reanalyze;
mod reports;
mod sessions;
mod watches;

use std::future::{Future, IntoFuture};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use axum::Router;
use netsift_api_core::AppState;
use netsift_api_online::OnlineState;
use netsift_engine::IngestOptions;
use netsift_store::{Catalog, StoreError};
use tokio::net::TcpListener;

pub use netsift_api_core::{ApiConfig, ApiError, DEFAULT_MAX_IMPORTS, HealthResponse, contract};
/// Package format the desktop app was installed from ([`Server::with_install_format`]).
pub use netsift_api_online::PackageFormat;
pub use netsift_api_online::{GeoipInfo, GeoipSource, GeoipStatus};
/// Location of the country database: the desktop app resolves it, the server reports it.
pub use netsift_geo::{DB_FILE_NAME as GEOIP_FILE_NAME, default_path as default_geoip_path};

/// Crate name, used by smoke tests and diagnostics.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// After the shutdown signal, open connections (SSE streams included) get this long to close
/// before the server stops anyway.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);
/// After the server stops, running imports (cancelled) get this long to write their last rows
/// and mark their session `incomplete`. Past it, the session stays `importing` and is recovered
/// as `incomplete` by `netsift_engine::recover_interrupted` at the next start.
pub const IMPORT_GRACE: Duration = Duration::from_secs(10);
/// At the same time, the update download (stopped by the shutdown signal) gets this long to remove
/// its temporary file: its own bound, so that it neither shortens nor waits for the imports' one.
pub const DOWNLOAD_GRACE: Duration = Duration::from_secs(5);
/// Then the builds of range databases (stopped with the imports, they end within tens of
/// milliseconds) get this long to remove their partial files, before the directory of a
/// read-only server goes.
pub const RANGE_GRACE: Duration = Duration::from_secs(1);

/// State of the server: the shared state (to which it dereferences), the online features, and
/// the imports and exports of this crate.
pub(crate) struct ServerState {
    core: Arc<AppState>,
    pub(crate) online: Arc<OnlineState>,
    pub(crate) imports: imports::Registry,
    /// Save PCAP jobs.
    pub(crate) exports: exports::Registry,
    /// Report jobs (ADR-045).
    pub(crate) reports: reports::Registry,
    /// Folder watches (ADR-041).
    pub(crate) watches: watches::Registry,
    /// Sessions being re-analyzed (ADR-069); their threads count among the imports.
    pub(crate) reanalyses: reanalyze::Registry,
    /// Options of every import (name, selection and recursion are set per request).
    pub(crate) ingest_template: IngestOptions,
    /// Figures of the sessions list, kept while their database is unchanged.
    pub(crate) summaries: sessions::SummaryCache,
}

impl ServerState {
    fn new(config: ApiConfig, mut ingest_template: IngestOptions) -> Self {
        let core = Arc::new(AppState::new(config, &netsift_store::ASSEMBLY));
        // Imports get the database loaded by the online state (`AnalyzerConfig::geo`); the engine
        // reads this path only when none is usable.
        ingest_template.geoip_path = Some(netsift_geo::default_path(&core.config.data_dir));
        let online = Arc::new(OnlineState::new(Arc::clone(&core)));
        if !core.config.read_only {
            exports::remove_orphans(&core.config.data_dir);
            graph_images::remove_orphans(&core.config.data_dir);
            reports::remove_orphans(&core.config.data_dir);
            spawn_temp_cleanup(&core.config.data_dir);
        }
        Self {
            core,
            online,
            imports: imports::Registry::new(),
            exports: exports::Registry::new(),
            reports: reports::Registry::new(),
            watches: watches::Registry::new(),
            reanalyses: reanalyze::Registry::default(),
            ingest_template,
            summaries: sessions::SummaryCache::default(),
        }
    }

    /// Ends the SSE streams, stops the folder watches and cancels the running imports, exports and
    /// reports.
    pub(crate) fn begin_shutdown(&self) {
        self.core.signal_shutdown();
        self.watches.stop_all();
        self.imports.cancel_all();
        self.exports.cancel_all();
        self.reports.cancel_all();
    }

    /// Waits (at most `limit`) for every import, watch, export and report thread, and the update download,
    /// to end (a cancelled export or download removes its partial file). True if they all ended.
    #[cfg(test)]
    pub(crate) async fn wait_imports(&self, limit: Duration) -> bool {
        self.wait_jobs(limit, limit).await.all()
    }

    /// Waits for the import, watch, export and report threads (at most `jobs`) and, at the same
    /// time, for the update download (at most `download`).
    pub(crate) async fn wait_jobs(&self, jobs: Duration, download: Duration) -> Waited {
        let idle = async {
            self.watches.wait_idle().await;
            self.imports.wait_idle().await;
            self.exports.wait_idle().await;
            self.reports.wait_idle().await;
        };
        wait_both(
            (idle, jobs),
            (netsift_api_online::wait_download(&self.online), download),
        )
        .await
    }
}

/// What ended within its bound at the shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Waited {
    /// Imports, watches, exports and reports.
    pub jobs: bool,
    /// Update download.
    pub download: bool,
}

impl Waited {
    #[cfg(test)]
    fn all(self) -> bool {
        self.jobs && self.download
    }
}

/// Runs both waits concurrently, each one bounded by its own limit.
async fn wait_both(
    (jobs, jobs_limit): (impl Future<Output = ()>, Duration),
    (download, download_limit): (impl Future<Output = ()>, Duration),
) -> Waited {
    let (jobs, download) = tokio::join!(
        tokio::time::timeout(jobs_limit, jobs),
        tokio::time::timeout(download_limit, download),
    );
    Waited {
        jobs: jobs.is_ok(),
        download: download.is_ok(),
    }
}

/// Removes, in the background, the temporary files of objects and thumbnails left in the
/// session folders by a crash (ADR-047): listing the object folders of every session takes a
/// moment, the server does not wait for it. Never a file of this process (see
/// `netsift_engine::housekeeping`).
fn spawn_temp_cleanup(data_dir: &Path) {
    let data_dir = data_dir.to_owned();
    let spawned = std::thread::Builder::new()
        .name("netsift-cleanup".to_owned())
        .spawn(move || {
            let removed = netsift_engine::housekeeping::remove_orphan_temp_files(
                &data_dir,
                std::time::SystemTime::now(),
            );
            if removed > 0 {
                tracing::info!(removed, "temporary object files of a crashed run removed");
            }
        });
    if let Err(e) = spawned {
        tracing::warn!("cannot start the cleanup of temporary files: {e}");
    }
}

impl Deref for ServerState {
    type Target = AppState;

    fn deref(&self) -> &AppState {
        &self.core
    }
}

/// Import options used by the server: progress at most 4 times per second.
fn default_ingest_options() -> IngestOptions {
    IngestOptions {
        progress_interval: imports::PROGRESS_INTERVAL,
        ..IngestOptions::default()
    }
}

/// Builds the full router: `/api/v1/*` routes, authentication, CORS and problem+json fallback.
pub fn router(config: ApiConfig) -> Router {
    build(config, default_ingest_options()).0
}

pub(crate) fn build(config: ApiConfig, ingest: IngestOptions) -> (Router, Arc<ServerState>) {
    let state = Arc::new(ServerState::new(config, ingest));

    let protected = Router::new()
        // Registration point: one `.merge(<crate>::routes())` line per crate of views, sorted.
        .merge(netsift_api_files::routes())
        .merge(netsift_api_local::routes())
        .merge(netsift_api_messaging::routes())
        .merge(netsift_api_traffic::routes())
        .merge(netsift_api_web::routes())
        .merge(netsift_api_core::fs::routes())
        .with_state(Arc::clone(&state.core))
        .merge(netsift_api_online::routes().with_state(Arc::clone(&state.online)))
        .merge(
            Router::new()
                .merge(export_files::routes())
                .merge(exports::routes())
                .merge(graph_images::routes())
                .merge(imports::routes())
                .merge(reanalyze::routes())
                .merge(reports::routes())
                .merge(sessions::routes())
                .merge(watches::routes())
                .with_state(Arc::clone(&state)),
        );

    (netsift_api_core::app(&state.core, protected), state)
}

/// A server ready to run. Use it instead of [`serve`] when the embedding application needs a
/// [`ServerMonitor`] (the desktop app asks for confirmation before closing during an import).
pub struct Server {
    app: Router,
    state: Arc<ServerState>,
}

impl Server {
    pub fn new(config: ApiConfig) -> Self {
        let (app, state) = build(config, default_ingest_options());
        Self { app, state }
    }

    /// Package format the application was installed from (desktop: `AppImage`, `.deb`, MSI...),
    /// so that a new release offers the matching installer first. Unknown by default.
    #[must_use]
    pub fn with_install_format(self, format: Option<PackageFormat>) -> Self {
        self.state.online.set_install_format(format);
        self
    }

    /// Most bytes of range databases (time filter of the aggregated views, ADR-030) kept on disk,
    /// every session together ([`netsift_store::ranges::DEFAULT_MAX_TOTAL_BYTES`] by default).
    #[must_use]
    pub fn with_range_cache_bytes(self, bytes: u64) -> Self {
        self.state.ranges.set_max_total_bytes(bytes);
        self
    }

    /// Read-only view of the server state, usable from any thread.
    pub fn monitor(&self) -> ServerMonitor {
        ServerMonitor(Arc::downgrade(&self.state))
    }

    /// Same as [`serve`].
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        serve_with(listener, (self.app, self.state), shutdown).await
    }
}

/// Read-only view of a [`Server`], valid while the server exists.
#[derive(Clone)]
pub struct ServerMonitor(Weak<ServerState>);

impl ServerMonitor {
    /// Number of imports running now, re-analyses included (0 once the server is gone).
    pub fn running_imports(&self) -> usize {
        self.0
            .upgrade()
            .map_or(0, |state| state.imports.running_count())
    }

    /// Number of folder watches running now, idle or appending (0 once the server is gone).
    pub fn running_watches(&self) -> usize {
        self.0
            .upgrade()
            .map_or(0, |state| state.watches.running_count())
    }

    /// Number of Save PCAP exports running now (0 once the server is gone).
    pub fn running_exports(&self) -> usize {
        self.0
            .upgrade()
            .map_or(0, |state| state.exports.running_count())
    }

    /// Number of reports being written now (0 once the server is gone).
    pub fn running_reports(&self) -> usize {
        self.0
            .upgrade()
            .map_or(0, |state| state.reports.running_count())
    }
}

/// Error of [`recover_interrupted`].
#[derive(Debug, thiserror::Error)]
pub enum RecoverError {
    #[error("cannot open the catalog in {path}: {source}")]
    Catalog { path: PathBuf, source: StoreError },
    #[error("cannot recover the interrupted imports: {0}")]
    Engine(#[from] netsift_engine::EngineError),
}

impl RecoverError {
    /// The catalog file is damaged (not a usable catalog): [`rebuild_catalog`] can replace it.
    pub fn is_damaged_catalog(&self) -> bool {
        matches!(self, Self::Catalog { source, .. } if netsift_store::catalog_repair::is_damaged(source))
    }
}

/// What [`rebuild_catalog`] did.
pub use netsift_store::catalog_repair::Rebuilt as RebuiltCatalog;

/// Moves the damaged catalog of `data_dir` aside (`catalog.db.damaged-<seconds>`, never deleted)
/// and builds a new one from the session folders, which are only read (desktop startup, offered
/// when [`RecoverError::is_damaged_catalog`]). Call [`recover_interrupted`] afterwards: a session
/// whose import did not record its end comes back `importing`.
pub fn rebuild_catalog(data_dir: &Path) -> Result<RebuiltCatalog, StoreError> {
    netsift_store::catalog_repair::rebuild(data_dir)
}

/// Marks the sessions left `importing` by a previous run (crash, kill, import that did not stop
/// within [`IMPORT_GRACE`]) as `incomplete`, and returns their ids. Call it once at startup,
/// before serving, and not in read-only mode.
pub fn recover_interrupted(data_dir: &Path) -> Result<Vec<String>, RecoverError> {
    let catalog = Catalog::open(data_dir).map_err(|source| RecoverError::Catalog {
        path: data_dir.to_owned(),
        source,
    })?;
    Ok(netsift_engine::recover_interrupted(&catalog)?
        .into_iter()
        .map(|id| id.to_string())
        .collect())
}

/// Serves the API on an already-bound listener until `shutdown` resolves.
///
/// Binding is left to the caller so the desktop app can bind `127.0.0.1:0` and read the port.
/// Shutdown is bounded: SSE streams end at once, open connections get [`SHUTDOWN_GRACE`],
/// then running imports are cancelled and get [`IMPORT_GRACE`] to mark their session
/// `incomplete` (the update download, [`DOWNLOAD_GRACE`] at the same time).
pub async fn serve(
    listener: TcpListener,
    config: ApiConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    Server::new(config).serve(listener, shutdown).await
}

pub(crate) async fn serve_with(
    listener: TcpListener,
    (app, state): (Router, Arc<ServerState>),
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let on_signal = Arc::clone(&state);
    let signal = async move {
        shutdown.await;
        tracing::info!("shutting down: closing streams and cancelling imports");
        on_signal.begin_shutdown();
    };
    // Online checks enabled by the user (ADR-025), in the background, stopped by the shutdown.
    netsift_api_online::spawn_startup_checks(&state.online);
    let shutting_down = state.shutdown_signal();
    let forced = async move {
        shutting_down.await;
        tokio::time::sleep(SHUTDOWN_GRACE).await;
    };
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(signal)
        .into_future();
    tokio::select! {
        result = server => result?,
        () = forced => tracing::warn!("connections still open after the grace period; closing them"),
    }
    // Idempotent; also covers a server that stopped on an I/O error.
    state.begin_shutdown();
    let waited = state.wait_jobs(IMPORT_GRACE, DOWNLOAD_GRACE).await;
    if !waited.jobs {
        tracing::warn!(
            "an import did not stop in time; it will be marked incomplete at next start"
        );
    }
    if !waited.download {
        tracing::warn!(
            "the update download did not stop in time; its temporary file is removed at next start"
        );
    }
    // Builds of range databases were stopped with the imports; their partial files are removed
    // when they end, before their directory goes.
    if !state.wait_range_builds(RANGE_GRACE).await {
        tracing::warn!("a range database was still being built at exit");
    }
    // Range databases of a read-only server: in a temporary directory of this process.
    state.remove_range_scratch();
    Ok(())
}

#[cfg(test)]
mod grace_tests {
    use std::time::Duration;

    use super::{Waited, wait_both};

    const LONG: Duration = Duration::from_secs(10);
    const SHORT: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn jobs_and_download_have_their_own_bound_at_the_same_time() {
        let start = tokio::time::Instant::now();
        // A download that never ends stops waiting at its bound; the jobs still get theirs.
        let waited = wait_both(
            (tokio::time::sleep(SHORT * 5), LONG),
            (std::future::pending::<()>(), SHORT),
        )
        .await;
        assert_eq!(
            waited,
            Waited {
                jobs: true,
                download: false
            }
        );
        assert_eq!(start.elapsed(), SHORT * 5);

        // Jobs past their bound do not take the download's time, nor the reverse.
        let start = tokio::time::Instant::now();
        let waited = wait_both(
            (std::future::pending::<()>(), SHORT),
            (tokio::time::sleep(SHORT * 3), LONG),
        )
        .await;
        assert_eq!(
            waited,
            Waited {
                jobs: false,
                download: true
            }
        );
        assert_eq!(start.elapsed(), SHORT * 3);
        let start = tokio::time::Instant::now();
        let both = wait_both((async {}, SHORT), (async {}, SHORT)).await;
        assert!(both.all());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
#[cfg(test)]
mod range;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod upgrade_tests;
