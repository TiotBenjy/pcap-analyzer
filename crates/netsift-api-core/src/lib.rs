//! Shared base of the HTTP API crates (ADR-033): problem+json errors, extractors,
//! authentication, guard of the mutating routes, time ranges (ADR-030), session helpers, common
//! DTOs ([`contract`], [`endpoint`]) and the state every crate of views reads ([`AppState`]).
//!
//! The crates of views (`netsift-api-<group>`) depend on this crate only (plus the core of the
//! store, `netsift-store-core`, the store crate of their group and `netsift-geo`), never on each other nor on `netsift-api`, which assembles the router
//! ([`app`] wraps the routes of every crate in the same layers).

mod auth;
pub mod contract;
pub mod convert;
pub mod endpoint;
mod error;
pub mod extract;
pub mod fs;
mod guard;
pub mod host;
pub mod range;
pub mod session;

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::routing::get;
use axum::{Json, Router};
use netsift_store_core::Catalog;
use serde::Serialize;
use tokio::sync::watch;
use tower_http::cors::{AllowOrigin, CorsLayer};
use ts_rs::TS;

pub use error::ApiError;

/// Runtime configuration of the API server. `Debug` never prints the token.
#[derive(Clone)]
pub struct ApiConfig {
    /// Bearer token required on every authenticated route. Must be long and random.
    pub token: String,
    /// Application data directory (catalog, sessions).
    pub data_dir: PathBuf,
    /// Roots that the folder browser may list (dev web mode only). Scan and import are limited
    /// to them unless `allow_any_path` is set.
    pub captures_roots: Vec<PathBuf>,
    /// Refuse every mutating route (preview and screenshot sessions).
    pub read_only: bool,
    /// Extra origins allowed by CORS (the desktop webview origin). Same-origin needs none.
    pub cors_origins: Vec<HeaderValue>,
    /// Accept any absolute path for scan and import (desktop: the path comes from the native
    /// folder dialog). False in dev web mode: only paths inside `captures_roots`.
    pub allow_any_path: bool,
    /// Imports allowed to run at the same time (at least 1; [`DEFAULT_MAX_IMPORTS`]). Beyond,
    /// `POST /sessions/import` answers 409 `urn:netsift:problem:too-many-imports`.
    pub max_imports: usize,
    /// Fallback country database, never written: read when the user copy
    /// `<data_dir>/geoip/dbip-country-lite.mmdb` is missing or unusable (desktop: the copy shipped
    /// in the bundle). The user copy is always read first; it is the file written by the updates
    /// of Settings (`POST /geoip/download`, `POST /geoip/import`) and by `./x.sh geoip` in dev.
    pub geoip_fallback_path: Option<PathBuf>,
}

/// Default of [`ApiConfig::max_imports`]: each import already uses every core.
pub const DEFAULT_MAX_IMPORTS: usize = 2;

impl std::fmt::Debug for ApiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiConfig")
            .field("token", &"<redacted>")
            .field("data_dir", &self.data_dir)
            .field("captures_roots", &self.captures_roots)
            .field("read_only", &self.read_only)
            .field("cors_origins", &self.cors_origins)
            .field("allow_any_path", &self.allow_any_path)
            .field("max_imports", &self.max_imports)
            .field("geoip_fallback_path", &self.geoip_fallback_path)
            .finish()
    }
}

/// State shared by every route: the crates of views use it as is (`Router<Arc<AppState>>`);
/// the online features and the server wrap it in their own state, which dereferences to it.
pub struct AppState {
    pub config: ApiConfig,
    /// `captures_roots`, canonicalized (roots that do not exist are dropped).
    pub roots: Vec<PathBuf>,
    /// Catalog of the request handlers, opened on first use. Imports open their own.
    catalog: Mutex<Option<Catalog>>,
    /// End-of-import steps and build of range databases of the store (`netsift_store::ASSEMBLY`,
    /// ADR-036): the steps run on older sessions at their opening ([`session::open_ready`]).
    pub store: &'static netsift_store_core::Assembly,
    /// Range databases of the aggregated views (P5.2b, ADR-030).
    pub ranges: netsift_store_core::ranges::RangeCache,
    /// Their directory on a read-only server: created on first use (again after a failure),
    /// removed when the server stops ([`Self::remove_range_scratch`]) or when the state is dropped.
    range_scratch: Mutex<Option<tempfile::TempDir>>,
    shutdown: watch::Sender<bool>,
}

impl AppState {
    /// The state of `config`, over the store assembled in `store` (`&netsift_store::ASSEMBLY`).
    pub fn new(config: ApiConfig, store: &'static netsift_store_core::Assembly) -> Self {
        let roots = fs::canonical_roots(&config.captures_roots);
        let ranges = netsift_store_core::ranges::RangeCache::new(store.ranges);
        if !config.read_only {
            // The range databases of earlier runs count in the bound on their total size (a
            // read-only server writes only in its own directory, every one of them used by it).
            ranges.set_root(
                config
                    .data_dir
                    .join(netsift_store_core::catalog::SESSIONS_DIR),
                range::RANGES_DIR,
            );
        }
        Self {
            config,
            roots,
            catalog: Mutex::new(None),
            store,
            ranges,
            range_scratch: Mutex::new(None),
            shutdown: watch::Sender::new(false),
        }
    }

    /// Runs `f` with the shared catalog (blocking: call it from [`blocking`]).
    pub fn with_catalog<R>(
        &self,
        f: impl FnOnce(&Catalog) -> Result<R, ApiError>,
    ) -> Result<R, ApiError> {
        let mut guard = self.catalog.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            let catalog = Catalog::open(&self.config.data_dir).map_err(|e| {
                tracing::error!("cannot open the catalog: {e}");
                ApiError::Internal
            })?;
            *guard = Some(catalog);
        }
        match guard.as_ref() {
            Some(catalog) => f(catalog),
            None => Err(ApiError::Internal),
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Resolves once the server starts shutting down.
    pub fn shutdown_signal(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.shutdown.subscribe();
        async move {
            // An error means the state is gone: shutting down as well.
            let _ = rx.wait_for(|down| *down).await;
        }
    }

    /// Directory of the range databases of a read-only server, created now if needed. A failed
    /// creation is logged and retried by the next request; none is created once the server stops.
    pub fn range_scratch_dir(&self) -> Result<PathBuf, ApiError> {
        let mut guard = self
            .range_scratch
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(dir) = guard.as_ref() {
            return Ok(dir.path().to_path_buf());
        }
        if self.is_shutting_down() {
            return Err(ApiError::Conflict("the server is stopping".to_owned()));
        }
        let dir = tempfile::Builder::new()
            .prefix("netsift-ranges-")
            .tempdir()
            .map_err(|e| {
                tracing::error!("cannot create the directory of the time ranges: {e}");
                ApiError::Internal
            })?;
        let path = dir.path().to_path_buf();
        *guard = Some(dir);
        Ok(path)
    }

    /// The directory of [`Self::range_scratch_dir`], if it exists.
    pub fn range_scratch_path(&self) -> Option<PathBuf> {
        self.range_scratch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|d| d.path().to_path_buf())
    }

    /// Removes the directory of the range databases of a read-only server (end of the server:
    /// the state may outlive it, held by a background thread). Call it once the builds stopped
    /// ([`Self::wait_range_builds`]): a build still writing there would fail, or keep the
    /// directory (Windows).
    pub fn remove_range_scratch(&self) {
        let dir = self
            .range_scratch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(dir) = dir
            && let Err(e) = dir.close()
        {
            tracing::warn!("cannot remove the directory of the time ranges: {e}");
        }
    }

    /// Starts the shutdown: ends the SSE streams and the tasks waiting on [`Self::shutdown_signal`],
    /// stops the builds of range databases (running or waiting for their turn) and refuses new
    /// ones. The server also cancels its imports and exports (`netsift-api`).
    pub fn signal_shutdown(&self) {
        self.shutdown.send_replace(true);
        self.ranges.shutdown();
    }

    /// Waits at most `limit` for the builds of range databases to end after
    /// [`Self::signal_shutdown`] (they stop within a few tens of milliseconds, between two
    /// statements or at the next check of their build). True when none runs any more.
    pub async fn wait_range_builds(&self, limit: std::time::Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        while self.ranges.active_builds() > 0 {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(netsift_store_core::ranges::POLL).await;
        }
        true
    }
}

/// Runs blocking work (SQLite, file system) on the blocking thread pool.
pub async fn blocking<S, R>(
    state: &Arc<S>,
    f: impl FnOnce(&S) -> Result<R, ApiError> + Send + 'static,
) -> Result<R, ApiError>
where
    S: Send + Sync + 'static,
    R: Send + 'static,
{
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || f(&state))
        .await
        .map_err(|_| ApiError::Internal)?
}

/// `GET /api/v1/health` (unauthenticated): liveness probe used by scripts and the UI.
#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
pub struct HealthResponse {
    /// Always `"ok"` when the server answers.
    pub status: String,
    /// Backend version (`CARGO_PKG_VERSION`).
    pub version: String,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    })
}

/// The served application around `protected`, the authenticated routes with their state
/// applied: `/api/v1` prefix, `GET /api/v1/health`, bearer authentication, guard of the mutating
/// routes, problem+json fallbacks and CORS. Used by the server and by the tests of every crate.
pub fn app(state: &Arc<AppState>, protected: Router) -> Router {
    let protected = protected
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(state),
            guard::mutations,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(state),
            auth::require_bearer,
        ));

    let api = Router::new()
        .route("/health", get(health))
        .merge(protected)
        .method_not_allowed_fallback(error::method_not_allowed)
        .fallback(error::not_found);

    Router::new()
        .nest("/api/v1", api)
        .fallback(error::not_found)
        .layer(cors_layer(&state.config.cors_origins))
}

fn cors_layer(origins: &[HeaderValue]) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins.iter().cloned()))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static("last-event-id"),
        ])
}
