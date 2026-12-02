//! Test support of the HTTP API crates (dev-dependency only, ADR-033): the application around
//! the routes of one crate, as the server serves it, and the usual configuration of the tests.
//!
//! A crate of views tests its routes with [`app`]: same `/api/v1` prefix, bearer authentication,
//! guard and problem+json fallbacks as the full server (`netsift-api`), without the routes of
//! the other crates. The end-to-end tests through the full router stay in `netsift-api`.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::http::HeaderValue;
use netsift_api_core::{ApiConfig, AppState, DEFAULT_MAX_IMPORTS};

/// Configuration of most tests: `token`, data in `data_dir`, browsing limited to
/// `captures_roots`, the desktop webview origin allowed.
pub fn config(
    token: &str,
    data_dir: PathBuf,
    captures_roots: Vec<PathBuf>,
    read_only: bool,
) -> ApiConfig {
    ApiConfig {
        token: token.to_owned(),
        data_dir,
        captures_roots,
        read_only,
        cors_origins: vec![HeaderValue::from_static("tauri://localhost")],
        allow_any_path: false,
        max_imports: DEFAULT_MAX_IMPORTS,
        geoip_fallback_path: None,
    }
}

/// The application serving `routes` (a crate's `routes()`, possibly merged with others) under
/// `config`, and its state.
pub fn app_with_state(config: ApiConfig, routes: Router<Arc<AppState>>) -> (Router, Arc<AppState>) {
    let state = Arc::new(AppState::new(config, &netsift_store::ASSEMBLY));
    let app = netsift_api_core::app(&state, routes.with_state(Arc::clone(&state)));
    (app, state)
}

/// The application serving `routes` under `config`.
pub fn app(config: ApiConfig, routes: Router<Arc<AppState>>) -> Router {
    app_with_state(config, routes).0
}
