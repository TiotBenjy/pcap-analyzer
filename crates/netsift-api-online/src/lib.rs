//! Online features of the HTTP API (ADR-025 to ADR-027, ADR-033) and what they share: the
//! outbound HTTPS client ([`outbound`]), the country database (state, download, import,
//! freshness, `GET /server-info` that reports it), the settings, the GitHub updates and the
//! startup checks. reqwest and rustls are compiled in this crate only.
//!
//! Routes get an [`OnlineState`], which holds the state of these features and dereferences to the
//! shared [`AppState`] of `netsift-api-core`.

mod checks;
mod dto;
mod geoip;
mod outbound;
mod settings;
mod updates;

use std::ops::Deref;
use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use netsift_api_core::AppState;
use netsift_geo::GeoDb;
use tokio::task::JoinHandle;

pub use dto::{GeoipInfo, GeoipSource, GeoipStatus};
pub use updates::PackageFormat;

/// State of the online routes: the country database, the settings of
/// `<data_dir>/settings.json` (read when the server is built) and the states of the online
/// features (ADR-025), around the shared state.
pub struct OnlineState {
    core: Arc<AppState>,
    /// Country database of the imports (hot-swapped by the updates).
    pub(crate) geoip: geoip::Geoip,
    /// Settings of `<data_dir>/settings.json`, read when the server is built.
    pub(crate) settings: settings::SettingsStore,
    /// States of the online features (ADR-025), one per type: `online.get::<T>()`.
    pub(crate) online: checks::OnlineStates,
}

impl OnlineState {
    /// Loads the country database and the settings; on a writable server, first removes the
    /// files left by an interrupted GeoIP update or update download (ADR-047).
    pub fn new(core: Arc<AppState>) -> Self {
        let user_geoip = netsift_geo::default_path(&core.config.data_dir);
        if !core.config.read_only {
            let removed = netsift_geo::remove_orphan_temp_files(&user_geoip)
                + netsift_geo::remove_orphan_temp_files(&geoip::month_record_path(&user_geoip));
            if removed > 0 {
                tracing::info!(removed, "interrupted GeoIP update files removed");
            }
            // The record is taken now, before any download can run; its folder, chosen by the
            // user, is listed off the startup path.
            if let Some(orphans) = updates::pending::take(&core.config.data_dir) {
                let spawned = std::thread::Builder::new()
                    .name("netsift-update-cleanup".to_owned())
                    .spawn(move || {
                        let removed = orphans.remove(std::time::SystemTime::now());
                        if removed > 0 {
                            tracing::info!(removed, "interrupted update download files removed");
                        }
                    });
                if let Err(e) = spawned {
                    tracing::warn!("cannot start the update download cleanup: {e}");
                }
            }
        }
        let geoip = geoip::Geoip::new(user_geoip, core.config.geoip_fallback_path.clone());
        let settings = settings::SettingsStore::load(&core.config.data_dir);
        Self {
            core,
            geoip,
            settings,
            online: checks::OnlineStates::default(),
        }
    }

    /// The shared state it wraps.
    pub fn core(&self) -> &Arc<AppState> {
        &self.core
    }

    /// Country database for an import starting now (blocking: may reload the file).
    pub fn geoip_db(&self) -> Option<Arc<GeoDb>> {
        self.geoip.current().0
    }

    /// Package format the application was installed from (desktop: `AppImage`, `.deb`, MSI...),
    /// so that a new release offers the matching installer first.
    pub fn set_install_format(&self, format: Option<PackageFormat>) {
        updates::set_install_format(self, format);
    }
}

impl Deref for OnlineState {
    type Target = AppState;

    fn deref(&self) -> &AppState {
        &self.core
    }
}

/// Routes of the online features, relative to `/api/v1`.
pub fn routes() -> Router<Arc<OnlineState>> {
    Router::new()
        .merge(geoip::routes())
        .merge(settings::routes())
        .merge(updates::routes())
        .route("/server-info", get(dto::server_info))
}

/// Starts the startup checks enabled by the user (call once, inside the server runtime; nothing
/// on a read-only server). They stop at the shutdown.
pub fn spawn_startup_checks(state: &Arc<OnlineState>) -> Vec<JoinHandle<()>> {
    checks::spawn_startup_checks(state)
}

/// Waits for the update download, if any, to end (shutdown: its temporary file is removed first).
pub async fn wait_download(state: &OnlineState) {
    updates::wait_download(state).await;
}

/// Application of the online routes alone, for the tests of this crate.
#[cfg(test)]
pub(crate) fn build(config: netsift_api_core::ApiConfig) -> (Router, Arc<OnlineState>) {
    let core = Arc::new(AppState::new(
        config,
        &netsift_store_core::Assembly::CORE_ONLY,
    ));
    let state = Arc::new(OnlineState::new(Arc::clone(&core)));
    let app = netsift_api_core::app(&core, routes().with_state(Arc::clone(&state)));
    (app, state)
}
